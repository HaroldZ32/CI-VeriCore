//! Orchestrator and asynchronous background job manager for Tier-3 Auto-Formal execution.

use crate::config::{
    FormalConfig, FormalFrontendKind, FormalModuleRequest, FormalRefutation, FormalRunReport,
    FormalRunStatus, FormalSolverKind, FormalVerdict, PropertyCheckMode, PropertyResult,
    RefutationVerdict, SynthesizedProperty, VcdCounterexampleSummary,
};
use crate::discovery::discover_formal_toolchain;
use crate::fsm::extract_fsms;
use crate::refute::plan_static_refutation;
use crate::runner::{SandboxDir, SubprocessOutcome, run_isolated_command};
use crate::synth::{build_formal_harness, instrument_vhdl_formal_source, synthesize_properties};
use crate::vcd::{analyze_vcd, write_btor2_witness_vcd};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use vericore_ir::{DiagSeverity, HierPath};
use vericore_rules::{RuleFinding, RuleTier, compute_ast_fingerprint, lookup_rule};

/// Globally unique per-run sequence counter so persisted counterexample VCDs never collide
/// across repeated or concurrent formal jobs for the same module.
static FORMAL_ARTIFACT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Process-isolated Tier-3 Auto-Formal verification engine.
#[derive(Clone, Debug)]
pub struct FormalEngine {
    config: FormalConfig,
}

impl FormalEngine {
    /// Creates a new [`FormalEngine`] with the supplied configuration.
    #[must_use]
    pub fn new(mut config: FormalConfig) -> Self {
        config.policy.profile = vericore_rules::LintProfile::LintFunctionalRtl;
        Self { config }
    }

    /// Returns the active [`FormalConfig`].
    #[must_use]
    pub fn config(&self) -> &FormalConfig {
        &self.config
    }

    /// Executes module-level formal property synthesis, FSM analysis, L3 refutation,
    /// and (when optional external tools are available) isolated solver verification.
    #[must_use]
    pub fn run_module_formal(&self, req: &FormalModuleRequest) -> FormalRunReport {
        let start = Instant::now();
        let toolchain = discover_formal_toolchain(&self.config);
        let mut notes = Vec::new();

        // 1. Always extract FSMs and synthesize formal properties (pure Rust, zero external deps).
        let fsms = extract_fsms(&req.module_name, &req.source_file, &req.source_text);
        let mut properties = synthesize_properties(
            &req.module_name,
            &req.source_file,
            &req.source_text,
            req.module_ir.as_ref(),
            &fsms,
            &self.config.checks,
        );

        // Filter before building the harness, including the two independent FSM rules.
        properties.retain(|p| {
            p.kind
                .rule_id()
                .and_then(lookup_rule)
                .is_none_or(|rule| self.config.policy.is_rule_enabled(rule))
        });

        // 2. Plan static L3 false-positive refutations (fast symbolic check + optional solver query).
        let mut refutations: Vec<FormalRefutation> = Vec::new();
        let mut solver_refute_map: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, cand) in req.static_candidates_to_refute.iter().enumerate() {
            let (immediate, query_prop) = plan_static_refutation(&req.source_text, cand, idx);
            if let Some(refut) = immediate {
                refutations.push(refut);
            } else if let Some(prop) = query_prop {
                let refut_idx = refutations.len();
                refutations.push(FormalRefutation {
                    target_rule_id: cand.rule_id.clone(),
                    hier_path: cand.hier_path.clone(),
                    signal: cand.signal.clone(),
                    verdict: RefutationVerdict::Inconclusive,
                    method: "bounded_formal_pending".to_string(),
                    reason: "Awaiting bounded formal sensitization solver.".to_string(),
                    counterexample: None,
                });
                solver_refute_map.insert(prop.id.clone(), refut_idx);
                properties.push(prop);
            }
        }

        // 3. If optional external tools are missing, degrade gracefully without erroring or panicking.
        if !toolchain.is_ready() {
            notes.push(toolchain.worker_summary.note.clone());
            let results: Vec<PropertyResult> = properties
                .iter()
                .map(|p| PropertyResult {
                    property: p.clone(),
                    verdict: FormalVerdict::DegradedToolMissing,
                    detail: toolchain.worker_summary.note.clone(),
                    counterexample: None,
                })
                .collect();
            for r in &mut refutations {
                if r.method == "bounded_formal_pending" {
                    r.method = "degraded_tool_missing".to_string();
                    r.reason = toolchain.worker_summary.note.clone();
                }
            }
            return FormalRunReport {
                module_name: req.module_name.clone(),
                source_file: req.source_file.clone(),
                status: FormalRunStatus::DegradedToolMissing,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                max_depth: self.config.max_depth,
                toolchain,
                synthesized_properties: properties,
                results,
                fsms,
                refutations,
                findings: Vec::new(),
                vcd_artifacts: Vec::new(),
                notes,
            };
        }

        if properties.is_empty() {
            notes.push(format!(
                "No formal check properties synthesized for module '{}'.",
                req.module_name
            ));
            return FormalRunReport {
                module_name: req.module_name.clone(),
                source_file: req.source_file.clone(),
                status: FormalRunStatus::Completed,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                max_depth: self.config.max_depth,
                toolchain,
                synthesized_properties: properties,
                results: Vec::new(),
                fsms,
                refutations,
                findings: Vec::new(),
                vcd_artifacts: Vec::new(),
                notes,
            };
        }

        // 4. Create isolated temporary sandbox and write self-contained RTL + child stubs + scripts.
        let sandbox = match SandboxDir::create(&req.module_name) {
            Ok(sb) => sb,
            Err(err) => {
                notes.push(format!("Failed to create isolated formal sandbox: {err}"));
                return self.error_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::Error,
                );
            }
        };

        let is_vhdl_target = {
            let f_low = req.source_file.to_ascii_lowercase();
            f_low.ends_with(".vhd") || f_low.ends_with(".vhdl")
        };

        let frontend_kind = toolchain
            .frontend_kind
            .unwrap_or(FormalFrontendKind::YosysBuiltin);
        let solver_kind = toolchain.solver_kind;

        let timeout = Duration::from_secs(self.config.timeout_sec.max(1));
        let Some(frontend_bin) = toolchain.frontend.resolved_path.clone() else {
            return self.error_report(
                req,
                start,
                toolchain,
                properties,
                fsms,
                refutations,
                notes,
                FormalRunStatus::DegradedToolMissing,
            );
        };

        let mut frontend_args = match frontend_kind {
            FormalFrontendKind::Sby => vec!["-f".to_string(), "run.sby".to_string()],
            FormalFrontendKind::YosysSlang | FormalFrontendKind::YosysBuiltin => {
                vec!["-q".to_string(), "-s".to_string(), "run.ys".to_string()]
            }
        };

        let mut instrumented_properties: Vec<SynthesizedProperty> = properties.clone();
        let mut omitted_reasons: BTreeMap<String, String> = BTreeMap::new();

        if is_vhdl_target {
            // Stage VHDL package sources + DUT `.vhd` and run Yosys with `-m ghdl`!
            let mut vhdl_files = Vec::new();
            let mut seen_contents: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for (idx, (_name, content)) in req.package_sources.iter().enumerate() {
                if !looks_like_vhdl_source(content)
                    || content == &req.source_text
                    || !seen_contents.insert(content.as_str())
                {
                    continue;
                }
                let fname = format!("pkg_{idx}.vhd");
                if let Err(err) = sandbox.write_file(&fname, content) {
                    notes.push(format!("Failed to write VHDL package '{fname}': {err}"));
                    return self.error_report(
                        req,
                        start,
                        toolchain,
                        properties,
                        fsms,
                        refutations,
                        notes,
                        FormalRunStatus::Error,
                    );
                }
                vhdl_files.push(fname);
            }
            let vhdl_inst = instrument_vhdl_formal_source(
                &req.module_name,
                &req.source_text,
                req.module_ir.as_ref(),
                req.constraints.as_ref(),
                &properties,
            );
            omitted_reasons = vhdl_inst.omitted_reasons;
            let prop_by_id: BTreeMap<&str, &SynthesizedProperty> =
                properties.iter().map(|p| (p.id.as_str(), p)).collect();
            instrumented_properties = vhdl_inst
                .instrumented_ids
                .iter()
                .filter_map(|id| prop_by_id.get(id.as_str()).map(|p| (*p).clone()))
                .collect();

            if !omitted_reasons.is_empty() {
                notes.push(format!(
                    "Excluded {} uninstrumented VHDL formal propert{} from solver verdict mapping (reported as unsupported).",
                    omitted_reasons.len(),
                    if omitted_reasons.len() == 1 { "y" } else { "ies" }
                ));
            }

            // If zero VHDL properties were actually instrumented, do NOT invoke the solver on a
            // vacuous 0-assertion model; return every omitted property explicitly as Unsupported.
            if instrumented_properties.is_empty() {
                let results = properties
                    .iter()
                    .map(|p| PropertyResult {
                        property: p.clone(),
                        verdict: FormalVerdict::Unsupported,
                        detail: omitted_reasons.get(&p.id).cloned().unwrap_or_else(|| {
                            "Property was not instrumented for VHDL formal verification and was excluded from solver verdicts."
                                .to_string()
                        }),
                        counterexample: None,
                    })
                    .collect();
                return FormalRunReport {
                    module_name: req.module_name.clone(),
                    source_file: req.source_file.clone(),
                    status: FormalRunStatus::Completed,
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                    max_depth: self.config.max_depth,
                    toolchain,
                    synthesized_properties: properties,
                    results,
                    fsms,
                    refutations,
                    findings: Vec::new(),
                    vcd_artifacts: Vec::new(),
                    notes,
                };
            }

            if let Err(err) = sandbox.write_file("dut.vhd", &vhdl_inst.source) {
                notes.push(format!("Failed to write VHDL DUT: {err}"));
                return self.error_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::Error,
                );
            }
            vhdl_files.push("dut.vhd".to_string());

            let work_lib = detect_vhdl_formal_library(&req.source_text, &req.package_sources);
            let work_flag = work_lib.map(|w| format!("--work={w} ")).unwrap_or_default();
            let out_cmd = match solver_kind {
                Some(FormalSolverKind::YosysSmtbmc | FormalSolverKind::Z3) => {
                    "write_smt2 -wires model.smt2\n"
                }
                _ => "write_btor -s model.btor2\n",
            };
            let mem_cmd = if self.config.blackbox_memories {
                "memory -nomap\n"
            } else {
                "memory\n"
            };
            let ys = format!(
                "ghdl --std=08 {work_flag}{} -e {}\nhierarchy -check -top {}\nproc\nopt\n{mem_cmd}async2sync\ndffunmap\nflatten\nopt_clean\nsetundef -undriven -anyseq\n{out_cmd}",
                vhdl_files.join(" "),
                req.module_name,
                req.module_name,
            );
            let manifest =
                serde_json::to_string_pretty(&instrumented_properties).unwrap_or_default();
            if let Err(err) = sandbox
                .write_file("run.ys", &ys)
                .and_then(|_| sandbox.write_file("properties.json", &manifest))
            {
                notes.push(format!("Failed to populate VHDL formal sandbox: {err}"));
                return self.error_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::Error,
                );
            }
            frontend_args = vec![
                "-q".to_string(),
                "-m".to_string(),
                "ghdl".to_string(),
                "-s".to_string(),
                "run.ys".to_string(),
            ];
        } else {
            let (inc_count, prelude) = match crate::context::stage_context(
                &sandbox,
                &self.config,
                Path::new(&req.source_file),
            ) {
                Ok(context) => context,
                Err(err) => {
                    notes.push(format!(
                        "Failed to prepare formal compilation context: {err}"
                    ));
                    return self.error_report(
                        req,
                        start,
                        toolchain,
                        properties,
                        fsms,
                        refutations,
                        notes,
                        FormalRunStatus::Error,
                    );
                }
            };
            let mut pkg_files = Vec::new();
            let mut seen_contents: std::collections::HashSet<&str> =
                std::collections::HashSet::new();
            for (idx, (_name, content)) in req.package_sources.iter().enumerate() {
                if looks_like_vhdl_source(content)
                    || content == &req.source_text
                    || !seen_contents.insert(content.as_str())
                {
                    continue;
                }
                let fname = format!("pkg_{idx}.sv");
                if let Err(err) = sandbox.write_file(&fname, &format!("{prelude}{content}")) {
                    notes.push(format!("Failed to write package file '{fname}': {err}"));
                    return self.error_report(
                        req,
                        start,
                        toolchain,
                        properties,
                        fsms,
                        refutations,
                        notes,
                        FormalRunStatus::Error,
                    );
                }
                pkg_files.push(fname);
            }

            let mut stub_files = Vec::new();
            for (idx, stub) in req.child_stubs.iter().enumerate() {
                // Skip stubs for modules already defined in the same multi-module Verilog/SV file.
                if module_defined_in_source(&req.source_text, &stub.module_name) {
                    continue;
                }
                let fname = format!("stub_{idx}_{}.sv", sanitize_filename(&stub.module_name));
                if let Err(err) = sandbox.write_file(&fname, &stub.to_sv_stub()) {
                    notes.push(format!("Failed to write child stub '{fname}': {err}"));
                    return self.error_report(
                        req,
                        start,
                        toolchain,
                        properties,
                        fsms,
                        refutations,
                        notes,
                        FormalRunStatus::Error,
                    );
                }
                stub_files.push(fname);
            }

            let (source, delays) = crate::context::cycle_source(&req.source_text);
            if delays > 0 {
                notes.push(format!(
                    "Cycle model ignores {delays} literal nonblocking assignment delay(s)."
                ));
            }
            let mut bundle = build_formal_harness(
                &req.module_name,
                &source,
                req.module_ir.as_ref(),
                req.constraints.as_ref(),
                &properties,
                &stub_files,
                &pkg_files,
                frontend_kind,
                solver_kind,
                &self.config,
            );

            bundle.add_include_dirs(inc_count);
            if let Err(err) = sandbox
                .write_file(
                    "dut_formal.sv",
                    &format!("{prelude}{}", bundle.instrumented_sv),
                )
                .and_then(|_| sandbox.write_file("run.ys", &bundle.yosys_script))
                .and_then(|_| sandbox.write_file("run.sby", &bundle.sby_script))
                .and_then(|_| {
                    let manifest = serde_json::to_string_pretty(&properties).unwrap_or_default();
                    sandbox.write_file("properties.json", &manifest)
                })
            {
                notes.push(format!("Failed to populate formal sandbox: {err}"));
                return self.error_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::Error,
                );
            }
        }

        // 5. Execute frontend (`sby` or `yosys`).

        let fe_outcome = run_isolated_command(
            &frontend_bin,
            &frontend_args,
            sandbox.path(),
            timeout,
            self.config.max_mem_mb,
            None,
        );

        match &fe_outcome {
            SubprocessOutcome::TimedOut { elapsed_ms, .. } => {
                notes.push(format!(
                    "Formal frontend timed out after {elapsed_ms:.0}ms (limit {}s); worker terminated safely.",
                    self.config.timeout_sec
                ));
                return self.circuit_breaker_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::TimedOut,
                    FormalVerdict::UnknownTimeout,
                );
            }
            SubprocessOutcome::ResourceLimit { elapsed_ms, .. } => {
                notes.push(format!(
                    "Formal frontend exceeded memory limit ({} MiB) after {elapsed_ms:.0}ms; worker degraded safely.",
                    self.config.max_mem_mb
                ));
                return self.circuit_breaker_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::ResourceLimit,
                    FormalVerdict::ResourceLimit,
                );
            }
            SubprocessOutcome::SpawnError(msg) => {
                notes.push(format!("Formal frontend spawn failed: {msg}"));
                return self.error_report(
                    req,
                    start,
                    toolchain,
                    properties,
                    fsms,
                    refutations,
                    notes,
                    FormalRunStatus::Error,
                );
            }
            SubprocessOutcome::Exited {
                exit_code,
                stdout,
                stderr,
                ..
            } => {
                if frontend_kind == FormalFrontendKind::Sby {
                    // `sby` runs both synthesis and solver in one shot.
                    return self.finalize_solver_output(
                        req,
                        start,
                        toolchain,
                        sandbox.path(),
                        properties,
                        parse_solver_verdicts(stdout, stderr, &instrumented_properties, *exit_code),
                        &omitted_reasons,
                        fsms,
                        refutations,
                        &solver_refute_map,
                        stdout,
                        notes,
                    );
                }
                if *exit_code != Some(0) {
                    let snippet = truncate_log(if stderr.trim().is_empty() {
                        stdout
                    } else {
                        stderr
                    });
                    notes.push(format!(
                        "Yosys frontend exited with code {:?}: {snippet}",
                        exit_code
                    ));
                    return self.error_report(
                        req,
                        start,
                        toolchain,
                        properties,
                        fsms,
                        refutations,
                        notes,
                        FormalRunStatus::Error,
                    );
                }
            }
        }

        // 6. Execute backend model checker / solver on generated `model.btor2` or `model.smt2`.
        let Some(solver_bin) = toolchain.solver.resolved_path.clone() else {
            return self.error_report(
                req,
                start,
                toolchain,
                properties,
                fsms,
                refutations,
                notes,
                FormalRunStatus::DegradedToolMissing,
            );
        };
        let sk = solver_kind.unwrap_or(FormalSolverKind::Custom);
        // smtbmc checks assertions and covers in separate modes. A PASS in
        // assertion mode says nothing about the reachability of a cover.
        let solver_start = Instant::now();
        let run_solver = |cover: bool| {
            let mut args = build_solver_args(sk, self.config.max_depth);
            if cover {
                args.insert(0, "-c".into());
                if sandbox.path().join("covers.smt2").is_file() {
                    args.pop();
                    args.push("covers.smt2".into());
                }
                // A reached cover is not an assertion counterexample.
                args.retain(|a| a != "--dump-vcd" && a != "cex.vcd");
            }
            run_isolated_command(
                &solver_bin,
                &args,
                sandbox.path(),
                timeout.saturating_sub(solver_start.elapsed()),
                self.config.max_mem_mb,
                None,
            )
        };
        let mut parsed = BTreeMap::new();
        let mut solver_outcome = None;
        if sk == FormalSolverKind::RIc3
            && ["assertions.btor2", "covers.btor2"]
                .iter()
                .any(|name| sandbox.path().join(name).is_file())
        {
            match run_ric3(
                &solver_bin,
                sandbox.path(),
                &req.module_name,
                &instrumented_properties,
                &self.config,
                &mut parsed,
            ) {
                Ok(()) => {
                    return self.finalize_solver_output(
                        req,
                        start,
                        toolchain,
                        sandbox.path(),
                        properties,
                        parsed,
                        &omitted_reasons,
                        fsms,
                        refutations,
                        &solver_refute_map,
                        "",
                        notes,
                    );
                }
                Err(outcome) => solver_outcome = Some(outcome),
            }
        } else if sk == FormalSolverKind::YosysSmtbmc {
            let (covers, assertions): (Vec<_>, Vec<_>) = instrumented_properties
                .into_iter()
                .partition(|p| p.check_mode == PropertyCheckMode::ReachabilityCover);
            instrumented_properties = assertions;
            if !covers.is_empty() {
                let outcome = run_solver(true);
                if let SubprocessOutcome::Exited {
                    stdout,
                    stderr,
                    exit_code,
                    ..
                } = &outcome
                {
                    parsed = parse_solver_verdicts(stdout, stderr, &covers, *exit_code);
                }
                if instrumented_properties.is_empty()
                    || !matches!(outcome, SubprocessOutcome::Exited { .. })
                {
                    solver_outcome = Some(outcome);
                }
            }
        }
        let solver_outcome = solver_outcome.unwrap_or_else(|| run_solver(false));

        let (status, verdict, detail) = match solver_outcome {
            SubprocessOutcome::TimedOut { elapsed_ms, .. } => (
                FormalRunStatus::TimedOut,
                FormalVerdict::UnknownTimeout,
                format!(
                    "Formal solver timed out after {elapsed_ms:.0}ms (limit {}s); worker terminated safely.",
                    self.config.timeout_sec
                ),
            ),
            SubprocessOutcome::ResourceLimit { elapsed_ms, .. } => (
                FormalRunStatus::ResourceLimit,
                FormalVerdict::ResourceLimit,
                format!(
                    "Formal solver exceeded memory limit ({} MiB) after {elapsed_ms:.0}ms; worker degraded safely.",
                    self.config.max_mem_mb
                ),
            ),
            SubprocessOutcome::SpawnError(msg) => (
                FormalRunStatus::Error,
                FormalVerdict::Error,
                format!("Formal solver spawn failed: {msg}"),
            ),
            SubprocessOutcome::Exited {
                exit_code,
                stdout,
                stderr,
                ..
            } => {
                if !instrumented_properties.is_empty() {
                    parsed.extend(parse_solver_verdicts(
                        &stdout,
                        &stderr,
                        &instrumented_properties,
                        exit_code,
                    ));
                }
                return self.finalize_solver_output(
                    req,
                    start,
                    toolchain,
                    sandbox.path(),
                    properties,
                    parsed,
                    &omitted_reasons,
                    fsms,
                    refutations,
                    &solver_refute_map,
                    &stdout,
                    notes,
                );
            }
        };

        if parsed.is_empty() {
            notes.push(detail);
            return self.circuit_breaker_report(
                req,
                start,
                toolchain,
                properties,
                fsms,
                refutations,
                notes,
                status,
                verdict,
            );
        }

        // A later process can exhaust the shared budget after an earlier
        // check has produced a witness. Persist those traces before the
        // sandbox is dropped, and mark only outstanding targets interrupted.
        for prop in &properties {
            parsed
                .entry(prop.id.clone())
                .or_insert_with(|| ParsedPropOutcome {
                    verdict,
                    detail: detail.clone(),
                    vcd_file: None,
                });
        }
        let mut report = self.finalize_solver_output(
            req,
            start,
            toolchain,
            sandbox.path(),
            properties,
            parsed,
            &omitted_reasons,
            fsms,
            refutations,
            &solver_refute_map,
            "",
            notes,
        );
        report.status = status;
        if report.notes.first() != Some(&detail) {
            report.notes.insert(0, detail);
        }
        report
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_solver_output(
        &self,
        req: &FormalModuleRequest,
        start: Instant,
        toolchain: crate::config::FormalToolchainReport,
        sandbox_dir: &Path,
        properties: Vec<SynthesizedProperty>,
        mut parsed: BTreeMap<String, ParsedPropOutcome>,
        omitted_reasons: &BTreeMap<String, String>,
        fsms: Vec<crate::fsm::FsmDescriptor>,
        mut refutations: Vec<FormalRefutation>,
        solver_refute_map: &BTreeMap<String, usize>,
        stdout: &str,
        mut notes: Vec<String>,
    ) -> FormalRunReport {
        let mut vcd_artifacts: Vec<VcdCounterexampleSummary> = Vec::new();
        let run_seq = FORMAL_ARTIFACT_SEQ.fetch_add(1, Ordering::Relaxed);

        // Persist any VCD generated by the solver or convert BTOR2 witness into a valid VCD.
        let artifact_root = self
            .config
            .artifact_dir
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("vericore_formal_artifacts"));

        let mut shared_vcd: Option<VcdCounterexampleSummary> = None;

        // 1. Check for solver-generated VCD files inside the sandbox (e.g., `cex.vcd` or `trace*.vcd`).
        let sandbox_vcds = collect_sandbox_vcds(sandbox_dir);
        if let Some(first_vcd) = sandbox_vcds.first() {
            let dest =
                persist_vcd_file(first_vcd, &artifact_root, &req.module_name, "cex", run_seq);
            match dest.and_then(|p| analyze_vcd(&p)) {
                Ok(summary) => {
                    shared_vcd = Some(summary.clone());
                    vcd_artifacts.push(summary);
                }
                Err(err) => notes.push(format!("Failed to analyze solver VCD: {err}")),
            }
        } else if looks_like_btor2_witness(stdout) {
            // 2. Convert rIC3 / btormc BTOR2 witness directly into a Surfer/GTKWave `.vcd` artifact.
            let btor2_text =
                fs::read_to_string(sandbox_dir.join("model.btor2")).unwrap_or_default();
            let dest_vcd = artifact_root.join(format!(
                "{}_r{}_cex_{}.vcd",
                sanitize_filename(&req.module_name),
                run_seq,
                std::process::id()
            ));
            match write_btor2_witness_vcd(&req.module_name, &btor2_text, stdout, &dest_vcd) {
                Ok(summary) => {
                    shared_vcd = Some(summary.clone());
                    vcd_artifacts.push(summary);
                }
                Err(err) => notes.push(format!("Failed to convert BTOR2 witness to VCD: {err}")),
            }
        }

        // Attach per-property VCD artifacts if explicitly referenced by structured JSON output.
        let mut results: Vec<PropertyResult> = Vec::with_capacity(properties.len());
        let mut findings: Vec<RuleFinding> = Vec::new();

        for prop in &properties {
            // Uninstrumented properties are explicitly reported as Unsupported and never inherit
            // solver verdicts from other properties.
            let entry = if let Some(reason) = omitted_reasons.get(&prop.id) {
                ParsedPropOutcome {
                    verdict: FormalVerdict::Unsupported,
                    detail: reason.clone(),
                    vcd_file: None,
                }
            } else {
                // Never assume an omitted property was proved — require affirmative solver evidence.
                parsed.remove(&prop.id).unwrap_or(ParsedPropOutcome {
                    verdict: FormalVerdict::UnknownTimeout,
                    detail: "Solver did not report an affirmative verdict for this property (kept inconclusive)."
                        .to_string(),
                    vcd_file: None,
                })
            };

            let mut cex = None;
            if entry.verdict == FormalVerdict::Falsified {
                if let Some(rel_vcd) = &entry.vcd_file {
                    let src_vcd = if Path::new(rel_vcd).is_absolute() {
                        PathBuf::from(rel_vcd)
                    } else {
                        sandbox_dir.join(rel_vcd)
                    };
                    if src_vcd.is_file()
                        && let Ok(dest) = persist_vcd_file(
                            &src_vcd,
                            &artifact_root,
                            &req.module_name,
                            &prop.id,
                            run_seq,
                        )
                        && let Ok(summary) = analyze_vcd(&dest)
                    {
                        if !vcd_artifacts.iter().any(|v| v.vcd_path == summary.vcd_path) {
                            vcd_artifacts.push(summary.clone());
                        }
                        cex = Some(summary);
                    }
                }
                if cex.is_none() && prop.check_mode == PropertyCheckMode::SafetyAssert {
                    cex = shared_vcd.clone();
                }
            }

            // Update static L3 refutation entries if this property was a CombLoop sensitization query.
            if let Some(&refut_idx) = solver_refute_map.get(&prop.id)
                && let Some(refut) = refutations.get_mut(refut_idx)
            {
                match entry.verdict {
                    FormalVerdict::Proved => {
                        refut.verdict = RefutationVerdict::RefutedFalsePositive;
                        refut.method = "bounded_formal_solver".to_string();
                        refut.reason = format!(
                            "Formal solver proved loop sensitization condition unsatisfiable up to depth {}.",
                            self.config.max_depth
                        );
                    }
                    FormalVerdict::Falsified => {
                        refut.verdict = RefutationVerdict::ConfirmedReal;
                        refut.method = "bounded_formal_solver".to_string();
                        refut.reason = format!(
                            "Formal solver found sensitizing witness confirming static {}.",
                            refut.target_rule_id
                        );
                        refut.counterexample = cex.clone();
                    }
                    _ => {
                        refut.verdict = RefutationVerdict::Inconclusive;
                        refut.method = "bounded_formal_solver".to_string();
                        refut.reason = entry.detail.clone();
                    }
                }
            } else if entry.verdict == FormalVerdict::Falsified
                && let Some(rule_id) = prop.kind.rule_id()
            {
                findings.push(build_formal_finding(
                    &self.config.policy,
                    &req.module_name,
                    prop,
                    rule_id,
                    &entry.detail,
                    cex.as_ref(),
                ));
            }

            results.push(PropertyResult {
                property: prop.clone(),
                verdict: entry.verdict,
                detail: entry.detail,
                counterexample: cex,
            });
        }

        let status =
            if let Some(failure) = results.iter().find(|r| r.verdict == FormalVerdict::Error) {
                notes.insert(0, failure.detail.clone());
                FormalRunStatus::Error
            } else {
                FormalRunStatus::Completed
            };
        FormalRunReport {
            module_name: req.module_name.clone(),
            source_file: req.source_file.clone(),
            status,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            max_depth: self.config.max_depth,
            toolchain,
            synthesized_properties: properties,
            results,
            fsms,
            refutations,
            findings,
            vcd_artifacts,
            notes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn circuit_breaker_report(
        &self,
        req: &FormalModuleRequest,
        start: Instant,
        toolchain: crate::config::FormalToolchainReport,
        properties: Vec<SynthesizedProperty>,
        fsms: Vec<crate::fsm::FsmDescriptor>,
        mut refutations: Vec<FormalRefutation>,
        notes: Vec<String>,
        status: FormalRunStatus,
        verdict: FormalVerdict,
    ) -> FormalRunReport {
        let mut notes = notes;
        // The caller appends the failure after any informational notes.
        if !notes.is_empty() {
            notes.rotate_right(1);
        }
        let note_msg = notes.first().cloned().unwrap_or_default();
        let results = properties
            .iter()
            .map(|p| PropertyResult {
                property: p.clone(),
                verdict,
                detail: note_msg.clone(),
                counterexample: None,
            })
            .collect();
        for r in &mut refutations {
            if r.method == "bounded_formal_pending" {
                r.verdict = RefutationVerdict::Inconclusive;
                r.method = "circuit_breaker".to_string();
                r.reason = note_msg.clone();
            }
        }
        FormalRunReport {
            module_name: req.module_name.clone(),
            source_file: req.source_file.clone(),
            status,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            max_depth: self.config.max_depth,
            toolchain,
            synthesized_properties: properties,
            results,
            fsms,
            refutations,
            findings: Vec::new(),
            vcd_artifacts: Vec::new(),
            notes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn error_report(
        &self,
        req: &FormalModuleRequest,
        start: Instant,
        toolchain: crate::config::FormalToolchainReport,
        properties: Vec<SynthesizedProperty>,
        fsms: Vec<crate::fsm::FsmDescriptor>,
        refutations: Vec<FormalRefutation>,
        notes: Vec<String>,
        status: FormalRunStatus,
    ) -> FormalRunReport {
        let verdict = if status == FormalRunStatus::DegradedToolMissing {
            FormalVerdict::DegradedToolMissing
        } else {
            FormalVerdict::Error
        };
        self.circuit_breaker_report(
            req,
            start,
            toolchain,
            properties,
            fsms,
            refutations,
            notes,
            status,
            verdict,
        )
    }
}

/// Yosys reorders properties and rIC3 BMC checks one bad node per process.
/// Match emitted symbols, never source order, and share a single time budget.
fn run_ric3(
    solver: &Path,
    dir: &Path,
    module: &str,
    properties: &[SynthesizedProperty],
    config: &FormalConfig,
    results: &mut BTreeMap<String, ParsedPropOutcome>,
) -> Result<(), SubprocessOutcome> {
    let start = Instant::now();
    let timeout = Duration::from_secs(config.timeout_sec.max(1));
    for (file, mode) in [
        ("assertions.btor2", PropertyCheckMode::SafetyAssert),
        ("covers.btor2", PropertyCheckMode::ReachabilityCover),
    ] {
        let expected: BTreeMap<_, _> = properties
            .iter()
            .filter(|p| p.check_mode == mode)
            .map(|p| (p.id.as_str(), p))
            .collect();
        if expected.is_empty() {
            continue;
        }
        let model = fs::read_to_string(dir.join(file))
            .map_err(|e| SubprocessOutcome::SpawnError(format!("Cannot read {file}: {e}")))?;
        let bad_nodes = model.lines().filter_map(|l| {
            let mut fields = l.split(';').next()?.split_whitespace();
            (fields.nth(1)? == "bad").then(|| fields.nth(1).unwrap_or("").trim_start_matches('\\'))
        });
        for (idx, name) in bad_nodes.enumerate() {
            if !expected.contains_key(name) {
                continue;
            }
            let args = vec![
                "check".into(),
                "--ui".into(),
                "false".into(),
                "--cex".into(),
                file.into(),
                "bmc".into(),
                "--end".into(),
                config.max_depth.to_string(),
                "--prop".into(),
                idx.to_string(),
            ];
            let outcome = run_isolated_command(
                solver,
                &args,
                dir,
                timeout.saturating_sub(start.elapsed()),
                config.max_mem_mb,
                None,
            );
            let SubprocessOutcome::Exited {
                exit_code,
                stdout,
                stderr,
                ..
            } = outcome
            else {
                return Err(outcome);
            };
            let mut vcd_file = None;
            let has_result = |key: &str| {
                let tag = format!("{key}(p{idx})");
                stdout.lines().any(|l| l.trim() == tag)
            };
            let cover = mode == PropertyCheckMode::ReachabilityCover;
            let (verdict, detail) = if exit_code != Some(0) {
                (
                    FormalVerdict::Error,
                    format!(
                        "rIC3 exited with {exit_code:?}: {}",
                        truncate_log(&format!("{stderr} {stdout}"))
                    ),
                )
            } else if has_result("SAT") {
                if cover {
                    (FormalVerdict::Proved, format!("rIC3 reached cover {name}."))
                } else {
                    let trace = format!("assertion_{idx}.trace");
                    if looks_like_btor2_witness(&stdout)
                        && write_btor2_witness_vcd(module, &model, &stdout, &dir.join(&trace))
                            .is_ok()
                    {
                        vcd_file = Some(trace);
                    }
                    (
                        FormalVerdict::Falsified,
                        format!("rIC3 found a counterexample for {name}."),
                    )
                }
            } else if has_result("UNSAT") {
                (
                    if cover {
                        FormalVerdict::Falsified
                    } else {
                        FormalVerdict::Proved
                    },
                    format!("rIC3 proved bad node {idx} unreachable."),
                )
            } else if has_result("UNKNOWN") {
                (
                    FormalVerdict::UnknownTimeout,
                    format!("rIC3 returned UNKNOWN for {name} at the configured bound."),
                )
            } else {
                (
                    FormalVerdict::Error,
                    format!("Missing rIC3 result for {name}: {}", truncate_log(&stdout)),
                )
            };
            results.insert(
                name.into(),
                ParsedPropOutcome {
                    verdict,
                    detail,
                    vcd_file,
                },
            );
            if verdict == FormalVerdict::Error {
                return Ok(());
            }
        }
        for name in expected.keys() {
            results
                .entry((*name).to_string())
                .or_insert_with(|| ParsedPropOutcome {
                    verdict: FormalVerdict::Unsupported,
                    detail: format!("No named BTOR2 target for {name} in {file}."),
                    vcd_file: None,
                });
        }
    }
    Ok(())
}

fn build_solver_args(solver_kind: FormalSolverKind, max_depth: u32) -> Vec<String> {
    match solver_kind {
        FormalSolverKind::RIc3 => vec![
            "check".into(),
            "--ui".into(),
            "false".into(),
            "--cex".into(),
            "model.btor2".into(),
            "bmc".into(),
            "--end".into(),
            max_depth.to_string(),
        ],
        FormalSolverKind::Btormc => vec![
            "-kmax".to_string(),
            max_depth.to_string(),
            "--trace-gen".to_string(),
            "model.btor2".to_string(),
        ],
        FormalSolverKind::Bitwuzla => {
            vec!["--produce-models".to_string(), "model.btor2".to_string()]
        }
        FormalSolverKind::YosysSmtbmc => vec![
            "-s".to_string(),
            "z3".to_string(),
            "-t".to_string(),
            max_depth.to_string(),
            "--dump-vcd".to_string(),
            "cex.vcd".to_string(),
            "model.smt2".to_string(),
        ],
        FormalSolverKind::Z3 => vec!["model.smt2".to_string()],
        FormalSolverKind::Custom => vec![
            "--depth".to_string(),
            max_depth.to_string(),
            "--properties".to_string(),
            "properties.json".to_string(),
            "model.btor2".to_string(),
        ],
    }
}

#[derive(Debug)]
struct ParsedPropOutcome {
    verdict: FormalVerdict,
    detail: String,
    vcd_file: Option<String>,
}

#[derive(Deserialize)]
struct StructuredWorkerOutput {
    verdicts: Vec<StructuredPropVerdict>,
}

#[derive(Deserialize)]
struct StructuredPropVerdict {
    id: String,
    verdict: String,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    vcd: Option<String>,
}

fn parse_solver_verdicts(
    stdout: &str,
    stderr: &str,
    properties: &[SynthesizedProperty],
    exit_code: Option<i32>,
) -> BTreeMap<String, ParsedPropOutcome> {
    let mut map = BTreeMap::new();

    // 1. Try structured JSON output first (supports custom/wrapper workers & exact per-property mapping).
    if let Some(json_start) = stdout.find('{')
        && let Ok(parsed) = serde_json::from_str::<StructuredWorkerOutput>(&stdout[json_start..])
    {
        for item in parsed.verdicts {
            let verdict = match item.verdict.to_ascii_lowercase().as_str() {
                "proved" | "unsat" | "pass" | "passed" | "reached" => FormalVerdict::Proved,
                "falsified" | "sat" | "fail" | "failed" | "unreachable" => FormalVerdict::Falsified,
                "timeout" | "unknown" | "unknown_timeout" => FormalVerdict::UnknownTimeout,
                "oom" | "resource_limit" => FormalVerdict::ResourceLimit,
                "unsupported" => FormalVerdict::Unsupported,
                _ => FormalVerdict::Error,
            };
            map.insert(
                item.id,
                ParsedPropOutcome {
                    verdict,
                    detail: item
                        .detail
                        .unwrap_or_else(|| format!("Formal verdict: {verdict:?}")),
                    vcd_file: item.vcd,
                },
            );
        }
        return map;
    }

    let combined = format!("{stdout}\n{stderr}");
    let combined_lower = combined.to_ascii_lowercase();

    // 2. Check for named property failures in `yosys-smtbmc` / `sby` / `btormc` logs.
    let mut matched_named = false;
    for prop in properties {
        if combined.contains(&prop.id) {
            let prop_lines: Vec<&str> = combined
                .lines()
                .filter(|l| crate::fsm::find_whole_word(l, &prop.id).is_some())
                .collect();
            let joined = prop_lines.join(" | ");
            let joined_lower = joined.to_ascii_lowercase();
            let failed = joined_lower.contains("assert failed")
                || joined_lower.contains("unreached cover")
                || joined_lower.contains("falsified")
                || joined_lower.contains("fail")
                || joined_lower.contains("counterexample");
            let passed = joined_lower.contains("reached cover")
                || joined_lower.contains("proved")
                || joined_lower.contains("pass");

            if failed {
                matched_named = true;
                map.insert(
                    prop.id.clone(),
                    ParsedPropOutcome {
                        verdict: FormalVerdict::Falsified,
                        detail: joined,
                        vcd_file: None,
                    },
                );
            } else if passed {
                matched_named = true;
                map.insert(
                    prop.id.clone(),
                    ParsedPropOutcome {
                        verdict: FormalVerdict::Proved,
                        detail: joined,
                        vcd_file: None,
                    },
                );
            }
        }
    }
    if matched_named {
        return map;
    }

    // 3. Parse BTOR2 witness bad-property indices (`b0`, `b1`, ...) emitted by `rIC3` / `btormc`.
    let bad_indices = extract_btor2_bad_indices(stdout);
    if !bad_indices.is_empty() {
        let safety_props: Vec<&SynthesizedProperty> = properties
            .iter()
            .filter(|p| p.check_mode == PropertyCheckMode::SafetyAssert)
            .collect();
        for idx in bad_indices {
            if let Some(prop) = safety_props.get(idx) {
                map.insert(
                    prop.id.clone(),
                    ParsedPropOutcome {
                        verdict: FormalVerdict::Falsified,
                        detail: format!(
                            "BTOR2 solver produced counterexample witness for bad property b{idx}."
                        ),
                        vcd_file: None,
                    },
                );
            }
        }
        return map;
    }

    // 4. Generic single-verdict solver output (`sat` vs `unsat` / `status: passed`).
    let is_sat = stdout.lines().any(|l| {
        let t = l.trim().to_ascii_lowercase();
        t == "sat"
            || t.starts_with("sat ")
            || t.contains("status: failed")
            || t.contains("assert failed")
    });
    let is_unsat = combined_lower.contains("unsat") || combined_lower.contains("status: passed");

    if is_sat {
        for prop in properties {
            if prop.check_mode == PropertyCheckMode::SafetyAssert {
                map.insert(
                    prop.id.clone(),
                    ParsedPropOutcome {
                        verdict: FormalVerdict::Falsified,
                        detail: "Formal solver reported SAT counterexample.".to_string(),
                        vcd_file: None,
                    },
                );
            }
        }
    } else if is_unsat {
        for prop in properties {
            map.insert(
                prop.id.clone(),
                ParsedPropOutcome {
                    verdict: FormalVerdict::Proved,
                    detail: "Formal solver proved property within bounded depth.".to_string(),
                    vcd_file: None,
                },
            );
        }
    } else if exit_code == Some(0) {
        // Exit code 0 without affirmative `unsat`/`status: passed` stays inconclusive.
    } else {
        for prop in properties {
            map.insert(
                prop.id.clone(),
                ParsedPropOutcome {
                    verdict: FormalVerdict::Error,
                    detail: format!(
                        "Solver exited with code {:?}: {}",
                        exit_code,
                        truncate_log(&combined)
                    ),
                    vcd_file: None,
                },
            );
        }
    }

    map
}

fn extract_btor2_bad_indices(stdout: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut saw_sat = false;
    for line in stdout.lines() {
        let t = line.trim();
        if t.eq_ignore_ascii_case("sat") {
            saw_sat = true;
            continue;
        }
        if saw_sat
            && let Some(rest) = t.strip_prefix('b')
            && !rest.is_empty()
            && rest.chars().all(|c| c.is_ascii_digit())
            && let Ok(idx) = rest.parse::<usize>()
        {
            out.push(idx);
        }
    }
    out
}

fn looks_like_btor2_witness(stdout: &str) -> bool {
    let has_sat = stdout.lines().any(|l| l.trim().eq_ignore_ascii_case("sat"));
    let has_frame = stdout.lines().any(|l| {
        let t = l.trim();
        t.starts_with("@0") || t.starts_with("#0")
    });
    has_sat && has_frame
}

fn collect_sandbox_vcds(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect_vcds_recursive(dir, &mut out);
    out.sort();
    out
}

fn collect_vcds_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_symlink() {
            continue;
        }
        if p.is_dir() {
            collect_vcds_recursive(&p, out);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("vcd"))
        {
            out.push(p);
        }
    }
}

fn persist_vcd_file(
    src: &Path,
    artifact_root: &Path,
    module_name: &str,
    tag: &str,
    run_seq: u64,
) -> Result<PathBuf, String> {
    fs::create_dir_all(artifact_root).map_err(|e| {
        format!(
            "failed to create formal artifact dir '{}': {e}",
            artifact_root.display()
        )
    })?;
    let dest = artifact_root.join(format!(
        "{}_r{}_{}_{}.vcd",
        sanitize_filename(module_name),
        run_seq,
        sanitize_filename(tag),
        std::process::id()
    ));
    fs::copy(src, &dest)
        .map_err(|e| format!("failed to persist VCD to '{}': {e}", dest.display()))?;
    Ok(dest)
}

fn build_formal_finding(
    policy: &vericore_rules::PolicyConfig,
    module_name: &str,
    prop: &SynthesizedProperty,
    rule_id: &str,
    detail: &str,
    cex: Option<&VcdCounterexampleSummary>,
) -> RuleFinding {
    let meta = lookup_rule(rule_id);
    let rule_name = meta
        .map_or("formal-functional-check", |m| m.name)
        .to_string();
    let severity = meta.map_or(DiagSeverity::Error, |m| policy.effective_severity(m));
    let ref_tags: Vec<String> = meta
        .map(|m| m.ref_tags.iter().map(|t| (*t).to_string()).collect())
        .unwrap_or_default();

    let hier = match &prop.signal {
        Some(sig) => HierPath::new(format!("{module_name}.{sig}")),
        None => HierPath::new(module_name),
    };
    let cex_suffix = match cex {
        Some(c) => format!(
            " [counterexample VCD: {}, trigger cycle: {}]",
            c.vcd_path.display(),
            c.trigger_cycle
        ),
        None => String::new(),
    };
    let message = format!(
        "{} (property `{}` failed: {}){cex_suffix}",
        prop.description, prop.id, detail
    );
    let fp = compute_ast_fingerprint(
        rule_id,
        module_name,
        prop.signal.as_deref(),
        &prop.expression,
    );

    RuleFinding {
        rule_id: rule_id.to_string(),
        rule_name,
        tier: RuleTier::L4,
        severity,
        message,
        span: prop.span.clone(),
        hier_path: hier,
        signal: prop.signal.clone(),
        ast_fingerprint: fp,
        ref_tags,
        quick_fix: None,
    }
}

fn sanitize_filename(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect()
}

fn truncate_log(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= 240 {
        trimmed.replace('\n', " ")
    } else {
        format!(
            "{}...",
            trimmed
                .chars()
                .take(240)
                .collect::<String>()
                .replace('\n', " ")
        )
    }
}

// ---------------------------------------------------------------------------
// Non-blocking Async Formal Worker Job Manager (for `vericore-daemon` / LSP)
// ---------------------------------------------------------------------------

/// Lifecycle state of an asynchronous background formal worker job.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalJobLifecycle {
    Queued,
    Running,
    Completed,
    Degraded,
    Failed,
}

/// Snapshot of a tracked background formal verification job.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FormalJobSnapshot {
    pub job_id: String,
    pub module_name: String,
    pub state: FormalJobLifecycle,
    pub report: Option<FormalRunReport>,
}

struct JobQueueState {
    jobs: BTreeMap<String, FormalJobSnapshot>,
    active_workers: usize,
    pending: VecDeque<(String, FormalConfig, FormalModuleRequest)>,
}

/// Thread-safe asynchronous background job dispatcher for Tier-3 Auto-Formal.
///
/// Guarantees that formal verification runs completely off the LSP/RPC request thread
/// with bounded worker concurrency (`max_concurrent`), never blocking Tier-1 editing.
#[derive(Clone)]
pub struct FormalJobManager {
    inner: Arc<Mutex<JobQueueState>>,
    max_concurrent: usize,
    next_id: Arc<AtomicU64>,
}

impl Default for FormalJobManager {
    fn default() -> Self {
        Self::new(2)
    }
}

impl FormalJobManager {
    /// Creates a new background formal job manager with at most `max_concurrent` workers.
    #[must_use]
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(JobQueueState {
                jobs: BTreeMap::new(),
                active_workers: 0,
                pending: VecDeque::new(),
            })),
            max_concurrent: max_concurrent.max(1),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Submits a formal module job asynchronously and immediately returns its snapshot (`Queued`/`Running`).
    #[must_use]
    pub fn submit(&self, config: FormalConfig, req: FormalModuleRequest) -> FormalJobSnapshot {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("formal-{seq}");
        let snap = FormalJobSnapshot {
            job_id: job_id.clone(),
            module_name: req.module_name.clone(),
            state: FormalJobLifecycle::Queued,
            report: None,
        };

        {
            let Ok(mut guard) = self.inner.lock() else {
                return snap;
            };
            guard.jobs.insert(job_id.clone(), snap.clone());
            guard.pending.push_back((job_id.clone(), config, req));
        }

        self.pump_queue();
        self.get(&job_id).unwrap_or(snap)
    }

    /// Runs a formal job synchronously and records it in the job registry (for `wait: true` RPCs).
    #[must_use]
    pub fn run_sync(&self, config: FormalConfig, req: FormalModuleRequest) -> FormalJobSnapshot {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let job_id = format!("formal-{seq}");
        let engine = FormalEngine::new(config);
        let report = engine.run_module_formal(&req);
        let state = status_to_lifecycle(report.status);
        let snap = FormalJobSnapshot {
            job_id: job_id.clone(),
            module_name: req.module_name,
            state,
            report: Some(report),
        };
        if let Ok(mut guard) = self.inner.lock() {
            guard.jobs.insert(job_id, snap.clone());
        }
        snap
    }

    /// Queries the current snapshot of a submitted job by ID.
    #[must_use]
    pub fn get(&self, job_id: &str) -> Option<FormalJobSnapshot> {
        let guard = self.inner.lock().ok()?;
        guard.jobs.get(job_id).cloned()
    }

    /// Lists all tracked formal jobs (most recent last).
    #[must_use]
    pub fn list(&self) -> Vec<FormalJobSnapshot> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard.jobs.values().cloned().collect()
    }

    fn pump_queue(&self) {
        let mut to_spawn = Vec::new();
        if let Ok(mut guard) = self.inner.lock() {
            while guard.active_workers < self.max_concurrent {
                let Some((job_id, cfg, req)) = guard.pending.pop_front() else {
                    break;
                };
                guard.active_workers += 1;
                if let Some(j) = guard.jobs.get_mut(&job_id) {
                    j.state = FormalJobLifecycle::Running;
                }
                to_spawn.push((job_id, cfg, req));
            }
        }

        for (job_id, cfg, req) in to_spawn {
            let mgr = self.clone();
            let _ = thread::Builder::new()
                .name(format!("vericore-{job_id}"))
                .spawn(move || {
                    let engine = FormalEngine::new(cfg);
                    let report = engine.run_module_formal(&req);
                    let final_state = status_to_lifecycle(report.status);
                    if let Ok(mut guard) = mgr.inner.lock() {
                        if let Some(j) = guard.jobs.get_mut(&job_id) {
                            j.state = final_state;
                            j.report = Some(report);
                        }
                        guard.active_workers = guard.active_workers.saturating_sub(1);
                    }
                    mgr.pump_queue();
                });
        }
    }
}

const fn status_to_lifecycle(status: FormalRunStatus) -> FormalJobLifecycle {
    match status {
        FormalRunStatus::Completed => FormalJobLifecycle::Completed,
        FormalRunStatus::DegradedToolMissing => FormalJobLifecycle::Degraded,
        FormalRunStatus::TimedOut | FormalRunStatus::ResourceLimit | FormalRunStatus::Error => {
            FormalJobLifecycle::Failed
        }
    }
}

fn looks_like_vhdl_source(content: &str) -> bool {
    for line in content.lines().take(80) {
        let low = line
            .split("--")
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if low.starts_with("library ")
            || low.starts_with("entity ")
            || low.starts_with("architecture ")
            || (low.starts_with("package ") && low.contains(" is"))
        {
            return true;
        }
    }
    false
}

fn module_defined_in_source(source: &str, module_name: &str) -> bool {
    for line in source.lines() {
        let t = line.trim_start();
        if let Some(rest) = t.strip_prefix("module")
            && rest.starts_with(char::is_whitespace)
        {
            let name: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if name == module_name {
                return true;
            }
        }
    }
    false
}

fn detect_vhdl_formal_library(dut: &str, pkgs: &[(String, String)]) -> Option<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for text in std::iter::once(dut).chain(pkgs.iter().map(|(_, c)| c.as_str())) {
        for raw_line in text.lines() {
            let line = raw_line.split("--").next().unwrap_or("").trim();
            if line.len() > 8
                && line[..7].eq_ignore_ascii_case("library")
                && !line.as_bytes()[7].is_ascii_alphanumeric()
            {
                let rest = line[7..].split(';').next().unwrap_or("");
                for tok in rest.split(',') {
                    let lib = tok.trim().to_ascii_lowercase();
                    if !lib.is_empty()
                        && lib.as_bytes()[0].is_ascii_alphabetic()
                        && lib.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !matches!(
                            lib.as_str(),
                            "ieee"
                                | "std"
                                | "work"
                                | "vital"
                                | "unisim"
                                | "altera"
                                | "altera_mf"
                                | "lpm"
                        )
                    {
                        *counts.entry(lib).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(lib, _)| lib)
}
