#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use vericore_formal::{
    FormalConfig, FormalEngine, FormalJobLifecycle, FormalJobManager, FormalModuleRequest,
    FormalPropertyKind, FormalRunStatus, FormalVerdict, RefutationVerdict, comb_loop_candidate,
};
use vericore_ir::SourceSpan;
use vericore_rules::RuleTier;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_formal_e2e_{}_{}_{}",
        std::process::id(),
        seq,
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&p).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).expect("chmod");
    }
    p
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/formal-smoke")
}

fn load_fixture(file: &str) -> (String, String) {
    let p = fixture_dir().join(file);
    let txt = fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    (p.to_string_lossy().into_owned(), txt)
}

#[test]
fn missing_optional_tools_degrade_gracefully_without_error_or_panic() {
    let dir = temp_dir("degraded");
    let (path, src) = load_fixture("oob_bug.sv");
    let cfg = FormalConfig {
        explicit_yosys: Some(dir.join("nonexistent_yosys")),
        explicit_solver: Some(dir.join("nonexistent_ric3")),
        artifact_dir: Some(dir.join("vcd")),
        ..FormalConfig::default()
    };
    let engine = FormalEngine::new(cfg);
    let report = engine.run_module_formal(&FormalModuleRequest {
        module_name: "oob_bug".to_string(),
        source_file: path,
        source_text: src,
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });

    assert_eq!(report.status, FormalRunStatus::DegradedToolMissing);
    assert!(!report.toolchain.is_ready());
    assert!(
        report
            .synthesized_properties
            .iter()
            .any(|p| p.kind == FormalPropertyKind::DynamicOob)
    );
    assert!(
        report
            .results
            .iter()
            .all(|r| r.verdict == FormalVerdict::DegradedToolMissing)
    );
    assert!(report.findings.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn timeout_and_oom_circuit_breakers_protect_parent_process() {
    let dir = temp_dir("circuit_breakers");
    let (path, src) = load_fixture("div_bug.sv");

    // Fake yosys that emits a minimal BTOR2 model.
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\ncat << 'EOF' > model.btor2\n1 sort bitvec 8\n2 input 1 den\nEOF\nexit 0\n",
    );

    // 1. Deliberate timeout solver (`sleep 10`) with 1s timeout.
    let hang_solver = write_exec_script(&dir, "rIC3", "#!/bin/sh\nsleep 10\n");
    let timeout_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys.clone()),
        explicit_solver: Some(hang_solver),
        timeout_sec: 1,
        max_mem_mb: 512,
        prefer_yosys_slang: false,
        artifact_dir: Some(dir.join("vcd_timeout")),
        ..FormalConfig::default()
    };
    let rep_timeout = FormalEngine::new(timeout_cfg).run_module_formal(&FormalModuleRequest {
        module_name: "div_bug".to_string(),
        source_file: path.clone(),
        source_text: src.clone(),
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });
    assert_eq!(rep_timeout.status, FormalRunStatus::TimedOut);
    assert!(rep_timeout.elapsed_ms < 5000.0);
    assert!(
        rep_timeout
            .results
            .iter()
            .all(|r| r.verdict == FormalVerdict::UnknownTimeout)
    );

    // 2. Deliberate OOM solver with 96 MiB memory cap.
    if Path::new("/usr/bin/python3").is_file() {
        let oom_solver = write_exec_script(
            &dir,
            "bitwuzla",
            "#!/bin/sh\nexec /usr/bin/python3 -c 'a = bytearray(256 * 1024 * 1024); print(len(a))'\n",
        );
        let oom_cfg = FormalConfig {
            explicit_yosys: Some(fake_yosys),
            explicit_solver: Some(oom_solver),
            timeout_sec: 5,
            max_mem_mb: 96,
            prefer_yosys_slang: false,
            artifact_dir: Some(dir.join("vcd_oom")),
            ..FormalConfig::default()
        };
        let rep_oom = FormalEngine::new(oom_cfg).run_module_formal(&FormalModuleRequest {
            module_name: "div_bug".to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep_oom.status, FormalRunStatus::ResourceLimit);
        assert!(
            rep_oom
                .results
                .iter()
                .all(|r| r.verdict == FormalVerdict::ResourceLimit)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_all_five_functional_bug_classes_with_vcd_and_keeps_clean_fixtures_silent() {
    let dir = temp_dir("five_classes");
    let vcd_dir = dir.join("vcd_out");

    // Mock yosys writes a BTOR2 model matching the DUT signals.
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\n\
cat << 'EOF' > model.btor2\n\
1 sort bitvec 1\n\
2 sort bitvec 4\n\
3 sort bitvec 8\n\
4 input 1 clk\n\
5 input 1 rst_n\n\
6 input 2 idx\n\
7 input 3 den\n\
8 state 2 st\n\
EOF\n\
exit 0\n",
    );

    // Mock rIC3 emits a BTOR2 counterexample witness for `b0` (safety) when invoked on bug modules.
    let fake_ric3_sat = write_exec_script(
        &dir,
        "rIC3",
        "#!/bin/sh\n\
cat << 'EOF'\n\
sat\n\
b0\n\
#0\n\
0 0000 st\n\
@0\n\
0 0 clk\n\
1 0 rst_n\n\
2 0000 idx\n\
3 00000001 den\n\
@1\n\
0 1 clk\n\
1 1 rst_n\n\
2 1001 idx\n\
3 00000000 den\n\
.\n\
EOF\n\
exit 0\n",
    );

    let sat_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys.clone()),
        explicit_solver: Some(fake_ric3_sat),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir.clone()),
        ..FormalConfig::default()
    };
    let sat_engine = FormalEngine::new(sat_cfg);

    // Safety checks (OOB, DivByZero, overflow, CaseFullParallel, TristateContention) via rIC3 BTOR2 witness -> VCD.
    for (mod_name, file, expected_rule) in [
        ("oob_bug", "oob_bug.sv", "VC-L4-DYNAMIC-OOB"),
        ("div_bug", "div_bug.sv", "VC-L4-DIV-BY-ZERO"),
        ("overflow_bug", "overflow_bug.sv", "VC-L4-ARITH-OVERFLOW"),
        ("case_bug", "case_bug.sv", "VC-L4-CASE-FULL-PARALLEL"),
        (
            "tristate_bug",
            "tristate_bug.sv",
            "VC-L4-TRISTATE-CONTENTION",
        ),
    ] {
        let (path, src) = load_fixture(file);
        let rep = sat_engine.run_module_formal(&FormalModuleRequest {
            module_name: mod_name.to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep.status, FormalRunStatus::Completed, "module {mod_name}");
        let f = rep
            .findings
            .iter()
            .find(|f| f.rule_id == expected_rule)
            .unwrap_or_else(|| {
                panic!(
                    "expected {expected_rule} on {mod_name}, got findings={:#?}",
                    rep.findings
                )
            });
        assert_eq!(f.tier, RuleTier::L4);
        assert!(
            !rep.vcd_artifacts.is_empty(),
            "expected VCD artifact for {mod_name}"
        );
        let vcd = &rep.vcd_artifacts[0];
        assert!(vcd.vcd_path.is_file());
        assert_eq!(vcd.trigger_cycle, 1);
        let vcd_raw = fs::read_to_string(&vcd.vcd_path).expect("read vcd");
        assert!(vcd_raw.contains("$enddefinitions $end"));
        assert!(vcd_raw.contains("$scope module"));
    }

    // Dead branch reachability cover (`VC-L4-DEAD-BRANCH`) via yosys-smtbmc named cover log.
    let fake_smtbmc = write_exec_script(
        &dir,
        "yosys-smtbmc",
        "#!/bin/sh\n\
[ \"$1\" = -c ] || exit 2\n\
echo 'Unreached cover statement in dead_branch_bug: vc_prop_dead_0'\n\
exit 1\n",
    );
    let dead_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys.clone()),
        explicit_solver: Some(fake_smtbmc),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir.clone()),
        ..FormalConfig::default()
    };
    let (dead_path, dead_src) = load_fixture("dead_branch_bug.sv");
    let dead_rep = FormalEngine::new(dead_cfg).run_module_formal(&FormalModuleRequest {
        module_name: "dead_branch_bug".to_string(),
        source_file: dead_path,
        source_text: dead_src,
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });
    assert!(
        dead_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "VC-L4-DEAD-BRANCH"),
        "expected VC-L4-DEAD-BRANCH, got: {:#?}",
        dead_rep.findings
    );

    // Negative fixtures must keep clean designs silent.
    let fake_ric3_unsat = write_exec_script(&dir, "rIC3_unsat", "#!/bin/sh\necho unsat\nexit 0\n");
    let clean_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys),
        explicit_solver: Some(fake_ric3_unsat),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir),
        ..FormalConfig::default()
    };
    let clean_engine = FormalEngine::new(clean_cfg);
    for (mod_name, file) in [
        ("oob_clean", "oob_clean.sv"),
        ("div_clean", "div_clean.sv"),
        ("overflow_clean", "overflow_clean.sv"),
    ] {
        let (path, src) = load_fixture(file);
        let rep = clean_engine.run_module_formal(&FormalModuleRequest {
            module_name: mod_name.to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep.status, FormalRunStatus::Completed);
        assert!(
            rep.findings.is_empty(),
            "clean fixture {mod_name} should have 0 formal findings, got: {:#?}",
            rep.findings
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fsm_extraction_formal_checks_and_false_comb_loop_refutation() {
    let dir = temp_dir("fsm_and_refute");
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\necho '1 sort bitvec 2' > model.btor2\nexit 0\n",
    );

    // Custom JSON worker that inspects `properties.json` and marks unreachable S_DEAD and trapped S_TRAP as falsified.
    let fake_fsm_solver = write_exec_script(
        &dir,
        "custom_formal_solver",
        r#"#!/bin/sh
/usr/bin/python3 - << 'PY'
import json
props = json.load(open("properties.json"))
verdicts = []
for p in props:
    desc = p["description"]
    if "S_DEAD" in desc and p["kind"] == "fsm_unreachable_state":
        verdicts.append({"id": p["id"], "verdict": "unreachable", "detail": "State S_DEAD proved unreachable"})
    elif "S_TRAP" in desc and p["kind"] == "fsm_deadlock_state":
        verdicts.append({"id": p["id"], "verdict": "unreachable", "detail": "State S_TRAP has no reachable exit"})
    else:
        verdicts.append({"id": p["id"], "verdict": "proved", "detail": "OK"})
print(json.dumps({"verdicts": verdicts}))
PY
"#,
    );

    if Path::new("/usr/bin/python3").is_file() {
        let cfg = FormalConfig {
            explicit_yosys: Some(fake_yosys.clone()),
            explicit_solver: Some(fake_fsm_solver),
            prefer_yosys_slang: false,
            artifact_dir: Some(dir.join("vcd")),
            ..FormalConfig::default()
        };
        let engine = FormalEngine::new(cfg);

        // Buggy FSM -> both VC-L4-FSM-UNREACHABLE and VC-L4-FSM-DEADLOCK must fire.
        let (bug_path, bug_src) = load_fixture("fsm_bug.sv");
        let rep = engine.run_module_formal(&FormalModuleRequest {
            module_name: "fsm_bug".to_string(),
            source_file: bug_path,
            source_text: bug_src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep.fsms.len(), 1);
        assert_eq!(rep.fsms[0].static_unreachable_states, vec!["S_DEAD"]);
        assert_eq!(rep.fsms[0].static_deadlock_states, vec!["S_TRAP"]);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "VC-L4-FSM-UNREACHABLE")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "VC-L4-FSM-DEADLOCK")
        );

        // Clean FSM -> 0 static or formal FSM issues.
        let (clean_path, clean_src) = load_fixture("fsm_clean.sv");
        let rep_clean = engine.run_module_formal(&FormalModuleRequest {
            module_name: "fsm_clean".to_string(),
            source_file: clean_path,
            source_text: clean_src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep_clean.fsms.len(), 1);
        assert!(rep_clean.fsms[0].static_unreachable_states.is_empty());
        assert!(rep_clean.fsms[0].static_deadlock_states.is_empty());
        assert!(rep_clean.findings.is_empty());
    }

    // False CombLoop symbolic refutation works even without solver!
    let (fl_path, fl_src) = load_fixture("false_loop.sv");
    let cand = comb_loop_candidate(
        "false_loop.a",
        Some("a".to_string()),
        SourceSpan::new(&fl_path, 7, 1, 7, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let fl_rep = FormalEngine::new(FormalConfig {
        explicit_yosys: Some(dir.join("missing")),
        explicit_solver: Some(dir.join("missing")),
        ..FormalConfig::default()
    })
    .run_module_formal(&FormalModuleRequest {
        module_name: "false_loop".to_string(),
        source_file: fl_path,
        source_text: fl_src,
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: vec![cand],
    });
    assert_eq!(fl_rep.refutations.len(), 1);
    assert_eq!(
        fl_rep.refutations[0].verdict,
        RefutationVerdict::RefutedFalsePositive
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn async_job_manager_is_non_blocking_for_main_thread() {
    let dir = temp_dir("async_mgr");
    let (path, src) = load_fixture("div_bug.sv");
    let fake_yosys = write_exec_script(&dir, "yosys", "#!/bin/sh\necho '' > model.btor2\nexit 0\n");
    let slow_solver =
        write_exec_script(&dir, "rIC3", "#!/bin/sh\nsleep 0.25\necho unsat\nexit 0\n");

    let mgr = FormalJobManager::new(2);
    let cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys),
        explicit_solver: Some(slow_solver),
        prefer_yosys_slang: false,
        artifact_dir: Some(dir.join("vcd")),
        ..FormalConfig::default()
    };

    let t0 = Instant::now();
    let snap = mgr.submit(
        cfg,
        FormalModuleRequest {
            module_name: "div_bug".to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        },
    );
    let submit_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        submit_ms < 100.0,
        "submit() must not block caller thread; took {submit_ms:.1}ms"
    );
    assert!(matches!(
        snap.state,
        FormalJobLifecycle::Queued | FormalJobLifecycle::Running
    ));

    // Poll until background worker finishes.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut done = None;
    while Instant::now() < deadline {
        if let Some(cur) = mgr.get(&snap.job_id)
            && cur.state == FormalJobLifecycle::Completed
        {
            done = Some(cur);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let finished = done.expect("async formal job should complete");
    assert!(finished.report.is_some());
    assert_eq!(mgr.list().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_regressions_partial_verdicts_module_scoping_guarded_div_const_guards_and_unique_vcd() {
    use vericore_formal::{
        FormalCheckSelection, extract_fsms, plan_static_refutation, synthesize_properties,
    };

    let dir = temp_dir("codex_regressions");

    // 1. Multi-module file scoping: requesting `target_mod` must ignore sibling module hazards & FSMs.
    let multi_mod_sv = r#"
module sibling_bad (
    input  logic [7:0] a,
    input  logic [7:0] b,
    output logic [7:0] q
);
    assign q = a / b;
endmodule

module target_mod (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [7:0] num,
    input  logic [7:0] den,
    output logic [7:0] quot
);
    `timescale 1ns / 1ps
    initial begin
        $display("ratio = %0d / %0d", num, den);
    end
    always_comb begin
        quot = 8'd0;
        if (den != 8'd0) begin
            quot = num / den;
        end
    end
endmodule
"#;
    let props = synthesize_properties(
        "target_mod",
        "multi.sv",
        multi_mod_sv,
        None,
        &extract_fsms("target_mod", "multi.sv", multi_mod_sv),
        &FormalCheckSelection::default(),
    );
    let div_props: Vec<_> = props
        .iter()
        .filter(|p| p.kind == FormalPropertyKind::DivByZero)
        .collect();
    assert_eq!(
        div_props.len(),
        1,
        "must only synthesize division in target_mod (not sibling_bad or $display/`timescale): {div_props:#?}"
    );
    assert!(
        div_props[0].expression.contains("!((") && div_props[0].expression.contains("den != 8'd0"),
        "guarded division must preserve enclosing execution guard: {}",
        div_props[0].expression
    );
    assert!(
        div_props[0].span.start_line >= 20,
        "original 1-based line offset must be preserved: {}",
        div_props[0].span.start_line
    );

    // 2. Guard comparison must evaluate SV constants (`1'b0` == `1'd0`, non-const `x` vs `y` not disjoint!).
    let equiv_const_loop = r#"
module equiv_loop (
    input  logic       mode,
    input  logic       x,
    input  logic       y,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = (mode == 1'b0) ? b : din;
    assign b = (mode == 1'd0) ? a : din;
endmodule
"#;
    let cand_eq = comb_loop_candidate(
        "equiv_loop.a",
        Some("a".to_string()),
        SourceSpan::new("equiv_loop.sv", 10, 1, 10, 20).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_eq, query_eq) = plan_static_refutation(equiv_const_loop, &cand_eq, 0);
    assert!(
        imm_eq.is_none() && query_eq.is_some(),
        "mode == 1'b0 and mode == 1'd0 are identical values and MUST NOT be falsely refuted!"
    );

    let nonconst_loop = r#"
module nonconst_loop (
    input  logic [1:0] mode,
    input  logic [1:0] x,
    input  logic [1:0] y,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = (mode == x) ? b : din;
    assign b = (mode == y) ? a : din;
endmodule
"#;
    let cand_nc = comb_loop_candidate(
        "nonconst_loop.a",
        Some("a".to_string()),
        SourceSpan::new("nonconst_loop.sv", 10, 1, 10, 20).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_nc, query_nc) = plan_static_refutation(nonconst_loop, &cand_nc, 0);
    assert!(
        imm_nc.is_none() && query_nc.is_some(),
        "non-constant mode == x vs mode == y MUST NOT be falsely refuted!"
    );

    // 3. Partial solver output must keep omitted properties inconclusive (NOT Proved / RefutedFalsePositive)
    //    AND repeated runs must persist distinct VCD counterexample filenames.
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\ncat << 'EOF' > model.btor2\n1 sort bitvec 8\n2 input 1 den\nEOF\nexit 0\n",
    );
    let partial_ric3 = write_exec_script(
        &dir,
        "rIC3",
        "#!/bin/sh\ncat << 'EOF'\nsat\nb0\n@0\n0 00000000 den\n.\nEOF\nexit 0\n",
    );
    let vcd_dir = dir.join("vcd");
    let cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys),
        explicit_solver: Some(partial_ric3),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir),
        ..FormalConfig::default()
    };
    let engine = FormalEngine::new(cfg);
    let two_prop_sv = r#"
module two_prop (
    input  logic       en_a,
    input  logic       en_b,
    input  logic [7:0] num,
    input  logic [7:0] den,
    input  logic [7:0] din,
    output logic [7:0] quot,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign quot = num / den;
    assign a = en_a ? b : din;
    assign b = en_b ? a : din;
endmodule
"#;
    let cand_loop = comb_loop_candidate(
        "two_prop.a",
        Some("a".to_string()),
        SourceSpan::new("two_prop.sv", 13, 1, 13, 20).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let req = FormalModuleRequest {
        module_name: "two_prop".to_string(),
        source_file: "two_prop.sv".to_string(),
        source_text: two_prop_sv.to_string(),
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: vec![cand_loop],
    };

    let rep1 = engine.run_module_formal(&req);
    let rep2 = engine.run_module_formal(&req);

    // b0 (`vc_prop_div0_0`) is Falsified, while the omitted loop-refutation property MUST remain Inconclusive!
    assert!(
        rep1.results
            .iter()
            .any(|r| r.property.kind == FormalPropertyKind::DivByZero
                && r.verdict == FormalVerdict::Falsified)
    );
    assert_eq!(rep1.refutations.len(), 1);
    assert_eq!(
        rep1.refutations[0].verdict,
        RefutationVerdict::Inconclusive,
        "omitted loop-refutation property must stay Inconclusive, never RefutedFalsePositive"
    );

    // Distinct persisted VCD paths across repeated runs for the same module!
    let vcd1 = &rep1.vcd_artifacts[0].vcd_path;
    let vcd2 = &rep2.vcd_artifacts[0].vcd_path;
    assert_ne!(
        vcd1, vcd2,
        "repeated formal runs must not overwrite prior VCD artifacts"
    );
    assert!(vcd1.is_file() && vcd2.is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_round2_regressions_bitwise_neg_ternary_rhs_onehot_fsm_and_oob_bounds() {
    use vericore_formal::config::FormalCheckSelection;
    use vericore_formal::fsm::{FsmStyle, extract_fsms};
    use vericore_formal::refute::plan_static_refutation;
    use vericore_formal::synth::synthesize_properties;

    // 1. P1: Bitwise negation `~sel` is NOT mutually exclusive with `sel` for multi-bit or unknown widths!
    let multibit_bitwise_loop = r#"
module mb_bitwise_loop (
    input  logic [1:0] sel,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = sel ? b : din;
    assign b = (~sel) ? a : din;
endmodule
"#;
    let cand_mb = comb_loop_candidate(
        "mb_bitwise_loop.a",
        Some("a".to_string()),
        SourceSpan::new("mb_bitwise_loop.sv", 8, 1, 8, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_mb, query_mb) = plan_static_refutation(multibit_bitwise_loop, &cand_mb, 0);
    assert!(
        imm_mb.is_none() && query_mb.is_some(),
        "multi-bit sel vs ~sel is NOT mutually exclusive (e.g. 2'b01) and must dispatch solver, got imm={imm_mb:?}"
    );

    let param_bitwise_loop = r#"
module param_bitwise_loop #(parameter W = 4) (
    input  logic [W-1:0] sel,
    input  logic [7:0]   din,
    output logic [7:0]   a,
    output logic [7:0]   b
);
    assign a = sel ? b : din;
    assign b = (~sel) ? a : din;
endmodule
"#;
    let cand_param = comb_loop_candidate(
        "param_bitwise_loop.a",
        Some("a".to_string()),
        SourceSpan::new("param_bitwise_loop.sv", 8, 1, 8, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_param, query_param) = plan_static_refutation(param_bitwise_loop, &cand_param, 0);
    assert!(
        imm_param.is_none() && query_param.is_some(),
        "parameterized-width sel vs ~sel is not proven 1-bit and must not be statically refuted"
    );

    // Logical negation `!sel` IS always complementary even for multi-bit `sel`,
    // and `~sel` IS complementary for a proven 1-bit scalar or 1-bit packed vector select `sel[0]`.
    let multibit_logical_loop = r#"
module mb_logical_loop (
    input  logic [1:0] sel,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = sel ? b : din;
    assign b = (!sel) ? a : din;
endmodule
"#;
    let cand_ml = comb_loop_candidate(
        "mb_logical_loop.a",
        Some("a".to_string()),
        SourceSpan::new("mb_logical_loop.sv", 8, 1, 8, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_ml, query_ml) = plan_static_refutation(multibit_logical_loop, &cand_ml, 0);
    assert!(query_ml.is_none());
    assert_eq!(
        imm_ml.expect("logical !sel refutation").verdict,
        RefutationVerdict::RefutedFalsePositive
    );

    let onebit_bitwise_loop = r#"
module ob_bitwise_loop (
    input  logic       sel,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = sel ? b : din;
    assign b = (~sel) ? a : din;
endmodule
"#;
    let cand_ob = comb_loop_candidate(
        "ob_bitwise_loop.a",
        Some("a".to_string()),
        SourceSpan::new("ob_bitwise_loop.sv", 8, 1, 8, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_ob, query_ob) = plan_static_refutation(onebit_bitwise_loop, &cand_ob, 0);
    assert!(query_ob.is_none());
    assert_eq!(
        imm_ob.expect("1-bit ~sel refutation").verdict,
        RefutationVerdict::RefutedFalsePositive
    );

    let bitsel_bitwise_loop = r#"
module bitsel_loop (
    input  logic [1:0] sel,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = sel[0] ? b : din;
    assign b = (~sel[0]) ? a : din;
endmodule
"#;
    let cand_bs = comb_loop_candidate(
        "bitsel_loop.a",
        Some("a".to_string()),
        SourceSpan::new("bitsel_loop.sv", 8, 1, 8, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let (imm_bs, query_bs) = plan_static_refutation(bitsel_bitwise_loop, &cand_bs, 0);
    assert!(query_bs.is_none());
    assert_eq!(
        imm_bs.expect("1-bit select ~sel[0] refutation").verdict,
        RefutationVerdict::RefutedFalsePositive
    );

    // 2. P2: Ternary guard extraction must strip assignment LHS (`assign q =`, `q <=`, `q =`) and handle bit slices & both branches.
    let ternary_div_sv = r#"
module ternary_div (
    input  logic       clk,
    input  logic       sel,
    input  logic [7:0] num,
    input  logic [7:0] den,
    input  logic [7:0] d1,
    input  logic [7:0] d2,
    output logic [7:0] q_cont,
    output logic [7:0] q_reg,
    output logic [7:0] q_comb,
    output logic [7:0] q_dual
);
    assign q_cont = (den != 0) ? num / den : 8'd0;
    assign q_dual = sel ? (num / d1) : (num / d2);

    always_ff @(posedge clk) begin
        q_reg <= (den != 0) ? num[7:0] / den : 8'd0;
    end

    always_comb begin
        q_comb = (den == 0) ? 8'd0 : (num / den);
    end
endmodule
"#;
    let div_props: Vec<_> = synthesize_properties(
        "ternary_div",
        "ternary_div.sv",
        ternary_div_sv,
        None,
        &[],
        &FormalCheckSelection::default(),
    )
    .into_iter()
    .filter(|p| p.kind == FormalPropertyKind::DivByZero)
    .collect();
    assert!(
        div_props.len() >= 4,
        "expected >=4 guarded div properties, got: {div_props:#?}"
    );
    for p in &div_props {
        assert!(
            !p.expression.contains("assign")
                && !p.expression.contains("q_cont")
                && !p.expression.contains("q_reg")
                && !p.expression.contains("q_comb")
                && !p.expression.contains("q_dual")
                && !p.expression.contains("<="),
            "synthesized ternary guard leaked assignment LHS: {}",
            p.expression
        );
    }
    assert!(
        div_props
            .iter()
            .any(|p| p.expression.contains("den != 0") && p.expression.contains("(den) != 0")),
        "expected guarded `den != 0` division assertion: {div_props:#?}"
    );
    assert!(
        div_props
            .iter()
            .any(|p| p.expression.contains("!((den == 0))") && p.expression.contains("(den) != 0")),
        "expected negated false-branch `!((den == 0))` division assertion: {div_props:#?}"
    );
    assert!(
        div_props
            .iter()
            .any(|p| p.expression.contains("(sel)") && p.expression.contains("(d1) != 0"))
            && div_props
                .iter()
                .any(|p| p.expression.contains("!(sel)") && p.expression.contains("(d2) != 0")),
        "expected separate true/false branch guards for dual-branch ternary: {div_props:#?}"
    );

    // 3. P2: Reverse-case one-hot FSM properties must use bit predicates `state[ST]` and `!(next_state[ST])`.
    let onehot_fsm_sv = r#"
module onehot_fsm (
    input  logic clk,
    input  logic rst_n,
    input  logic go,
    output logic busy
);
    localparam IDLE = 0;
    localparam RUN  = 1;
    localparam DONE = 2;

    logic [2:0] state, next_state;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= 3'b001;
        else
            state <= next_state;
    end

    always_comb begin
        next_state = 3'b000;
        busy = 1'b0;
        case (1'b1)
            state[IDLE]: begin
                if (go) next_state[RUN] = 1'b1;
                else    next_state[IDLE] = 1'b1;
            end
            state[RUN]: begin
                busy = 1'b1;
                next_state[DONE] = 1'b1;
            end
            state[DONE]: begin
                next_state[IDLE] = 1'b1;
            end
        endcase
    end
endmodule
"#;
    let fsms = extract_fsms("onehot_fsm", "onehot_fsm.sv", onehot_fsm_sv);
    assert_eq!(fsms.len(), 1);
    assert_eq!(fsms[0].style, FsmStyle::OneHotReverseCase);
    assert_eq!(fsms[0].next_state_var.as_deref(), Some("next_state"));
    let fsm_props: Vec<_> = synthesize_properties(
        "onehot_fsm",
        "onehot_fsm.sv",
        onehot_fsm_sv,
        None,
        &fsms,
        &FormalCheckSelection::default(),
    )
    .into_iter()
    .filter(|p| {
        matches!(
            p.kind,
            FormalPropertyKind::FsmUnreachableState | FormalPropertyKind::FsmDeadlockState
        )
    })
    .collect();
    assert!(!fsm_props.is_empty());
    assert!(
        fsm_props
            .iter()
            .any(|p| p.kind == FormalPropertyKind::FsmUnreachableState
                && p.expression == "state[RUN]"),
        "expected bit-select reachability `state[RUN]`, got: {fsm_props:#?}"
    );
    assert!(
        fsm_props
            .iter()
            .any(|p| p.kind == FormalPropertyKind::FsmDeadlockState
                && p.expression == "(state[RUN]) && !(next_state[RUN])"),
        "expected bit-select exit `(state[RUN]) && !(next_state[RUN])`, got: {fsm_props:#?}"
    );
    for p in &fsm_props {
        assert!(
            !p.expression.contains("=="),
            "reverse-case one-hot FSM must not compare register equality `==`: {}",
            p.expression
        );
    }

    // 4. P2: OOB synthesis must compare representable index range against actual `[lo, hi]` bounds, not just depth.
    let oob_bounds_sv = r#"
module oob_bounds (
    input  logic        [1:0] idx,
    input  logic signed [1:0] sidx,
    output logic        [7:0] out_offset,
    output logic        [7:0] out_signed,
    output logic        [7:0] out_safe,
    output logic              out_vec_bit
);
    logic [7:0] mem_off  [4:7];
    logic [7:0] mem_zero [0:3];
    logic [7:0] mem_safe [0:3];
    logic [7:4] vec_off;

    assign out_offset  = mem_off[idx];
    assign out_signed  = mem_zero[sidx];
    assign out_safe    = mem_safe[idx];
    assign out_vec_bit = vec_off[idx];
endmodule
"#;
    let oob_props: Vec<_> = synthesize_properties(
        "oob_bounds",
        "oob_bounds.sv",
        oob_bounds_sv,
        None,
        &[],
        &FormalCheckSelection::default(),
    )
    .into_iter()
    .filter(|p| p.kind == FormalPropertyKind::DynamicOob)
    .collect();
    assert!(
        oob_props.iter().any(|p| {
            p.signal.as_deref() == Some("mem_off") && p.expression == "((idx) >= 4) && ((idx) <= 7)"
        }),
        "2-bit unsigned idx on mem_off[4:7] must NOT be skipped; got: {oob_props:#?}"
    );
    assert!(
        oob_props.iter().any(|p| {
            p.signal.as_deref() == Some("mem_zero")
                && p.expression == "((sidx) >= 0) && ((sidx) <= 3)"
        }),
        "2-bit signed sidx on mem_zero[0:3] can be negative and must NOT be skipped; got: {oob_props:#?}"
    );
    assert!(
        oob_props.iter().any(|p| {
            p.signal.as_deref() == Some("vec_off") && p.expression == "((idx) >= 4) && ((idx) <= 7)"
        }),
        "2-bit unsigned idx on packed vec_off[7:4] must NOT be skipped; got: {oob_props:#?}"
    );
    assert!(
        !oob_props
            .iter()
            .any(|p| p.signal.as_deref() == Some("mem_safe")),
        "2-bit unsigned idx on mem_safe[0:3] is provably in-bounds and should be skipped; got: {oob_props:#?}"
    );
}

#[cfg(unix)]
#[test]
fn vhdl_formal_marks_uninstrumented_properties_unsupported_and_excludes_from_solver() {
    let dir = temp_dir("vhdl_formal_uninstrumented");
    let solver_log = dir.join("solver_calls.log");
    let manifest_copy = dir.join("manifest_seen.json");

    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        &format!(
            "#!/bin/sh\ncp properties.json '{}'\ncat << 'EOF' > model.btor2\n1 sort bitvec 8\n2 input 1 den\nEOF\nexit 0\n",
            manifest_copy.display()
        ),
    );
    let passing_btormc = write_exec_script(
        &dir,
        "btormc",
        &format!(
            "#!/bin/sh\necho \"called\" >> '{}'\necho \"unsat\"\nexit 0\n",
            solver_log.display()
        ),
    );
    let cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys),
        explicit_solver: Some(passing_btormc),
        prefer_yosys_slang: false,
        ..FormalConfig::default()
    };
    let engine = FormalEngine::new(cfg);

    // 1. VHDL design with BOTH an instrumented `DivByZero` assertion AND uninstrumented
    //    `DeadBranch` (`ReachabilityCover`) + `CaseFullParallel` (`SafetyAssert`, SV-only `1'b1`):
    //    solver UNSAT must prove ONLY `DivByZero` while marking omitted properties `Unsupported`!
    let mixed_vhdl = r#"
library ieee;
use ieee.std_logic_1164.all;
use ieee.numeric_std.all;

entity vhdl_mixed_props is
    port (
        clk : in  std_logic;
        sel : in  std_logic;
        a   : in  integer;
        den : in  integer;
        y   : out integer
    );
end entity vhdl_mixed_props;

architecture rtl of vhdl_mixed_props is
begin
    process (clk)
    begin
        if rising_edge(clk) then
            -- synthesis full_case
            if sel = '1' then
                y <= a / den;
            else
                y <= 0;
            end if;
        end if;
    end process;
end architecture rtl;
"#;
    let rep_mixed = engine.run_module_formal(&FormalModuleRequest {
        module_name: "vhdl_mixed_props".to_string(),
        source_file: "vhdl_mixed_props.vhd".to_string(),
        source_text: mixed_vhdl.to_string(),
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });
    assert_eq!(rep_mixed.status, FormalRunStatus::Completed);
    assert!(
        rep_mixed
            .results
            .iter()
            .any(|r| r.property.kind == FormalPropertyKind::DivByZero
                && r.verdict == FormalVerdict::Proved),
        "instrumented DivByZero must be Proved on UNSAT; got: {:#?}",
        rep_mixed.results
    );
    assert!(
        rep_mixed
            .results
            .iter()
            .any(|r| r.property.kind == FormalPropertyKind::DeadBranch
                && r.verdict == FormalVerdict::Unsupported),
        "uninstrumented VHDL DeadBranch cover must be Unsupported (NEVER Proved); got: {:#?}",
        rep_mixed.results
    );
    assert!(
        rep_mixed
            .results
            .iter()
            .any(|r| r.property.kind == FormalPropertyKind::CaseFullParallel
                && r.verdict == FormalVerdict::Unsupported),
        "uninstrumented VHDL CaseFullParallel must be Unsupported (NEVER Proved); got: {:#?}",
        rep_mixed.results
    );
    assert!(
        !rep_mixed.results.iter().any(|r| {
            r.property.kind != FormalPropertyKind::DivByZero && r.verdict == FormalVerdict::Proved
        }),
        "no uninstrumented VHDL property may ever be marked Proved: {:#?}",
        rep_mixed.results
    );
    let seen_manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&manifest_copy).unwrap()).unwrap();
    let seen_arr = seen_manifest.as_array().unwrap();
    assert_eq!(
        seen_arr.len(),
        1,
        "properties.json sent to solver must contain ONLY instrumented assertions, got: {seen_arr:#?}"
    );
    let calls_after_mixed = fs::read_to_string(&solver_log)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(calls_after_mixed, 1);

    // 2. VHDL design containing ONLY uninstrumented properties (`DeadBranch` only, 0 safety asserts):
    //    must report all properties as `Unsupported` without even running a vacuous solver pass!
    let cover_only_vhdl = r#"
library ieee;
use ieee.std_logic_1164.all;

entity vhdl_cover_only is
    port (
        sel : in  std_logic;
        y   : out std_logic
    );
end entity vhdl_cover_only;

architecture rtl of vhdl_cover_only is
begin
    process (sel)
    begin
        if sel = '1' then
            y <= '1';
        else
            y <= '0';
        end if;
    end process;
end architecture rtl;
"#;
    let rep_cover = engine.run_module_formal(&FormalModuleRequest {
        module_name: "vhdl_cover_only".to_string(),
        source_file: "vhdl_cover_only.vhd".to_string(),
        source_text: cover_only_vhdl.to_string(),
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });
    assert_eq!(rep_cover.status, FormalRunStatus::Completed);
    assert!(!rep_cover.results.is_empty());
    assert!(
        rep_cover
            .results
            .iter()
            .all(|r| r.verdict == FormalVerdict::Unsupported),
        "all uninstrumented cover-only VHDL properties must be Unsupported: {:#?}",
        rep_cover.results
    );
    let calls_after_cover = fs::read_to_string(&solver_log)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        calls_after_cover, 1,
        "cover-only uninstrumented VHDL run must not invoke solver on a vacuous 0-assertion model"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_solver_is_not_a_completed_job() {
    let dir = temp_dir("failed_solver");
    let (source_file, source_text) = load_fixture("div_bug.sv");
    let cfg = FormalConfig {
        explicit_yosys: Some(write_exec_script(&dir, "yosys", "#!/bin/sh\nexit 0\n")),
        explicit_solver: Some(write_exec_script(
            &dir,
            "rIC3",
            "#!/bin/sh\necho 'invalid solver argument' >&2\nexit 2\n",
        )),
        prefer_yosys_slang: false,
        ..FormalConfig::default()
    };
    let report = FormalEngine::new(cfg).run_module_formal(&FormalModuleRequest {
        module_name: "div_bug".into(),
        source_file,
        source_text,
        module_ir: None,
        child_stubs: vec![],
        package_sources: vec![],
        constraints: None,
        static_candidates_to_refute: vec![],
    });
    assert_eq!(report.status, FormalRunStatus::Error);
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("invalid solver argument"))
    );
    assert!(report.findings.is_empty());
}

#[test]
fn parallel_case_expression_scales_with_arm_count() {
    let mut src = String::from(
        "module wide(input [7:0] op, output reg y);\nalways @* begin\ncasex (op) /* parallel_case */\n",
    );
    for i in 0..128 {
        src.push_str(&format!("8'd{i}: y = 1;\n"));
    }
    src.push_str("default: y = 0;\nendcase\nend\nendmodule\n");
    let props = vericore_formal::synthesize_properties(
        "wide",
        "wide.v",
        &src,
        None,
        &[],
        &Default::default(),
    );
    let par = props
        .iter()
        .find(|p| p.id.starts_with("vc_prop_case_par"))
        .unwrap();
    assert!(
        par.expression.len() < 8192,
        "got {} bytes",
        par.expression.len()
    );
}

#[test]
fn wildcard_parallel_checks_preserve_arms_and_use_a_linear_match_vector() {
    use vericore_formal::{FormalFrontendKind, build_formal_harness, synthesize_properties};
    for (name, keyword) in [
        ("parallel_overlap", "casex"),
        ("parallel_disjoint", "casez"),
    ] {
        let (path, src) = load_fixture(&format!("{name}.sv"));
        let props = synthesize_properties(name, &path, &src, None, &[], &Default::default());
        let bundle = build_formal_harness(
            name,
            &src,
            None,
            None,
            &props,
            &[],
            &[],
            FormalFrontendKind::YosysBuiltin,
            None,
            &FormalConfig::default(),
        );
        assert_eq!(props.len(), 1);
        assert!(props[0].expression.starts_with("$onehot0("));
        let block = bundle.instrumented_sv.split_once("ifdef FORMAL").unwrap().1;
        assert_eq!(block.matches(&format!("{keyword} (op)")).count(), 2);
        assert!(block.contains("reg [1:0] _vc_case_matches_"));
        if keyword == "casez" {
            assert!(block.contains("4'b0???, 4'b00??:"));
        }
    }
}

#[cfg(unix)]
#[test]
fn ric3_uses_exported_indices_and_preserves_unknown_and_cover_polarity() {
    let dir = temp_dir("ric3_named");
    let yosys = write_exec_script(
        &dir,
        "yosys",
        r#"#!/bin/sh
set -eu
grep -q 'write_btor assertions.btor2' run.ys
grep -q 'write_btor -c covers.btor2' run.ys
printf '2 bad 1 other_assert\n3 bad 1 vc_prop_div0_0\n' > assertions.btor2
printf '4 bad 1 vc_prop_dead_2\n5 bad 1 vc_prop_dead_1\n' > covers.btor2
"#,
    );
    let solver = write_exec_script(
        &dir,
        "rIC3",
        r#"#!/bin/sh
case "$*" in
  'check --ui false --cex assertions.btor2 bmc --end 16 --prop 1') echo 'SAT(p1)' ;;
  'check --ui false --cex covers.btor2 bmc --end 16 --prop 0') echo 'UNKNOWN(p0)' ;;
  'check --ui false --cex covers.btor2 bmc --end 16 --prop 1') echo 'SAT(p1)' ;;
  *) exit 2 ;;
esac
"#,
    );
    let report = FormalEngine::new(FormalConfig {
        explicit_yosys: Some(yosys),
        explicit_solver: Some(solver),
        prefer_yosys_slang: false,
        ..Default::default()
    })
    .run_module_formal(&FormalModuleRequest {
        module_name: "mixed".into(),
        source_file: "mixed.sv".into(),
        source_text: r#"
module mixed(input [7:0] num, den, input a,b, output [7:0] q, output reg y);
    assign q = num / den;
    always @* begin
        y = 0;
        if (a) y = 1;
        if (b) y = 0;
    end
endmodule
"#
        .into(),
        module_ir: None,
        child_stubs: vec![],
        package_sources: vec![],
        constraints: None,
        static_candidates_to_refute: vec![],
    });
    assert_eq!(report.status, FormalRunStatus::Completed, "{report:?}");
    assert_eq!(
        report.results.iter().map(|r| r.verdict).collect::<Vec<_>>(),
        [
            FormalVerdict::Falsified,
            FormalVerdict::Proved,
            FormalVerdict::UnknownTimeout
        ]
    );
    assert_eq!(report.findings.len(), 1);
    fs::remove_dir_all(dir).unwrap();
}
