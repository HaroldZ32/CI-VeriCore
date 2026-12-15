//! Automatic formal property synthesis and Yosys formal harness / script generation.
//!
//! Synthesizes five core functional checks plus FSM reachability/deadlock properties:
//! 1. Dynamic array/vector out-of-bounds access (`VC-L4-DYNAMIC-OOB`)
//! 2. Dynamic division/modulo by zero & arithmetic overflow (`VC-L4-DIV-BY-ZERO`, `VC-L4-ARITH-OVERFLOW`)
//! 3. `unique`/`priority`/`full_case`/`parallel_case` formal verification (`VC-L4-CASE-FULL-PARALLEL`)
//! 4. Tri-state bus contention (`VC-L4-TRISTATE-CONTENTION`)
//! 5. Unreachable branch dead code (`VC-L4-DEAD-BRANCH`)
//! 6. FSM unreachable & deadlock states (`VC-L4-FSM-UNREACHABLE`, `VC-L4-FSM-DEADLOCK`)

use crate::config::{
    FormalCheckSelection, FormalConfig, FormalFrontendKind, FormalPropertyKind, FormalSolverKind,
    PropertyCheckMode, SynthesizedProperty,
};
use crate::fsm::{
    FsmDescriptor, FsmStyle, extract_balanced_parens, extract_case_header_expr,
    extract_identifiers, extract_if_condition, extract_module_region, extract_single_ident,
    find_whole_word, is_ident_char, is_vhdl_source, line_span, strip_comments_preserving_lines,
    strip_keyword_prefix, strip_vhdl_comments_preserving_lines,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use vericore_ir::{ClkRstRole, ModuleIr};
use vericore_sgdc::ConstraintSet;

/// Detected clock & reset metadata used to auto-inject reset assumptions in the formal harness.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetectedClkRst {
    pub clock_port: Option<String>,
    pub reset_port: Option<String>,
    pub reset_active_low: bool,
}

/// Complete synthesized formal bundle ready to write into a [`crate::runner::SandboxDir`].
#[derive(Clone, Debug)]
pub struct FormalHarnessBundle {
    pub instrumented_sv: String,
    pub yosys_script: String,
    pub sby_script: String,
    pub properties: Vec<SynthesizedProperty>,
    pub clk_rst: DetectedClkRst,
}

impl FormalHarnessBundle {
    pub(crate) fn add_include_dirs(&mut self, count: usize) {
        let flags = |prefix: &str| {
            (0..count)
                .map(|i| format!("-I{prefix}inc_{i} "))
                .collect::<String>()
        };
        self.yosys_script = self
            .yosys_script
            .replace("-DFORMAL ", &format!("-DFORMAL {}", flags("")));
        // SBY runs its Yosys script from <workdir>/src.
        self.sby_script = self.sby_script.replace(
            "read -sv -formal ",
            &format!("read -sv -formal {}", flags("../../")),
        );
    }
}

/// Automatically synthesizes formal properties for `module_name` from its source text,
/// optional elaborated [`ModuleIr`], and extracted [`FsmDescriptor`]s.
#[must_use]
pub fn synthesize_properties(
    module_name: &str,
    source_file: &str,
    source_text: &str,
    module_ir: Option<&ModuleIr>,
    fsms: &[FsmDescriptor],
    selection: &FormalCheckSelection,
) -> Vec<SynthesizedProperty> {
    if is_vhdl_source(source_file) {
        return synthesize_vhdl_properties(
            module_name,
            source_file,
            source_text,
            module_ir,
            fsms,
            selection,
        );
    }
    let stripped_full = strip_comments_preserving_lines(source_text);
    // Restrict synthesis strictly to `module_name`'s region (preserving original 1-based line numbers).
    let stripped = extract_module_region(&stripped_full, module_name);
    let raw_module_region = extract_module_region(source_text, module_name);
    let mut props = Vec::new();
    let mut seq = 0usize;

    if selection.dynamic_oob {
        synth_dynamic_oob(&stripped, source_file, module_ir, &mut props, &mut seq);
    }
    if selection.div_by_zero || selection.arith_overflow {
        synth_div_and_overflow(
            &stripped,
            source_file,
            module_ir,
            selection.div_by_zero,
            selection.arith_overflow,
            &mut props,
            &mut seq,
        );
    }
    if selection.case_full_parallel {
        // Use module-scoped raw text for pragma detection (`/* synopsys full_case parallel_case */`).
        synth_case_full_parallel(
            &raw_module_region,
            &stripped,
            source_file,
            &mut props,
            &mut seq,
        );
    }
    if selection.tristate_contention {
        synth_tristate_contention(&stripped, source_file, &mut props, &mut seq);
    }
    if selection.dead_branch {
        synth_dead_branches(&stripped, source_file, &mut props, &mut seq);
    }
    if selection.fsm_checks {
        synth_fsm_properties(module_name, fsms, &mut props, &mut seq);
    }

    props
}

/// Synthesizes all 6 Tier-3 Auto-Formal property families for VHDL-2008 entities/architectures
/// (parity with SystemVerilog `synthesize_properties`):
/// 1. Dynamic OOB (`arr(to_integer(unsigned(idx)))` / `vec(idx)`)
/// 2. Dynamic division/modulo by zero (`/` / `mod` / `rem`) & arithmetic overflow
/// 3. `full_case` / `parallel_case` pragma assertions
/// 4. Tri-state bus contention (`<= 'Z'` / `(others => 'Z')`)
/// 5. Unreachable `if`/`elsif` dead branch cover checks
/// 6. Extracted VHDL FSM unreachable & deadlock properties
fn synthesize_vhdl_properties(
    module_name: &str,
    source_file: &str,
    source_text: &str,
    module_ir: Option<&ModuleIr>,
    fsms: &[FsmDescriptor],
    selection: &FormalCheckSelection,
) -> Vec<SynthesizedProperty> {
    let stripped = strip_vhdl_comments_preserving_lines(source_text);
    let mut props = Vec::new();
    let mut seq = 0usize;

    let mut widths: BTreeMap<String, u32> = BTreeMap::new();
    if let Some(ir) = module_ir {
        for p in &ir.ilm.ports {
            widths.insert(p.name.to_ascii_lowercase(), p.width.max(1));
        }
        for n in &ir.nets {
            widths.insert(n.name.to_ascii_lowercase(), n.width.max(1));
        }
    }

    // Collect VHDL array bounds (`type mem_t is array (0 to N-1) of ...` + `signal mem : mem_t`).
    let mut array_types: BTreeMap<String, ArrayBound> = BTreeMap::new();
    let mut array_sigs: BTreeMap<String, ArrayBound> = BTreeMap::new();
    let mut tristate_drivers: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();

    for (line_idx, raw_line) in stripped.lines().enumerate() {
        let line_no = (line_idx + 1) as u32;
        let t = raw_line.trim();
        let low = t.to_ascii_lowercase();

        if low.starts_with("type ")
            && low.contains(" array")
            && let Some(open) = t.find('(')
            && let Some(close) = t[open..].find(')').map(|r| open + r)
        {
            let tname = t["type ".len()..]
                .trim_start()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let inside = t[open + 1..close].trim().to_ascii_lowercase();
            let parsed_b = if let Some(p) = inside.find(" downto ") {
                let hi = inside[..p].trim().parse::<i64>().ok();
                let lo = inside[p + 8..].trim().parse::<i64>().ok();
                hi.zip(lo).map(|(h, l)| ArrayBound { lo: l, hi: h })
            } else if let Some(p) = inside.find(" to ") {
                let lo = inside[..p].trim().parse::<i64>().ok();
                let hi = inside[p + 4..].trim().parse::<i64>().ok();
                lo.zip(hi).map(|(l, h)| ArrayBound { lo: l, hi: h })
            } else {
                None
            };
            if let Some(b) = parsed_b {
                array_types.insert(tname, b);
            }
        } else if low.starts_with("signal ")
            && let Some((lhs, rhs)) = t["signal ".len()..].split_once(':')
        {
            let ty_tok = rhs
                .trim()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if let Some(b) = array_types.get(&ty_tok) {
                for sn in lhs.split(',') {
                    let s = sn.trim().to_ascii_lowercase();
                    if !s.is_empty() {
                        array_sigs.insert(s, ArrayBound { lo: b.lo, hi: b.hi });
                    }
                }
            }
        }

        // 1. Dynamic OOB (`mem(to_integer(unsigned(idx)))`)
        if selection.dynamic_oob && !low.starts_with("signal ") && !low.starts_with("type ") {
            for (arr_l, bound) in &array_sigs {
                let needle = format!("{arr_l}(");
                if let Some(pos) = low.find(&needle)
                    && let Some((inside, _)) = extract_balanced_parens(&t[pos + arr_l.len()..])
                {
                    let inner = inside.trim();
                    if inner.parse::<i64>().is_err() && !inner.is_empty() {
                        let id = format!("vc_prop_oob_{seq}");
                        seq += 1;
                        props.push(SynthesizedProperty {
                            id,
                            kind: FormalPropertyKind::DynamicOob,
                            check_mode: PropertyCheckMode::SafetyAssert,
                            rule_id: FormalPropertyKind::DynamicOob.rule_id().map(str::to_string),
                            expression: format!(
                                "({inner}) >= {} && ({inner}) <= {}",
                                bound.min_idx(),
                                bound.max_idx()
                            ),
                            description: format!(
                                "Dynamic VHDL index '{inner}' on array '{arr_l}({}..{})' must stay in bounds",
                                bound.lo, bound.hi
                            ),
                            signal: Some(arr_l.clone()),
                            span: line_span(source_file, line_no),
                        });
                    }
                }
            }
        }

        // 2. Dynamic division/modulo by zero (`/` / `mod` / `rem`)
        if selection.div_by_zero
            && !low.starts_with("constant ")
            && (t.contains(" / ") || low.contains(" mod ") || low.contains(" rem "))
        {
            let rhs_opt = t
                .split_once(" / ")
                .map(|(_, r)| r)
                .or_else(|| low.split_once(" mod ").map(|(_, r)| r))
                .or_else(|| low.split_once(" rem ").map(|(_, r)| r));
            if let Some(rhs) = rhs_opt {
                let denom = rhs.split([';', ')']).next().unwrap_or("").trim();
                if !denom.is_empty() && denom.parse::<i64>().is_err() {
                    let id = format!("vc_prop_div0_{seq}");
                    seq += 1;
                    props.push(SynthesizedProperty {
                        id,
                        kind: FormalPropertyKind::DivByZero,
                        check_mode: PropertyCheckMode::SafetyAssert,
                        rule_id: FormalPropertyKind::DivByZero.rule_id().map(str::to_string),
                        expression: format!("({denom}) != 0"),
                        description: format!("Dynamic VHDL divisor '{denom}' must be non-zero"),
                        signal: extract_single_ident(denom).map(str::to_string),
                        span: line_span(source_file, line_no),
                    });
                }
            }
        }

        // 3. Tri-state bus contention (`bus <= data when en = '1' else (others => 'Z');`)
        if selection.tristate_contention
            && let Some((lhs_raw, rhs_raw)) = t.split_once("<=")
            && (rhs_raw.contains("'Z'") || rhs_raw.contains("'z'"))
        {
            let target = lhs_raw.trim().to_ascii_lowercase();
            let cond = rhs_raw
                .to_ascii_lowercase()
                .split_once(" when ")
                .and_then(|(_, r)| r.split_once(" else ").map(|(c, _)| c.trim().to_string()))
                .unwrap_or_else(|| "1'b1".to_string());
            tristate_drivers
                .entry(target)
                .or_default()
                .push((line_no, cond));
        }

        // 4. Dead branch reachability (`if <cond> then` / `elsif <cond> then`, excluding clk/rst).
        if selection.dead_branch
            && (low.starts_with("if ") || low.starts_with("elsif "))
            && !low.contains("rising_edge")
            && !low.contains("falling_edge")
            && !low.contains("'event")
            && !low.contains("rst")
            && !low.contains("reset")
            && let Some(tp) = low.find(" then")
        {
            let kw_len = if low.starts_with("elsif ") { 6 } else { 3 };
            let cond = t[kw_len..tp].trim();
            if !cond.is_empty() {
                let id = format!("vc_prop_branch_{seq}");
                seq += 1;
                props.push(SynthesizedProperty {
                    id,
                    kind: FormalPropertyKind::DeadBranch,
                    check_mode: PropertyCheckMode::ReachabilityCover,
                    rule_id: FormalPropertyKind::DeadBranch.rule_id().map(str::to_string),
                    expression: cond.to_string(),
                    description: format!("VHDL branch condition '{cond}' must be reachable"),
                    signal: None,
                    span: line_span(source_file, line_no),
                });
            }
        }
    }

    // Emit tri-state contention properties when >= 2 tri-state drivers target the same bus.
    if selection.tristate_contention {
        for (bus, drvs) in tristate_drivers {
            if drvs.len() >= 2 {
                let id = format!("vc_prop_tristate_{seq}");
                seq += 1;
                props.push(SynthesizedProperty {
                    id,
                    kind: FormalPropertyKind::TristateContention,
                    check_mode: PropertyCheckMode::SafetyAssert,
                    rule_id: FormalPropertyKind::TristateContention
                        .rule_id()
                        .map(str::to_string),
                    expression: format!("!(({}) && ({}))", drvs[0].1, drvs[1].1),
                    description: format!(
                        "Tri-state bus '{bus}' has {} drivers that must be mutually exclusive",
                        drvs.len()
                    ),
                    signal: Some(bus),
                    span: line_span(source_file, drvs[0].0),
                });
            }
        }
    }

    // 5. Case full/parallel pragma assertions on raw VHDL comments (`-- synthesis full_case`).
    if selection.case_full_parallel {
        for (idx, raw) in source_text.lines().enumerate() {
            let low = raw.to_ascii_lowercase();
            if low.contains("--") && (low.contains("full_case") || low.contains("parallel_case")) {
                let id = format!("vc_prop_case_{seq}");
                seq += 1;
                props.push(SynthesizedProperty {
                    id,
                    kind: FormalPropertyKind::CaseFullParallel,
                    check_mode: PropertyCheckMode::SafetyAssert,
                    rule_id: FormalPropertyKind::CaseFullParallel
                        .rule_id()
                        .map(str::to_string),
                    expression: "1'b1".to_string(),
                    description: "VHDL full_case/parallel_case pragma requires formal verification"
                        .to_string(),
                    signal: None,
                    span: line_span(source_file, (idx + 1) as u32),
                });
            }
        }
    }

    // 6. FSM unreachable & deadlock properties (identical to SV!).
    if selection.fsm_checks {
        synth_fsm_properties(module_name, fsms, &mut props, &mut seq);
    }

    let _ = widths;
    props
}

/// Detects primary clock and reset ports from `ModuleIr`, SGDC constraints, or source heuristics.
#[must_use]
pub fn detect_clk_rst(
    module_ir: Option<&ModuleIr>,
    constraints: Option<&ConstraintSet>,
    source_text: &str,
) -> DetectedClkRst {
    let mut info = DetectedClkRst::default();

    if let Some(ir) = module_ir {
        for role in &ir.ilm.clock_reset_roles {
            match role.role {
                ClkRstRole::Clock if info.clock_port.is_none() => {
                    info.clock_port = Some(role.port_name.clone());
                }
                ClkRstRole::AsyncResetActiveLow if info.reset_port.is_none() => {
                    info.reset_port = Some(role.port_name.clone());
                    info.reset_active_low = true;
                }
                ClkRstRole::AsyncResetActiveHigh | ClkRstRole::SyncReset
                    if info.reset_port.is_none() =>
                {
                    info.reset_port = Some(role.port_name.clone());
                    info.reset_active_low = role.port_name.to_ascii_lowercase().ends_with("_n")
                        || role.port_name.to_ascii_lowercase().contains("rst_n")
                        || role.port_name.to_ascii_lowercase().contains("rstn");
                }
                _ => {}
            }
        }
    }

    if let Some(cs) = constraints {
        if info.clock_port.is_none()
            && let Some(clk) = cs.clocks.first()
        {
            info.clock_port = Some(clk.name.clone());
        }
        if info.reset_port.is_none()
            && let Some(rst) = cs.resets.first()
        {
            info.reset_port = Some(rst.name.clone());
            info.reset_active_low = rst.active_value == Some(0);
        }
    }

    // Fallback heuristic on port names when IR/SGDC did not supply clock/reset roles.
    if info.clock_port.is_none() || info.reset_port.is_none() {
        let stripped = strip_comments_preserving_lines(source_text);
        for ident in extract_identifiers(&stripped) {
            let lower = ident.to_ascii_lowercase();
            if info.clock_port.is_none()
                && (lower == "clk" || lower == "clock" || lower == "clk_i" || lower == "i_clk")
            {
                info.clock_port = Some(ident.to_string());
            }
            if info.reset_port.is_none()
                && (lower == "rst_n"
                    || lower == "rstn"
                    || lower == "reset_n"
                    || lower == "resetn"
                    || lower == "rst_ni"
                    || lower == "arst_n")
            {
                info.reset_port = Some(ident.to_string());
                info.reset_active_low = true;
            } else if info.reset_port.is_none()
                && (lower == "rst" || lower == "reset" || lower == "rst_i" || lower == "srst")
            {
                info.reset_port = Some(ident.to_string());
                info.reset_active_low = false;
            }
        }
    }

    info
}

/// Result of instrumenting a VHDL-2008 architecture with auto-synthesized formal assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VhdlFormalInstrumentation {
    /// Instrumented VHDL source text (identical to input when no properties could be injected).
    pub source: String,
    /// Property IDs actually injected into the VHDL architecture, in exact emission order.
    pub instrumented_ids: Vec<String>,
    /// Uninstrumented property IDs mapped to explicit unsupported/omission explanations.
    pub omitted_reasons: BTreeMap<String, String>,
}

/// Builds an instrumented VHDL-2008 architecture copy injecting supported `SafetyAssert`
/// properties as IEEE 1076 `assert (...) severity failure;` checks right before `end architecture`,
/// while explicitly tracking every omitted/unsupported property so solver verdicts never
/// misclassify uninstrumented checks as proved or falsified.
#[must_use]
pub fn instrument_vhdl_formal_source(
    module_name: &str,
    source_text: &str,
    module_ir: Option<&ModuleIr>,
    constraints: Option<&ConstraintSet>,
    properties: &[SynthesizedProperty],
) -> VhdlFormalInstrumentation {
    let clk_rst = detect_clk_rst(module_ir, constraints, source_text);
    let mut asserts: Vec<(String, String)> = Vec::new();
    let mut omitted_reasons: BTreeMap<String, String> = BTreeMap::new();

    for prop in properties {
        if prop.check_mode != PropertyCheckMode::SafetyAssert {
            omitted_reasons.insert(
                prop.id.clone(),
                format!(
                    "VHDL formal assertion instrumentation does not support {:?} ({:?}) properties; excluded from solver verdicts.",
                    prop.check_mode, prop.kind
                ),
            );
            continue;
        }
        let vhdl_expr = match prop.kind {
            FormalPropertyKind::DynamicOob => {
                // Skip if expression references SystemVerilog literals or is empty.
                let e = prop.expression.replace(" && ", " and ");
                if e.contains("1'b") || e.is_empty() {
                    omitted_reasons.insert(
                        prop.id.clone(),
                        format!(
                            "VHDL formal instrumentation could not translate {:?} expression '{}'; excluded from solver verdicts.",
                            prop.kind, prop.expression
                        ),
                    );
                    continue;
                }
                e
            }
            FormalPropertyKind::DivByZero => {
                let e = prop.expression.replace(" != ", " /= ");
                if e.contains("1'b") || e.is_empty() {
                    omitted_reasons.insert(
                        prop.id.clone(),
                        format!(
                            "VHDL formal instrumentation could not translate {:?} expression '{}'; excluded from solver verdicts.",
                            prop.kind, prop.expression
                        ),
                    );
                    continue;
                }
                e
            }
            FormalPropertyKind::TristateContention => {
                let trimmed = prop.expression.trim();
                let inner = trimmed
                    .strip_prefix("!(")
                    .and_then(|s| s.strip_suffix(')'))
                    .unwrap_or(trimmed);
                let e = format!("not ({})", inner.replace(" && ", " and "));
                if e.contains("1'b") {
                    omitted_reasons.insert(
                        prop.id.clone(),
                        format!(
                            "VHDL formal instrumentation could not translate {:?} expression '{}'; excluded from solver verdicts.",
                            prop.kind, prop.expression
                        ),
                    );
                    continue;
                }
                e
            }
            _ => {
                omitted_reasons.insert(
                    prop.id.clone(),
                    format!(
                        "VHDL formal assertion instrumentation does not support {:?} properties; excluded from solver verdicts.",
                        prop.kind
                    ),
                );
                continue;
            }
        };
        asserts.push((prop.id.clone(), vhdl_expr));
    }
    if asserts.is_empty() {
        return VhdlFormalInstrumentation {
            source: source_text.to_string(),
            instrumented_ids: Vec::new(),
            omitted_reasons,
        };
    }

    // Build clocked or concurrent VHDL assertion block.
    let mut block = String::new();
    block.push_str("\n  -- Auto-synthesized by CI-VeriCore Tier-3 Formal Worker\n");
    if let Some(clk) = &clk_rst.clock_port {
        let _ = writeln!(block, "  p_vc_formal_asserts : process ({clk})");
        block.push_str("  begin\n");
        let _ = writeln!(block, "    if rising_edge({clk}) then");
        if let Some(rst) = &clk_rst.reset_port {
            let inactive = if clk_rst.reset_active_low {
                format!("{rst} = '1'")
            } else {
                format!("{rst} = '0'")
            };
            let _ = writeln!(block, "      if {inactive} then");
            for (id, expr) in &asserts {
                let _ = writeln!(block, "        assert ({expr}) severity failure; -- {id}");
            }
            block.push_str("      end if;\n");
        } else {
            for (id, expr) in &asserts {
                let _ = writeln!(block, "      assert ({expr}) severity failure; -- {id}");
            }
        }
        block.push_str("    end if;\n");
        block.push_str("  end process p_vc_formal_asserts;\n");
    } else {
        for (id, expr) in &asserts {
            let _ = writeln!(block, "  assert ({expr}) severity failure; -- {id}");
        }
    }

    // Inject right before the matching `end architecture` / `end <arch>;` of `module_name`.
    let lower = source_text.to_ascii_lowercase();
    let needle = format!(" of {} is", module_name.to_ascii_lowercase());
    let search_from = lower.find(&needle).unwrap_or(0);
    let insert_pos = lower[search_from..]
        .find("end architecture")
        .map(|rel| search_from + rel)
        .or_else(|| lower.rfind("end "));

    if let Some(pos) = insert_pos {
        let mut out = String::with_capacity(source_text.len() + block.len() + 2);
        out.push_str(&source_text[..pos]);
        out.push_str(&block);
        out.push_str(&source_text[pos..]);
        let instrumented_ids = asserts.into_iter().map(|(id, _)| id).collect();
        return VhdlFormalInstrumentation {
            source: out,
            instrumented_ids,
            omitted_reasons,
        };
    }

    for (id, _) in asserts {
        omitted_reasons.insert(
            id,
            "VHDL formal instrumentation could not locate architecture end boundary to inject assertions; excluded from solver verdicts."
                .to_string(),
        );
    }
    VhdlFormalInstrumentation {
        source: source_text.to_string(),
        instrumented_ids: Vec::new(),
        omitted_reasons,
    }
}

/// Builds an instrumented VHDL-2008 architecture copy injecting synthesized `SafetyAssert`
/// properties as IEEE 1076 `assert (...) severity failure;` checks right before `end architecture`
/// so `yosys -m ghdl` + `btormc` can formally prove/falsify VHDL designs with full SV parity.
#[must_use]
pub fn build_vhdl_formal_source(
    module_name: &str,
    source_text: &str,
    module_ir: Option<&ModuleIr>,
    constraints: Option<&ConstraintSet>,
    properties: &[SynthesizedProperty],
) -> String {
    instrument_vhdl_formal_source(module_name, source_text, module_ir, constraints, properties)
        .source
}

/// Builds an instrumented SystemVerilog module copy (with `` `ifdef FORMAL `` block),
/// a Yosys synthesis script (`run.ys`), and an optional SymbiYosys `.sby` script.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_formal_harness(
    module_name: &str,
    source_text: &str,
    module_ir: Option<&ModuleIr>,
    constraints: Option<&ConstraintSet>,
    properties: &[SynthesizedProperty],
    child_stub_files: &[String],
    package_files: &[String],
    frontend_kind: FormalFrontendKind,
    solver_kind: Option<FormalSolverKind>,
    cfg: &FormalConfig,
) -> FormalHarnessBundle {
    let module_region = extract_module_region(source_text, module_name);
    let clk_rst = detect_clk_rst(module_ir, constraints, &module_region);
    let formal_block =
        render_formal_sv_block(&clk_rst, properties, cfg.auto_reset_cycles, &module_region);
    let instrumented_sv = inject_before_endmodule(source_text, module_name, &formal_block);

    let mut yosys_script = render_yosys_script(
        module_name,
        package_files,
        child_stub_files,
        frontend_kind,
        solver_kind,
        cfg,
    );

    // Keep the aggregate model for single-model workers. Native rIC3 needs
    // a separate named bad node per check, with cover polarity reversed.
    if solver_kind == Some(FormalSolverKind::RIc3) {
        if properties
            .iter()
            .any(|p| p.check_mode == PropertyCheckMode::SafetyAssert)
        {
            yosys_script.push_str("write_btor assertions.btor2\n");
        }
        if properties
            .iter()
            .any(|p| p.check_mode == PropertyCheckMode::ReachabilityCover)
        {
            yosys_script.push_str("write_btor -c covers.btor2\n");
        }
    }

    if solver_kind == Some(FormalSolverKind::YosysSmtbmc)
        && properties
            .iter()
            .any(|p| p.check_mode == PropertyCheckMode::ReachabilityCover)
    {
        // smtbmc can stop a cover search on a failing safety assertion.
        // Keep all assumptions and remove only assertions in the cover model.
        yosys_script.push_str("chformal -assert -remove\nwrite_smt2 -wires covers.smt2\n");
    }

    let sby_script = render_sby_script(
        module_name,
        package_files,
        child_stub_files,
        cfg.max_depth,
        cfg.timeout_sec,
    );

    FormalHarnessBundle {
        instrumented_sv,
        yosys_script,
        sby_script,
        properties: properties.to_vec(),
        clk_rst,
    }
}

fn render_formal_sv_block(
    clk_rst: &DetectedClkRst,
    properties: &[SynthesizedProperty],
    auto_reset_cycles: u32,
    module_region: &str,
) -> String {
    let mut out = String::new();
    out.push_str("\n`ifdef FORMAL\n");
    out.push_str("  // Auto-synthesized by CI-VeriCore Tier-3 Formal Worker\n");

    let case_lines: BTreeSet<_> = properties
        .iter()
        .filter(|p| p.kind == FormalPropertyKind::CaseFullParallel)
        .map(|p| p.span.start_line)
        .collect();
    if !case_lines.is_empty() {
        for case in collect_case_checks(
            module_region,
            &strip_comments_preserving_lines(module_region),
        ) {
            if case_lines.contains(&case.line) {
                case.render(&mut out);
            }
        }
    }
    let has_clk = clk_rst.clock_port.is_some();
    if let Some(clk) = &clk_rst.clock_port {
        out.push_str("  reg [7:0] _vc_formal_cyc = 8'd0;\n");
        let _ = writeln!(out, "  always @(posedge {clk}) begin");
        out.push_str("    if (_vc_formal_cyc < 8'd255) _vc_formal_cyc <= _vc_formal_cyc + 8'd1;\n");
        out.push_str("  end\n");

        if let Some(rst) = &clk_rst.reset_port
            && auto_reset_cycles > 0
        {
            let active_cond = if clk_rst.reset_active_low {
                format!("!({rst})")
            } else {
                rst.clone()
            };
            let inactive_cond = if clk_rst.reset_active_low {
                rst.clone()
            } else {
                format!("!({rst})")
            };
            out.push_str("  always @(*) begin\n");
            let _ = writeln!(
                out,
                "    if (_vc_formal_cyc < 8'd{auto_reset_cycles}) assume ({active_cond});"
            );
            let _ = writeln!(out, "    else assume ({inactive_cond});");
            out.push_str("  end\n");
        }
    }

    let guard_prefix = if has_clk && clk_rst.reset_port.is_some() && auto_reset_cycles > 0 {
        format!("if (_vc_formal_cyc >= 8'd{auto_reset_cycles}) ")
    } else {
        // Slang can discard the label on a lone clocked property. An explicit
        // true guard keeps it as a named check through BTOR2 export.
        "if (1'b1) ".to_string()
    };

    if let Some(clk) = &clk_rst.clock_port {
        let _ = writeln!(out, "  always @(posedge {clk}) begin");
    } else {
        out.push_str("  always @(*) begin\n");
    }

    for prop in properties {
        let kw = match prop.check_mode {
            PropertyCheckMode::SafetyAssert => "assert",
            PropertyCheckMode::ReachabilityCover => "cover",
        };
        let _ = writeln!(
            out,
            "    {guard_prefix}{}: {kw} ({}); // {}",
            prop.id, prop.expression, prop.description
        );
    }

    out.push_str("  end\n");
    out.push_str("`endif\n");
    out
}

fn inject_before_endmodule(source_text: &str, module_name: &str, formal_block: &str) -> String {
    // Prefer the `endmodule` corresponding to `module <module_name>`, else the last `endmodule`.
    let mod_marker = format!("module {module_name}");
    let search_start = source_text.find(&mod_marker).unwrap_or(0);
    if let Some(rel) = source_text[search_start..].find("endmodule") {
        let pos = search_start + rel;
        let mut out = String::with_capacity(source_text.len() + formal_block.len() + 2);
        out.push_str(&source_text[..pos]);
        out.push_str(formal_block);
        out.push_str(&source_text[pos..]);
        return out;
    }
    if let Some(pos) = source_text.rfind("endmodule") {
        let mut out = String::with_capacity(source_text.len() + formal_block.len() + 2);
        out.push_str(&source_text[..pos]);
        out.push_str(formal_block);
        out.push_str(&source_text[pos..]);
        return out;
    }
    format!("{source_text}\n{formal_block}")
}

fn render_yosys_script(
    module_name: &str,
    package_files: &[String],
    child_stub_files: &[String],
    frontend_kind: FormalFrontendKind,
    solver_kind: Option<FormalSolverKind>,
    cfg: &FormalConfig,
) -> String {
    let mut ys = String::new();
    match frontend_kind {
        FormalFrontendKind::YosysSlang => {
            ys.push_str("plugin -i slang\n");
            let mut files: Vec<&str> = package_files
                .iter()
                .map(String::as_str)
                .chain(child_stub_files.iter().map(String::as_str))
                .collect();
            files.push("dut_formal.sv");
            let _ = writeln!(
                ys,
                "read_slang -DFORMAL --top {module_name} {}",
                files.join(" ")
            );
        }
        FormalFrontendKind::YosysBuiltin | FormalFrontendKind::Sby => {
            for pkg in package_files {
                let _ = writeln!(ys, "read_verilog -sv -formal -DFORMAL {pkg}");
            }
            for stub in child_stub_files {
                let _ = writeln!(ys, "read_verilog -sv -formal -DFORMAL {stub}");
            }
            ys.push_str("read_verilog -sv -formal -DFORMAL dut_formal.sv\n");
        }
    }

    let _ = writeln!(ys, "hierarchy -check -top {module_name}");
    ys.push_str("proc\n");
    ys.push_str("tribuf -formal\n");
    ys.push_str("opt\n");
    if cfg.blackbox_memories {
        ys.push_str("memory -nomap -nordff\n");
    } else {
        ys.push_str("memory\n");
    }
    ys.push_str("async2sync\n");
    ys.push_str("dffunmap\n");
    ys.push_str("flatten\n");
    ys.push_str("opt_clean\n");
    ys.push_str("setundef -undriven -anyseq\n");

    match solver_kind {
        Some(FormalSolverKind::YosysSmtbmc | FormalSolverKind::Z3) => {
            ys.push_str("write_smt2 -wires model.smt2\n");
        }
        _ => {
            ys.push_str("write_btor -s model.btor2\n");
        }
    }

    ys
}

fn render_sby_script(
    module_name: &str,
    package_files: &[String],
    child_stub_files: &[String],
    max_depth: u32,
    timeout_sec: u64,
) -> String {
    let mut sby = String::new();
    sby.push_str("[options]\nmode bmc\n");
    let _ = writeln!(sby, "depth {max_depth}");
    let _ = writeln!(sby, "timeout {timeout_sec}");
    sby.push_str("\n[engines]\nsmtbmc z3\n\n[script]\n");
    for pkg in package_files {
        let _ = writeln!(sby, "read -sv -formal {pkg}");
    }
    for stub in child_stub_files {
        let _ = writeln!(sby, "read -sv -formal {stub}");
    }
    sby.push_str("read -sv -formal dut_formal.sv\n");
    let _ = writeln!(sby, "prep -top {module_name}\n");
    sby.push_str("\n[files]\n");
    for pkg in package_files {
        let _ = writeln!(sby, "{pkg}");
    }
    for stub in child_stub_files {
        let _ = writeln!(sby, "{stub}");
    }
    sby.push_str("dut_formal.sv\n");
    sby
}

// ---------------------------------------------------------------------------
// 1. Dynamic Array / Bus Out-of-Bounds Synthesis (`VC-L4-DYNAMIC-OOB`)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ArrayBound {
    lo: i64,
    hi: i64,
}

impl ArrayBound {
    fn min_idx(&self) -> i64 {
        self.lo.min(self.hi)
    }
    fn max_idx(&self) -> i64 {
        self.lo.max(self.hi)
    }
}

/// Returns `true` iff every value representable by an index of `width` bits (with `is_signed`)
/// lies within the actual `[bound.min_idx(), bound.max_idx()]` range.
fn index_always_in_bounds(width: u32, is_signed: bool, bound: &ArrayBound) -> bool {
    if width == 0 || width >= 63 {
        return false;
    }
    let (min_repr, max_repr) = if is_signed {
        let half = 1i128 << (width - 1);
        (-half, half - 1)
    } else {
        (0i128, (1i128 << width) - 1)
    };
    min_repr >= i128::from(bound.min_idx()) && max_repr <= i128::from(bound.max_idx())
}

fn synth_dynamic_oob(
    stripped: &str,
    source_file: &str,
    module_ir: Option<&ModuleIr>,
    props: &mut Vec<SynthesizedProperty>,
    seq: &mut usize,
) {
    let mut signal_widths: BTreeMap<String, u32> = BTreeMap::new();
    let mut signed_signals: BTreeSet<String> = BTreeSet::new();
    let mut packed_bounds: BTreeMap<String, ArrayBound> = BTreeMap::new();
    if let Some(ir) = module_ir {
        for p in &ir.ilm.ports {
            signal_widths.insert(p.name.clone(), p.width);
        }
        for n in &ir.nets {
            signal_widths.insert(n.name.clone(), n.width);
        }
    }

    // Parse localparam integer values for resolving `[0:DEPTH-1]` declarations.
    let mut int_params: BTreeMap<String, i64> = BTreeMap::new();
    let mut array_bounds: BTreeMap<String, ArrayBound> = BTreeMap::new();

    for line in stripped.lines() {
        let t = line.trim();
        if let Some(rest) =
            strip_keyword_prefix(t, "localparam").or_else(|| strip_keyword_prefix(t, "parameter"))
            && let Some((l, r)) = rest.split_once('=')
        {
            let name = l.split_whitespace().last().unwrap_or("").trim();
            let rhs = r.split(';').next().unwrap_or("").trim();
            if let Some(ident) = extract_single_ident(name)
                && let Some(v) = eval_simple_int_expr(rhs, &int_params)
            {
                int_params.insert(ident.to_string(), v);
            }
        }

        // Track unpacked array declarations (`logic [7:0] mem [0:5];` or `reg [31:0] arr [6];`),
        // packed vector bounds (`logic [7:4] vec;`), widths, and signedness.
        if let Some(decl) = parse_array_or_vec_decl(t, &int_params) {
            if decl.is_signed {
                signed_signals.insert(decl.name.clone());
            }
            if let Some(b) = decl.unpacked {
                array_bounds.insert(decl.name.clone(), b);
            }
            if let Some(pb) = decl.packed {
                packed_bounds.insert(decl.name.clone(), pb);
            }
            if let Some(w) = decl.packed_width {
                signal_widths.entry(decl.name).or_insert(w);
            }
        }
    }

    // Also include packed vectors from `signal_widths` / `packed_bounds` with width > 1
    // when indexed by a variable whose representable range can fall outside the actual bounds.
    let mut seen_checks: BTreeSet<(String, String)> = BTreeSet::new();

    for (line_idx, raw_line) in stripped.lines().enumerate() {
        let line_no = (line_idx + 1) as u32;
        let t = raw_line.trim();
        // Skip declarations themselves.
        if is_decl_line(t) {
            continue;
        }
        let bytes = t.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let start = i;
                while i < bytes.len() && is_ident_char(bytes[i]) {
                    i += 1;
                }
                let ident = &t[start..i];
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'[' {
                    if let Some((inside, next_pos)) = extract_bracket_slice(t, j) {
                        i = next_pos;
                        let idx_expr = inside.trim();
                        // Ignore constant slices (`[3:0]`, `[2]`, `[i+:4]`).
                        if idx_expr.is_empty()
                            || idx_expr.contains(':')
                            || eval_simple_int_expr(idx_expr, &int_params).is_some()
                        {
                            continue;
                        }
                        let idx_ident = extract_single_ident(idx_expr);
                        let idx_is_signed = idx_ident.is_some_and(|id| signed_signals.contains(id));
                        if let Some(bound) = array_bounds.get(ident) {
                            let idx_can_oob =
                                match idx_ident.and_then(|id| signal_widths.get(id).copied()) {
                                    Some(w) => !index_always_in_bounds(w, idx_is_signed, bound),
                                    None => true,
                                };
                            if idx_can_oob
                                && seen_checks.insert((ident.to_string(), idx_expr.to_string()))
                            {
                                let id = format!("vc_prop_oob_{}", *seq);
                                *seq += 1;
                                let expr = if bound.min_idx() == 0 && !idx_is_signed {
                                    format!("({idx_expr}) <= {}", bound.max_idx())
                                } else {
                                    format!(
                                        "(({idx_expr}) >= {}) && (({idx_expr}) <= {})",
                                        bound.min_idx(),
                                        bound.max_idx()
                                    )
                                };
                                props.push(SynthesizedProperty {
                                    id,
                                    kind: FormalPropertyKind::DynamicOob,
                                    check_mode: PropertyCheckMode::SafetyAssert,
                                    rule_id: FormalPropertyKind::DynamicOob
                                        .rule_id()
                                        .map(str::to_string),
                                    expression: expr,
                                    description: format!(
                                        "Dynamic index '{idx_expr}' on array '{ident}[{}:{}]' must stay in bounds",
                                        bound.lo, bound.hi
                                    ),
                                    signal: Some(ident.to_string()),
                                    span: line_span(source_file, line_no),
                                });
                            }
                        } else if let Some(&vec_w) = signal_widths.get(ident)
                            && vec_w > 1
                            && let Some(idx_w) =
                                idx_ident.and_then(|id| signal_widths.get(id).copied())
                        {
                            let fallback_bound = ArrayBound {
                                lo: 0,
                                hi: i64::from(vec_w) - 1,
                            };
                            let p_bound = packed_bounds.get(ident).unwrap_or(&fallback_bound);
                            if !index_always_in_bounds(idx_w, idx_is_signed, p_bound)
                                && seen_checks.insert((ident.to_string(), idx_expr.to_string()))
                            {
                                let id = format!("vc_prop_oob_{}", *seq);
                                *seq += 1;
                                let expr = if p_bound.min_idx() == 0 && !idx_is_signed {
                                    format!("({idx_expr}) <= {}", p_bound.max_idx())
                                } else {
                                    format!(
                                        "(({idx_expr}) >= {}) && (({idx_expr}) <= {})",
                                        p_bound.min_idx(),
                                        p_bound.max_idx()
                                    )
                                };
                                props.push(SynthesizedProperty {
                                    id,
                                    kind: FormalPropertyKind::DynamicOob,
                                    check_mode: PropertyCheckMode::SafetyAssert,
                                    rule_id: FormalPropertyKind::DynamicOob
                                        .rule_id()
                                        .map(str::to_string),
                                    expression: expr,
                                    description: format!(
                                        "Dynamic bit index '{idx_expr}' (width {idx_w}) on vector '{ident}[{}:{}]' may exceed bounds",
                                        p_bound.lo, p_bound.hi
                                    ),
                                    signal: Some(ident.to_string()),
                                    span: line_span(source_file, line_no),
                                });
                            }
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Division/Modulo by Zero & Arithmetic Overflow (`VC-L4-DIV-BY-ZERO`, `VC-L4-ARITH-OVERFLOW`)
// ---------------------------------------------------------------------------

fn synth_div_and_overflow(
    stripped: &str,
    source_file: &str,
    module_ir: Option<&ModuleIr>,
    enable_div: bool,
    enable_overflow: bool,
    props: &mut Vec<SynthesizedProperty>,
    seq: &mut usize,
) {
    let mut widths: BTreeMap<String, u32> = BTreeMap::new();
    if let Some(ir) = module_ir {
        for p in &ir.ilm.ports {
            widths.insert(p.name.clone(), p.width);
        }
        for n in &ir.nets {
            widths.insert(n.name.clone(), n.width);
        }
    } else if enable_overflow {
        // Source-only requests have no ILM. Use explicit unsigned widths only.
        let params = BTreeMap::new();
        for line in stripped.lines() {
            if let Some(decl) = parse_array_or_vec_decl(line, &params)
                && decl.unpacked.is_none()
                && !decl.is_signed
                && let Some(width) = decl.packed_width
            {
                widths.insert(decl.name, width);
            }
        }
    }

    let mut seen_div: BTreeSet<(String, String)> = BTreeSet::new();
    let mut seen_ovf: BTreeSet<(String, u32)> = BTreeSet::new();

    // Track enclosing `if (...)` / `else` execution guards and skip `function` / `initial` blocks.
    let mut guard_stack: Vec<(i32, String)> = Vec::new();
    let mut last_if_cond: Option<String> = None;
    let mut block_depth: i32 = 0;
    let mut in_function = false;
    let mut in_initial = false;
    let mut initial_depth: i32 = 0;

    for (line_idx, raw_line) in stripped.lines().enumerate() {
        let line_no = (line_idx + 1) as u32;
        let line_no_strings = strip_string_literals_on_line(raw_line);
        let t = line_no_strings.trim();
        if t.is_empty() || t.starts_with('`') {
            continue;
        }

        if strip_keyword_prefix(t, "function").is_some() {
            in_function = true;
        }
        if in_function {
            if find_whole_word(t, "endfunction").is_some() {
                in_function = false;
            }
            continue;
        }

        if strip_keyword_prefix(t, "initial").is_some() {
            in_initial = true;
            initial_depth = count_kw(t, "begin") - count_kw(t, "end");
            if initial_depth <= 0 && t.contains(';') && count_kw(t, "begin") == 0 {
                in_initial = false;
            }
            continue;
        }
        if in_initial {
            initial_depth += count_kw(t, "begin") - count_kw(t, "end");
            if initial_depth <= 0 {
                in_initial = false;
            }
            continue;
        }

        let starts_if = extract_if_condition(t);
        let starts_else = starts_if.is_none()
            && (strip_keyword_prefix(t, "else").is_some()
                || (find_whole_word(t, "end").is_some() && find_whole_word(t, "else").is_some()));

        // Close any `end` preceding an `else` on the same line (`end else begin`).
        if starts_else && find_whole_word(t, "end").is_some() {
            block_depth = (block_depth - 1).max(0);
            while let Some((d, _)) = guard_stack.last() {
                if *d > block_depth {
                    guard_stack.pop();
                } else {
                    break;
                }
            }
        }

        let mut single_line_guard = false;
        if let Some(cond) = starts_if {
            let is_else_if = find_whole_word(t, "else").is_some();
            if is_else_if && find_whole_word(t, "end").is_some() {
                block_depth = (block_depth - 1).max(0);
                while let Some((d, _)) = guard_stack.last() {
                    if *d > block_depth {
                        guard_stack.pop();
                    } else {
                        break;
                    }
                }
            }
            let full_cond = if is_else_if {
                if let Some(prev) = &last_if_cond {
                    format!("(!({prev})) && ({cond})")
                } else {
                    cond.clone()
                }
            } else {
                cond.clone()
            };
            last_if_cond = Some(cond);
            let opens_begin = find_whole_word(t, "begin").is_some();
            let push_depth = block_depth + i32::from(opens_begin);
            guard_stack.push((push_depth, full_cond));
            if !opens_begin && t.contains(';') {
                single_line_guard = true;
            }
        } else if starts_else && let Some(prev) = last_if_cond.clone() {
            let opens_begin = find_whole_word(t, "begin").is_some();
            let push_depth = block_depth + i32::from(opens_begin);
            guard_stack.push((push_depth, format!("!({prev})")));
            if !opens_begin && t.contains(';') {
                single_line_guard = true;
            }
        }

        let opens_begin = count_kw(t, "begin");
        let closes_end = if (starts_else || find_whole_word(t, "else").is_some())
            && find_whole_word(t, "end").is_some()
        {
            (count_kw(t, "end") - 1).max(0)
        } else {
            count_kw(t, "end")
        };
        block_depth += opens_begin;

        if !is_decl_line(t) && enable_div {
            // Skip system tasks (`$display`, `$write`, `$info`, `$warning`, `$error`) which use `%` format specs.
            let is_sys_task = t.starts_with('$');
            if !is_sys_task {
                let bytes = t.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    if bytes[i] == b'/' || bytes[i] == b'%' {
                        let rhs_raw = t[i + 1..].trim_start();
                        let denom = extract_primary_operand(rhs_raw);
                        if !denom.is_empty()
                            && eval_simple_int_expr(&denom, &BTreeMap::new()).is_none()
                        {
                            let mut active_guards: Vec<String> =
                                guard_stack.iter().map(|(_, g)| format!("({g})")).collect();
                            // Also preserve ternary inline guard(s) extracted strictly from the
                            // assignment RHS / subexpression enclosing byte offset `i`.
                            active_guards.extend(extract_ternary_guards_for_offset(t, i));
                            let guard_key = active_guards.join(" && ");
                            if seen_div.insert((denom.clone(), guard_key.clone())) {
                                let id = format!("vc_prop_div0_{}", *seq);
                                *seq += 1;
                                let op_name = if bytes[i] == b'/' {
                                    "Division"
                                } else {
                                    "Modulo"
                                };
                                let expression = if guard_key.is_empty() {
                                    format!("({denom}) != 0")
                                } else {
                                    format!("(!({guard_key})) || (({denom}) != 0)")
                                };
                                let description = if guard_key.is_empty() {
                                    format!("{op_name} denominator '{denom}' must never be zero")
                                } else {
                                    format!(
                                        "{op_name} denominator '{denom}' must be nonzero when guarded condition '({guard_key})' holds"
                                    )
                                };
                                props.push(SynthesizedProperty {
                                    id,
                                    kind: FormalPropertyKind::DivByZero,
                                    check_mode: PropertyCheckMode::SafetyAssert,
                                    rule_id: FormalPropertyKind::DivByZero
                                        .rule_id()
                                        .map(str::to_string),
                                    expression,
                                    description,
                                    signal: extract_single_ident(&denom).map(str::to_string),
                                    span: line_span(source_file, line_no),
                                });
                            }
                        }
                    }
                    i += 1;
                }
            }
        }

        if !is_decl_line(t) && enable_overflow {
            // Detect assignments `lhs = a + b;` or `lhs = a * b;` where both operands are dynamic
            // signals (excluding simple free-running `x <= x + 1` counters) and LHS has no carry bit.
            let assign_split = t.strip_prefix("assign").map(str::trim_start).unwrap_or(t);
            let pair = if let Some((l, r)) = assign_split.split_once("<=") {
                Some((l.trim(), r.split(';').next().unwrap_or("").trim()))
            } else {
                split_single_eq(assign_split)
                    .map(|(l, r)| (l.trim(), r.split(';').next().unwrap_or("").trim()))
            };

            if let Some((lhs_raw, rhs_raw)) = pair
                && let Some(lhs) = extract_single_ident(lhs_raw)
                && let Some((op, left_op, right_op)) = parse_simple_binop(rhs_raw)
                && matches!(op, '+' | '*')
            {
                let left_id = extract_single_ident(left_op);
                let right_id = extract_single_ident(right_op);
                // Skip trivial self-increment counters (`cnt <= cnt + 1`) to avoid false noise.
                let is_self_inc = left_id == Some(lhs) && right_id.is_none();
                if !is_self_inc && let (Some(a), Some(b)) = (left_id, right_id) {
                    let wa = widths.get(a).copied();
                    let wb = widths.get(b).copied();
                    let wl = widths.get(lhs).copied();
                    let can_overflow = match (wl, wa, wb) {
                        (Some(wl), Some(wa), Some(wb)) => {
                            if op == '+' {
                                wl <= wa.max(wb) && wl > 1
                            } else {
                                wl < wa.saturating_add(wb) && wl > 1
                            }
                        }
                        _ => false,
                    };
                    if can_overflow && seen_ovf.insert((lhs.to_string(), line_no)) {
                        let wl_val = wl.unwrap_or(8);
                        let id = format!("vc_prop_ovf_{}", *seq);
                        *seq += 1;
                        let expr = if op == '+' {
                            format!("({{1'b0, {a}}} + {{1'b0, {b}}}) < (1 << {wl_val})")
                        } else {
                            format!(
                                "({{{wl_val}'d0, {a}}} * {{{wl_val}'d0, {b}}}) < (1 << {wl_val})"
                            )
                        };
                        props.push(SynthesizedProperty {
                            id,
                            kind: FormalPropertyKind::ArithOverflow,
                            check_mode: PropertyCheckMode::SafetyAssert,
                            rule_id: FormalPropertyKind::ArithOverflow
                                .rule_id()
                                .map(str::to_string),
                            expression: expr,
                            description: format!(
                                "Arithmetic expression '{a} {op} {b}' assigned to {wl_val}-bit target '{lhs}' may overflow"
                            ),
                            signal: Some(lhs.to_string()),
                            span: line_span(source_file, line_no),
                        });
                    }
                }
            }
        }

        if closes_end > 0 {
            block_depth = (block_depth - closes_end).max(0);
            while let Some((d, _)) = guard_stack.last() {
                if *d > block_depth {
                    guard_stack.pop();
                } else {
                    break;
                }
            }
        }
        if single_line_guard {
            guard_stack.pop();
        }
        if t.starts_with("always") || t.starts_with("endmodule") {
            guard_stack.clear();
            last_if_cond = None;
            block_depth = 0;
        }
    }
}

fn strip_string_literals_on_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            out.push(' ');
            i += 1;
        } else if b == b'"' {
            in_str = true;
            out.push(' ');
            i += 1;
        } else {
            out.push(b as char);
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 3. `unique` / `priority` / `full_case` / `parallel_case` (`VC-L4-CASE-FULL-PARALLEL`)
// ---------------------------------------------------------------------------

struct CaseCheck {
    line: u32,
    selector: String,
    keyword: &'static str,
    arms: Vec<String>,
    full: bool,
    parallel: bool,
}

impl CaseCheck {
    fn vector(&self) -> String {
        format!("_vc_case_matches_{}", self.line)
    }

    // One independently evaluated bit per arm preserves casex/casez wildcards,
    // macro expansion and comma lists on both Yosys frontends.
    fn render(&self, out: &mut String) {
        let vector = self.vector();
        let _ = writeln!(out, "  reg [{}:0] {vector};", self.arms.len() - 1);
        out.push_str("  always @* begin\n");
        for (idx, labels) in self.arms.iter().enumerate() {
            let _ = writeln!(out, "    {} ({})", self.keyword, self.selector);
            let _ = writeln!(out, "      {labels}: {vector}[{idx}] = 1'b1;");
            let _ = writeln!(out, "      default: {vector}[{idx}] = 1'b0;");
            out.push_str("    endcase\n");
        }
        out.push_str("  end\n");
    }
}

fn synth_case_full_parallel(
    raw_source: &str,
    stripped: &str,
    source_file: &str,
    props: &mut Vec<SynthesizedProperty>,
    seq: &mut usize,
) {
    for case in collect_case_checks(raw_source, stripped) {
        let vector = case.vector();
        let mut emit = |tag: &str, expression: String, description: String| {
            let id = format!("vc_prop_case_{tag}_{}", *seq);
            *seq += 1;
            props.push(SynthesizedProperty {
                id,
                kind: FormalPropertyKind::CaseFullParallel,
                check_mode: PropertyCheckMode::SafetyAssert,
                rule_id: FormalPropertyKind::CaseFullParallel
                    .rule_id()
                    .map(str::to_string),
                expression,
                description,
                signal: extract_single_ident(&case.selector).map(str::to_string),
                span: line_span(source_file, case.line),
            });
        };
        if case.full {
            emit(
                "full",
                format!("|{vector}"),
                format!("Case on '{}' must match at least one branch", case.selector),
            );
        }
        if case.parallel {
            emit(
                "par",
                format!("$onehot0({vector})"),
                format!(
                    "Case on '{}' must not match multiple branches simultaneously",
                    case.selector
                ),
            );
        }
    }
}

fn collect_case_checks(raw_source: &str, stripped: &str) -> Vec<CaseCheck> {
    let mut checks = Vec::new();
    let raw_lines: Vec<&str> = raw_source.lines().collect();
    let stripped_lines: Vec<&str> = stripped.lines().collect();
    let mut i = 0;

    while i < stripped_lines.len() {
        let t = stripped_lines[i].trim();
        let raw_line = raw_lines.get(i).copied().unwrap_or("");
        let raw_lower = raw_line.to_ascii_lowercase();

        let is_unique = strip_keyword_prefix(t, "unique").is_some();
        let is_unique0 = strip_keyword_prefix(t, "unique0").is_some();
        let is_priority = strip_keyword_prefix(t, "priority").is_some();
        let has_full_pragma = raw_lower.contains("full_case");
        let has_parallel_pragma = raw_lower.contains("parallel_case");

        if (is_unique || is_unique0 || is_priority || has_full_pragma || has_parallel_pragma)
            && let Some(sel_expr) = extract_case_header_expr(t)
        {
            let case_line = (i + 1) as u32;
            let mut item_exprs: Vec<String> = Vec::new();
            let mut has_default = false;
            let mut begin_depth = 0i32;
            let mut nested_cases = 0i32;
            let mut j = i + 1;

            while j < stripped_lines.len() {
                let l = stripped_lines[j].trim();
                if find_whole_word(l, "endcase").is_some() {
                    if nested_cases == 0 {
                        break;
                    }
                    nested_cases -= 1;
                } else if extract_case_header_expr(l).is_some() {
                    nested_cases += 1;
                }

                if nested_cases == 0
                    && begin_depth == 0
                    && let Some(colon) = find_top_level_colon(l)
                {
                    let lhs = l[..colon].trim();
                    if !lhs.is_empty() && !lhs.contains('=') && !lhs.contains(';') {
                        if lhs == "default" {
                            has_default = true;
                        } else {
                            item_exprs.push(lhs.to_owned());
                        }
                    }
                    let rest = &l[colon + 1..];
                    begin_depth += count_kw(rest, "begin") - count_kw(rest, "end");
                } else {
                    begin_depth += count_kw(l, "begin") - count_kw(l, "end");
                }
                if begin_depth < 0 {
                    begin_depth = 0;
                }
                j += 1;
            }

            let full = (is_unique || is_priority || has_full_pragma) && !has_default;
            let parallel =
                (is_unique || is_unique0 || has_parallel_pragma) && item_exprs.len() >= 2;
            if !item_exprs.is_empty() && (full || parallel) {
                let keyword = ["casex", "casez"]
                    .into_iter()
                    .find(|kw| find_whole_word(t, kw).is_some())
                    .unwrap_or("case");
                checks.push(CaseCheck {
                    line: case_line,
                    selector: sel_expr,
                    keyword,
                    arms: item_exprs,
                    full,
                    parallel,
                });
            }
            i = j;
        }
        i += 1;
    }
    checks
}

// ---------------------------------------------------------------------------
// 4. Tri-State Bus Contention (`VC-L4-TRISTATE-CONTENTION`)
// ---------------------------------------------------------------------------

fn synth_tristate_contention(
    stripped: &str,
    source_file: &str,
    props: &mut Vec<SynthesizedProperty>,
    seq: &mut usize,
) {
    // Map bus net name -> Vec<(enable_expr, line_no)>
    let mut drivers: BTreeMap<String, Vec<(String, u32)>> = BTreeMap::new();

    for (line_idx, raw_line) in stripped.lines().enumerate() {
        let line_no = (line_idx + 1) as u32;
        let t = raw_line.trim();
        let Some(rest) = strip_keyword_prefix(t, "assign") else {
            continue;
        };
        let stmt = rest.split(';').next().unwrap_or("").trim();
        let Some((lhs_raw, rhs_raw)) = split_single_eq(stmt) else {
            continue;
        };
        let Some(lhs) = extract_single_ident(lhs_raw.trim()) else {
            continue;
        };
        let Some((cond, t_branch, f_branch)) = split_ternary(rhs_raw.trim()) else {
            continue;
        };
        let t_is_z = is_high_z_literal(t_branch);
        let f_is_z = is_high_z_literal(f_branch);
        if f_is_z && !t_is_z {
            drivers
                .entry(lhs.to_string())
                .or_default()
                .push((cond.trim().to_string(), line_no));
        } else if t_is_z && !f_is_z {
            drivers
                .entry(lhs.to_string())
                .or_default()
                .push((format!("!({})", cond.trim()), line_no));
        }
    }

    for (bus_name, enables) in drivers {
        if enables.len() < 2 {
            continue;
        }
        let first_line = enables[0].1;
        let mut conflicts = Vec::new();
        for i in 0..enables.len() {
            for j in (i + 1)..enables.len() {
                conflicts.push(format!("(({}) && ({}))", enables[i].0, enables[j].0));
            }
        }
        let id = format!("vc_prop_tri_{}", *seq);
        *seq += 1;
        props.push(SynthesizedProperty {
            id,
            kind: FormalPropertyKind::TristateContention,
            check_mode: PropertyCheckMode::SafetyAssert,
            rule_id: FormalPropertyKind::TristateContention
                .rule_id()
                .map(str::to_string),
            expression: format!("!({})", conflicts.join(" || ")),
            description: format!(
                "Tri-state bus '{bus_name}' has {} drivers; enables must be mutually exclusive",
                enables.len()
            ),
            signal: Some(bus_name),
            span: line_span(source_file, first_line),
        });
    }
}

// ---------------------------------------------------------------------------
// 5. Unreachable Branch Dead Code (`VC-L4-DEAD-BRANCH`)
// ---------------------------------------------------------------------------

fn synth_dead_branches(
    stripped: &str,
    source_file: &str,
    props: &mut Vec<SynthesizedProperty>,
    seq: &mut usize,
) {
    let mut seen_conds: BTreeSet<String> = BTreeSet::new();
    let mut active_if_chain: Vec<String> = Vec::new();

    for (line_idx, raw_line) in stripped.lines().enumerate() {
        let line_no = (line_idx + 1) as u32;
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }

        // Skip reset guards (`if (!rst_n)` / `if (rst)`) as trivial standard boilerplate.
        if let Some(cond) = extract_if_condition(t) {
            let cond_lower = cond.to_ascii_lowercase();
            let is_reset_guard = cond_lower.contains("rst") || cond_lower.contains("reset");

            let is_else_if = t.starts_with("else");
            if !is_else_if {
                active_if_chain.clear();
            }

            if !is_reset_guard {
                let effective_expr = if is_else_if && !active_if_chain.is_empty() {
                    let prev_neg: Vec<String> =
                        active_if_chain.iter().map(|c| format!("!({c})")).collect();
                    format!("({}) && ({cond})", prev_neg.join(" && "))
                } else {
                    cond.clone()
                };

                if seen_conds.insert(effective_expr.clone()) {
                    let id = format!("vc_prop_dead_{}", *seq);
                    *seq += 1;
                    props.push(SynthesizedProperty {
                        id,
                        kind: FormalPropertyKind::DeadBranch,
                        check_mode: PropertyCheckMode::ReachabilityCover,
                        rule_id: FormalPropertyKind::DeadBranch.rule_id().map(str::to_string),
                        expression: effective_expr,
                        description: format!("Branch condition 'if ({cond})' should be reachable"),
                        signal: extract_identifiers(&cond).first().map(|s| (*s).to_string()),
                        span: line_span(source_file, line_no),
                    });
                }
            }

            active_if_chain.push(cond);
        } else if t.starts_with("endmodule") || t.starts_with("always") {
            active_if_chain.clear();
        }
    }
}

// ---------------------------------------------------------------------------
// 6. FSM Reachability & Deadlock Properties (`VC-L4-FSM-UNREACHABLE`, `VC-L4-FSM-DEADLOCK`)
// ---------------------------------------------------------------------------

fn synth_fsm_properties(
    _module_name: &str,
    fsms: &[FsmDescriptor],
    props: &mut Vec<SynthesizedProperty>,
    seq: &mut usize,
) {
    for fsm in fsms {
        let reg = &fsm.state_reg;
        let is_reverse_one_hot = fsm.style == FsmStyle::OneHotReverseCase;
        for st in &fsm.states {
            if fsm.reset_state.as_deref() != Some(st.name.as_str()) {
                let id = format!("vc_prop_fsm_reach_{}", *seq);
                *seq += 1;
                let reach_expr = if is_reverse_one_hot {
                    format!("{reg}[{}]", st.name)
                } else {
                    format!("({reg}) == ({})", st.name)
                };
                props.push(SynthesizedProperty {
                    id,
                    kind: FormalPropertyKind::FsmUnreachableState,
                    check_mode: PropertyCheckMode::ReachabilityCover,
                    rule_id: FormalPropertyKind::FsmUnreachableState
                        .rule_id()
                        .map(str::to_string),
                    expression: reach_expr,
                    description: format!(
                        "FSM '{reg}' state '{}' must be reachable from reset",
                        st.name
                    ),
                    signal: Some(reg.clone()),
                    span: st.span.clone(),
                });
            }

            // Deadlock check: if `next_state_var` exists, verify that from state `st`,
            // an exit transition (`next_state != st`, or `!next_state[st]` for reverse-case
            // one-hot FSMs) is reachable.
            if let Some(nxt) = &fsm.next_state_var {
                let id = format!("vc_prop_fsm_exit_{}", *seq);
                *seq += 1;
                let exit_expr = if is_reverse_one_hot {
                    format!("({reg}[{}]) && !({nxt}[{}])", st.name, st.name)
                } else {
                    format!("(({reg}) == ({})) && (({nxt}) != ({}))", st.name, st.name)
                };
                props.push(SynthesizedProperty {
                    id,
                    kind: FormalPropertyKind::FsmDeadlockState,
                    check_mode: PropertyCheckMode::ReachabilityCover,
                    rule_id: FormalPropertyKind::FsmDeadlockState
                        .rule_id()
                        .map(str::to_string),
                    expression: exit_expr,
                    description: format!(
                        "FSM '{reg}' state '{}' must have a reachable exit transition (non-deadlock)",
                        st.name
                    ),
                    signal: Some(reg.clone()),
                    span: st.span.clone(),
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Lightweight parsing helpers
// ---------------------------------------------------------------------------

fn is_decl_line(t: &str) -> bool {
    [
        "input",
        "output",
        "inout",
        "wire",
        "reg",
        "logic",
        "bit",
        "int",
        "integer",
        "localparam",
        "parameter",
        "typedef",
        "module",
    ]
    .iter()
    .any(|kw| strip_keyword_prefix(t, kw).is_some())
}

struct ParsedDecl {
    name: String,
    unpacked: Option<ArrayBound>,
    packed: Option<ArrayBound>,
    packed_width: Option<u32>,
    is_signed: bool,
}

fn parse_array_or_vec_decl(line: &str, params: &BTreeMap<String, i64>) -> Option<ParsedDecl> {
    let mut rest = line.trim();
    // Consume leading direction/type keywords.
    let mut saw_type = false;
    let mut is_signed = false;
    let mut explicit_unsigned = false;
    let mut builtin_int_width: Option<u32> = None;
    loop {
        let mut matched = false;
        for kw in [
            "input", "output", "inout", "wire", "reg", "logic", "bit", "signed", "unsigned", "int",
            "integer", "shortint", "longint", "byte",
        ] {
            if let Some(r) = strip_keyword_prefix(rest, kw) {
                rest = r.trim_start();
                saw_type = true;
                matched = true;
                match kw {
                    "signed" => is_signed = true,
                    "unsigned" => explicit_unsigned = true,
                    "int" | "integer" => {
                        is_signed = true;
                        builtin_int_width = Some(32);
                    }
                    "shortint" => {
                        is_signed = true;
                        builtin_int_width = Some(16);
                    }
                    "longint" => {
                        is_signed = true;
                        builtin_int_width = Some(64);
                    }
                    "byte" => {
                        is_signed = true;
                        builtin_int_width = Some(8);
                    }
                    _ => {}
                }
                break;
            }
        }
        if !matched {
            break;
        }
    }
    if !saw_type {
        return None;
    }
    if explicit_unsigned {
        is_signed = false;
    }

    // Optional packed range `[hi:lo]` before signal name.
    let mut packed: Option<ArrayBound> = None;
    let mut packed_width: Option<u32> = builtin_int_width;
    if rest.starts_with('[')
        && let Some((inside, next_pos)) = extract_bracket_slice(rest, 0)
    {
        if let Some((a, b)) = parse_range_bounds(inside, params) {
            packed = Some(ArrayBound { lo: a, hi: b });
            packed_width = Some(((a - b).abs() + 1) as u32);
        }
        rest = rest[next_pos..].trim_start();
    }

    // Signal identifier.
    let bytes = rest.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut i = 0;
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    let name = rest[..i].to_string();
    let after_name = rest[i..].trim_start();

    // Optional unpacked array range `[0:DEPTH-1]` or `[DEPTH]` after signal name.
    let mut unpacked: Option<ArrayBound> = None;
    if after_name.starts_with('[')
        && let Some((inside, _)) = extract_bracket_slice(after_name, 0)
    {
        if let Some((lo, hi)) = parse_range_bounds(inside, params) {
            unpacked = Some(ArrayBound { lo, hi });
        } else if let Some(size) = eval_simple_int_expr(inside, params)
            && size > 0
        {
            unpacked = Some(ArrayBound {
                lo: 0,
                hi: size - 1,
            });
        }
    }

    Some(ParsedDecl {
        name,
        unpacked,
        packed,
        packed_width,
        is_signed,
    })
}

fn parse_range_bounds(inside: &str, params: &BTreeMap<String, i64>) -> Option<(i64, i64)> {
    let (l, r) = inside.split_once(':')?;
    let a = eval_simple_int_expr(l.trim(), params)?;
    let b = eval_simple_int_expr(r.trim(), params)?;
    Some((a, b))
}

fn eval_simple_int_expr(expr: &str, params: &BTreeMap<String, i64>) -> Option<i64> {
    let t = expr
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(v) = t.parse::<i64>() {
        return Some(v);
    }
    if let Some(v) = parse_sv_int_literal(t) {
        return Some(v);
    }
    if let Some(&v) = params.get(t) {
        return Some(v);
    }
    if let Some(pos) = t.rfind('-')
        && pos > 0
    {
        let l = eval_simple_int_expr(&t[..pos], params)?;
        let r = eval_simple_int_expr(&t[pos + 1..], params)?;
        return Some(l - r);
    }
    if let Some(pos) = t.rfind('+')
        && pos > 0
    {
        let l = eval_simple_int_expr(&t[..pos], params)?;
        let r = eval_simple_int_expr(&t[pos + 1..], params)?;
        return Some(l + r);
    }
    None
}

fn parse_sv_int_literal(s: &str) -> Option<i64> {
    let (_, rest) = s.split_once('\'')?;
    let clean: String = rest.chars().filter(|&c| c != '_').collect();
    let lower = clean.to_ascii_lowercase();
    let (radix, digits) = if let Some(d) = lower.strip_prefix('d') {
        (10, d)
    } else if let Some(d) = lower.strip_prefix('h') {
        (16, d)
    } else if let Some(d) = lower.strip_prefix('b') {
        (2, d)
    } else {
        let d = lower.strip_prefix('o')?;
        (8, d)
    };
    i64::from_str_radix(digits, radix).ok()
}

fn extract_bracket_slice(s: &str, open_idx: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx).copied() != Some(b'[') {
        return None;
    }
    let mut depth = 0i32;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'[' {
            depth += 1;
        } else if b == b']' {
            depth -= 1;
            if depth == 0 {
                return Some((&s[open_idx + 1..idx], idx + 1));
            }
        }
    }
    None
}

fn extract_primary_operand(s: &str) -> String {
    let t = s.trim_start();
    if t.starts_with('(')
        && let Some((inside, _)) = extract_balanced_parens(t)
    {
        return inside.trim().to_string();
    }
    let bytes = t.as_bytes();
    let mut i = 0;
    while i < bytes.len()
        && (is_ident_char(bytes[i]) || matches!(bytes[i], b'.' | b'[' | b']' | b'\''))
    {
        i += 1;
    }
    t[..i].trim().to_string()
}

fn split_single_eq(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if !matches!(prev, b'=' | b'!' | b'<' | b'>') && next != b'=' {
                return Some((&s[..i], &s[i + 1..]));
            }
        }
    }
    None
}

fn parse_simple_binop(rhs: &str) -> Option<(char, &str, &str)> {
    let bytes = rhs.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'+' | b'*' if paren == 0 && bracket == 0 && i > 0 => {
                let left = rhs[..i].trim();
                let right = rhs[i + 1..].trim();
                if !left.is_empty() && !right.is_empty() {
                    return Some((b as char, left, right));
                }
            }
            _ => {}
        }
    }
    None
}

fn split_ternary_spans(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut ternary_depth = 0i32;
    let mut q_pos = None;
    let mut c_pos = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'?' if paren == 0 && bracket == 0 => {
                if q_pos.is_none() {
                    q_pos = Some(i);
                }
                ternary_depth += 1;
            }
            b':' if paren == 0 && bracket == 0 && ternary_depth > 0 => {
                // Skip `::` scope resolution operators if any.
                let prev_c = i > 0 && bytes[i - 1] == b':';
                let next_c = i + 1 < bytes.len() && bytes[i + 1] == b':';
                if !prev_c && !next_c {
                    ternary_depth -= 1;
                    if ternary_depth == 0 {
                        c_pos = Some(i);
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    Some((q_pos?, c_pos?))
}

fn split_ternary(s: &str) -> Option<(&str, &str, &str)> {
    let (q, c) = split_ternary_spans(s)?;
    Some((&s[..q], &s[q + 1..c], &s[c + 1..]))
}

/// Extracts all enclosing ternary execution guard predicates for an operator at byte offset
/// `op_offset` on `line`, strictly after stripping statement prefixes (`if (...)`, `else`,
/// `begin`, `assign`) and the assignment LHS (`lhs =` / `lhs <=`).
fn extract_ternary_guards_for_offset(line: &str, op_offset: usize) -> Vec<String> {
    if op_offset >= line.len() {
        return Vec::new();
    }
    let bytes = line.as_bytes();

    // 1. Narrow to the `;`-delimited statement containing `op_offset`.
    let mut cur_start = line[..op_offset].rfind(';').map_or(0, |p| p + 1);
    let mut cur_end = line[op_offset..]
        .find(';')
        .map_or(line.len(), |rel| op_offset + rel);

    let trim_bounds = |s: &str, mut lo: usize, mut hi: usize| -> (usize, usize) {
        let b = s.as_bytes();
        while lo < hi && b[lo].is_ascii_whitespace() {
            lo += 1;
        }
        while hi > lo && b[hi - 1].is_ascii_whitespace() {
            hi -= 1;
        }
        (lo, hi)
    };

    (cur_start, cur_end) = trim_bounds(line, cur_start, cur_end);

    // 2. Peel leading statement/control keywords (`end`, `else`, `if (...)`, `begin`, `assign`).
    let mut inside_control_cond = false;
    loop {
        let slice = &line[cur_start..cur_end];
        if let Some(rest) = strip_keyword_prefix(slice, "end")
            .or_else(|| strip_keyword_prefix(slice, "else"))
            .or_else(|| strip_keyword_prefix(slice, "begin"))
            .or_else(|| strip_keyword_prefix(slice, "assign"))
        {
            let advance = slice.len() - rest.len();
            let new_start = cur_start + advance;
            if new_start <= op_offset {
                (cur_start, cur_end) = trim_bounds(line, new_start, cur_end);
                continue;
            }
        }
        if let Some(after_if) = strip_keyword_prefix(slice, "if") {
            let ws_off = slice.len() - after_if.len();
            let after_ws = after_if.trim_start();
            let paren_open = cur_start + ws_off + (after_if.len() - after_ws.len());
            if bytes.get(paren_open) == Some(&b'(')
                && let Some((_, after_paren)) = extract_balanced_parens(&line[paren_open..cur_end])
            {
                let paren_close = cur_end - after_paren.len();
                if op_offset >= paren_close {
                    (cur_start, cur_end) = trim_bounds(line, paren_close, cur_end);
                    continue;
                } else if op_offset > paren_open && op_offset < paren_close {
                    // Operator lies inside the `if (...)` condition expression itself.
                    (cur_start, cur_end) = trim_bounds(line, paren_open + 1, paren_close - 1);
                    inside_control_cond = true;
                    break;
                }
            }
        }
        break;
    }

    // 3. Extract the assignment RHS (`lhs = rhs` or `lhs <= rhs`) before scanning ternaries.
    if !inside_control_cond {
        let slice = &line[cur_start..cur_end];
        let sb = slice.as_bytes();
        let mut paren = 0i32;
        let mut bracket = 0i32;
        let mut i = 0;
        while i < sb.len() {
            let abs = cur_start + i;
            if abs >= op_offset {
                break;
            }
            match sb[i] {
                b'(' => paren += 1,
                b')' => paren -= 1,
                b'[' => bracket += 1,
                b']' => bracket -= 1,
                b'?' if paren == 0 && bracket == 0 => {
                    // Reached ternary before any assignment operator; stop looking for LHS.
                    break;
                }
                b'<' if paren == 0 && bracket == 0 && sb.get(i + 1) == Some(&b'=') => {
                    let rhs_start = abs + 2;
                    if rhs_start <= op_offset {
                        (cur_start, cur_end) = trim_bounds(line, rhs_start, cur_end);
                    }
                    break;
                }
                b'=' if paren == 0 && bracket == 0 => {
                    let prev = if i > 0 { sb[i - 1] } else { 0 };
                    let next = sb.get(i + 1).copied().unwrap_or(0);
                    if !matches!(prev, b'=' | b'!' | b'<' | b'>') && next != b'=' {
                        let rhs_start = abs + 1;
                        if rhs_start <= op_offset {
                            (cur_start, cur_end) = trim_bounds(line, rhs_start, cur_end);
                        }
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    // 4. Descend through nested outer parens and ternary branches enclosing `op_offset`.
    let mut guards = Vec::new();
    loop {
        (cur_start, cur_end) = trim_bounds(line, cur_start, cur_end);
        if cur_start >= cur_end || op_offset < cur_start || op_offset >= cur_end {
            break;
        }
        let slice = &line[cur_start..cur_end];
        if slice.starts_with('(')
            && slice.ends_with(')')
            && let Some((_, after_paren)) = extract_balanced_parens(slice)
            && after_paren.is_empty()
            && op_offset > cur_start
            && op_offset + 1 < cur_end
        {
            cur_start += 1;
            cur_end -= 1;
            continue;
        }
        let Some((q_rel, c_rel)) = split_ternary_spans(slice) else {
            break;
        };
        let q_abs = cur_start + q_rel;
        let c_abs = cur_start + c_rel;
        let cond = line[cur_start..q_abs].trim();
        if op_offset > q_abs && op_offset < c_abs {
            if !cond.is_empty() {
                guards.push(format!("({cond})"));
            }
            cur_start = q_abs + 1;
            cur_end = c_abs;
        } else if op_offset > c_abs {
            if !cond.is_empty() {
                guards.push(format!("!({cond})"));
            }
            cur_start = c_abs + 1;
        } else {
            // Operator is inside the ternary condition itself.
            cur_end = q_abs;
        }
    }

    guards
}

fn is_high_z_literal(s: &str) -> bool {
    let lower = s.trim().to_ascii_lowercase().replace('_', "");
    if lower == "'z" || lower == "'bz" {
        return true;
    }
    if let Some((_, after_tick)) = lower.split_once('\'') {
        let digits = after_tick
            .strip_prefix('s')
            .unwrap_or(after_tick)
            .strip_prefix(['b', 'h', 'o', 'd'])
            .unwrap_or(after_tick);
        return !digits.is_empty() && digits.bytes().all(|b| b == b'z' || b == b'?');
    }
    false
}

fn find_top_level_colon(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut saw_q = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'?' if paren == 0 && bracket == 0 => {
                // In a based number '?' is a wildcard digit, not a ternary.
                let token = s[..i]
                    .rsplit(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '\'')))
                    .next()
                    .unwrap_or("");
                if !token.contains('\'') {
                    saw_q = true;
                }
            }
            b':' if paren == 0 && bracket == 0 && !saw_q => {
                let prev_c = i > 0 && bytes[i - 1] == b':';
                let next_c = i + 1 < bytes.len() && bytes[i + 1] == b':';
                if !prev_c && !next_c {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn count_kw(haystack: &str, kw: &str) -> i32 {
    let mut count = 0;
    let mut start = 0;
    let bytes = haystack.as_bytes();
    while let Some(rel) = haystack[start..].find(kw) {
        let pos = start + rel;
        let end = pos + kw.len();
        let l_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let r_ok = end >= bytes.len() || !is_ident_char(bytes[end]);
        if l_ok && r_ok {
            count += 1;
        }
        start = pos + 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_all_five_functional_property_classes() {
        let sv = r#"
module formal_all (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [3:0] idx,
    input  logic [7:0] num,
    input  logic [7:0] den,
    input  logic [1:0] sel,
    input  logic       en1,
    input  logic       en2,
    input  logic [7:0] d1,
    input  logic [7:0] d2,
    output logic [7:0] mem_out,
    output logic [7:0] quot,
    output logic [7:0] mux_out,
    output wire  [7:0] tri_bus
);
    logic [7:0] mem [0:5];
    assign mem_out = mem[idx];
    assign quot = num / den;

    always_comb begin
        mux_out = 8'd0;
        unique case (sel)
            2'b00: mux_out = 8'd1;
            2'b01: mux_out = 8'd2;
            2'b10: mux_out = 8'd3;
        endcase
        if (sel == 2'b11 && sel == 2'b00) begin
            mux_out = 8'hFF;
        end
    end

    assign tri_bus = en1 ? d1 : 8'bz;
    assign tri_bus = en2 ? d2 : 8'bz;
endmodule
"#;
        let props = synthesize_properties(
            "formal_all",
            "formal_all.sv",
            sv,
            None,
            &[],
            &FormalCheckSelection::default(),
        );
        let kinds: BTreeSet<FormalPropertyKind> = props.iter().map(|p| p.kind).collect();
        assert!(
            kinds.contains(&FormalPropertyKind::DynamicOob),
            "missing OOB"
        );
        assert!(
            kinds.contains(&FormalPropertyKind::DivByZero),
            "missing DivByZero"
        );
        assert!(
            kinds.contains(&FormalPropertyKind::CaseFullParallel),
            "missing CaseFullParallel"
        );
        assert!(
            kinds.contains(&FormalPropertyKind::TristateContention),
            "missing TristateContention"
        );
        assert!(
            kinds.contains(&FormalPropertyKind::DeadBranch),
            "missing DeadBranch"
        );

        let bundle = build_formal_harness(
            "formal_all",
            sv,
            None,
            None,
            &props,
            &[],
            &[],
            FormalFrontendKind::YosysBuiltin,
            Some(FormalSolverKind::RIc3),
            &FormalConfig::default(),
        );
        assert!(bundle.instrumented_sv.contains("`ifdef FORMAL"));
        assert!(bundle.instrumented_sv.contains("assume (!(rst_n))"));
        assert!(bundle.instrumented_sv.contains("vc_prop_oob_"));
        assert!(bundle.yosys_script.contains("write_btor -s model.btor2"));
    }
}
