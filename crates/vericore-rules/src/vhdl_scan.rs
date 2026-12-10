//! Comment- and string-aware VHDL-2008 lexical, procedural, port-map, and X-propagation scanner
//! providing 100% L1/L2 rule parity with [`crate::sv_scan`] and [`crate::l2_extra`].

use crate::catalog::{RuleMetadata, lookup_rule};
use crate::config::PolicyConfig;
use crate::finding::{QuickFix, RuleFinding, TextEdit, compute_ast_fingerprint};
use std::collections::{BTreeMap, HashSet};
use vericore_ir::{HierPath, ModuleIr, SourceSpan};

/// Returns `true` when `path` has a VHDL extension (`.vhd` / `.vhdl`, case-insensitive).
#[must_use]
pub fn is_vhdl_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".vhd") || lower.ends_with(".vhdl")
}

/// Runs fast single-file Tier-0 (L1) lexical/style/synthesizability checks on VHDL source text.
#[must_use]
pub fn scan_vhdl_file_l1(
    file_path: &str,
    source: &str,
    module_hint: Option<&str>,
    policy: &PolicyConfig,
) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    let scope = module_hint.unwrap_or("");

    // 1. VC-L1-LINE-STYLE (exact parity with SV scanner: tabs, trailing spaces, max line width).
    if let Some(meta) = lookup_rule("VC-L1-LINE-STYLE")
        && policy.is_rule_enabled(meta)
    {
        for (idx, line) in lines.iter().enumerate() {
            let line_no = (idx + 1) as u32;
            let trimmed_cr = line.trim_end_matches('\r');

            if policy.style.forbid_tabs
                && let Some(tab_pos) = trimmed_cr.find('\t')
            {
                let col = (tab_pos + 1) as u32;
                let span = SourceSpan::clamped(file_path, line_no, col, line_no, col);
                let fix = QuickFix {
                    title: "Replace tab with 4 spaces".to_string(),
                    edits: vec![TextEdit {
                        span: span.clone(),
                        replacement: "    ".to_string(),
                    }],
                };
                findings.push(make_finding(
                    meta,
                    policy,
                    scope,
                    None,
                    "Tab character found; use spaces for indentation.".to_string(),
                    span,
                    trimmed_cr,
                    Some(fix),
                ));
            }

            if policy.style.forbid_trailing_whitespace {
                let without_ws = trimmed_cr.trim_end_matches([' ', '\t']);
                if without_ws.len() < trimmed_cr.len() {
                    let start_col = (without_ws.len() + 1) as u32;
                    let end_col = trimmed_cr.len() as u32;
                    let span = SourceSpan::clamped(file_path, line_no, start_col, line_no, end_col);
                    let fix = QuickFix {
                        title: "Remove trailing whitespace".to_string(),
                        edits: vec![TextEdit {
                            span: span.clone(),
                            replacement: String::new(),
                        }],
                    };
                    findings.push(make_finding(
                        meta,
                        policy,
                        scope,
                        None,
                        "Trailing whitespace at end of line.".to_string(),
                        span,
                        trimmed_cr,
                        Some(fix),
                    ));
                }
            }

            let char_len = trimmed_cr.chars().count();
            if policy.style.max_line_length > 0 && char_len > policy.style.max_line_length {
                let start_col = (policy.style.max_line_length + 1) as u32;
                let end_col = char_len as u32;
                let span = SourceSpan::clamped(file_path, line_no, start_col, line_no, end_col);
                findings.push(make_finding(
                    meta,
                    policy,
                    scope,
                    None,
                    format!(
                        "Line length ({char_len}) exceeds configured maximum ({}).",
                        policy.style.max_line_length
                    ),
                    span,
                    trimmed_cr,
                    None,
                ));
            }
        }
    }

    let stripped = strip_vhdl_comments(source);
    let stripped_lines: Vec<&str> = stripped.lines().collect();
    let mut current_entity = scope.to_string();
    let mut in_configuration = false;

    for (idx, raw_code) in stripped_lines.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let code = raw_code.trim();
        if code.is_empty() {
            continue;
        }
        let lower = code.to_ascii_lowercase();
        let orig_line = lines.get(idx).copied().unwrap_or(code);

        // Track active entity/architecture scope.
        if let Some(ent) = extract_entity_or_arch_name(&lower, code) {
            current_entity = ent;
        }
        if lower.starts_with("configuration ") && has_kw(&lower, "of") {
            in_configuration = true;
        } else if lower.starts_with("end configuration")
            || (in_configuration && lower.starts_with("end "))
        {
            in_configuration = false;
        }

        // 2. VC-L1-NO-DEFPARAM: out-of-band `configuration ... generic map (...)`
        if in_configuration
            && has_kw(&lower, "generic")
            && has_kw(&lower, "map")
            && let Some(meta) = lookup_rule("VC-L1-NO-DEFPARAM")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(
                file_path,
                line_no,
                1,
                line_no,
                orig_line.len().max(1) as u32,
            );
            findings.push(make_finding(
                meta,
                policy,
                &current_entity,
                None,
                "Avoid out-of-band configuration 'generic map'; pass generics directly on instantiation.".to_string(),
                span,
                orig_line,
                None,
            ));
        }

        // 3. VC-L1-NO-DELAY-IN-RTL: `after <time>` or `wait for <time>`
        if (has_kw(&lower, "after") || (has_kw(&lower, "wait") && has_kw(&lower, "for")))
            && let Some(meta) = lookup_rule("VC-L1-NO-DELAY-IN-RTL")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(
                file_path,
                line_no,
                1,
                line_no,
                orig_line.len().max(1) as u32,
            );
            findings.push(make_finding(
                meta,
                policy,
                &current_entity,
                None,
                "Delay control ('after' / 'wait for') in VHDL RTL is ignored by synthesis."
                    .to_string(),
                span,
                orig_line,
                None,
            ));
        }

        // 4. VC-L1-NO-INITIAL-IN-RTL: power-on signal initializer (`signal x : ... := ...`)
        //    or simulation-only bare `wait;` statement.
        if (is_vhdl_signal_initializer(code) || is_bare_wait_stmt(&lower))
            && let Some(meta) = lookup_rule("VC-L1-NO-INITIAL-IN-RTL")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(
                file_path,
                line_no,
                1,
                line_no,
                orig_line.len().max(1) as u32,
            );
            let msg = if is_bare_wait_stmt(&lower) {
                "Simulation-only 'wait;' block is not synthesizable in standard ASIC RTL."
            } else {
                "Power-on signal initializer (':=') is ignored by ASIC synthesis; use explicit reset."
            };
            findings.push(make_finding(
                meta,
                policy,
                &current_entity,
                None,
                msg.to_string(),
                span,
                orig_line,
                None,
            ));
        }

        // 5. VC-L1-NO-CASEX: `std_match(..., "...X...")` wildcard X matching.
        if has_kw(&lower, "std_match")
            && contains_vhdl_x_literal(code)
            && let Some(meta) = lookup_rule("VC-L1-NO-CASEX")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(
                file_path,
                line_no,
                1,
                line_no,
                orig_line.len().max(1) as u32,
            );
            findings.push(make_finding(
                meta,
                policy,
                &current_entity,
                None,
                "Avoid matching explicit 'X' in 'std_match'; use '-' don't-care bits only."
                    .to_string(),
                span,
                orig_line,
                None,
            ));
        }

        // 6. VC-L1-NO-ASSIGN-X: explicit `'X'` / `"XX"` / `(others => 'X')` on RHS of `<=` / `:=`
        if !lower.starts_with("when ")
            && !lower.starts_with("constant ")
            && let Some((_, rhs)) = split_vhdl_assign(code)
            && contains_vhdl_x_literal(rhs)
            && let Some(meta) = lookup_rule("VC-L1-NO-ASSIGN-X")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(
                file_path,
                line_no,
                1,
                line_no,
                orig_line.len().max(1) as u32,
            );
            findings.push(make_finding(
                meta,
                policy,
                &current_entity,
                None,
                "Explicit unknown ('X'/'U') literal in VHDL RTL assignment may cause pre/post-synthesis mismatch."
                    .to_string(),
                span,
                orig_line,
                None,
            ));
        }
    }

    findings
}

/// Runs module-scoped VHDL procedural, case, and positional-port checks matching `sv_scan.rs`:
/// - `VC-L2-CASE-NO-DEFAULT`
/// - `VC-L2-DANGLING-ELSE`
/// - `VC-L2-BLK-IN-SEQ`
/// - `VC-L2-NBA-IN-COMB`
/// - `VC-L2-MIXED-BLK-NBA`
/// - `VC-L1-NO-POSITIONAL-PORT`
#[must_use]
pub fn scan_vhdl_module_procedural_and_ports(
    ir: &ModuleIr,
    source: &str,
    policy: &PolicyConfig,
) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    let orig_lines: Vec<&str> = source.lines().collect();
    let stripped = strip_vhdl_comments(source);
    let mod_lines = extract_vhdl_arch_lines(&stripped, &ir.module_name);

    check_vhdl_case_missing_default(&mod_lines, ir, &orig_lines, policy, &mut findings);
    check_vhdl_processes(&mod_lines, ir, &orig_lines, policy, &mut findings);
    check_vhdl_positional_ports(&mod_lines, ir, &orig_lines, policy, &mut findings);

    findings
}

/// Runs Milestone-2 L2 X-propagation & sim/synth consistency checks on VHDL architectures:
/// - `VC-L2-SYNTH-OFF-PRAGMA`
/// - `VC-L2-CASEZ-WITH-X`
/// - `VC-L2-X-COMPARISON`
/// - `VC-L2-SENSITIVITY-LIST`
pub(crate) fn evaluate_vhdl_m2_l2_rules(
    ir: &ModuleIr,
    source: &str,
    policy: &PolicyConfig,
    out: &mut Vec<RuleFinding>,
) {
    let raw_mod_lines = extract_vhdl_arch_lines_raw(source, &ir.module_name);
    let stripped = strip_vhdl_comments(source);
    let stripped_mod_lines = extract_vhdl_arch_lines(&stripped, &ir.module_name);

    // 1. VC-L2-SYNTH-OFF-PRAGMA (`-- synthesis translate_off`, `-- pragma translate_off`, `-- synopsys full_case`)
    if let Some(meta) = lookup_rule("VC-L2-SYNTH-OFF-PRAGMA")
        && policy.is_rule_enabled(meta)
    {
        for &(line_no, line) in &raw_mod_lines {
            let lower = line.to_ascii_lowercase();
            let comment_part = lower
                .split_once("--")
                .map(|(_, r)| r)
                .or_else(|| lower.split_once("/*").map(|(_, r)| r));
            let pragma_hit = comment_part.and_then(|c| {
                if c.contains("translate_off") || c.contains("synthesis_off") {
                    Some("translate_off")
                } else if (c.contains("synthesis")
                    && (c.contains(" off")
                        || c.contains("full_case")
                        || c.contains("parallel_case")))
                    || ((c.contains("synopsys") || c.contains("pragma"))
                        && (c.contains("full_case")
                            || c.contains("parallel_case")
                            || c.contains("translate_off")
                            || c.contains("synthesis_off")))
                {
                    Some("synthesis pragma")
                } else {
                    None
                }
            });
            if let Some(kind) = pragma_hit {
                let span = SourceSpan::clamped(
                    &ir.source_file,
                    line_no,
                    1,
                    line_no,
                    line.len().max(1) as u32,
                );
                out.push(make_finding(
                    meta,
                    policy,
                    &ir.module_name,
                    None,
                    format!(
                        "Synthesis directive ({kind}) can hide simulation vs post-synthesis mismatches."
                    ),
                    span,
                    line,
                    None,
                ));
            }
        }
    }

    // 2. VC-L2-CASEZ-WITH-X & VC-L1-NO-CASEX inside `case? ... end case`
    let casez_meta = lookup_rule("VC-L2-CASEZ-WITH-X");
    let casex_meta = lookup_rule("VC-L1-NO-CASEX");
    {
        let mut in_matching_case = false;
        for &(line_no, code) in &stripped_mod_lines {
            let trimmed = code.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("case?") || lower.contains(" case?") {
                in_matching_case = true;
                continue;
            }
            if has_kw(&lower, "end") && has_kw(&lower, "case") {
                in_matching_case = false;
                continue;
            }
            if in_matching_case
                && lower.starts_with("when")
                && let Some((lhs_pat, _)) = trimmed.split_once("=>")
                && contains_vhdl_x_literal(lhs_pat)
            {
                let span = SourceSpan::clamped(
                    &ir.source_file,
                    line_no,
                    1,
                    line_no,
                    trimmed.len().max(1) as u32,
                );
                if let Some(meta) = casez_meta
                    && policy.is_rule_enabled(meta)
                {
                    out.push(make_finding(
                        meta,
                        policy,
                        &ir.module_name,
                        None,
                        "case? branch pattern contains explicit 'X'; use '-' for don't-care bits."
                            .to_string(),
                        span.clone(),
                        trimmed,
                        None,
                    ));
                }
                if let Some(meta) = casex_meta
                    && policy.is_rule_enabled(meta)
                {
                    out.push(make_finding(
                        meta,
                        policy,
                        &ir.module_name,
                        None,
                        "Avoid explicit 'X' wildcard matching in 'case?'; use '-' don't-care bits."
                            .to_string(),
                        span,
                        trimmed,
                        None,
                    ));
                }
            }
        }
    }

    // 3. VC-L2-X-COMPARISON: regular `=` / `/=` against `'X'` / `'Z'` / `'U'` / `"XX"`
    if let Some(meta) = lookup_rule("VC-L2-X-COMPARISON")
        && policy.is_rule_enabled(meta)
    {
        for &(line_no, code) in &stripped_mod_lines {
            let trimmed = code.trim();
            if has_vhdl_eq_with_xz(trimmed) {
                let span = SourceSpan::clamped(
                    &ir.source_file,
                    line_no,
                    1,
                    line_no,
                    trimmed.len().max(1) as u32,
                );
                out.push(make_finding(
                    meta,
                    policy,
                    &ir.module_name,
                    None,
                    "Equality comparison ('=' / '/=') against an X/Z/U literal produces sim/synth mismatch in RTL."
                        .to_string(),
                    span,
                    trimmed,
                    None,
                ));
            }
        }
    }

    // 4. VC-L2-SENSITIVITY-LIST: explicit combinational `process (a, b)` missing a read signal.
    if let Some(meta) = lookup_rule("VC-L2-SENSITIVITY-LIST")
        && policy.is_rule_enabled(meta)
    {
        check_vhdl_incomplete_sensitivity(ir, &stripped_mod_lines, meta, policy, out);
    }
}

fn check_vhdl_case_missing_default(
    mod_lines: &[(u32, &str)],
    ir: &ModuleIr,
    orig_lines: &[&str],
    policy: &PolicyConfig,
    findings: &mut Vec<RuleFinding>,
) {
    let Some(meta) = lookup_rule("VC-L2-CASE-NO-DEFAULT") else {
        return;
    };
    if !policy.is_rule_enabled(meta) {
        return;
    }

    struct CaseFrame {
        line: u32,
        has_others: bool,
    }
    let mut stack: Vec<CaseFrame> = Vec::new();

    for &(line_no, code) in mod_lines {
        let trimmed = code.trim();
        let lower = trimmed.to_ascii_lowercase();
        let is_end_case = has_kw(&lower, "end") && has_kw(&lower, "case");
        if is_end_case {
            if let Some(frame) = stack.pop()
                && !frame.has_others
            {
                let snippet = orig_lines
                    .get(frame.line.saturating_sub(1) as usize)
                    .copied()
                    .unwrap_or("case");
                let span = SourceSpan::clamped(&ir.source_file, frame.line, 1, frame.line, 5);
                let insert_span = SourceSpan::clamped(&ir.source_file, line_no, 1, line_no, 1);
                let fix = QuickFix {
                    title: "Add explicit 'when others => null;' branch before 'end case;'"
                        .to_string(),
                    edits: vec![TextEdit {
                        span: insert_span,
                        replacement: "when others => null;\n".to_string(),
                    }],
                };
                findings.push(make_finding(
                    meta,
                    policy,
                    &ir.module_name,
                    None,
                    "'case' statement is missing a 'when others =>' default branch.".to_string(),
                    span,
                    snippet,
                    Some(fix),
                ));
            }
            continue;
        }
        if (lower.starts_with("case ") || lower.starts_with("case?") || lower.starts_with("case("))
            && has_kw(&lower, "is")
        {
            stack.push(CaseFrame {
                line: line_no,
                has_others: false,
            });
            continue;
        }
        if let Some(top) = stack.last_mut()
            && lower.starts_with("when")
            && let Some((choices, _)) = lower.split_once("=>")
            && has_kw(choices, "others")
        {
            top.has_others = true;
        }
    }
}

fn check_vhdl_processes(
    mod_lines: &[(u32, &str)],
    ir: &ModuleIr,
    orig_lines: &[&str],
    policy: &PolicyConfig,
    findings: &mut Vec<RuleFinding>,
) {
    let blk_meta = lookup_rule("VC-L2-BLK-IN-SEQ");
    let nba_meta = lookup_rule("VC-L2-NBA-IN-COMB");
    let mixed_meta = lookup_rule("VC-L2-MIXED-BLK-NBA");
    let else_meta = lookup_rule("VC-L2-DANGLING-ELSE");

    let known_sigs: HashSet<String> = ir
        .ilm
        .ports
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .chain(ir.nets.iter().map(|n| n.name.to_ascii_lowercase()))
        .collect();

    let mut seq_driven: BTreeMap<String, (SourceSpan, String)> = BTreeMap::new();
    let mut comb_driven: BTreeMap<String, (SourceSpan, String)> = BTreeMap::new();

    // Collect shared variables declared in architecture.
    let mut shared_vars: HashSet<String> = HashSet::new();
    for &(_, code) in mod_lines {
        let lower = code.trim().to_ascii_lowercase();
        if lower.starts_with("shared variable ")
            && let Some((lhs, _)) = lower["shared variable ".len()..].split_once(':')
        {
            for v in lhs.split(',') {
                shared_vars.insert(v.trim().to_string());
            }
        }
    }

    // Collect combinational concurrent signal drivers outside processes for mixed-driver check.
    let mut idx = 0usize;
    while idx < mod_lines.len() {
        let (line_no, code) = mod_lines[idx];
        let trimmed = code.trim();
        let lower = trimmed.to_ascii_lowercase();

        if is_process_start(&lower) {
            // Collect lines until `end process`.
            let proc_start = idx;
            let mut proc_end = idx;
            let mut begin_idx = None;
            while proc_end < mod_lines.len() {
                let l = mod_lines[proc_end].1.trim().to_ascii_lowercase();
                if begin_idx.is_none() && has_kw(&l, "begin") {
                    begin_idx = Some(proc_end);
                }
                if has_kw(&l, "end") && has_kw(&l, "process") {
                    break;
                }
                proc_end += 1;
            }
            let body_slice = if let Some(bi) = begin_idx {
                &mod_lines[bi..=proc_end.min(mod_lines.len().saturating_sub(1))]
            } else {
                &mod_lines[proc_start..=proc_end.min(mod_lines.len().saturating_sub(1))]
            };

            let is_seq = body_slice.iter().any(|(_, l)| {
                let ll = l.to_ascii_lowercase();
                has_kw(&ll, "rising_edge") || has_kw(&ll, "falling_edge") || ll.contains("'event")
            });

            // Collect local process variables from header.
            let mut local_vars: HashSet<String> = HashSet::new();
            let decl_end = begin_idx.unwrap_or(proc_start);
            for &(_, dl) in &mod_lines[proc_start..decl_end] {
                let dlow = dl.trim().to_ascii_lowercase();
                if dlow.starts_with("variable ")
                    && let Some((lhs, _)) = dlow["variable ".len()..].split_once(':')
                {
                    for v in lhs.split(',') {
                        local_vars.insert(v.trim().to_string());
                    }
                }
            }

            if is_seq {
                // VC-L2-BLK-IN-SEQ: shared variable written with `:=` in clocked process, OR
                // local variable read before being assigned (blocking state register across clocks!).
                let mut written_vars_so_far: HashSet<String> = HashSet::new();
                let mut reported_vars: HashSet<String> = HashSet::new();
                for &(ln, bline) in body_slice {
                    let bt = bline.trim();
                    let orig = orig_lines
                        .get(ln.saturating_sub(1) as usize)
                        .copied()
                        .unwrap_or(bt);

                    if let Some((lhs, rhs)) = split_vhdl_signal_assign(bt) {
                        let base = base_ident_lower(lhs);
                        let target_key = target_field_key_lower(lhs);
                        if known_sigs.contains(&base) {
                            let sp = SourceSpan::clamped(
                                &ir.source_file,
                                ln,
                                1,
                                ln,
                                orig.len().max(1) as u32,
                            );
                            seq_driven
                                .entry(target_key)
                                .or_insert((sp, orig.to_string()));
                        }
                        // Check if RHS reads a local variable before it was assigned in this cycle.
                        for id in extract_idents(rhs) {
                            let il = id.to_ascii_lowercase();
                            if local_vars.contains(&il)
                                && !written_vars_so_far.contains(&il)
                                && reported_vars.insert(il.clone())
                                && let Some(meta) = blk_meta
                                && policy.is_rule_enabled(meta)
                            {
                                let sp = SourceSpan::clamped(
                                    &ir.source_file,
                                    ln,
                                    1,
                                    ln,
                                    orig.len().max(1) as u32,
                                );
                                findings.push(make_finding(
                                    meta,
                                    policy,
                                    &ir.module_name,
                                    Some(&id),
                                    format!(
                                        "Blocking variable '{id}' is read before assignment inside sequential process (infers stateful register via ':='); use a signal with '<='."
                                    ),
                                    sp,
                                    orig,
                                    None,
                                ));
                            }
                        }
                    } else if let Some((lhs, rhs)) = split_vhdl_var_assign(bt) {
                        let base = base_ident_lower(lhs);
                        let is_shared = shared_vars.contains(&base);
                        let reads_before_write = extract_idents(rhs).iter().any(|id| {
                            let il = id.to_ascii_lowercase();
                            local_vars.contains(&il) && !written_vars_so_far.contains(&il)
                        });
                        if (is_shared || (local_vars.contains(&base) && reads_before_write))
                            && reported_vars.insert(base.clone())
                            && let Some(meta) = blk_meta
                            && policy.is_rule_enabled(meta)
                        {
                            let sp = SourceSpan::clamped(
                                &ir.source_file,
                                ln,
                                1,
                                ln,
                                orig.len().max(1) as u32,
                            );
                            findings.push(make_finding(
                                meta,
                                policy,
                                &ir.module_name,
                                Some(lhs.trim()),
                                format!(
                                    "Blocking assignment (':=') to '{}' inside sequential process carries stateful clock-edge dependency; use signal '<='.",
                                    lhs.trim()
                                ),
                                sp,
                                orig,
                                None,
                            ));
                        }
                        written_vars_so_far.insert(base);
                    }
                }
            } else {
                // Combinational process checks:
                // (a) VC-L2-NBA-IN-COMB: reading a signal AFTER scheduling a `<=` write to it in the
                //     same combinational process (stale-value delta-cycle hazard, exact VHDL analogue
                //     of Verilog `<=` in `always_comb`!).
                let mut scheduled_sigs: HashSet<String> = HashSet::new();
                let mut reported_nba: HashSet<String> = HashSet::new();
                // (b) VC-L2-DANGLING-ELSE: `if ... elsif ...` without final `else` in comb process.
                let mut if_stack: Vec<(u32, bool, bool)> = Vec::new(); // (line, has_elsif, has_else)

                for &(ln, bline) in body_slice {
                    let bt = bline.trim();
                    let bl = bt.to_ascii_lowercase();
                    let orig = orig_lines
                        .get(ln.saturating_sub(1) as usize)
                        .copied()
                        .unwrap_or(bt);

                    if bl.starts_with("if ") || bl.starts_with("if(") {
                        if_stack.push((ln, false, false));
                    } else if bl.starts_with("elsif ") || bl.starts_with("elsif(") {
                        if let Some(top) = if_stack.last_mut() {
                            top.1 = true;
                        }
                    } else if bl == "else" || bl.starts_with("else ") {
                        if let Some(top) = if_stack.last_mut() {
                            top.2 = true;
                        }
                    } else if has_kw(&bl, "end")
                        && has_kw(&bl, "if")
                        && let Some((if_ln, has_elsif, has_else)) = if_stack.pop()
                        && has_elsif
                        && !has_else
                        && let Some(meta) = else_meta
                        && policy.is_rule_enabled(meta)
                    {
                        let if_orig = orig_lines
                            .get(if_ln.saturating_sub(1) as usize)
                            .copied()
                            .unwrap_or("if");
                        let sp = SourceSpan::clamped(
                            &ir.source_file,
                            if_ln,
                            1,
                            if_ln,
                            if_orig.len().max(1) as u32,
                        );
                        findings.push(make_finding(
                            meta,
                            policy,
                            &ir.module_name,
                            None,
                            "'if ... elsif' chain inside combinational process lacks a final 'else' clause."
                                .to_string(),
                            sp,
                            if_orig,
                            None,
                        ));
                    }

                    if let Some((lhs, rhs)) = split_vhdl_signal_assign(bt) {
                        let base = base_ident_lower(lhs);
                        // Check if RHS reads any signal already scheduled with `<=` earlier in this comb process!
                        for id in extract_idents(rhs) {
                            let il = id.to_ascii_lowercase();
                            if scheduled_sigs.contains(&il)
                                && il != base
                                && reported_nba.insert(il.clone())
                                && let Some(meta) = nba_meta
                                && policy.is_rule_enabled(meta)
                            {
                                let sp = SourceSpan::clamped(
                                    &ir.source_file,
                                    ln,
                                    1,
                                    ln,
                                    orig.len().max(1) as u32,
                                );
                                findings.push(make_finding(
                                    meta,
                                    policy,
                                    &ir.module_name,
                                    Some(&id),
                                    format!(
                                        "Signal '{id}' is read in combinational process after non-blocking '<=' assignment (delta-cycle stale read); use a local variable ':='."
                                    ),
                                    sp,
                                    orig,
                                    None,
                                ));
                            }
                        }
                        if known_sigs.contains(&base) {
                            let target_key = target_field_key_lower(lhs);
                            let sp = SourceSpan::clamped(
                                &ir.source_file,
                                ln,
                                1,
                                ln,
                                orig.len().max(1) as u32,
                            );
                            comb_driven
                                .entry(target_key)
                                .or_insert((sp, orig.to_string()));
                            // Only record unconditional top-level writes (depth 0) so mutually
                            // exclusive `if`/`else` branches never false-fire stale reads!
                            if if_stack.is_empty() {
                                scheduled_sigs.insert(base);
                            }
                        }
                    }
                }
            }

            idx = proc_end + 1;
            continue;
        }

        // Concurrent signal assignment outside processes.
        if let Some((lhs, _)) = split_vhdl_signal_assign(trimmed) {
            let base = base_ident_lower(lhs);
            let target_key = target_field_key_lower(lhs);
            if known_sigs.contains(&base) {
                let orig = orig_lines
                    .get(line_no.saturating_sub(1) as usize)
                    .copied()
                    .unwrap_or(trimmed);
                let sp = SourceSpan::clamped(
                    &ir.source_file,
                    line_no,
                    1,
                    line_no,
                    orig.len().max(1) as u32,
                );
                comb_driven
                    .entry(target_key)
                    .or_insert((sp, orig.to_string()));
            }
        }
        idx += 1;
    }

    // VC-L2-MIXED-BLK-NBA: signal driven by BOTH sequential process and combinational logic.
    if let Some(meta) = mixed_meta
        && policy.is_rule_enabled(meta)
    {
        for (sig_l, (sp, snippet)) in &seq_driven {
            if comb_driven.contains_key(sig_l) {
                findings.push(make_finding(
                    meta,
                    policy,
                    &ir.module_name,
                    Some(sig_l),
                    format!(
                        "Signal '{sig_l}' is driven by both sequential (clocked) and combinational assignments."
                    ),
                    sp.clone(),
                    snippet,
                    None,
                ));
            }
        }
    }
}

fn check_vhdl_positional_ports(
    mod_lines: &[(u32, &str)],
    ir: &ModuleIr,
    orig_lines: &[&str],
    policy: &PolicyConfig,
    findings: &mut Vec<RuleFinding>,
) {
    let Some(meta) = lookup_rule("VC-L1-NO-POSITIONAL-PORT") else {
        return;
    };
    if !policy.is_rule_enabled(meta) || ir.instances.is_empty() {
        return;
    }

    // Join module text with line offsets so multi-line `port map (...)` works cleanly.
    let mut joined = String::new();
    let mut line_starts: Vec<(usize, u32)> = Vec::with_capacity(mod_lines.len());
    for &(ln, code) in mod_lines {
        line_starts.push((joined.len(), ln));
        joined.push_str(code);
        joined.push('\n');
    }
    let lower = joined.to_ascii_lowercase();

    let mut from = 0usize;
    while let Some(rel) = find_kw(&lower[from..], "port") {
        let pos = from + rel;
        let after_port = joined[pos + 4..].trim_start();
        let after_port_l = after_port.to_ascii_lowercase();
        if let Some(after_map) = strip_kw_prefix_ci(after_port, "map") {
            let trimmed = after_map.trim_start();
            if trimmed.starts_with('(') {
                let open_abs = joined.len() - trimmed.len();
                if let Some(close_abs) = find_matching_paren(&joined, open_abs) {
                    let inner = &joined[open_abs + 1..close_abs];
                    let has_positional = split_top_level_commas(inner)
                        .into_iter()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .any(|item| !item.contains("=>"));
                    if has_positional {
                        let line_no = line_for_joined_offset(&line_starts, pos);
                        let snippet = orig_lines
                            .get(line_no.saturating_sub(1) as usize)
                            .copied()
                            .unwrap_or("port map");
                        let span = SourceSpan::clamped(
                            &ir.source_file,
                            line_no,
                            1,
                            line_no,
                            snippet.len().max(1) as u32,
                        );
                        findings.push(make_finding(
                            meta,
                            policy,
                            &ir.module_name,
                            None,
                            "VHDL instantiation 'port map' uses positional port connections; use named 'formal => actual' bindings."
                                .to_string(),
                            span,
                            snippet,
                            None,
                        ));
                    }
                    from = close_abs + 1;
                    continue;
                }
            }
        }
        let _ = after_port_l;
        from = pos + 4;
    }
}

fn check_vhdl_incomplete_sensitivity(
    ir: &ModuleIr,
    mod_lines: &[(u32, &str)],
    meta: &'static RuleMetadata,
    policy: &PolicyConfig,
    out: &mut Vec<RuleFinding>,
) {
    let known_signals: BTreeMap<String, String> = ir
        .ilm
        .ports
        .iter()
        .map(|p| (p.name.to_ascii_lowercase(), p.name.clone()))
        .chain(
            ir.nets
                .iter()
                .map(|n| (n.name.to_ascii_lowercase(), n.name.clone())),
        )
        .collect();

    let mut idx = 0usize;
    while idx < mod_lines.len() {
        let (line_no, code) = mod_lines[idx];
        let trimmed = code.trim();
        let lower = trimmed.to_ascii_lowercase();

        if is_process_start(&lower)
            && let Some(p_kw) = find_kw(&lower, "process")
        {
            let after_p = trimmed[p_kw + "process".len()..].trim_start();
            if after_p.starts_with('(') {
                // Gather sensitivity list (may span multiple lines until matching `)`).
                let mut sens_buf = String::new();
                let mut scan = idx;
                let mut depth = 0i32;
                let mut started = false;
                while scan < mod_lines.len() {
                    let s_code = if scan == idx {
                        after_p
                    } else {
                        mod_lines[scan].1
                    };
                    for ch in s_code.chars() {
                        if ch == '(' {
                            depth += 1;
                            if !started {
                                started = true;
                                continue;
                            }
                        } else if ch == ')' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        if started {
                            sens_buf.push(ch);
                        }
                    }
                    if started && depth == 0 {
                        break;
                    }
                    sens_buf.push(' ');
                    scan += 1;
                }

                let sens_trim = sens_buf.trim().to_ascii_lowercase();
                // Skip VHDL-2008 `process (all)` and empty lists.
                if sens_trim == "all" || sens_trim.is_empty() {
                    idx = scan + 1;
                    continue;
                }
                let listed: HashSet<String> = extract_idents(&sens_trim)
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();

                // Collect body lines until `end process`.
                let mut body_end = scan;
                let mut begin_found = false;
                let mut is_seq = false;
                let mut body_reads: HashSet<String> = HashSet::new();
                while body_end < mod_lines.len() {
                    let bl = mod_lines[body_end].1.trim();
                    let bl_low = bl.to_ascii_lowercase();
                    if has_kw(&bl_low, "rising_edge")
                        || has_kw(&bl_low, "falling_edge")
                        || bl_low.contains("'event")
                    {
                        is_seq = true;
                    }
                    if !begin_found {
                        if has_kw(&bl_low, "begin") {
                            begin_found = true;
                        }
                        body_end += 1;
                        continue;
                    }
                    if has_kw(&bl_low, "end") && has_kw(&bl_low, "process") {
                        break;
                    }
                    // Extract RHS / condition reads (excluding LHS of `<=` / `:=`).
                    let read_part = if let Some((_, rhs)) = split_vhdl_assign(bl) {
                        rhs
                    } else {
                        bl
                    };
                    for id in extract_idents(read_part) {
                        let il = id.to_ascii_lowercase();
                        if known_signals.contains_key(&il) {
                            body_reads.insert(il);
                        }
                    }
                    body_end += 1;
                }

                if !is_seq {
                    let mut missing: Vec<String> = body_reads
                        .into_iter()
                        .filter(|s| !listed.contains(s))
                        .filter_map(|s| known_signals.get(&s).cloned())
                        .collect();
                    missing.sort();
                    if !missing.is_empty() {
                        let first = missing[0].clone();
                        let span = SourceSpan::clamped(
                            &ir.source_file,
                            line_no,
                            1,
                            line_no,
                            trimmed.len().max(1) as u32,
                        );
                        out.push(make_finding(
                            meta,
                            policy,
                            &ir.module_name,
                            Some(&first),
                            format!(
                                "Explicit combinational process sensitivity list omits read signal(s): {}; prefer 'process (all)'.",
                                missing.join(", ")
                            ),
                            span,
                            trimmed,
                            None,
                        ));
                    }
                }
                idx = body_end + 1;
                continue;
            }
        }
        idx += 1;
    }
}

fn strip_vhdl_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_quote = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            out.push(b as char);
            if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push(' ');
            out.push(' ');
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
            if i + 1 < bytes.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
            } else {
                i = bytes.len();
            }
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn extract_vhdl_arch_lines<'a>(stripped: &'a str, entity_name: &str) -> Vec<(u32, &'a str)> {
    let target_l = entity_name.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut in_arch = false;
    for (idx, line) in stripped.lines().enumerate() {
        let ln = (idx + 1) as u32;
        let low = line.trim().to_ascii_lowercase();
        if !in_arch {
            if low.starts_with("architecture ")
                && let Some(of_pos) = find_kw(&low, "of")
            {
                let after_of = low[of_pos + 2..].trim_start();
                let ent_tok: String = after_of
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ent_tok == target_l {
                    in_arch = true;
                    out.push((ln, line));
                }
            }
            continue;
        }
        out.push((ln, line));
        if low.starts_with("end architecture")
            || (low.starts_with("end ") && low.contains(&target_l))
        {
            break;
        }
    }
    if out.is_empty() {
        stripped
            .lines()
            .enumerate()
            .map(|(i, l)| ((i + 1) as u32, l))
            .collect()
    } else {
        out
    }
}

fn extract_vhdl_arch_lines_raw<'a>(raw: &'a str, entity_name: &str) -> Vec<(u32, &'a str)> {
    let target_l = entity_name.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut in_arch = false;
    for (idx, line) in raw.lines().enumerate() {
        let ln = (idx + 1) as u32;
        let no_cmt = line.split("--").next().unwrap_or(line).trim();
        let low = no_cmt.to_ascii_lowercase();
        if !in_arch {
            if low.starts_with("architecture ")
                && let Some(of_pos) = find_kw(&low, "of")
            {
                let after_of = low[of_pos + 2..].trim_start();
                let ent_tok: String = after_of
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ent_tok == target_l {
                    in_arch = true;
                    out.push((ln, line));
                }
            }
            continue;
        }
        out.push((ln, line));
        if low.starts_with("end architecture") {
            break;
        }
    }
    if out.is_empty() {
        raw.lines()
            .enumerate()
            .map(|(i, l)| ((i + 1) as u32, l))
            .collect()
    } else {
        out
    }
}

fn extract_entity_or_arch_name(lower: &str, orig: &str) -> Option<String> {
    if lower.starts_with("entity ") {
        let rest = orig["entity ".len()..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    if lower.starts_with("architecture ")
        && let Some(of_pos) = find_kw(lower, "of")
    {
        let rest = orig[of_pos + 2..].trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

fn is_vhdl_signal_initializer(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    lower.starts_with("signal ") && lower.contains(":=")
}

fn is_bare_wait_stmt(lower: &str) -> bool {
    let t = lower.trim();
    t == "wait;" || t.starts_with("wait ;")
}

fn is_process_start(lower: &str) -> bool {
    if has_kw(lower, "end") {
        return false;
    }
    let after_lbl = if let Some((_, rhs)) = lower.split_once(':') {
        if lower.contains(":=") {
            lower
        } else {
            rhs.trim_start()
        }
    } else {
        lower
    };
    strip_kw_prefix_ci(after_lbl, "process").is_some()
        || strip_kw_prefix_ci(after_lbl, "postponed")
            .and_then(|r| strip_kw_prefix_ci(r.trim_start(), "process"))
            .is_some()
}

fn split_vhdl_assign(code: &str) -> Option<(&str, &str)> {
    split_vhdl_signal_assign(code).or_else(|| split_vhdl_var_assign(code))
}

fn split_vhdl_signal_assign(code: &str) -> Option<(&str, &str)> {
    let lower = code.to_ascii_lowercase();
    // Skip `if (a <= b) then` / `elsif (a <= b) then` relational `<=`!
    if lower.starts_with("if ")
        || lower.starts_with("if(")
        || lower.starts_with("elsif ")
        || lower.starts_with("elsif(")
        || lower.starts_with("while ")
    {
        return None;
    }
    code.split_once("<=")
}

fn split_vhdl_var_assign(code: &str) -> Option<(&str, &str)> {
    let lower = code.to_ascii_lowercase();
    if lower.starts_with("constant ")
        || lower.starts_with("signal ")
        || lower.starts_with("variable ")
        || lower.starts_with("shared ")
    {
        return None;
    }
    code.split_once(":=")
}

fn base_ident_lower(lhs: &str) -> String {
    lhs.trim()
        .split(['(', '.', ' ', '\t'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Preserves `rec.field` sub-targets while stripping vector slices so disjoint record fields
/// (`bus_rsp_o.ack` vs `bus_rsp_o.err`) do not falsely trigger `VC-L2-MIXED-BLK-NBA`.
fn target_field_key_lower(lhs: &str) -> String {
    lhs.trim()
        .split(['(', ' ', '\t'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn contains_vhdl_x_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        // Single-quoted character literal: `'X'`, `'x'`, `'U'`, `'u'`
        if bytes[i] == b'\'' && i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
            if matches!(bytes[i + 1], b'x' | b'X' | b'u' | b'U') {
                return true;
            }
            i += 3;
            continue;
        }
        // Double-quoted bit-string literal `"01X0"`, `x"FX"`
        if bytes[i] == b'"' {
            let prev = if i > 0 {
                bytes[i - 1].to_ascii_lowercase()
            } else {
                0
            };
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let body = &s[start..i.min(bytes.len())];
            // Only inspect bit/hex literals (not arbitrary report message strings).
            let is_bit_lit = !body.is_empty()
                && if prev == b'x' {
                    body.bytes().all(|b| {
                        b.is_ascii_hexdigit()
                            || matches!(b, b'x' | b'X' | b'u' | b'U' | b'z' | b'Z' | b'-' | b'_')
                    })
                } else {
                    body.bytes().all(|b| {
                        matches!(
                            b.to_ascii_lowercase(),
                            b'0' | b'1' | b'x' | b'u' | b'z' | b'-' | b'w' | b'l' | b'h' | b'_'
                        )
                    })
                };
            if is_bit_lit && body.bytes().any(|b| matches!(b, b'x' | b'X' | b'u' | b'U')) {
                return true;
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    false
}

fn contains_vhdl_xz_literal(s: &str) -> bool {
    if contains_vhdl_x_literal(s) {
        return true;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' && i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
            if matches!(bytes[i + 1], b'z' | b'Z' | b'-') {
                return true;
            }
            i += 3;
            continue;
        }
        if bytes[i] == b'"' {
            let start = i + 1;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let body = &s[start..i.min(bytes.len())];
            let is_bit_lit = !body.is_empty()
                && body.bytes().all(|b| {
                    matches!(
                        b.to_ascii_lowercase(),
                        b'0' | b'1' | b'x' | b'u' | b'z' | b'-' | b'w' | b'l' | b'h' | b'_'
                    )
                });
            if is_bit_lit && body.bytes().any(|b| matches!(b, b'z' | b'Z')) {
                return true;
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    false
}

fn has_vhdl_eq_with_xz(code: &str) -> bool {
    let bytes = code.as_bytes();
    for i in 0..bytes.len() {
        let is_ne = bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'=');
        let is_eq = bytes[i] == b'='
            && (i == 0 || !matches!(bytes[i - 1], b'<' | b'>' | b':' | b'/' | b'?'))
            && bytes.get(i + 1) != Some(&b'>');
        if !is_eq && !is_ne {
            continue;
        }
        // Exclude `?=`, `?/=` matching equality operators.
        if is_ne && i > 0 && bytes[i - 1] == b'?' {
            continue;
        }
        let op_len = if is_ne { 2 } else { 1 };
        let left_win = &code[i.saturating_sub(24)..i];
        let right_win = &code[i + op_len..(i + op_len + 24).min(code.len())];
        if contains_vhdl_xz_literal(left_win) || contains_vhdl_xz_literal(right_win) {
            return true;
        }
    }
    false
}

fn find_kw(haystack_lower: &str, kw_lower: &str) -> Option<usize> {
    let bytes = haystack_lower.as_bytes();
    let mut from = 0usize;
    while let Some(rel) = haystack_lower[from..].find(kw_lower) {
        let pos = from + rel;
        let end = pos + kw_lower.len();
        let l_ok = pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let r_ok =
            end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if l_ok && r_ok {
            return Some(pos);
        }
        from = pos + 1;
    }
    None
}

fn has_kw(haystack_lower: &str, kw_lower: &str) -> bool {
    find_kw(haystack_lower, kw_lower).is_some()
}

fn strip_kw_prefix_ci<'a>(s: &'a str, kw_lower: &str) -> Option<&'a str> {
    if s.len() < kw_lower.len() || !s[..kw_lower.len()].eq_ignore_ascii_case(kw_lower) {
        return None;
    }
    let rest = &s[kw_lower.len()..];
    if rest.is_empty()
        || !(rest.as_bytes()[0].is_ascii_alphanumeric() || rest.as_bytes()[0] == b'_')
    {
        Some(rest)
    } else {
        None
    }
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx) != Some(&b'(') {
        return None;
    }
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn line_for_joined_offset(line_starts: &[(usize, u32)], off: usize) -> u32 {
    let idx = line_starts.partition_point(|&(start, _)| start <= off);
    if idx == 0 {
        line_starts.first().map_or(1, |&(_, ln)| ln)
    } else {
        line_starts[idx - 1].1
    }
}

fn extract_idents(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut in_quote = false;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if in_quote {
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 2) == Some(&b'\'') {
                i += 3;
                continue;
            }
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            continue;
        }
        if bytes[i].is_ascii_alphabetic() {
            let is_member = i > 0 && bytes[i - 1] == b'.';
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if !is_member && bytes.get(i) != Some(&b'"') {
                out.push(text[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    meta: &RuleMetadata,
    policy: &PolicyConfig,
    module_name: &str,
    signal: Option<&str>,
    message: String,
    span: SourceSpan,
    snippet: &str,
    quick_fix: Option<QuickFix>,
) -> RuleFinding {
    let base = HierPath::new(module_name);
    let hier_path = if let Some(sig) = signal {
        base.join(sig)
    } else {
        base
    };
    let ast_fingerprint = compute_ast_fingerprint(meta.id, module_name, signal, snippet);
    RuleFinding {
        rule_id: meta.id.to_string(),
        rule_name: meta.name.to_string(),
        tier: meta.tier,
        severity: policy.effective_severity(meta),
        message,
        span,
        hier_path,
        signal: signal.map(ToString::to_string),
        ast_fingerprint,
        ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
        quick_fix,
    }
}
