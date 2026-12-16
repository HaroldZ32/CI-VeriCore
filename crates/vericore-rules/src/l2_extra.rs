//! Additional Milestone 2 L2 X-propagation and pre/post-synthesis consistency checks:
//! - `VC-L2-SYNTH-OFF-PRAGMA`
//! - `VC-L2-CASEZ-WITH-X`
//! - `VC-L2-TWO-STATE-PORT`
//! - `VC-L2-X-COMPARISON`
//! - `VC-L2-SENSITIVITY-LIST`

use crate::catalog::lookup_rule;
use crate::config::PolicyConfig;
use crate::finding::{RuleFinding, compute_ast_fingerprint};
use crate::vhdl_scan::{evaluate_vhdl_m2_l2_rules, is_vhdl_path};
use std::collections::HashSet;
use vericore_ir::{HierPath, LogicValueKind, ModuleIr, SourceSpan};

/// Evaluates the 5 Milestone 2 L2 X-propagation & sim/synth consistency checks for `ir`.
pub(crate) fn evaluate_m2_l2_rules(
    ir: &ModuleIr,
    source: Option<&str>,
    src_lines: &[&str],
    policy: &PolicyConfig,
    out: &mut Vec<RuleFinding>,
) {
    // 58. VC-L2-TWO-STATE-PORT: module boundary port using 2-state type (bit/int/byte/...).
    if let Some(meta) = lookup_rule("VC-L2-TWO-STATE-PORT")
        && policy.is_rule_enabled(meta)
    {
        for port in &ir.ilm.ports {
            if port.logic_kind == LogicValueKind::TwoState {
                let snippet = src_lines
                    .get(port.span.start_line.saturating_sub(1) as usize)
                    .copied()
                    .unwrap_or(&port.type_text);
                let fp =
                    compute_ast_fingerprint(meta.id, &ir.module_name, Some(&port.name), snippet);
                out.push(RuleFinding {
                    rule_id: meta.id.to_string(),
                    rule_name: meta.name.to_string(),
                    tier: meta.tier,
                    severity: policy.effective_severity(meta),
                    message: format!(
                        "Boundary port '{}' uses 2-state type '{}' which silently drops X/Z states.",
                        port.name, port.type_text
                    ),
                    span: port.span.clone(),
                    hier_path: HierPath::new(&ir.module_name).join(&port.name),
                    signal: Some(port.name.clone()),
                    ast_fingerprint: fp,
                    ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                    quick_fix: None,
                });
            }
        }
    }

    let Some(src) = source else {
        return;
    };

    if is_vhdl_path(&ir.source_file) {
        evaluate_vhdl_m2_l2_rules(ir, src, policy, out);
        return;
    }

    let mod_lines = extract_module_lines(src_lines, ir);

    // 56. VC-L2-SYNTH-OFF-PRAGMA: detect translate_off / synthesis off / full_case / parallel_case.
    if let Some(meta) = lookup_rule("VC-L2-SYNTH-OFF-PRAGMA")
        && policy.is_rule_enabled(meta)
    {
        for &(line_no, line) in &mod_lines {
            if !line.contains('/') {
                continue;
            }
            let Some((_, comment)) = line.split_once("//").or_else(|| line.split_once("/*")) else {
                continue;
            };
            let comment_part = comment.to_ascii_lowercase();
            let pragma_hit = if comment_part.contains("translate_off") {
                Some("translate_off")
            } else if comment_part.contains("synthesis")
                && (comment_part.contains(" off")
                    || comment_part.contains("full_case")
                    || comment_part.contains("parallel_case"))
            {
                Some("synthesis pragma")
            } else if comment_part.contains("synopsys")
                && (comment_part.contains("full_case")
                    || comment_part.contains("parallel_case")
                    || comment_part.contains("translate_off"))
            {
                Some("synopsys pragma")
            } else {
                None
            };
            if let Some(kind) = pragma_hit {
                let fp = compute_ast_fingerprint(meta.id, &ir.module_name, None, line);
                out.push(RuleFinding {
                    rule_id: meta.id.to_string(),
                    rule_name: meta.name.to_string(),
                    tier: meta.tier,
                    severity: policy.effective_severity(meta),
                    message: format!(
                        "Synthesis directive ({kind}) can hide simulation vs post-synthesis mismatches."
                    ),
                    span: SourceSpan::clamped(
                        &ir.source_file,
                        line_no,
                        1,
                        line_no,
                        line.len().max(1) as u32,
                    ),
                    hier_path: HierPath::new(&ir.module_name),
                    signal: None,
                    ast_fingerprint: fp,
                    ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                    quick_fix: None,
                });
            }
        }
    }

    // 57. VC-L2-CASEZ-WITH-X: lexical fallback inside `casez (...) ... endcase` for `'x` / `'X` branch items.
    if let Some(meta) = lookup_rule("VC-L2-CASEZ-WITH-X")
        && policy.is_rule_enabled(meta)
    {
        let mut in_casez = false;
        for &(line_no, line) in &mod_lines {
            if !in_casez && !line.contains("casez") {
                continue;
            }
            let code = strip_line_comment(line);
            let trimmed = code.trim();
            if has_keyword(trimmed, "casez") {
                in_casez = true;
                continue;
            }
            if has_keyword(trimmed, "endcase") {
                in_casez = false;
                continue;
            }
            if in_casez
                && let Some((lhs_pat, _)) = trimmed.split_once(':')
                && has_x_literal(lhs_pat)
            {
                let fp = compute_ast_fingerprint(meta.id, &ir.module_name, None, trimmed);
                out.push(RuleFinding {
                    rule_id: meta.id.to_string(),
                    rule_name: meta.name.to_string(),
                    tier: meta.tier,
                    severity: policy.effective_severity(meta),
                    message: "casez branch pattern contains explicit 'x'; use '?' or 'z' for don't-care bits.".to_string(),
                    span: SourceSpan::clamped(
                        &ir.source_file,
                        line_no,
                        1,
                        line_no,
                        line.len().max(1) as u32,
                    ),
                    hier_path: HierPath::new(&ir.module_name),
                    signal: None,
                    ast_fingerprint: fp,
                    ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                    quick_fix: None,
                });
            }
        }
    }

    // 59. VC-L2-X-COMPARISON: `==` or `!=` against an explicit `'x` / `'z` literal (not `===`/`!==`).
    if let Some(meta) = lookup_rule("VC-L2-X-COMPARISON")
        && policy.is_rule_enabled(meta)
    {
        for &(line_no, line) in &mod_lines {
            if !line.contains('\'') {
                continue;
            }
            let code = strip_line_comment(line);
            if has_logical_eq_with_xz(code) {
                let fp = compute_ast_fingerprint(meta.id, &ir.module_name, None, code.trim());
                out.push(RuleFinding {
                    rule_id: meta.id.to_string(),
                    rule_name: meta.name.to_string(),
                    tier: meta.tier,
                    severity: policy.effective_severity(meta),
                    message: "Logical equality ('==' / '!=') with an X/Z literal always evaluates to X; avoid X comparisons in RTL.".to_string(),
                    span: SourceSpan::clamped(
                        &ir.source_file,
                        line_no,
                        1,
                        line_no,
                        line.len().max(1) as u32,
                    ),
                    hier_path: HierPath::new(&ir.module_name),
                    signal: None,
                    ast_fingerprint: fp,
                    ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                    quick_fix: None,
                });
            }
        }
    }

    // 60. VC-L2-SENSITIVITY-LIST: explicit combinational `always @(a or b)` missing a read signal!
    if let Some(meta) = lookup_rule("VC-L2-SENSITIVITY-LIST")
        && policy.is_rule_enabled(meta)
    {
        check_incomplete_sensitivity_lists(ir, &mod_lines, meta, policy, out);
    }
}

fn check_incomplete_sensitivity_lists(
    ir: &ModuleIr,
    mod_lines: &[(u32, &str)],
    meta: &'static crate::catalog::RuleMetadata,
    policy: &PolicyConfig,
    out: &mut Vec<RuleFinding>,
) {
    // Large structural modules often have no explicit combinational sensitivity list.
    let known_signals = std::cell::LazyCell::new(|| {
        ir.ilm
            .ports
            .iter()
            .map(|p| p.name.as_str())
            .chain(ir.nets.iter().map(|n| n.name.as_str()))
            .collect::<HashSet<&str>>()
    });

    let mut idx = 0usize;
    while idx < mod_lines.len() {
        let (line_no, line) = mod_lines[idx];
        if !line.trim_start().starts_with("always") {
            idx += 1;
            continue;
        }
        let code = strip_line_comment(line).trim();
        if !code.starts_with("always_comb")
            && !code.starts_with("always_ff")
            && !code.starts_with("always_latch")
            && let Some(at_pos) = code.find("@(")
            && let Some(close_rel) = code[at_pos + 2..].find(')')
        {
            let sens = code[at_pos + 2..at_pos + 2 + close_rel].trim();
            // Skip `@(*)` and sequential `@(posedge/negedge ...)`.
            if sens == "*"
                || sens.contains("posedge")
                || sens.contains("negedge")
                || sens.is_empty()
            {
                idx += 1;
                continue;
            }
            let listed: HashSet<String> = extract_idents(sens)
                .into_iter()
                .filter(|t| t != "or")
                .collect();

            // Scan the block body (`begin` .. matching `end`, or single statement).
            let mut body_reads: HashSet<String> = HashSet::new();
            let mut depth = 0i32;
            let mut started_begin = false;
            let mut scan = idx;
            while scan < mod_lines.len() {
                let (_, b_raw) = mod_lines[scan];
                let b_code = strip_line_comment(b_raw);
                let effective = if scan == idx {
                    &b_code[at_pos + 2 + close_rel + 1..]
                } else {
                    b_code
                };
                for tok in extract_idents(effective) {
                    if tok == "begin" {
                        depth += 1;
                        started_begin = true;
                    } else if tok == "end" {
                        depth -= 1;
                    }
                }
                collect_rhs_and_cond_reads(effective, &known_signals, &mut body_reads);
                if started_begin {
                    if depth <= 0 {
                        break;
                    }
                } else if effective.contains(';') {
                    break;
                }
                scan += 1;
            }

            let mut missing: Vec<String> = body_reads
                .into_iter()
                .filter(|s| !listed.contains(s))
                .collect();
            missing.sort();

            if !missing.is_empty() {
                let first_sig = missing[0].clone();
                let fp = compute_ast_fingerprint(meta.id, &ir.module_name, Some(&first_sig), code);
                out.push(RuleFinding {
                    rule_id: meta.id.to_string(),
                    rule_name: meta.name.to_string(),
                    tier: meta.tier,
                    severity: policy.effective_severity(meta),
                    message: format!(
                        "Explicit combinational sensitivity list omits read signal(s): {}; prefer 'always_comb'.",
                        missing.join(", ")
                    ),
                    span: SourceSpan::clamped(
                        &ir.source_file,
                        line_no,
                        1,
                        line_no,
                        line.len().max(1) as u32,
                    ),
                    hier_path: HierPath::new(&ir.module_name).join(&first_sig),
                    signal: Some(first_sig),
                    ast_fingerprint: fp,
                    ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                    quick_fix: None,
                });
            }
            idx = scan + 1;
            continue;
        }
        idx += 1;
    }
}

fn collect_rhs_and_cond_reads(
    line: &str,
    known_signals: &HashSet<&str>,
    reads: &mut HashSet<String>,
) {
    let trimmed = line.trim();
    if let Some((_lhs, rhs)) = split_assignment_rhs(trimmed) {
        for id in extract_idents(rhs) {
            if known_signals.contains(id.as_str()) {
                reads.insert(id);
            }
        }
    } else {
        // Condition lines (`if (sel)`, `case (op)`): every known signal identifier is a read.
        for id in extract_idents(trimmed) {
            if known_signals.contains(id.as_str()) {
                reads.insert(id);
            }
        }
    }
}

fn split_assignment_rhs(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = bytes.get(i + 1).copied().unwrap_or(0);
            if matches!(prev, b'=' | b'!' | b'>' | b'<') || next == b'=' {
                continue;
            }
            return Some((&line[..i], &line[i + 1..]));
        }
    }
    None
}

fn extract_module_lines<'a>(lines: &[&'a str], ir: &ModuleIr) -> Vec<(u32, &'a str)> {
    let mut out = Vec::new();
    let mut in_mod = false;
    let module_name = &ir.module_name;
    let first = ir.span.start_line.saturating_sub(1) as usize;
    let start = if lines
        .get(first)
        .is_some_and(|line| is_module_decl(line.trim(), module_name))
    {
        first
    } else {
        0
    };
    for (idx, &line) in lines.iter().enumerate().skip(start) {
        let line_no = (idx + 1) as u32;
        if !in_mod {
            if is_module_decl(strip_line_comment(line).trim(), module_name) {
                in_mod = true;
                out.push((line_no, line));
            }
            continue;
        }
        out.push((line_no, line));
        if line.contains("endmodule") && has_keyword(strip_line_comment(line).trim(), "endmodule") {
            break;
        }
    }
    out
}

fn is_module_decl(trimmed: &str, module_name: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("module") else {
        return false;
    };
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let after = rest.trim_start();
    let name: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    name == module_name
}

fn strip_line_comment(line: &str) -> &str {
    line.split_once("//").map_or(line, |(l, _)| l)
}

fn has_keyword(text: &str, kw: &str) -> bool {
    extract_idents(text).iter().any(|t| t == kw)
}

fn has_x_literal(text: &str) -> bool {
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'\'' {
            let mut j = i + 1;
            if j < bytes.len() && matches!(bytes[j], b's' | b'S') {
                j += 1;
            }
            if j < bytes.len()
                && matches!(
                    bytes[j],
                    b'b' | b'B' | b'h' | b'H' | b'o' | b'O' | b'd' | b'D'
                )
            {
                j += 1;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'?')
                {
                    if matches!(bytes[j], b'x' | b'X') {
                        return true;
                    }
                    j += 1;
                }
            } else if j < bytes.len() && matches!(bytes[j], b'x' | b'X') {
                return true;
            }
        }
    }
    false
}

fn has_xz_literal(text: &str) -> bool {
    if has_x_literal(text) {
        return true;
    }
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'\'' {
            let mut j = i + 1;
            if j < bytes.len() && matches!(bytes[j], b's' | b'S') {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b'b' | b'B' | b'h' | b'H' | b'o' | b'O') {
                j += 1;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'?')
                {
                    if matches!(bytes[j], b'z' | b'Z') {
                        return true;
                    }
                    j += 1;
                }
            } else if j < bytes.len() && matches!(bytes[j], b'z' | b'Z') {
                return true;
            }
        }
    }
    false
}

fn has_logical_eq_with_xz(code: &str) -> bool {
    let bytes = code.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        let is_eq = bytes[i] == b'=' && bytes[i + 1] == b'=';
        let is_ne = bytes[i] == b'!' && bytes[i + 1] == b'=';
        if !is_eq && !is_ne {
            continue;
        }
        // Exclude `===`, `!==`, `==?`, `!=?`.
        let next = bytes.get(i + 2).copied().unwrap_or(0);
        let prev = if i > 0 { bytes[i - 1] } else { 0 };
        if matches!(next, b'=' | b'?') || matches!(prev, b'=' | b'!') {
            continue;
        }
        let left_win = &code[i.saturating_sub(24)..i];
        let right_win = &code[i + 2..(i + 26).min(code.len())];
        if has_xz_literal(left_win) || has_xz_literal(right_win) {
            return true;
        }
    }
    false
}

fn extract_idents(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            if i > 0 && bytes[i - 1] == b'\'' {
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                continue;
            }
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(text[start..i].to_string());
        } else {
            i += 1;
        }
    }
    out
}
