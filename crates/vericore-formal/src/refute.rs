//! Bounded formal false-positive refutation for static L3 findings (e.g., false `CombLoop` & dead branches).
//!
//! Performs two stages:
//! 1. **Fast symbolic guard contradiction analysis**: immediately refutes classic mutually-exclusive
//!    combinational mux loops (`if (sel) a = b; else b = a;` or `case (mode)` disjoint arms) in
//!    microseconds without even needing an external solver.
//! 2. **Bounded solver sensitization query**: when an external formal toolchain is available,
//!    synthesizes a formal safety assertion `assert (!(guard_1 && guard_2 && ...))` to prove
//!    whether the loop guards can be simultaneously sensitized.

use crate::config::{
    FormalConfig, FormalPropertyKind, FormalRefutation, PropertyCheckMode, RefutationVerdict,
    StaticFindingCandidate, SynthesizedProperty,
};
use crate::fsm::{
    extract_identifiers, extract_if_condition, extract_module_region,
    strip_comments_preserving_lines,
};
use std::collections::BTreeMap;
use vericore_ir::SourceSpan;

/// Extracts guard predicates controlling assignments to signals mentioned in a suspected `CombLoop`.
#[derive(Clone, Debug)]
pub struct LoopGuardContext {
    pub signal_guards: BTreeMap<String, Vec<String>>,
    pub combined_sensitization_expr: Option<String>,
    pub mutually_exclusive_reason: Option<String>,
}

/// Analyzes the controlling guards of a suspected static `CombLoop` inside `source_text`.
#[must_use]
pub fn analyze_comb_loop_guards(
    source_text: &str,
    candidate: &StaticFindingCandidate,
) -> LoopGuardContext {
    let mod_name = candidate.hier_path.split('.').next().unwrap_or_default();
    let stripped_full = strip_comments_preserving_lines(source_text);
    let stripped = extract_module_region(&stripped_full, mod_name);
    let mut target_signals = Vec::new();
    if let Some(sig) = &candidate.signal {
        target_signals.push(sig.clone());
    }
    // Also harvest identifiers mentioned in the L3 CombLoop detail string (e.g., `a -> b -> a`).
    for tok in extract_identifiers(&candidate.detail) {
        if !matches!(
            tok,
            "CombLoop"
                | "Combinational"
                | "combinational"
                | "loop"
                | "detected"
                | "bits"
                | "cycle"
                | "via"
                | "top"
        ) && !target_signals.iter().any(|s| s == tok)
        {
            target_signals.push(tok.to_string());
        }
    }

    let mut signal_guards: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut guard_stack: Vec<(i32, String)> = Vec::new();
    let mut last_if_cond: Option<String> = None;
    let mut brace_depth: i32 = 0;

    for raw_line in stripped.lines() {
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }

        // Maintain simple begin/end lexical guard stack.
        if let Some(cond) = extract_if_condition(t) {
            let is_else_if = t.starts_with("else");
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
            let push_depth = brace_depth + i32::from(t.contains("begin"));
            guard_stack.push((push_depth, full_cond));
        } else if t.starts_with("else")
            && let Some(prev) = last_if_cond.clone()
        {
            let push_depth = brace_depth + i32::from(t.contains("begin"));
            guard_stack.push((push_depth, format!("!({prev})")));
        }

        if t.contains("begin") {
            brace_depth += 1;
        }

        // Check assignments (`sig = ...` or `assign sig = ...`) on this line.
        let active_guard = if guard_stack.is_empty() {
            None
        } else {
            Some(
                guard_stack
                    .iter()
                    .map(|(_, g)| format!("({g})"))
                    .collect::<Vec<_>>()
                    .join(" && "),
            )
        };

        for stmt in t.split(';') {
            let s = stmt
                .trim()
                .strip_prefix("assign")
                .map(str::trim)
                .unwrap_or(stmt.trim());
            if let Some((lhs, rhs)) = split_blocking_or_cont_eq(s) {
                let lhs_id = lhs
                    .split('[')
                    .next()
                    .unwrap_or("")
                    .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .find(|x| !x.is_empty())
                    .unwrap_or("");
                if !lhs_id.is_empty() && target_signals.iter().any(|ts| ts == lhs_id) {
                    // Check ternary MUX guard on RHS (`sel ? other : const`) as well.
                    if let Some(g) = extract_ternary_dep_guard(rhs, &target_signals) {
                        let combined = match &active_guard {
                            Some(ag) => format!("({ag}) && ({g})"),
                            None => g,
                        };
                        signal_guards
                            .entry(lhs_id.to_string())
                            .or_default()
                            .push(combined);
                    } else if let Some(ag) = &active_guard {
                        signal_guards
                            .entry(lhs_id.to_string())
                            .or_default()
                            .push(ag.clone());
                    }
                }
            }
        }

        if t.contains("end") && !t.contains("endmodule") && !t.contains("endcase") {
            brace_depth = (brace_depth - 1).max(0);
            while let Some((d, _)) = guard_stack.last() {
                if *d > brace_depth {
                    guard_stack.pop();
                } else {
                    break;
                }
            }
        } else if !t.contains("begin")
            && (extract_if_condition(t).is_some() || t.starts_with("else"))
            && t.contains(';')
        {
            // Single-line `if (sel) a = b;` or `else b = a;`: pop immediately after the statement.
            guard_stack.pop();
        }
    }

    // Collect one representative guard per participating signal.
    let mut guards: Vec<(String, String)> = Vec::new();
    for (sig, gs) in &signal_guards {
        if !gs.is_empty() {
            let disjoined = if gs.len() == 1 {
                gs[0].clone()
            } else {
                gs.iter()
                    .map(|g| format!("({g})"))
                    .collect::<Vec<_>>()
                    .join(" || ")
            };
            guards.push((sig.clone(), disjoined));
        }
    }

    let mutually_exclusive_reason = detect_mutual_exclusion(&guards);
    let combined_sensitization_expr = if guards.len() >= 2 {
        Some(
            guards
                .iter()
                .map(|(_, g)| format!("({g})"))
                .collect::<Vec<_>>()
                .join(" && "),
        )
    } else {
        None
    };

    LoopGuardContext {
        signal_guards,
        combined_sensitization_expr,
        mutually_exclusive_reason,
    }
}

/// Attempts fast symbolic refutation of a static L3 candidate and optionally emits a formal
/// sensitization property for solver verification when static guard checks are inconclusive.
#[must_use]
pub fn plan_static_refutation(
    source_text: &str,
    candidate: &StaticFindingCandidate,
    prop_seq: usize,
) -> (Option<FormalRefutation>, Option<SynthesizedProperty>) {
    if candidate.rule_id == "VC-L3-COMB-LOOP" {
        let ctx = analyze_comb_loop_guards(source_text, candidate);
        if let Some(reason) = ctx.mutually_exclusive_reason {
            return (
                Some(FormalRefutation {
                    target_rule_id: candidate.rule_id.clone(),
                    hier_path: candidate.hier_path.clone(),
                    signal: candidate.signal.clone(),
                    verdict: RefutationVerdict::RefutedFalsePositive,
                    method: "symbolic_guard_contradiction".to_string(),
                    reason,
                    counterexample: None,
                }),
                None,
            );
        }
        if let Some(sens_expr) = ctx.combined_sensitization_expr {
            let prop = SynthesizedProperty {
                id: format!("vc_prop_refute_loop_{prop_seq}"),
                kind: FormalPropertyKind::CombLoopRefutation,
                check_mode: PropertyCheckMode::SafetyAssert,
                rule_id: None,
                expression: format!("!({sens_expr})"),
                description: format!(
                    "Bounded sensitization check for static {} on '{}'",
                    candidate.rule_id, candidate.hier_path
                ),
                signal: candidate.signal.clone(),
                span: candidate.span.clone(),
            };
            return (None, Some(prop));
        }
    }

    (
        Some(FormalRefutation {
            target_rule_id: candidate.rule_id.clone(),
            hier_path: candidate.hier_path.clone(),
            signal: candidate.signal.clone(),
            verdict: RefutationVerdict::Inconclusive,
            method: "no_controlling_guards_found".to_string(),
            reason: "No mutually exclusive guard structure detected for refutation.".to_string(),
            counterexample: None,
        }),
        None,
    )
}

/// Helper to build a default `StaticFindingCandidate` from a source span & rule ID.
#[must_use]
pub fn comb_loop_candidate(
    hier_path: impl Into<String>,
    signal: Option<String>,
    span: SourceSpan,
    detail: impl Into<String>,
) -> StaticFindingCandidate {
    StaticFindingCandidate {
        rule_id: "VC-L3-COMB-LOOP".to_string(),
        hier_path: hier_path.into(),
        signal,
        span,
        detail: detail.into(),
    }
}

/// Checks whether a refutation config requires external solver dispatch.
#[must_use]
pub fn should_dispatch_solver_refutation(
    cfg: &FormalConfig,
    props: &[SynthesizedProperty],
) -> bool {
    cfg.max_depth > 0 && !props.is_empty()
}

fn detect_mutual_exclusion(guards: &[(String, String)]) -> Option<String> {
    if guards.len() < 2 {
        return None;
    }
    for i in 0..guards.len() {
        for j in (i + 1)..guards.len() {
            let a = normalize_guard(&guards[i].1);
            let b = normalize_guard(&guards[j].1);
            if are_complementary_guards(&a, &b) {
                return Some(format!(
                    "Loop edges '{}' (guard `{}`) and '{}' (guard `{}`) are mutually exclusive; combinational cycle is unsensitizable.",
                    guards[i].0, guards[i].1, guards[j].0, guards[j].1
                ));
            }
        }
    }
    None
}

fn normalize_guard(g: &str) -> String {
    let mut s = g.trim().to_string();
    loop {
        if s.starts_with('(') && s.ends_with(')') && is_outer_paren_pair(&s) {
            s = s[1..s.len() - 1].trim().to_string();
        } else {
            break;
        }
    }
    s.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn is_outer_paren_pair(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 && i + 1 < bytes.len() {
                return false;
            }
        }
    }
    depth == 0
}

fn are_complementary_guards(a: &str, b: &str) -> bool {
    // Check direct boolean negation: `x` vs `!x` / `~x` / `!(x)`.
    let strip_neg = |s: &str| -> Option<String> {
        let rest = s.strip_prefix('!').or_else(|| s.strip_prefix('~'))?;
        Some(normalize_guard(rest))
    };

    if let Some(na) = strip_neg(a)
        && na == b
    {
        return true;
    }
    if let Some(nb) = strip_neg(b)
        && nb == a
    {
        return true;
    }

    // Check disjoint constant equality on the same selector ONLY when both RHS values evaluate to
    // known, demonstrably unequal SystemVerilog integer constants (e.g., `mode==2'd0` vs `mode==2'd1`,
    // never `mode==1'b0` vs `mode==1'd0` or non-constant `mode==x` vs `mode==y`).
    if let (Some((va, ca)), Some((vb, cb))) = (a.split_once("=="), b.split_once("=="))
        && va == vb
        && !va.is_empty()
        && let (Some(val_a), Some(val_b)) = (eval_sv_const_int(ca), eval_sv_const_int(cb))
        && val_a != val_b
    {
        return true;
    }

    false
}

/// Evaluates a pure SystemVerilog constant integer literal (`0`, `1'b0`, `1'd0`, `8'hFF`, `'0`, `'1`).
/// Returns `None` for any non-constant expression, identifier, or X/Z literal.
fn eval_sv_const_int(raw: &str) -> Option<i128> {
    let s = normalize_guard(raw);
    if s.is_empty() {
        return None;
    }
    if s == "'0" {
        return Some(0);
    }
    if s == "'1" {
        return Some(1);
    }
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if let Ok(v) = clean.parse::<i128>() {
        return Some(v);
    }
    let (size_part, rest) = clean.split_once('\'')?;
    if !size_part.is_empty() && !size_part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let lower = rest.to_ascii_lowercase();
    let lower = lower.strip_prefix('s').unwrap_or(&lower);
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
    if digits.is_empty() {
        return None;
    }
    i128::from_str_radix(digits, radix).ok()
}

fn split_blocking_or_cont_eq(s: &str) -> Option<(&str, &str)> {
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

fn extract_ternary_dep_guard(rhs: &str, target_signals: &[String]) -> Option<String> {
    let (cond, rest) = rhs.split_once('?')?;
    let (t_br, f_br) = rest.split_once(':')?;
    let t_refs = extract_identifiers(t_br)
        .iter()
        .any(|id| target_signals.iter().any(|ts| ts == id));
    let f_refs = extract_identifiers(f_br)
        .iter()
        .any(|id| target_signals.iter().any(|ts| ts == id));
    if t_refs && !f_refs {
        Some(cond.trim().to_string())
    } else if f_refs && !t_refs {
        Some(format!("!({})", cond.trim()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refutes_mutually_exclusive_false_comb_loop() {
        let sv = r#"
module false_loop (
    input  logic       sel,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = sel ? b : din;
    assign b = (!sel) ? a : din;
endmodule
"#;
        let cand = comb_loop_candidate(
            "false_loop.a",
            Some("a".to_string()),
            SourceSpan::new("false_loop.sv", 8, 1, 8, 20).expect("span"),
            "Combinational loop detected: a -> b -> a",
        );
        let (refutation, prop) = plan_static_refutation(sv, &cand, 0);
        assert!(prop.is_none());
        let r = refutation.expect("symbolic refutation");
        assert_eq!(r.verdict, RefutationVerdict::RefutedFalsePositive);
        assert!(r.reason.contains("mutually exclusive"));
    }

    #[test]
    fn emits_solver_property_when_loop_guards_are_independent() {
        let sv = r#"
module real_gated_loop (
    input  logic       en_a,
    input  logic       en_b,
    input  logic [7:0] din,
    output logic [7:0] a,
    output logic [7:0] b
);
    assign a = en_a ? b : din;
    assign b = en_b ? a : din;
endmodule
"#;
        let cand = comb_loop_candidate(
            "real_gated_loop.a",
            Some("a".to_string()),
            SourceSpan::new("real_gated_loop.sv", 9, 1, 9, 20).expect("span"),
            "Combinational loop detected: a -> b -> a",
        );
        let (refutation, prop) = plan_static_refutation(sv, &cand, 0);
        assert!(refutation.is_none());
        let p = prop.expect("solver sensitization property");
        assert_eq!(p.kind, FormalPropertyKind::CombLoopRefutation);
        assert!(p.expression.contains("en_a"));
        assert!(p.expression.contains("en_b"));
    }
}
