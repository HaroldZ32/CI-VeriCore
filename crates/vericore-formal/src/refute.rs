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
    extract_identifiers, extract_if_condition, extract_module_region, is_ident_char,
    strip_comments_preserving_lines, strip_keyword_prefix,
};
use std::collections::{BTreeMap, BTreeSet};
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

    let signal_widths = collect_signal_width_info(&stripped);
    let mutually_exclusive_reason = detect_mutual_exclusion(&guards, &signal_widths);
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

fn detect_mutual_exclusion(
    guards: &[(String, String)],
    widths: &SignalWidthInfo,
) -> Option<String> {
    if guards.len() < 2 {
        return None;
    }
    for i in 0..guards.len() {
        for j in (i + 1)..guards.len() {
            let a = normalize_guard(&guards[i].1);
            let b = normalize_guard(&guards[j].1);
            if are_complementary_guards(&a, &b, widths) {
                return Some(format!(
                    "Loop edges '{}' (guard `{}`) and '{}' (guard `{}`) are mutually exclusive; combinational cycle is unsensitizable.",
                    guards[i].0, guards[i].1, guards[j].0, guards[j].1
                ));
            }
        }
    }
    None
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NegKind {
    Logical,
    Bitwise,
}

#[derive(Default, Debug)]
struct SignalWidthInfo {
    /// Signals explicitly declared as 1-bit scalars.
    one_bit: BTreeSet<String>,
    /// Signals explicitly declared as 1D packed vectors (so single-bit select `sig[k]` is 1-bit).
    packed_vectors: BTreeSet<String>,
    /// Signals declared with width != 1, parameterized/unknown width, custom typedef, or integer type.
    not_one_bit: BTreeSet<String>,
    /// Signals with unpacked array dimensions (so `arr[k]` may be multi-bit).
    unpacked_arrays: BTreeSet<String>,
}

impl SignalWidthInfo {
    fn is_proven_one_bit(&self, name: &str) -> bool {
        self.one_bit.contains(name)
            && !self.not_one_bit.contains(name)
            && !self.unpacked_arrays.contains(name)
    }

    fn is_proven_1d_packed(&self, name: &str) -> bool {
        (self.packed_vectors.contains(name) || self.is_proven_one_bit(name))
            && !self.unpacked_arrays.contains(name)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DeclWidthKind {
    OneBit,
    PackedVector1D,
    MultiOrUnknown,
}

fn collect_signal_width_info(stripped: &str) -> SignalWidthInfo {
    let mut info = SignalWidthInfo::default();

    // Normalize whitespace so multi-line module headers and declarations parse uniformly.
    let mut flat = String::with_capacity(stripped.len());
    for line in stripped.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('`') {
            continue;
        }
        flat.push_str(t);
        flat.push(' ');
    }

    // 1. Parse ANSI module port list `module name #(...) ( ... );` if present.
    let body_slice = if let Some(after_mod) = find_after_module_header_name(&flat) {
        let mut rest = after_mod.trim_start();
        // Skip optional `#(...)` parameter port list.
        if let Some(after_hash) = rest.strip_prefix('#') {
            let trimmed = after_hash.trim_start();
            if let Some((_, next_pos)) = extract_paren_group(trimmed, 0) {
                rest = trimmed[next_pos..].trim_start();
            }
        }
        if rest.starts_with('(')
            && let Some((port_list, next_pos)) = extract_paren_group(rest, 0)
        {
            parse_ansi_port_list(port_list, &mut info);
            let after_ports = rest[next_pos..].trim_start();
            after_ports.strip_prefix(';').unwrap_or(after_ports)
        } else if let Some((_, after_semi)) = rest.split_once(';') {
            after_semi
        } else {
            rest
        }
    } else {
        flat.as_str()
    };

    // 2. Parse module body declarations separated by `;`.
    for stmt in body_slice.split(';') {
        parse_decl_statement(stmt.trim(), &mut info);
    }

    info
}

fn find_after_module_header_name(flat: &str) -> Option<&str> {
    let mut rest = flat.trim_start();
    // Advance until `module` keyword.
    let bytes = rest.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if let Some(after_kw) = strip_keyword_prefix(&rest[pos..], "module") {
            rest = after_kw.trim_start();
            // Skip module identifier.
            let rb = rest.as_bytes();
            let mut i = 0;
            while i < rb.len() && is_ident_char(rb[i]) {
                i += 1;
            }
            if i > 0 {
                return Some(&rest[i..]);
            }
            return None;
        }
        pos += 1;
    }
    None
}

fn extract_paren_group(s: &str, open_idx: usize) -> Option<(&str, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(open_idx).copied() != Some(b'(') {
        return None;
    }
    let mut depth = 0i32;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((&s[open_idx + 1..idx], idx + 1));
            }
        }
    }
    None
}

fn extract_bracket_group(s: &str, open_idx: usize) -> Option<(&str, usize)> {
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

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut start = 0;
    for (i, b) in s.bytes().enumerate() {
        match b {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b',' if paren == 0 && bracket == 0 => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(s[start..].trim());
    parts
}

fn parse_ansi_port_list(port_list: &str, info: &mut SignalWidthInfo) {
    let mut inherited: Option<DeclWidthKind> = None;
    for item in split_top_level_commas(port_list) {
        if item.is_empty() {
            continue;
        }
        if let Some((kind, rest)) = parse_decl_prefix(item) {
            inherited = Some(kind);
            record_declarator(rest, kind, info);
        } else if let Some(kind) = inherited {
            record_declarator(item, kind, info);
        }
    }
}

fn parse_decl_statement(stmt: &str, info: &mut SignalWidthInfo) {
    if stmt.is_empty() {
        return;
    }
    let Some((kind, rest)) = parse_decl_prefix(stmt) else {
        return;
    };
    for decl in split_top_level_commas(rest) {
        record_declarator(decl, kind, info);
    }
}

fn parse_decl_prefix(raw: &str) -> Option<(DeclWidthKind, &str)> {
    let mut rest = raw.trim_start();
    let mut saw_decl_kw = false;
    let mut multi_int_type = false;

    loop {
        let mut matched = false;
        for kw in [
            "input", "output", "inout", "wire", "reg", "logic", "bit", "signed", "unsigned", "var",
            "tri", "uwire",
        ] {
            if let Some(r) = strip_keyword_prefix(rest, kw) {
                rest = r.trim_start();
                saw_decl_kw = true;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        for kw in [
            "int", "integer", "shortint", "longint", "byte", "time", "real",
        ] {
            if let Some(r) = strip_keyword_prefix(rest, kw) {
                rest = r.trim_start();
                saw_decl_kw = true;
                multi_int_type = true;
                matched = true;
                break;
            }
        }
        if !matched {
            break;
        }
    }

    if !saw_decl_kw {
        return None;
    }

    if multi_int_type {
        return Some((DeclWidthKind::MultiOrUnknown, rest));
    }

    // Consume all leading packed range groups `[hi:lo]` (e.g. `[1:0]` or `[1:0][3:0]`).
    let mut packed_dims: Vec<&str> = Vec::new();
    while rest.starts_with('[') {
        if let Some((inside, next_pos)) = extract_bracket_group(rest, 0) {
            packed_dims.push(inside.trim());
            rest = rest[next_pos..].trim_start();
        } else {
            return Some((DeclWidthKind::MultiOrUnknown, rest));
        }
    }

    // Check if there is a user-defined type name before the signal identifier
    // (e.g., `input my_t sel` or `input my_pkg::my_t sel`).
    if let Some((first_id, after_first)) = take_leading_ident(rest) {
        let mut trimmed_after = after_first.trim_start();
        if let Some(after_scope) = trimmed_after.strip_prefix("::")
            && let Some((_, after_type)) = take_leading_ident(after_scope.trim_start())
        {
            let var_rest = skip_brackets(after_type.trim_start());
            return Some((DeclWidthKind::MultiOrUnknown, var_rest));
        }
        trimmed_after = after_first.trim_start();
        if !first_id.is_empty()
            && !trimmed_after.is_empty()
            && (trimmed_after.starts_with('[')
                && packed_dims.is_empty()
                && take_leading_ident(skip_brackets(trimmed_after)).is_some()
                || take_leading_ident(trimmed_after).is_some())
        {
            // Custom typedef or parameterized type before variable name -> width unknown.
            let var_rest = skip_brackets(trimmed_after);
            return Some((DeclWidthKind::MultiOrUnknown, var_rest));
        }
    }

    let kind = if packed_dims.is_empty() {
        DeclWidthKind::OneBit
    } else if packed_dims.len() == 1 {
        if let Some((a, b)) = packed_dims[0].split_once(':')
            && let (Some(va), Some(vb)) = (eval_sv_const_int(a), eval_sv_const_int(b))
            && va == vb
        {
            DeclWidthKind::OneBit
        } else {
            DeclWidthKind::PackedVector1D
        }
    } else {
        DeclWidthKind::MultiOrUnknown
    };

    Some((kind, rest))
}

fn skip_brackets(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if s.starts_with('[')
            && let Some((_, next_pos)) = extract_bracket_group(s, 0)
        {
            s = &s[next_pos..];
            continue;
        }
        return s.trim_start();
    }
}

fn take_leading_ident(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    let mut i = 0;
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    Some((&s[..i], &s[i..]))
}

fn record_declarator(decl: &str, kind: DeclWidthKind, info: &mut SignalWidthInfo) {
    // Drop optional `= init_expr`.
    let before_eq = decl.split('=').next().unwrap_or("").trim();
    let Some((name, after_name)) = take_leading_ident(before_eq) else {
        return;
    };
    let has_unpacked = after_name.trim_start().starts_with('[');
    if has_unpacked {
        info.unpacked_arrays.insert(name.to_string());
        info.not_one_bit.insert(name.to_string());
        return;
    }
    match kind {
        DeclWidthKind::OneBit => {
            info.one_bit.insert(name.to_string());
        }
        DeclWidthKind::PackedVector1D => {
            info.packed_vectors.insert(name.to_string());
            info.not_one_bit.insert(name.to_string());
        }
        DeclWidthKind::MultiOrUnknown => {
            info.not_one_bit.insert(name.to_string());
        }
    }
}

fn is_atomic_unary_operand(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.starts_with('(') && s.ends_with(')') && is_outer_paren_pair(s) {
        return true;
    }
    // Allow chained unary prefix (`!`, `~`) on an atomic operand.
    if let Some(rest) = s.strip_prefix('!').or_else(|| s.strip_prefix('~')) {
        return is_atomic_unary_operand(rest);
    }
    let mut paren = 0i32;
    let mut bracket = 0i32;
    for b in s.bytes() {
        match b {
            b'(' => paren += 1,
            b')' => {
                paren -= 1;
                if paren < 0 {
                    return false;
                }
            }
            b'[' => bracket += 1,
            b']' => {
                bracket -= 1;
                if bracket < 0 {
                    return false;
                }
            }
            _ if paren > 0 || bracket > 0 => {}
            b if is_ident_char(b) || matches!(b, b'.' | b'\'') => {}
            _ => return false,
        }
    }
    paren == 0 && bracket == 0
}

fn strip_whole_negation(s: &str) -> Option<(NegKind, String)> {
    let (kind, raw_rest) = if let Some(r) = s.strip_prefix('!') {
        (NegKind::Logical, r)
    } else {
        let r = s.strip_prefix('~')?;
        // Reject reduction operators `~&`, `~|`, `~^` (not bitwise NOT).
        if r.starts_with('&') || r.starts_with('|') || r.starts_with('^') {
            return None;
        }
        (NegKind::Bitwise, r)
    };

    if !is_atomic_unary_operand(raw_rest) {
        return None;
    }
    Some((kind, normalize_guard(raw_rest)))
}

fn has_top_level_bool_op(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            _ if paren == 0 && bracket == 0 => {
                let two = bytes.get(i..i + 2);
                if matches!(two, Some(b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||")) {
                    return true;
                }
                if bytes[i] == b'<' || bytes[i] == b'>' {
                    let prev = if i > 0 { bytes[i - 1] } else { 0 };
                    let next = bytes.get(i + 1).copied().unwrap_or(0);
                    // Exclude shifts `<<` / `>>`.
                    if prev != bytes[i] && next != bytes[i] {
                        return true;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn has_top_level_or(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'|' if paren == 0 && bracket == 0 && bytes.get(i + 1) == Some(&b'|') => {
                return true;
            }
            _ => {}
        }
        i += 1;
    }
    false
}

fn is_proven_one_bit_expr(expr: &str, widths: &SignalWidthInfo) -> bool {
    let s = normalize_guard(expr);
    if s.is_empty() {
        return false;
    }

    // 1. Plain identifier declared as 1-bit scalar.
    if s.bytes().all(is_ident_char) && !(s.as_bytes()[0].is_ascii_digit()) {
        return widths.is_proven_one_bit(&s);
    }

    // 2. Explicit 1-bit literal (`1'b0`, `1'b1`, `1'd0`, `1'd1`, `1'h0`, `1'h1`).
    let lower = s.to_ascii_lowercase().replace('_', "");
    if matches!(
        lower.as_str(),
        "1'b0" | "1'b1" | "1'd0" | "1'd1" | "1'h0" | "1'h1"
    ) {
        return true;
    }

    // 3. Single-bit select `ident[idx]` on a proven 1D packed vector or 1-bit signal (no slice `:`).
    if let Some((base, rest)) = take_leading_ident(&s)
        && rest.starts_with('[')
        && let Some((inside, end_pos)) = extract_bracket_group(rest, 0)
        && end_pos == rest.len()
        && !inside.is_empty()
        && !inside.contains(':')
        && widths.is_proven_1d_packed(base)
    {
        return true;
    }

    // 4. Whole-expression logical negation `!x` or reduction `&x` / `|x` / `^x` / `~&x` / `~|x` / `~^x` / `^~x`.
    if let Some(rest) = s
        .strip_prefix('!')
        .or_else(|| s.strip_prefix("~&"))
        .or_else(|| s.strip_prefix("~|"))
        .or_else(|| s.strip_prefix("~^"))
        .or_else(|| s.strip_prefix("^~"))
        .or_else(|| s.strip_prefix('&'))
        .or_else(|| s.strip_prefix('|'))
        .or_else(|| s.strip_prefix('^'))
        && is_atomic_unary_operand(rest)
    {
        return true;
    }

    // 5. Top-level comparison or logical boolean operator always evaluates to 1 bit in SV.
    has_top_level_bool_op(&s)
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

fn are_complementary_guards(a: &str, b: &str, widths: &SignalWidthInfo) -> bool {
    // Check direct whole-expression negation:
    // - Logical negation (`!x` / `!(x)`) is complementary to `x` for any bit width.
    // - Bitwise negation (`~x` / `~(x)`) is complementary to `x` ONLY when `x` is proven 1-bit wide.
    if let Some((kind, na)) = strip_whole_negation(a)
        && na == b
        && (kind == NegKind::Logical || is_proven_one_bit_expr(&na, widths))
    {
        return true;
    }
    if let Some((kind, nb)) = strip_whole_negation(b)
        && nb == a
        && (kind == NegKind::Logical || is_proven_one_bit_expr(&nb, widths))
    {
        return true;
    }

    // Check disjoint constant equality on the same selector ONLY when both RHS values evaluate to
    // known, demonstrably unequal SystemVerilog integer constants (e.g., `mode==2'd0` vs `mode==2'd1`,
    // never `mode==1'b0` vs `mode==1'd0` or non-constant `mode==x` vs `mode==y`).
    if let (Some((va, ca)), Some((vb, cb))) = (a.split_once("=="), b.split_once("=="))
        && va == vb
        && !va.is_empty()
        && !has_top_level_or(va)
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
