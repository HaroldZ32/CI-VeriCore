//! Robust industrial FSM extractor and static + formal reachability/deadlock analyzer.
//!
//! Recognizes:
//! - SystemVerilog `typedef enum` FSMs
//! - Verilog-2001 `localparam` / `parameter` binary, Gray, and one-hot FSMs
//! - 1-process (`always_ff` / `always @(posedge clk)`), 2-process (`state <= next_state` + comb `case`),
//!   and reverse-case one-hot (`case (1'b1)`) styles, including FSMs with auxiliary counters and guards.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use vericore_ir::SourceSpan;

/// Coding style classification of an extracted FSM.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FsmStyle {
    OneProcess,
    TwoProcess,
    OneHotReverseCase,
}

/// A declared state belonging to an FSM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsmStateInfo {
    pub name: String,
    pub value_expr: String,
    pub span: SourceSpan,
}

/// A directed transition extracted between two FSM states.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsmTransition {
    pub from_state: String,
    pub to_state: String,
    pub guard_expr: Option<String>,
    pub span: SourceSpan,
}

/// Complete extracted descriptor for one FSM inside a module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsmDescriptor {
    pub module_name: String,
    pub state_reg: String,
    pub next_state_var: Option<String>,
    pub reset_state: Option<String>,
    pub style: FsmStyle,
    pub states: Vec<FsmStateInfo>,
    pub transitions: Vec<FsmTransition>,
    /// States unreachable from `reset_state` via syntactic transition graph BFS.
    pub static_unreachable_states: Vec<String>,
    /// Reachable states with no outgoing transition to any other state (`to_state != from_state`).
    pub static_deadlock_states: Vec<String>,
}

/// Returns `true` if `source_file` has a VHDL extension (`.vhd` / `.vhdl`).
pub(crate) fn is_vhdl_source(source_file: &str) -> bool {
    let low = source_file.to_ascii_lowercase();
    low.ends_with(".vhd") || low.ends_with(".vhdl")
}

/// Extracts all industrial-style FSMs from a module's SystemVerilog, Verilog, or VHDL source text.
#[must_use]
pub fn extract_fsms(module_name: &str, source_file: &str, source_text: &str) -> Vec<FsmDescriptor> {
    if is_vhdl_source(source_file) {
        return extract_vhdl_fsms(module_name, source_file, source_text);
    }
    let stripped_full = strip_comments_preserving_lines(source_text);
    let stripped = extract_module_region(&stripped_full, module_name);

    // 1. Collect enum types & their state enumerators.
    let enum_types = parse_enum_types(&stripped, source_file);
    // 2. Collect localparam/parameter constants (including multi-line lists) as candidate state encodings.
    let param_consts = parse_param_constants(&stripped, source_file);
    // 3. Collect variables declared with an enum type (`state_t state, next_state;`).
    let enum_vars = parse_enum_typed_vars(&stripped, &enum_types);
    // 4. Find sequential state update links (`state <= next_state;`) and reset states (`if (!rst_n) state <= IDLE;`).
    let mut known_consts: BTreeSet<String> = param_consts.keys().cloned().collect();
    for states in enum_types.values() {
        for s in states {
            known_consts.insert(s.name.clone());
        }
    }
    let (next_links, reset_assignments) = parse_sequential_state_links(&stripped, &known_consts);
    // 5. Extract all `case (...) ... endcase` blocks.
    let case_blocks = parse_case_blocks(&stripped);

    let mut fsms = Vec::new();
    let mut seen_state_regs = BTreeSet::new();

    for cb in &case_blocks {
        let is_reverse_one_hot = cb.expr_trimmed == "1'b1" || cb.expr_trimmed == "1'b1 ";
        let mut candidate_states: Vec<FsmStateInfo> = Vec::new();
        let state_reg;
        let mut next_state_var: Option<String> = None;
        let style;

        if is_reverse_one_hot {
            // Reverse-case one-hot: `case (1'b1) state[IDLE]: ... state[RUN]: ... endcase`
            let mut reg_votes: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
            for arm in &cb.arms {
                for label in &arm.labels {
                    if let Some((base, idx)) = parse_indexed_label(label) {
                        reg_votes
                            .entry(base.to_string())
                            .or_default()
                            .push((idx.to_string(), arm.line));
                    }
                }
            }
            let Some((reg_name, indexed_labels)) = reg_votes
                .into_iter()
                .max_by_key(|(_, v)| v.len())
                .filter(|(_, v)| v.len() >= 2)
            else {
                continue;
            };
            state_reg = reg_name;
            style = FsmStyle::OneHotReverseCase;
            for (idx_name, line) in indexed_labels {
                if let Some(info) = param_consts.get(&idx_name) {
                    candidate_states.push(info.clone());
                } else {
                    candidate_states.push(FsmStateInfo {
                        name: idx_name.clone(),
                        value_expr: idx_name,
                        span: line_span(source_file, line as u32),
                    });
                }
            }
            if let Some(nxt) = next_links.get(&state_reg) {
                next_state_var = Some(nxt.clone());
            }
        } else {
            let expr_ident = extract_single_ident(&cb.expr_trimmed);
            let Some(reg_name) = expr_ident else {
                continue;
            };

            // Check if `reg_name` is an enum-typed variable.
            if let Some(enum_name) = enum_vars.get(reg_name)
                && let Some(states) = enum_types.get(enum_name)
                && states.len() >= 2
            {
                state_reg = reg_name.to_string();
                candidate_states = states.clone();
            } else {
                // Otherwise match case labels against declared `localparam` / `parameter` state constants.
                let mut matched = Vec::new();
                for arm in &cb.arms {
                    for label in &arm.labels {
                        let clean = label.trim();
                        if clean == "default" {
                            continue;
                        }
                        if let Some(info) = param_consts.get(clean) {
                            matched.push(info.clone());
                        }
                    }
                }
                if matched.len() < 2 {
                    continue;
                }
                // Also pull in any sibling localparam constants of the same width/prefix family
                // that might be unreferenced in `case` (crucial for catching unreachable states!).
                state_reg = reg_name.to_string();
                let mut by_name: BTreeMap<String, FsmStateInfo> = BTreeMap::new();
                for s in matched {
                    by_name.insert(s.name.clone(), s);
                }
                collect_sibling_state_params(&param_consts, &mut by_name);
                candidate_states = by_name.into_values().collect();
            }

            if let Some(nxt) = next_links.get(&state_reg) {
                next_state_var = Some(nxt.clone());
                style = FsmStyle::TwoProcess;
            } else {
                style = FsmStyle::OneProcess;
            }
        }

        if state_reg.is_empty() || !seen_state_regs.insert(state_reg.clone()) {
            continue;
        }

        // Deduplicate state list while keeping deterministic declaration order.
        let mut dedup_states = Vec::new();
        let mut state_names = BTreeSet::new();
        for st in candidate_states {
            if state_names.insert(st.name.clone()) {
                dedup_states.push(st);
            }
        }
        if dedup_states.len() < 2 {
            continue;
        }

        // Target variable updated inside case arms: `next_state` (2-process) or `state_reg` (1-process).
        let mut target_vars = vec![state_reg.as_str()];
        if let Some(nxt) = next_state_var.as_deref() {
            target_vars.push(nxt);
        }

        let mut transitions = Vec::new();
        for arm in &cb.arms {
            let from_states: Vec<String> = arm
                .labels
                .iter()
                .filter_map(|lbl| {
                    let clean = lbl.trim();
                    if clean == "default" {
                        return None;
                    }
                    if style == FsmStyle::OneHotReverseCase {
                        parse_indexed_label(clean).map(|(_, idx)| idx.to_string())
                    } else if state_names.contains(clean) {
                        Some(clean.to_string())
                    } else {
                        None
                    }
                })
                .collect();

            if from_states.is_empty() {
                continue;
            }

            let rhs_targets = extract_state_assignments_in_arm(
                &arm.body,
                arm.line,
                &target_vars,
                &state_names,
                source_file,
            );

            for from_st in &from_states {
                for (to_st, guard, span) in &rhs_targets {
                    transitions.push(FsmTransition {
                        from_state: from_st.clone(),
                        to_state: to_st.clone(),
                        guard_expr: guard.clone(),
                        span: span.clone(),
                    });
                }
            }
        }

        // Determine reset state: from sequential reset assignment, or fallback to first declared state if named IDLE/INIT/RESET/S0.
        let reset_state = reset_assignments
            .get(&state_reg)
            .and_then(|rhs| {
                if state_names.contains(rhs) {
                    Some(rhs.clone())
                } else {
                    // Handle one-hot reset like `(1 << IDLE)` or `4'b0001`.
                    state_names
                        .iter()
                        .find(|sn| rhs.contains(sn.as_str()))
                        .cloned()
                }
            })
            .or_else(|| dedup_states.first().map(|s| s.name.clone()));

        // Static graph BFS for unreachable states & deadlock states.
        let (static_unreachable_states, static_deadlock_states) =
            analyze_fsm_graph(&dedup_states, &transitions, reset_state.as_deref());

        fsms.push(FsmDescriptor {
            module_name: module_name.to_string(),
            state_reg,
            next_state_var,
            reset_state,
            style,
            states: dedup_states,
            transitions,
            static_unreachable_states,
            static_deadlock_states,
        });
    }

    fsms
}

/// Strips VHDL `--` and `/* ... */` comments while preserving exact `\n` line counts.
pub(crate) fn strip_vhdl_comments_preserving_lines(src: &str) -> String {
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
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            out.push(' ');
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

/// Extracts VHDL enum- and constant-encoded FSMs (`type state_t is (...);` + `case state is when ... end case;`),
/// computing exact `static_unreachable_states` and `static_deadlock_states` identically to SV FSMs.
fn extract_vhdl_fsms(
    module_name: &str,
    source_file: &str,
    source_text: &str,
) -> Vec<FsmDescriptor> {
    let stripped = strip_vhdl_comments_preserving_lines(source_text);
    let lines: Vec<&str> = stripped.lines().collect();

    // 1. Collect VHDL enum types (`type state_t is (S_IDLE, S_RUN, ...);`)
    let mut enum_types: BTreeMap<String, Vec<FsmStateInfo>> = BTreeMap::new();
    let mut const_states: BTreeMap<String, FsmStateInfo> = BTreeMap::new();
    let mut enum_vars: BTreeMap<String, String> = BTreeMap::new();

    // Join multi-line `type ... is (...);` declarations cleanly.
    let mut i = 0usize;
    while i < lines.len() {
        let line_no = (i + 1) as u32;
        let t = lines[i].trim();
        let low = t.to_ascii_lowercase();
        if low.starts_with("type ") && low.contains(" is ") && low.contains('(') {
            let mut joined = t.to_string();
            let mut end_i = i;
            while !joined.contains(';') && end_i + 1 < lines.len() {
                end_i += 1;
                joined.push(' ');
                joined.push_str(lines[end_i].trim());
            }
            let jlow = joined.to_ascii_lowercase();
            if !jlow.contains(" array")
                && !jlow.contains(" record")
                && let Some(open) = joined.find('(')
                && let Some(close) = joined[open..].find(')').map(|r| open + r)
            {
                let type_name = joined["type ".len()..]
                    .trim_start()
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let mut states = Vec::new();
                for (val_idx, item) in joined[open + 1..close].split(',').enumerate() {
                    let sname = item.trim();
                    if let Some(id) = extract_single_ident(sname) {
                        states.push(FsmStateInfo {
                            name: id.to_string(),
                            value_expr: val_idx.to_string(),
                            span: line_span(source_file, line_no),
                        });
                    }
                }
                if !type_name.is_empty() && states.len() >= 2 {
                    enum_types.insert(type_name, states);
                }
            }
            i = end_i + 1;
            continue;
        }
        if low.starts_with("constant ")
            && let Some((lhs, rhs)) = t["constant ".len()..].split_once(":=")
            && let Some((name_part, _)) = lhs.split_once(':')
            && let Some(cname) = extract_single_ident(name_part.trim())
        {
            let val = rhs.split(';').next().unwrap_or("").trim();
            if !val.is_empty() {
                const_states.insert(
                    cname.to_string(),
                    FsmStateInfo {
                        name: cname.to_string(),
                        value_expr: val.to_string(),
                        span: line_span(source_file, line_no),
                    },
                );
            }
        }
        i += 1;
    }

    // 2. Collect signals/record fields typed with an enum type (`signal state, next_state : state_t;`).
    for &raw in &lines {
        let t = raw.trim();
        let low = t.to_ascii_lowercase();
        let decl_body = if low.starts_with("signal ") {
            &t["signal ".len()..]
        } else if low.starts_with("variable ") {
            &t["variable ".len()..]
        } else {
            t
        };
        if let Some((lhs, rhs)) = decl_body.split_once(':') {
            let ty_tok = rhs
                .trim()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if enum_types.contains_key(&ty_tok) {
                for raw_v in lhs.split(',') {
                    if let Some(id) = extract_single_ident(raw_v.trim()) {
                        enum_vars.insert(id.to_ascii_lowercase(), ty_tok.clone());
                    }
                }
            }
        }
    }

    let mut all_state_lower_to_canon: BTreeMap<String, String> = BTreeMap::new();
    for sts in enum_types.values() {
        for s in sts {
            all_state_lower_to_canon.insert(s.name.to_ascii_lowercase(), s.name.clone());
        }
    }
    for s in const_states.values() {
        all_state_lower_to_canon.insert(s.name.to_ascii_lowercase(), s.name.clone());
    }

    // 3. Collect reset state assignments (`if rst_n = '0' then state <= S_IDLE;`) and
    //    2-process sequential state updates (`state <= next_state;`).
    let mut reset_vals: BTreeMap<String, String> = BTreeMap::new();
    let mut next_links: BTreeMap<String, String> = BTreeMap::new();
    let mut in_reset = false;

    for &raw in &lines {
        let t = raw.trim();
        let low = t.to_ascii_lowercase();
        if (low.starts_with("if ") || low.starts_with("if("))
            && (low.contains("rst") || low.contains("reset"))
        {
            in_reset = true;
            continue;
        }
        if low.starts_with("elsif ") || low.starts_with("else") || low.starts_with("end if") {
            in_reset = false;
            continue;
        }
        if !low.starts_with("if ")
            && !low.starts_with("elsif ")
            && let Some((lhs_raw, rhs_raw)) = t.split_once("<=")
        {
            let lhs_key = lhs_raw.trim().to_ascii_lowercase();
            let rhs_clean = rhs_raw.split(';').next().unwrap_or("").trim();
            let rhs_low = rhs_clean.to_ascii_lowercase();
            if in_reset {
                if let Some(canon) = all_state_lower_to_canon.get(&rhs_low) {
                    reset_vals.entry(lhs_key).or_insert_with(|| canon.clone());
                }
            } else if extract_single_ident(rhs_clean).is_some()
                && !all_state_lower_to_canon.contains_key(&rhs_low)
                && rhs_low != lhs_key
            {
                next_links
                    .entry(lhs_key)
                    .or_insert_with(|| rhs_clean.to_string());
            }
        }
    }

    // 4. Parse all VHDL `case <expr> is when ... => ... end case;` blocks!
    let mut fsms = Vec::new();
    let mut seen_regs: BTreeSet<String> = BTreeSet::new();
    let mut idx = 0usize;

    while idx < lines.len() {
        let t = lines[idx].trim();
        let low = t.to_ascii_lowercase();
        if (low.starts_with("case ") || low.starts_with("case(")) && low.contains(" is") {
            let Some(is_pos) = low.rfind(" is") else {
                idx += 1;
                continue;
            };
            let reg_raw = t["case".len()..is_pos]
                .trim()
                .trim_matches(['(', ')'])
                .trim();
            let reg_low = reg_raw.to_ascii_lowercase();
            let reg_field_low = reg_low.rsplit('.').next().unwrap_or(&reg_low).to_string();

            // Collect arms until matching `end case;`.
            type VhdlCaseArm = (Vec<String>, Vec<(u32, String)>);
            let mut arms: Vec<VhdlCaseArm> = Vec::new();
            let mut cur_labels: Option<Vec<String>> = None;
            let mut cur_body: Vec<(u32, String)> = Vec::new();
            let mut depth = 1usize;
            let mut j = idx + 1;

            while j < lines.len() && depth > 0 {
                let lt = lines[j].trim();
                let llow = lt.to_ascii_lowercase();
                if (llow.starts_with("case ") || llow.starts_with("case(")) && llow.contains(" is")
                {
                    depth += 1;
                } else if llow.starts_with("end case") {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(lbls) = cur_labels.take() {
                            arms.push((lbls, std::mem::take(&mut cur_body)));
                        }
                        break;
                    }
                } else if depth == 1
                    && llow.starts_with("when ")
                    && let Some(arrow) = lt.find("=>")
                {
                    if let Some(lbls) = cur_labels.take() {
                        arms.push((lbls, std::mem::take(&mut cur_body)));
                    }
                    let choices: Vec<String> = lt["when ".len()..arrow]
                        .split('|')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    cur_labels = Some(choices);
                    let after_arrow = lt[arrow + 2..].trim();
                    if !after_arrow.is_empty() {
                        cur_body.push(((j + 1) as u32, after_arrow.to_string()));
                    }
                    j += 1;
                    continue;
                }
                if depth >= 1 && cur_labels.is_some() {
                    cur_body.push(((j + 1) as u32, lt.to_string()));
                }
                j += 1;
            }
            idx = j + 1;

            // Resolve candidate states from enum type or constant labels.
            let candidate_states = if let Some(en) = enum_vars
                .get(&reg_low)
                .or_else(|| enum_vars.get(&reg_field_low))
                && let Some(sts) = enum_types.get(en)
            {
                sts.clone()
            } else {
                // Infer enum type if >= 2 arm labels belong to the same enum type!
                let mut matched_enum: Option<&Vec<FsmStateInfo>> = None;
                for sts in enum_types.values() {
                    let hits = arms
                        .iter()
                        .flat_map(|(lbls, _)| lbls.iter())
                        .filter(|l| sts.iter().any(|s| s.name.eq_ignore_ascii_case(l)))
                        .count();
                    if hits >= 2 {
                        matched_enum = Some(sts);
                        break;
                    }
                }
                if let Some(sts) = matched_enum {
                    sts.clone()
                } else {
                    let mut by_name: BTreeMap<String, FsmStateInfo> = BTreeMap::new();
                    for (lbls, _) in &arms {
                        for l in lbls {
                            if l.eq_ignore_ascii_case("others") {
                                continue;
                            }
                            if let Some((_, info)) =
                                const_states.iter().find(|(k, _)| k.eq_ignore_ascii_case(l))
                            {
                                by_name.insert(info.name.clone(), info.clone());
                            }
                        }
                    }
                    if by_name.len() < 2 {
                        continue;
                    }
                    collect_sibling_state_params(&const_states, &mut by_name);
                    by_name.into_values().collect()
                }
            };

            if candidate_states.len() < 2 || !seen_regs.insert(reg_low.clone()) {
                continue;
            }

            let state_by_low: BTreeMap<String, String> = candidate_states
                .iter()
                .map(|s| (s.name.to_ascii_lowercase(), s.name.clone()))
                .collect();

            let next_state_var = next_links.get(&reg_low).cloned();
            let style = if next_state_var.is_some() {
                FsmStyle::TwoProcess
            } else {
                FsmStyle::OneProcess
            };
            let mut target_lows = vec![reg_low.clone()];
            if let Some(ref nxt) = next_state_var {
                target_lows.push(nxt.to_ascii_lowercase());
            }

            let mut transitions = Vec::new();
            for (lbls, body_lines) in &arms {
                let from_states: Vec<String> = lbls
                    .iter()
                    .filter_map(|l| state_by_low.get(&l.to_ascii_lowercase()).cloned())
                    .collect();
                if from_states.is_empty() {
                    continue;
                }
                let mut cur_guard: Option<String> = None;
                for (ln, bline) in body_lines {
                    let bl = bline.to_ascii_lowercase();
                    if (bl.starts_with("if ") || bl.starts_with("elsif "))
                        && let Some(tp) = bl.find(" then")
                    {
                        let kw_len = if bl.starts_with("elsif ") { 6 } else { 3 };
                        cur_guard = Some(bline[kw_len..tp].trim().to_string());
                    } else if bl.starts_with("else") || bl.starts_with("end if") {
                        cur_guard = None;
                    }
                    if let Some((lhs_raw, rhs_raw)) =
                        bline.split_once("<=").or_else(|| bline.split_once(":="))
                    {
                        let lhs_l = lhs_raw.trim().to_ascii_lowercase();
                        let rhs_l = rhs_raw
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        if target_lows.iter().any(|tl| tl == &lhs_l)
                            && let Some(to_st) = state_by_low.get(&rhs_l)
                        {
                            for from_st in &from_states {
                                transitions.push(FsmTransition {
                                    from_state: from_st.clone(),
                                    to_state: to_st.clone(),
                                    guard_expr: cur_guard.clone(),
                                    span: line_span(source_file, *ln),
                                });
                            }
                        }
                    }
                }
            }

            let reset_state = reset_vals
                .get(&reg_low)
                .filter(|r| state_by_low.contains_key(&r.to_ascii_lowercase()))
                .cloned()
                .or_else(|| candidate_states.first().map(|s| s.name.clone()));

            let (static_unreachable_states, static_deadlock_states) =
                analyze_fsm_graph(&candidate_states, &transitions, reset_state.as_deref());

            fsms.push(FsmDescriptor {
                module_name: module_name.to_string(),
                state_reg: reg_raw.to_string(),
                next_state_var,
                reset_state,
                style,
                states: candidate_states,
                transitions,
                static_unreachable_states,
                static_deadlock_states,
            });
            continue;
        }
        idx += 1;
    }

    fsms
}

fn analyze_fsm_graph(
    states: &[FsmStateInfo],
    transitions: &[FsmTransition],
    reset_state: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for tr in transitions {
        adj.entry(tr.from_state.as_str())
            .or_default()
            .push(tr.to_state.as_str());
    }

    let mut reachable: BTreeSet<&str> = BTreeSet::new();
    if let Some(start) = reset_state {
        let mut q = VecDeque::new();
        reachable.insert(start);
        q.push_back(start);
        while let Some(cur) = q.pop_front() {
            if let Some(nexts) = adj.get(cur) {
                for &nxt in nexts {
                    if reachable.insert(nxt) {
                        q.push_back(nxt);
                    }
                }
            }
        }
    } else {
        for s in states {
            reachable.insert(s.name.as_str());
        }
    }

    let mut unreachable = Vec::new();
    let mut deadlocks = Vec::new();

    for st in states {
        let name = st.name.as_str();
        if !reachable.contains(name) {
            unreachable.push(st.name.clone());
            continue;
        }
        // A reachable state is a deadlock/trap state if it has no outgoing transition to any different state.
        let has_exit = adj
            .get(name)
            .is_some_and(|nexts| nexts.iter().any(|&nxt| nxt != name));
        if !has_exit && !transitions.is_empty() {
            deadlocks.push(st.name.clone());
        }
    }

    (unreachable, deadlocks)
}

/// Extracts strictly the `module <module_name> ... endmodule` region from `src`, replacing all
/// lines outside that module with empty lines so original 1-based line numbers remain exact.
///
/// If `module_name` is empty or not found in `src`, returns `src` unchanged.
pub(crate) fn extract_module_region(src: &str, module_name: &str) -> String {
    if module_name.is_empty() {
        return src.to_string();
    }
    let lines: Vec<&str> = src.lines().collect();
    let mut start_line: Option<usize> = None;
    let mut end_line: Option<usize> = None;

    for (idx, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        if start_line.is_none() {
            if let Some(after_mod) = strip_keyword_prefix(t, "module") {
                let rest = after_mod.trim_start();
                let rest = strip_keyword_prefix(rest, "automatic")
                    .or_else(|| strip_keyword_prefix(rest, "static"))
                    .map(str::trim_start)
                    .unwrap_or(rest);
                let name_tok = rest
                    .split(|c: char| !is_ident_char(c as u8))
                    .next()
                    .unwrap_or("");
                if name_tok == module_name {
                    start_line = Some(idx);
                    if find_whole_word(t, "endmodule").is_some() {
                        end_line = Some(idx);
                        break;
                    }
                }
            }
        } else if find_whole_word(t, "endmodule").is_some() {
            end_line = Some(idx);
            break;
        }
    }

    let Some(s) = start_line else {
        return src.to_string();
    };
    let e = end_line.unwrap_or(lines.len().saturating_sub(1));

    let mut out = String::with_capacity(src.len());
    for (idx, line) in lines.iter().enumerate() {
        if idx >= s && idx <= e {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// Strips `//` and `/* ... */` comments while preserving exact `\n` line counts.
pub(crate) fn strip_comments_preserving_lines(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
            out.push(' ');
            continue;
        }
        out.push(b as char);
        i += 1;
    }

    out
}

fn parse_enum_types(src: &str, source_file: &str) -> BTreeMap<String, Vec<FsmStateInfo>> {
    let mut out = BTreeMap::new();
    let mut search_pos = 0;

    while let Some(rel_idx) = src[search_pos..].find("typedef") {
        let idx = search_pos + rel_idx;
        search_pos = idx + 7;
        // Verify word boundary before `typedef`.
        if idx > 0 && is_ident_char(src.as_bytes()[idx - 1]) {
            continue;
        }
        let after = &src[search_pos..];
        let Some(enum_rel) = after.find("enum") else {
            break;
        };
        if !after[..enum_rel].trim().is_empty() {
            continue;
        }
        let enum_start = search_pos + enum_rel + 4;
        let Some(lbrace_rel) = src[enum_start..].find('{') else {
            continue;
        };
        let body_start = enum_start + lbrace_rel + 1;
        let Some(rbrace_rel) = src[body_start..].find('}') else {
            continue;
        };
        let body = &src[body_start..body_start + rbrace_rel];
        let after_brace = &src[body_start + rbrace_rel + 1..];
        let Some(semi_rel) = after_brace.find(';') else {
            continue;
        };
        let type_name = after_brace[..semi_rel].trim();
        let Some(clean_type) = extract_single_ident(type_name) else {
            continue;
        };

        let mut states = Vec::new();
        let mut cursor = body_start;
        for (idx_val, item) in body.split(',').enumerate() {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (name_part, val_part) = match trimmed.split_once('=') {
                Some((l, r)) => (l.trim(), r.trim().to_string()),
                None => (trimmed, idx_val.to_string()),
            };
            if let Some(state_ident) = extract_single_ident(name_part) {
                let item_offset = body[cursor - body_start..]
                    .find(state_ident)
                    .map(|p| cursor + p)
                    .unwrap_or(cursor);
                cursor = item_offset + state_ident.len();
                let line = line_of_offset(src, item_offset);
                states.push(FsmStateInfo {
                    name: state_ident.to_string(),
                    value_expr: val_part,
                    span: line_span(source_file, line),
                });
            }
        }
        if !states.is_empty() {
            out.insert(clean_type.to_string(), states);
        }
        search_pos = body_start + rbrace_rel + 1 + semi_rel + 1;
    }

    out
}

fn parse_enum_typed_vars(
    src: &str,
    enum_types: &BTreeMap<String, Vec<FsmStateInfo>>,
) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("typedef") {
            continue;
        }
        for type_name in enum_types.keys() {
            if let Some(pos) = find_whole_word(trimmed, type_name) {
                let rest = trimmed[pos + type_name.len()..].trim();
                let decl_part = rest.split(';').next().unwrap_or("").trim();
                if decl_part.is_empty() || decl_part.starts_with('(') {
                    continue;
                }
                for piece in decl_part.split(',') {
                    let lhs = piece.split('=').next().unwrap_or("").trim();
                    if let Some(ident) = extract_single_ident(lhs) {
                        vars.insert(ident.to_string(), type_name.clone());
                    }
                }
            }
        }
    }
    vars
}

fn parse_param_constants(src: &str, source_file: &str) -> BTreeMap<String, FsmStateInfo> {
    let mut out = BTreeMap::new();
    let mut in_param_list = false;

    for (idx, raw_line) in src.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let segment = if let Some(r) = strip_keyword_prefix(line, "localparam") {
            in_param_list = true;
            r
        } else if let Some(r) = strip_keyword_prefix(line, "parameter") {
            // Avoid parameter port headers with `)` closing the header unless `=` appears.
            in_param_list = true;
            r
        } else if in_param_list {
            line
        } else {
            continue;
        };

        let ends_here = segment.contains(';') || segment.contains(')');
        let stmt = segment
            .split(';')
            .next()
            .unwrap_or(segment)
            .split(')')
            .next()
            .unwrap_or(segment)
            .trim();

        for assign in stmt.split(',') {
            let Some((lhs_raw, rhs_raw)) = assign.split_once('=') else {
                continue;
            };
            let lhs_tok = lhs_raw.split_whitespace().last().unwrap_or("").trim();
            let rhs = rhs_raw.trim().trim_end_matches(';').trim();
            if let Some(name) = extract_single_ident(lhs_tok)
                && !rhs.is_empty()
            {
                out.insert(
                    name.to_string(),
                    FsmStateInfo {
                        name: name.to_string(),
                        value_expr: rhs.to_string(),
                        span: line_span(source_file, line_no),
                    },
                );
            }
        }

        if ends_here {
            in_param_list = false;
        }
    }
    out
}

fn collect_sibling_state_params(
    all_params: &BTreeMap<String, FsmStateInfo>,
    matched: &mut BTreeMap<String, FsmStateInfo>,
) {
    // Identify common prefixes (e.g., `S_`, `ST_`, `STATE_`) or matching bit-width literals (`3'd`, `2'b`).
    let mut prefixes: BTreeSet<String> = BTreeSet::new();
    let mut lit_prefixes: BTreeSet<String> = BTreeSet::new();

    for st in matched.values() {
        if let Some((pfx, _)) = st.name.split_once('_')
            && !pfx.is_empty()
        {
            prefixes.insert(format!("{pfx}_"));
        }
        if let Some(tick) = st.value_expr.find('\'')
            && tick > 0
            && tick + 1 < st.value_expr.len()
        {
            lit_prefixes.insert(st.value_expr[..=tick + 1].to_string());
        }
    }

    for (name, info) in all_params {
        if matched.contains_key(name) {
            continue;
        }
        let matches_name_prefix = prefixes.iter().any(|p| name.starts_with(p));
        let matches_lit = lit_prefixes
            .iter()
            .any(|lp| info.value_expr.starts_with(lp));
        // Only pull sibling constants that share a naming prefix OR share a literal bit-width AND
        // sit within 12 source lines of an already matched state constant.
        let near_existing = matched
            .values()
            .any(|m| m.span.start_line.abs_diff(info.span.start_line) <= 12);
        if (matches_name_prefix && near_existing) || (matches_lit && near_existing) {
            matched.insert(name.clone(), info.clone());
        }
    }
}

fn parse_sequential_state_links(
    src: &str,
    known_consts: &BTreeSet<String>,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut next_links = BTreeMap::new();
    let mut reset_vals = BTreeMap::new();
    let lines: Vec<&str> = src.lines().collect();

    let mut in_reset_branch = false;
    let mut reset_branch_depth: i32 = 0;

    for line in &lines {
        let trimmed = line.trim();
        if trimmed.contains("if")
            && (trimmed.contains("rst") || trimmed.contains("reset") || trimmed.contains("RST"))
        {
            in_reset_branch = true;
            reset_branch_depth = if trimmed.contains("begin") { 1 } else { 0 };
        } else if in_reset_branch {
            if find_whole_word(trimmed, "else").is_some() {
                in_reset_branch = false;
                reset_branch_depth = 0;
            } else if reset_branch_depth > 0 {
                if find_whole_word(trimmed, "end").is_some() {
                    reset_branch_depth -= 1;
                    if reset_branch_depth <= 0 {
                        in_reset_branch = false;
                        reset_branch_depth = 0;
                    }
                }
                if in_reset_branch && find_whole_word(trimmed, "begin").is_some() {
                    reset_branch_depth += 1;
                }
            } else if find_whole_word(trimmed, "begin").is_some() {
                reset_branch_depth = 1;
            }
        }

        if let Some((lhs_raw, rhs_raw)) = trimmed.split_once("<=") {
            // Take the identifier right before `<=` (handles `if (!rst_n) state <= IDLE;`).
            let lhs_clean = lhs_raw
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .find(|s| !s.is_empty());
            let rhs_clean = rhs_raw.split(';').next().unwrap_or("").trim();
            if let Some(lhs) = lhs_clean
                && let Some(rhs_ident) = extract_single_ident(rhs_clean)
            {
                if in_reset_branch {
                    reset_vals
                        .entry(lhs.to_string())
                        .or_insert_with(|| rhs_ident.to_string());
                    if reset_branch_depth == 0 {
                        in_reset_branch = false;
                    }
                } else if rhs_ident != lhs && !known_consts.contains(rhs_ident) {
                    next_links
                        .entry(lhs.to_string())
                        .or_insert_with(|| rhs_ident.to_string());
                }
            } else if !in_reset_branch
                && let Some(lhs) = lhs_clean
                && let Some((_, rest)) = rhs_clean.split_once('?')
                && let Some((t_br, f_br)) = rest.split_once(':')
            {
                // Handle stall-gated ternary next-state updates: `state <= !stall ? state_nxt : state;`
                let t_id = extract_single_ident(t_br.trim());
                let f_id = extract_single_ident(f_br.trim());
                let candidate = if t_id == Some(lhs) {
                    f_id
                } else if f_id == Some(lhs) {
                    t_id
                } else {
                    None
                };
                if let Some(nxt) = candidate
                    && nxt != lhs
                    && !known_consts.contains(nxt)
                {
                    next_links
                        .entry(lhs.to_string())
                        .or_insert_with(|| nxt.to_string());
                }
            } else if in_reset_branch
                && let Some(lhs) = lhs_clean
                && !rhs_clean.is_empty()
            {
                reset_vals
                    .entry(lhs.to_string())
                    .or_insert_with(|| rhs_clean.to_string());
                if reset_branch_depth == 0 {
                    in_reset_branch = false;
                }
            }
        }
    }

    (next_links, reset_vals)
}

#[derive(Debug)]
struct CaseArm {
    labels: Vec<String>,
    body: String,
    line: usize,
}

#[derive(Debug)]
struct CaseBlock {
    expr_trimmed: String,
    arms: Vec<CaseArm>,
}

fn parse_case_blocks(src: &str) -> Vec<CaseBlock> {
    let mut blocks = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(case_expr) = extract_case_header_expr(trimmed) {
            let mut arms = Vec::new();
            let mut cur_labels: Option<(Vec<String>, usize)> = None;
            let mut cur_body = String::new();
            let mut begin_depth: i32 = 0;
            let mut nested_case_depth: i32 = 0;
            i += 1;

            while i < lines.len() {
                let l = lines[i].trim();
                if find_whole_word(l, "endcase").is_some() {
                    if nested_case_depth == 0 {
                        if let Some((labels, line)) = cur_labels.take() {
                            arms.push(CaseArm {
                                labels,
                                body: cur_body.clone(),
                                line,
                            });
                        }
                        break;
                    }
                    nested_case_depth -= 1;
                } else if extract_case_header_expr(l).is_some() {
                    nested_case_depth += 1;
                }

                if nested_case_depth == 0
                    && begin_depth == 0
                    && let Some((labels, inline_rest)) = split_case_arm_label(l)
                {
                    if let Some((prev_labels, prev_line)) = cur_labels.take() {
                        arms.push(CaseArm {
                            labels: prev_labels,
                            body: cur_body.clone(),
                            line: prev_line,
                        });
                    }
                    cur_body.clear();
                    cur_labels = Some((labels, i + 1));
                    cur_body.push_str(inline_rest);
                    cur_body.push('\n');
                    begin_depth += count_word(inline_rest, "begin");
                    begin_depth -= count_word(inline_rest, "end");
                    if begin_depth < 0 {
                        begin_depth = 0;
                    }
                    i += 1;
                    continue;
                }

                cur_body.push_str(l);
                cur_body.push('\n');
                begin_depth += count_word(l, "begin");
                begin_depth -= count_word(l, "end");
                if begin_depth < 0 {
                    begin_depth = 0;
                }
                i += 1;
            }

            blocks.push(CaseBlock {
                expr_trimmed: case_expr,
                arms,
            });
        }
        i += 1;
    }

    blocks
}

fn extract_state_assignments_in_arm(
    body: &str,
    start_line: usize,
    target_vars: &[&str],
    state_names: &BTreeSet<String>,
    source_file: &str,
) -> Vec<(String, Option<String>, SourceSpan)> {
    let mut out = Vec::new();
    let mut active_guard: Option<String> = None;

    for (rel_idx, raw_line) in body.lines().enumerate() {
        let line_no = (start_line + rel_idx) as u32;
        let trimmed = raw_line.trim();
        if let Some(cond) = extract_if_condition(trimmed) {
            active_guard = Some(cond);
        } else if trimmed.starts_with("else") {
            active_guard = active_guard.as_ref().map(|g| format!("!({g})"));
        }

        for stmt in trimmed.split(';') {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            let assign_pair = if let Some((l, r)) = s.split_once("<=") {
                Some((l, r))
            } else if let Some((l, r)) = split_blocking_assign(s) {
                Some((l, r))
            } else {
                None
            };
            let Some((lhs_raw, rhs_raw)) = assign_pair else {
                continue;
            };
            let lhs_ident = lhs_raw
                .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .find(|t| !t.is_empty())
                .unwrap_or("");
            if !target_vars.contains(&lhs_ident) {
                continue;
            }
            // Handle ternary RHS (`cond ? S1 : S2`) as well as direct state identifier (`S1`) or one-hot (`(1 << S1)`).
            for tok in extract_identifiers(rhs_raw) {
                if state_names.contains(tok) {
                    out.push((
                        tok.to_string(),
                        active_guard.clone(),
                        line_span(source_file, line_no),
                    ));
                }
            }
        }
    }

    out
}

pub(crate) fn extract_case_header_expr(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("unique0")
        .or_else(|| trimmed.strip_prefix("unique"))
        .or_else(|| trimmed.strip_prefix("priority"))
        .map(str::trim_start)
        .unwrap_or(trimmed);

    let after_kw = strip_keyword_prefix(rest, "casez")
        .or_else(|| strip_keyword_prefix(rest, "casex"))
        .or_else(|| strip_keyword_prefix(rest, "case"))?;

    let trimmed_after = after_kw.trim_start();
    if !trimmed_after.starts_with('(') {
        return None;
    }
    extract_balanced_parens(trimmed_after).map(|(inside, _)| inside.trim().to_string())
}

fn split_case_arm_label(line: &str) -> Option<(Vec<String>, &str)> {
    if line.is_empty() || line.starts_with("if") || line.starts_with("else") {
        return None;
    }
    // Find `:` that is not part of `::`, ternary `? ... :`, or bit-slice `[hi:lo]`.
    let bytes = line.as_bytes();
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut seen_question = false;
    let mut colon_pos = None;

    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => paren += 1,
            b')' => paren -= 1,
            b'[' => bracket += 1,
            b']' => bracket -= 1,
            b'?' if paren == 0 && bracket == 0 => seen_question = true,
            b':' if paren == 0 && bracket == 0 && !seen_question => {
                let prev_colon = idx > 0 && bytes[idx - 1] == b':';
                let next_colon = idx + 1 < bytes.len() && bytes[idx + 1] == b':';
                if !prev_colon && !next_colon {
                    colon_pos = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }

    let pos = colon_pos?;
    let label_part = line[..pos].trim();
    if label_part.is_empty() || label_part.contains('=') || label_part.contains(';') {
        return None;
    }
    let labels: Vec<String> = label_part
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if labels.is_empty() {
        return None;
    }
    Some((labels, line[pos + 1..].trim()))
}

fn parse_indexed_label(label: &str) -> Option<(&str, &str)> {
    let open = label.find('[')?;
    let close = label.rfind(']')?;
    if close <= open + 1 {
        return None;
    }
    let base = extract_single_ident(label[..open].trim())?;
    let idx = extract_single_ident(label[open + 1..close].trim())?;
    Some((base, idx))
}

pub(crate) fn extract_if_condition(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("else")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let rest = rest
        .strip_prefix("unique0")
        .or_else(|| rest.strip_prefix("unique"))
        .or_else(|| rest.strip_prefix("priority"))
        .map(str::trim_start)
        .unwrap_or(rest);
    let after_if = strip_keyword_prefix(rest, "if")?;
    let after_if = after_if.trim_start();
    if !after_if.starts_with('(') {
        return None;
    }
    extract_balanced_parens(after_if).map(|(inside, _)| inside.trim().to_string())
}

pub(crate) fn extract_balanced_parens(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    if bytes.first().copied() != Some(b'(') {
        return None;
    }
    let mut depth = 0i32;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some((&s[1..idx], &s[idx + 1..]));
            }
        }
    }
    None
}

fn split_blocking_assign(s: &str) -> Option<(&str, &str)> {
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

pub(crate) fn strip_keyword_prefix<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    match rest.as_bytes().first().copied() {
        None => Some(rest),
        Some(b) if !is_ident_char(b) => Some(rest),
        _ => None,
    }
}

pub(crate) fn find_whole_word(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let left_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let right_ok = end >= bytes.len() || !is_ident_char(bytes[end]);
        if left_ok && right_ok {
            return Some(pos);
        }
        start = pos + 1;
    }
    None
}

fn count_word(haystack: &str, word: &str) -> i32 {
    let mut count = 0;
    let mut start = 0;
    let bytes = haystack.as_bytes();
    while let Some(rel) = haystack[start..].find(word) {
        let pos = start + rel;
        let end = pos + word.len();
        let left_ok = pos == 0 || !is_ident_char(bytes[pos - 1]);
        let right_ok = end >= bytes.len() || !is_ident_char(bytes[end]);
        if left_ok && right_ok {
            count += 1;
        }
        start = pos + 1;
    }
    count
}

pub(crate) fn extract_single_ident(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let bytes = t.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    if bytes.iter().all(|&b| is_ident_char(b)) {
        Some(t)
    } else {
        None
    }
}

pub(crate) fn extract_identifiers(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            out.push(&s[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

pub(crate) const fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn line_of_offset(src: &str, offset: usize) -> u32 {
    src[..offset.min(src.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count() as u32
        + 1
}

pub(crate) fn line_span(source_file: &str, line: u32) -> SourceSpan {
    let l = line.max(1);
    SourceSpan {
        file: source_file.to_string(),
        start_line: l,
        start_col: 1,
        end_line: l,
        end_col: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_enum_two_process_fsm_with_unreachable_and_deadlock_states() {
        let sv = r#"
module fsm_bug (
    input  logic clk,
    input  logic rst_n,
    input  logic start,
    input  logic fail,
    output logic busy
);
    typedef enum logic [1:0] {
        S_IDLE = 2'd0,
        S_RUN  = 2'd1,
        S_TRAP = 2'd2,
        S_DEAD = 2'd3
    } state_t;

    state_t state, next_state;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)
            state <= S_IDLE;
        else
            state <= next_state;
    end

    always_comb begin
        next_state = state;
        case (state)
            S_IDLE: begin
                if (start) next_state = S_RUN;
            end
            S_RUN: begin
                if (fail) next_state = S_TRAP;
                else next_state = S_IDLE;
            end
            S_TRAP: begin
                next_state = S_TRAP;
            end
            S_DEAD: begin
                next_state = S_IDLE;
            end
        endcase
    end

    assign busy = (state == S_RUN);
endmodule
"#;
        let fsms = extract_fsms("fsm_bug", "fsm_bug.sv", sv);
        assert_eq!(fsms.len(), 1);
        let fsm = &fsms[0];
        assert_eq!(fsm.state_reg, "state");
        assert_eq!(fsm.next_state_var.as_deref(), Some("next_state"));
        assert_eq!(fsm.reset_state.as_deref(), Some("S_IDLE"));
        assert_eq!(fsm.style, FsmStyle::TwoProcess);
        assert_eq!(fsm.states.len(), 4);
        assert_eq!(fsm.static_unreachable_states, vec!["S_DEAD".to_string()]);
        assert_eq!(fsm.static_deadlock_states, vec!["S_TRAP".to_string()]);
    }

    #[test]
    fn extracts_verilog2001_localparam_fsm_with_counter_clean() {
        let sv = r#"
module fsm_clean (
    input  wire clk,
    input  wire rst_n,
    input  wire go,
    output reg  done
);
    localparam [1:0] ST_IDLE = 2'd0;
    localparam [1:0] ST_WAIT = 2'd1;
    localparam [1:0] ST_DONE = 2'd2;

    reg [1:0] cur_state;
    reg [3:0] cnt;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            cur_state <= ST_IDLE;
            cnt <= 4'd0;
        end else begin
            case (cur_state)
                ST_IDLE: begin
                    if (go) cur_state <= ST_WAIT;
                end
                ST_WAIT: begin
                    if (cnt == 4'd8) cur_state <= ST_DONE;
                    else cnt <= cnt + 4'd1;
                end
                ST_DONE: begin
                    cur_state <= ST_IDLE;
                end
                default: cur_state <= ST_IDLE;
            endcase
        end
    end
endmodule
"#;
        let fsms = extract_fsms("fsm_clean", "fsm_clean.sv", sv);
        assert_eq!(fsms.len(), 1);
        let fsm = &fsms[0];
        assert_eq!(fsm.state_reg, "cur_state");
        assert_eq!(fsm.reset_state.as_deref(), Some("ST_IDLE"));
        assert_eq!(fsm.states.len(), 3);
        assert!(fsm.static_unreachable_states.is_empty());
        assert!(fsm.static_deadlock_states.is_empty());
    }
}
