//! Hierarchical connectivity, cross-boundary multi-driver, undriven/unloaded terminal,
//! unresolved blackbox, `.lib` `dont_use`, and constant-flop checks.

use crate::comb_loop::{InstNode, clean_module_name, extract_conn_signals};
use crate::model::{
    ConstFlopIssue, DontUseCellIssue, GraphIssues, HierMultiDrivenIssue, UndrivenInTermIssue,
    UnloadedOutTermIssue, UnresolvedBboxIssue,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use vericore_ir::{LintIlm, ModuleIr, PortDirection, SourceSpan, SymbolKind};
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;

#[derive(Clone)]
struct DriverRecord {
    source_desc: String,
    msb: u32,
    lsb: u32,
    is_three_state: bool,
    span: SourceSpan,
}

/// Runs hierarchical connectivity, multi-driver, `.lib` `dont_use`, unresolved blackbox, and
/// constant-flop analyses across all elaborated hierarchy instances.
pub(crate) fn analyze_connectivity(
    instances: &[InstNode],
    irs: &BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    sources: &mut vericore_ir::span::SourceLines<'_>,
    issues: &mut GraphIssues,
) {
    let mut seen_unconstrained_mods: HashSet<&str> = HashSet::new();
    for inst in instances {
        let has_hier_constraint = constraints.is_some_and(|cs| {
            let prefix = format!("{}.", inst.hier);
            cs.case_analyses.keys().any(|k| k.starts_with(&prefix))
        });
        if !has_hier_constraint && !seen_unconstrained_mods.insert(inst.module_name.as_str()) {
            continue;
        }
        let Some(ir) = irs.get(&inst.module_name) else {
            continue;
        };
        // Without children there can be no boundary issue or library tie.
        // Preserve the generic path for foreign driver naming and constraints.
        if ir.instances.is_empty()
            && constraints.is_none()
            && ir.drivers.iter().all(|d| {
                d.driver_hier
                    .strip_prefix(&ir.module_name)
                    .is_some_and(|suffix| suffix.starts_with('.'))
            })
        {
            check_const_flops(inst, ir, &HashMap::new(), sources, issues);
            continue;
        }
        let clean_mod = clean_module_name(&inst.module_name);

        let mut input_ports: HashSet<&str> = HashSet::new();
        let mut output_ports: HashSet<&str> = HashSet::new();
        let mut inout_ports: HashSet<&str> = HashSet::new();
        let mut net_widths: HashMap<&str, u32> = HashMap::new();
        let mut params: HashSet<&str> = HashSet::new();

        for p in &ir.ilm.ports {
            net_widths.insert(p.name.as_str(), p.width.max(1));
            match p.direction {
                PortDirection::Input => {
                    input_ports.insert(p.name.as_str());
                }
                PortDirection::Output => {
                    output_ports.insert(p.name.as_str());
                }
                PortDirection::Inout => {
                    inout_ports.insert(p.name.as_str());
                }
                _ => {}
            }
        }
        for n in &ir.nets {
            net_widths.insert(n.name.as_str(), n.width.max(1));
        }
        for sym in &ir.symbols {
            if matches!(sym.kind, SymbolKind::Parameter | SymbolKind::Localparam) {
                params.insert(sym.name.as_str());
            }
        }

        // Collect all drivers & loads inside `inst` (parent RTL + child instances).
        let mut drivers_by_net: BTreeMap<String, Vec<DriverRecord>> = BTreeMap::new();
        let mut loaded_nets: HashSet<String> = HashSet::new();
        let mut const_nets: HashMap<String, String> = HashMap::new();

        // Constants from SGDC `set_case_analysis`.
        if let Some(cs) = constraints {
            for &name in net_widths.keys() {
                if let Some(v) = cs
                    .case_value(&format!("{}.{name}", inst.hier))
                    .or_else(|| cs.case_value(name))
                {
                    const_nets.insert(name.to_string(), format!("1'b{v}"));
                }
            }
        }

        for drv in &ir.drivers {
            let clean_hier = drv
                .driver_hier
                .strip_suffix("!init")
                .unwrap_or(&drv.driver_hier);
            drivers_by_net
                .entry(drv.target_net.clone())
                .or_default()
                .push(DriverRecord {
                    source_desc: clean_hier.to_string(),
                    msb: drv.msb,
                    lsb: drv.lsb,
                    is_three_state: false,
                    span: drv.span.clone(),
                });
        }
        for load in &ir.loads {
            loaded_nets.insert(load.source_net.clone());
        }

        // Child instances: collect drivers/loads, check unresolved bboxes & `.lib` `dont_use`.
        let mut child_inputs_to_check: Vec<(&str, &str, &str, String, SourceSpan)> = Vec::new();
        let mut child_outputs_to_check: Vec<(&str, &str, &str, String, SourceSpan)> = Vec::new();

        for child in &ir.instances {
            let clean_child_mod = clean_module_name(&child.module_name);
            let child_lib_cell = lib_db.and_then(|db| db.get_cell(&clean_child_mod));
            if let Some(cell) = child_lib_cell
                && cell.dont_use
                && !cell.is_memory
                && !cell.is_macro
                && !cell.is_pad
            {
                issues.dont_use_cells.push(DontUseCellIssue {
                    hier_path: format!("{}.{}", inst.hier, child.instance_name),
                    module_name: clean_mod.clone(),
                    instance_name: child.instance_name.clone(),
                    cell_name: cell.name.clone(),
                    span: child.span.clone(),
                });
            }

            let is_known_rtl = irs.contains_key(&child.module_name);
            let is_known_ilm = ilms.contains_key(&child.module_name);
            let is_known_lib = child_lib_cell.is_some();
            let is_declared_bbox = constraints.is_some_and(|c| c.is_blackbox(&clean_child_mod));

            if !is_known_rtl && !is_known_ilm && !is_known_lib && !is_declared_bbox {
                issues.unresolved_bboxes.push(UnresolvedBboxIssue {
                    hier_path: format!("{}.{}", inst.hier, child.instance_name),
                    module_name: clean_mod.clone(),
                    instance_name: child.instance_name.clone(),
                    child_module: clean_child_mod,
                    span: child.span.clone(),
                });
                // Treat all connected signals on an unresolved bbox conservatively as both
                // driven & loaded so we don't cascade spurious undriven/unloaded alerts.
                for conn in &child.connections {
                    for (sig, _, _) in extract_conn_signals(conn) {
                        loaded_nets.insert(sig.clone());
                        let w = net_widths.get(sig.as_str()).copied().unwrap_or(1);
                        drivers_by_net.entry(sig).or_default().push(DriverRecord {
                            source_desc: format!("{}.{}", child.instance_name, conn.port_name),
                            msb: w.saturating_sub(1),
                            lsb: 0,
                            is_three_state: true,
                            span: conn.span.clone(),
                        });
                    }
                }
                continue;
            }

            let Some(child_ilm) = ilms.get(&child.module_name) else {
                // Explicitly declared blackbox without stub: avoid cascading undriven/unloaded noise.
                for conn in &child.connections {
                    for (sig, _, _) in extract_conn_signals(conn) {
                        loaded_nets.insert(sig.clone());
                        let w = net_widths.get(sig.as_str()).copied().unwrap_or(1);
                        drivers_by_net.entry(sig).or_default().push(DriverRecord {
                            source_desc: format!("{}.{}", child.instance_name, conn.port_name),
                            msb: w.saturating_sub(1),
                            lsb: 0,
                            is_three_state: true,
                            span: conn.span.clone(),
                        });
                    }
                }
                continue;
            };

            let port_dirs: HashMap<&str, (PortDirection, u32)> = child_ilm
                .ports
                .iter()
                .map(|p| (p.name.as_str(), (p.direction, p.width.max(1))))
                .collect();

            for conn in &child.connections {
                let Some(&(dir, pwidth)) = port_dirs.get(conn.port_name.as_str()) else {
                    continue;
                };
                let is_tri = child_lib_cell.is_some_and(|c| {
                    c.pins
                        .iter()
                        .any(|p| p.name == conn.port_name && p.is_three_state)
                });
                let signals = extract_conn_signals(conn);

                match dir {
                    PortDirection::Input => {
                        for (sig, _, _) in &signals {
                            loaded_nets.insert(sig.clone());
                        }
                        // Only check single-signal connections for undriven input terminal.
                        if signals.len() == 1 && !looks_like_constant_expr(&conn.expr_text) {
                            child_inputs_to_check.push((
                                child.instance_name.as_str(),
                                child.module_name.as_str(),
                                conn.port_name.as_str(),
                                signals[0].0.clone(),
                                conn.span.clone(),
                            ));
                        }
                    }
                    PortDirection::Output => {
                        for (sig, s_msb, s_lsb) in &signals {
                            let (msb, lsb) = match (s_msb, s_lsb) {
                                (Some(h), Some(l)) => (*h, *l),
                                _ => {
                                    let w = net_widths.get(sig.as_str()).copied().unwrap_or(pwidth);
                                    (w.saturating_sub(1), 0)
                                }
                            };
                            drivers_by_net
                                .entry(sig.clone())
                                .or_default()
                                .push(DriverRecord {
                                    source_desc: format!(
                                        "{}.{}",
                                        child.instance_name, conn.port_name
                                    ),
                                    msb,
                                    lsb,
                                    is_three_state: is_tri,
                                    span: conn.span.clone(),
                                });
                            // Propagate verified full-net constant output from child `LintIlm.const_outputs`!
                            let sig_w = net_widths.get(sig.as_str()).copied().unwrap_or(pwidth);
                            let covers_full_sig = lsb == 0 && msb + 1 >= sig_w;
                            if covers_full_sig
                                && let Some(c) = child_ilm.const_outputs.iter().find(|co| {
                                    co.port_name == conn.port_name
                                        && co.lsb.min(co.msb) == 0
                                        && co.lsb.max(co.msb) + 1 >= pwidth
                                })
                            {
                                const_nets.insert(sig.clone(), c.const_value.clone());
                            }
                        }
                        if signals.len() == 1 {
                            child_outputs_to_check.push((
                                child.instance_name.as_str(),
                                child.module_name.as_str(),
                                conn.port_name.as_str(),
                                signals[0].0.clone(),
                                conn.span.clone(),
                            ));
                        }
                    }
                    PortDirection::Inout => {
                        for (sig, s_msb, s_lsb) in &signals {
                            loaded_nets.insert(sig.clone());
                            let (msb, lsb) = match (s_msb, s_lsb) {
                                (Some(h), Some(l)) => (*h, *l),
                                _ => {
                                    let w = net_widths.get(sig.as_str()).copied().unwrap_or(pwidth);
                                    (w.saturating_sub(1), 0)
                                }
                            };
                            drivers_by_net
                                .entry(sig.clone())
                                .or_default()
                                .push(DriverRecord {
                                    source_desc: format!(
                                        "{}.{}",
                                        child.instance_name, conn.port_name
                                    ),
                                    msb,
                                    lsb,
                                    is_three_state: true,
                                    span: conn.span.clone(),
                                });
                        }
                    }
                    _ => {}
                }
            }
        }

        // 1. Hierarchical multi-driver check: overlapping bit ranges driven by >= 2 distinct sources
        //    where at least one source is a child instance output (intra-module multi-driving is
        //    already caught by Slang `VC-L2-MULTI-DRIVEN`), skipping tri-state buses.
        for (net, drvs) in &drivers_by_net {
            if drvs.len() < 2 {
                continue;
            }
            let non_tri: Vec<&DriverRecord> = drvs.iter().filter(|d| !d.is_three_state).collect();
            if non_tri.len() < 2 {
                continue;
            }
            // Check distinct source descriptors with overlapping bit ranges involving at least one child.
            let mut has_overlap = false;
            let mut distinct_sources: Vec<String> = Vec::new();
            for i in 0..non_tri.len() {
                if !distinct_sources.contains(&non_tri[i].source_desc) {
                    distinct_sources.push(non_tri[i].source_desc.clone());
                }
                for j in (i + 1)..non_tri.len() {
                    if non_tri[i].source_desc == non_tri[j].source_desc {
                        continue;
                    }
                    // At least one must be an instance output (contains `.` not starting with module_name).
                    let i_is_child = !non_tri[i].source_desc.starts_with(&format!("{clean_mod}."));
                    let j_is_child = !non_tri[j].source_desc.starts_with(&format!("{clean_mod}."));
                    if (i_is_child || j_is_child)
                        && ranges_overlap(
                            non_tri[i].msb,
                            non_tri[i].lsb,
                            non_tri[j].msb,
                            non_tri[j].lsb,
                        )
                    {
                        has_overlap = true;
                    }
                }
            }
            if has_overlap {
                issues.hier_multi_driven.push(HierMultiDrivenIssue {
                    hier_path: format!("{}.{net}", inst.hier),
                    module_name: clean_mod.clone(),
                    net: net.clone(),
                    drivers: distinct_sources,
                    span: non_tri[0].span.clone(),
                });
            }
        }

        // 2. Undriven input terminal check on child instances.
        for (inst_name, child_mod, port_name, sig, span) in child_inputs_to_check {
            let is_driven = input_ports.contains(sig.as_str())
                || inout_ports.contains(sig.as_str())
                || params.contains(sig.as_str())
                || drivers_by_net.contains_key(&sig);
            if !is_driven {
                issues.undriven_in_terms.push(UndrivenInTermIssue {
                    hier_path: format!("{}.{inst_name}.{port_name}", inst.hier),
                    module_name: clean_mod.clone(),
                    instance_name: inst_name.to_string(),
                    child_module: clean_module_name(child_mod),
                    port_name: port_name.to_string(),
                    net: sig,
                    span,
                });
            }
        }

        // 3. Unloaded output terminal check on child instances (internal parent nets only).
        for (inst_name, child_mod, port_name, sig, span) in child_outputs_to_check {
            let is_loaded = output_ports.contains(sig.as_str())
                || inout_ports.contains(sig.as_str())
                || loaded_nets.contains(&sig);
            if !is_loaded {
                issues.unloaded_out_terms.push(UnloadedOutTermIssue {
                    hier_path: format!("{}.{inst_name}.{port_name}", inst.hier),
                    module_name: clean_mod.clone(),
                    instance_name: inst_name.to_string(),
                    child_module: clean_module_name(child_mod),
                    port_name: port_name.to_string(),
                    net: sig,
                    span,
                });
            }
        }

        // 4. Constant-flop check: sequential register whose non-reset data assignment is driven
        //    strictly by a constant net (e.g. from TIE cell, child `const_outputs`, or `set_case_analysis`)
        //    or whose only sequential drivers have zero variable loads.
        check_const_flops(inst, ir, &const_nets, sources, issues);
    }
}

fn check_const_flops(
    inst: &InstNode,
    ir: &ModuleIr,
    const_nets: &HashMap<String, String>,
    sources: &mut vericore_ir::span::SourceLines<'_>,
    issues: &mut GraphIssues,
) {
    let src_lines = sources.get(&ir.source_file);

    // Group sequential drivers by target_net.
    let mut seq_by_target: BTreeMap<&str, Vec<&vericore_ir::BitDriverEdge>> = BTreeMap::new();
    for drv in &ir.drivers {
        if drv.is_sequential {
            seq_by_target
                .entry(drv.target_net.as_str())
                .or_default()
                .push(drv);
        }
    }

    if seq_by_target.is_empty() {
        return;
    }
    // Only sequential consumers participate in this check. Foreign/legacy
    // drivers without an assignment id use the physical line as a fallback.
    let mut loads_by_consumer = HashMap::new();
    let mut loads_by_line = HashMap::new();
    for drv in seq_by_target.values().flatten() {
        let id = drv
            .driver_hier
            .strip_suffix("!init")
            .unwrap_or(&drv.driver_hier);
        if id.contains('@') {
            loads_by_consumer.entry(id).or_insert_with(Vec::new);
        } else {
            loads_by_line
                .entry(drv.span.start_line)
                .or_insert_with(Vec::new);
        }
    }
    for load in &ir.loads {
        if let Some(v) = loads_by_consumer.get_mut(load.consumer.as_str()) {
            v.push(load);
        }
        if let Some(v) = loads_by_line.get_mut(&load.span.start_line) {
            v.push(load);
        }
    }

    for (target, drvs) in seq_by_target {
        // Every sequential driver for `target` must write the SAME constant value
        // (so reset `q <= 1'b0` + set `q <= 1'b1` toggling flags do NOT false-positive, while
        // `q <= 1'b0` + `q <= tie_lo` where `tie_lo == 1'b0` DOES fire!).
        let mut all_const = true;
        let mut distinct_vals: HashSet<String> = HashSet::new();
        let mut display_const: Option<String> = None;

        for drv in &drvs {
            let line = src_lines
                .get(drv.span.start_line.saturating_sub(1) as usize)
                .copied()
                .unwrap_or("");
            let lookup_hier = drv
                .driver_hier
                .strip_suffix("!init")
                .unwrap_or(&drv.driver_hier);
            let line_loads = if lookup_hier.contains('@') {
                loads_by_consumer
                    .get(lookup_hier)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
            } else {
                loads_by_line
                    .get(&drv.span.start_line)
                    .map(Vec::as_slice)
                    .unwrap_or(&[])
            };

            let raw_rhs = line
                .split_once("<=")
                .map(|(_, rhs)| {
                    rhs.split("//")
                        .next()
                        .unwrap_or(rhs)
                        .split("--")
                        .next()
                        .unwrap_or(rhs)
                        .split(';')
                        .next()
                        .unwrap_or(rhs)
                        .trim()
                })
                .unwrap_or("");

            if line_loads.is_empty() {
                // Pure literal assignment like `q <= 1'b0;` or `q <= 8'hAA;`.
                if looks_like_constant_expr(raw_rhs) {
                    distinct_vals.insert(normalize_const_value(raw_rhs));
                    display_const.get_or_insert_with(|| raw_rhs.to_string());
                    continue;
                }
                all_const = false;
                break;
            }

            // Check if ALL RHS signals on this line are known constants (`const_nets`).
            let all_loads_const = line_loads
                .iter()
                .all(|l| const_nets.contains_key(&l.source_net));
            if all_loads_const {
                if line_loads.len() == 1
                    && (raw_rhs.is_empty() || raw_rhs == line_loads[0].source_net)
                    && let Some(cval) = const_nets.get(&line_loads[0].source_net)
                {
                    distinct_vals.insert(normalize_const_value(cval));
                    display_const.get_or_insert_with(|| cval.clone());
                } else {
                    // Non-trivial expression over constant nets: keep expression canonicalized so
                    // distinct constant expressions (`const_a` vs `~const_a`) do not collapse.
                    let key = if raw_rhs.is_empty() {
                        format!(
                            "const_expr:{}",
                            const_nets
                                .get(&line_loads[0].source_net)
                                .map(String::as_str)
                                .unwrap_or("?")
                        )
                    } else {
                        format!("expr:{raw_rhs}")
                    };
                    distinct_vals.insert(key);
                    if let Some(cval) = const_nets.get(&line_loads[0].source_net) {
                        display_const.get_or_insert_with(|| cval.clone());
                    }
                }
            } else {
                all_const = false;
                break;
            }
        }

        if all_const
            && distinct_vals.len() == 1
            && let Some(cval) = display_const
        {
            issues.const_flops.push(ConstFlopIssue {
                hier_path: format!("{}.{target}", inst.hier),
                module_name: clean_module_name(&inst.module_name),
                target_net: target.to_string(),
                const_value: cval,
                span: drvs[0].span.clone(),
            });
        }
    }
}

fn normalize_const_value(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .trim_matches(|c| c == '(' || c == ')')
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_')
        .collect();
    if cleaned.is_empty() {
        return cleaned;
    }
    let cl_low = cleaned.to_ascii_lowercase();
    // VHDL literals: `'0'`, `'1'`, `others=>'0'`, `"0000"`, `x"00"`.
    if cl_low == "'0'" || cl_low == "others=>'0'" {
        return "0".to_string();
    }
    if cl_low == "'1'" || cl_low == "others=>'1'" {
        return "1".to_string();
    }
    if cl_low.starts_with('"')
        && cl_low.ends_with('"')
        && cl_low.len() > 2
        && let Ok(val) = u128::from_str_radix(&cl_low[1..cl_low.len() - 1], 2)
    {
        return val.to_string();
    }
    if let Some(hex) = cl_low.strip_prefix("x\"").and_then(|s| s.strip_suffix('"'))
        && let Ok(val) = u128::from_str_radix(hex, 16)
    {
        return val.to_string();
    }
    if let Some((_size_part, radix_and_digits)) = cleaned.split_once('\'') {
        let lower = radix_and_digits.to_ascii_lowercase();
        let rest = lower.strip_prefix('s').unwrap_or(&lower);
        let (radix, digits) = match rest.as_bytes().first().copied() {
            Some(b'b') => (2u32, &rest[1..]),
            Some(b'o') => (8u32, &rest[1..]),
            Some(b'd') => (10u32, &rest[1..]),
            Some(b'h') => (16u32, &rest[1..]),
            Some(b'0') if rest.len() == 1 => return "0".to_string(),
            Some(b'1') if rest.len() == 1 => return "1".to_string(),
            _ => return lower,
        };
        if !digits.is_empty()
            && !digits.contains(['x', 'z', '?'])
            && let Ok(val) = u128::from_str_radix(digits, radix)
        {
            return val.to_string();
        }
        return format!("'{rest}");
    }
    if let Ok(val) = cleaned.parse::<u128>() {
        return val.to_string();
    }
    cl_low
}

fn ranges_overlap(a_msb: u32, a_lsb: u32, b_msb: u32, b_lsb: u32) -> bool {
    let (a_hi, a_lo) = if a_msb >= a_lsb {
        (a_msb, a_lsb)
    } else {
        (a_lsb, a_msb)
    };
    let (b_hi, b_lo) = if b_msb >= b_lsb {
        (b_msb, b_lsb)
    } else {
        (b_lsb, b_msb)
    };
    a_lo <= b_hi && b_lo <= a_hi
}

fn looks_like_constant_expr(expr: &str) -> bool {
    let t = expr.trim();
    if t.is_empty() {
        return false;
    }
    let tl = t.to_ascii_lowercase().replace(' ', "");
    if tl.starts_with("(others=>")
        || tl.starts_with("x\"")
        || tl.starts_with("b\"")
        || tl.starts_with("o\"")
    {
        return true;
    }
    t.chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit() || c == '\'' || c == '"')
}
