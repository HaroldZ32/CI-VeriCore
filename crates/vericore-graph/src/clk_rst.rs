//! Clock and reset structural hygiene analyzer across module hierarchy and `.lib` cells.

use crate::comb_loop::{InstNode, clean_module_name, extract_conn_signals};
use crate::model::{
    ClkAsDataIssue, FlopNoResetIssue, GatedClkNonIcgIssue, GraphIssues, MixedRstPolarityIssue,
    RippleClkIssue, RstAsDataIssue, RstCombGlitchIssue,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use vericore_ir::{ClkRstRole, LintIlm, ModuleIr, PortDirection};
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;

/// Runs structural clock/reset hygiene checks across all elaborated hierarchy instances.
pub(crate) fn analyze_clock_reset_hygiene(
    instances: &[InstNode],
    irs: &BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    sources: &BTreeMap<String, String>,
    issues: &mut GraphIssues,
) {
    let mut seen_unconstrained_mods: HashSet<&str> = HashSet::new();
    for inst in instances {
        let has_hier_constraint = constraints.is_some_and(|cs| {
            let prefix = format!("{}.", inst.hier);
            cs.case_analyses.keys().any(|k| k.starts_with(&prefix))
                || cs.clocks.iter().any(|c| c.name.starts_with(&prefix))
                || cs.resets.iter().any(|r| r.name.starts_with(&prefix))
        });
        if !has_hier_constraint && !seen_unconstrained_mods.insert(inst.module_name.as_str()) {
            continue;
        }
        let Some(ir) = irs.get(&inst.module_name) else {
            continue;
        };
        let clean_mod = clean_module_name(&inst.module_name);
        let src_text = sources
            .get(&ir.source_file)
            .map(String::as_str)
            .unwrap_or("");
        let src_lines: Vec<&str> = src_text.lines().collect();

        // 1. Seed clock & reset nets inside this module from:
        //    (a) SGDC `clock` / `reset`
        //    (b) `ir.ilm.clock_reset_roles`
        //    (c) Child instance connections to ports with `Clock` / `AsyncReset*` roles
        //    (d) `.lib` ICG outputs (`is_clock_gate`)
        let mut clock_nets: HashSet<String> = HashSet::new();
        let mut async_rst_low_nets: HashSet<String> = HashSet::new();
        let mut async_rst_high_nets: HashSet<String> = HashSet::new();
        let mut icg_driven_nets: HashSet<String> = HashSet::new();
        let mut seq_lib_driven_nets: HashMap<String, String> = HashMap::new();

        for role in &ir.ilm.clock_reset_roles {
            match role.role {
                ClkRstRole::Clock => {
                    clock_nets.insert(role.port_name.clone());
                }
                ClkRstRole::AsyncResetActiveLow => {
                    async_rst_low_nets.insert(role.port_name.clone());
                }
                ClkRstRole::AsyncResetActiveHigh => {
                    async_rst_high_nets.insert(role.port_name.clone());
                }
                _ => {}
            }
        }

        if let Some(cs) = constraints {
            for p in &ir.ilm.ports {
                let full = format!("{}.{}", inst.hier, p.name);
                if cs.is_declared_clock(&full) || cs.is_declared_clock(&p.name) {
                    clock_nets.insert(p.name.clone());
                }
                if let Some(rc) = cs
                    .declared_reset(&full)
                    .or_else(|| cs.declared_reset(&p.name))
                    && !rc.is_sync
                {
                    match rc.active_value {
                        Some(0) => {
                            async_rst_low_nets.insert(p.name.clone());
                        }
                        Some(1) => {
                            async_rst_high_nets.insert(p.name.clone());
                        }
                        _ => {}
                    }
                }
            }
        }

        // Track which internal nets are connected to downstream clock / async-reset pins.
        let mut nets_driving_clock_pins: HashSet<String> = HashSet::new();
        let mut nets_driving_async_rst_pins: HashSet<String> = HashSet::new();
        let mut net_rst_polarities: HashMap<String, (bool, bool)> = HashMap::new();

        // Check `always_ff` / `always @(posedge/negedge ...)` headers in source for internal clock/reset nets
        // and for flops without reset!
        scan_always_blocks_for_clk_rst(
            inst,
            ir,
            src_text,
            &mut clock_nets,
            &mut nets_driving_clock_pins,
            &mut async_rst_low_nets,
            &mut async_rst_high_nets,
            &mut nets_driving_async_rst_pins,
            &mut net_rst_polarities,
            issues,
        );

        for child in &ir.instances {
            let clean_child_mod = clean_module_name(&child.module_name);
            let child_lib = lib_db.and_then(|db| db.get_cell(&clean_child_mod));
            let child_ilm = ilms.get(&child.module_name);

            // Detect `.lib` sequential flop without reset pin.
            if let Some(cell) = child_lib
                && cell.is_sequential_ff
            {
                let has_rst_pin = cell
                    .seq
                    .as_ref()
                    .is_some_and(|s| s.clear.is_some() || s.preset.is_some());
                if !has_rst_pin {
                    issues.flops_without_reset.push(FlopNoResetIssue {
                        hier_path: format!("{}.{}", inst.hier, child.instance_name),
                        module_name: clean_mod.clone(),
                        target_net: child.instance_name.clone(),
                        span: child.span.clone(),
                    });
                }
            }

            for conn in &child.connections {
                let sigs = extract_conn_signals(conn);
                let first_sig = sigs.first().map(|s| s.0.clone());

                if let Some(cell) = child_lib {
                    if let Some(pin) = cell.pins.iter().find(|p| p.name == conn.port_name) {
                        if cell.is_clock_gate
                            && (pin.is_clock_gate_out
                                || pin.direction == vericore_libdb::LibPinDir::Output)
                            && let Some(sig) = &first_sig
                        {
                            icg_driven_nets.insert(sig.clone());
                            clock_nets.insert(sig.clone());
                        }
                        if cell.is_sequential_ff
                            && pin.direction == vericore_libdb::LibPinDir::Output
                            && let Some(sig) = &first_sig
                        {
                            seq_lib_driven_nets.insert(
                                sig.clone(),
                                format!("{}.{}", inst.hier, child.instance_name),
                            );
                        }
                    }
                }

                if let Some(ilm) = child_ilm
                    && let Some(role) = ilm
                        .clock_reset_roles
                        .iter()
                        .find(|r| r.port_name == conn.port_name)
                    && let Some(sig) = first_sig
                {
                    match role.role {
                        ClkRstRole::Clock => {
                            clock_nets.insert(sig.clone());
                            nets_driving_clock_pins.insert(sig);
                        }
                        ClkRstRole::AsyncResetActiveLow => {
                            async_rst_low_nets.insert(sig.clone());
                            nets_driving_async_rst_pins.insert(sig.clone());
                            net_rst_polarities.entry(sig).or_insert((false, false)).0 = true;
                        }
                        ClkRstRole::AsyncResetActiveHigh => {
                            async_rst_high_nets.insert(sig.clone());
                            nets_driving_async_rst_pins.insert(sig.clone());
                            net_rst_polarities.entry(sig).or_insert((false, false)).1 = true;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Mixed reset polarity check (same reset net used as both active-low and active-high!).
        for (rst_net, (seen_low, seen_high)) in &net_rst_polarities {
            if *seen_low && *seen_high {
                let span = ir
                    .ilm
                    .ports
                    .iter()
                    .find(|p| p.name == *rst_net)
                    .map(|p| p.span.clone())
                    .or_else(|| {
                        ir.nets
                            .iter()
                            .find(|n| n.name == *rst_net)
                            .map(|n| n.span.clone())
                    })
                    .unwrap_or_else(|| ir.span.clone());
                issues.mixed_rst_polarities.push(MixedRstPolarityIssue {
                    hier_path: format!("{}.{rst_net}", inst.hier),
                    module_name: clean_mod.clone(),
                    reset_net: rst_net.clone(),
                    span,
                });
            }
        }

        let mut loads_by_consumer: HashMap<&str, Vec<&vericore_ir::BitLoadEdge>> = HashMap::new();
        let mut loads_by_line: HashMap<u32, Vec<&vericore_ir::BitLoadEdge>> = HashMap::new();
        for load in &ir.loads {
            if load.consumer.contains('@') {
                loads_by_consumer
                    .entry(load.consumer.as_str())
                    .or_default()
                    .push(load);
            }
            loads_by_line
                .entry(load.span.start_line)
                .or_default()
                .push(load);
        }
        let all_async_rst: HashSet<&str> = async_rst_low_nets
            .iter()
            .chain(async_rst_high_nets.iter())
            .map(String::as_str)
            .collect();
        let output_ports: HashSet<&str> = ir
            .ilm
            .ports
            .iter()
            .filter(|p| p.direction == PortDirection::Output)
            .map(|p| p.name.as_str())
            .collect();

        // 2. Inspect RTL drivers for: GatedClock (non-ICG), RippleClock, ResetGlitch, ClkAsData, RstAsData.
        let mut reported_gated: HashSet<String> = HashSet::new();
        let mut reported_ripple: HashSet<String> = HashSet::new();
        let mut reported_glitch: HashSet<String> = HashSet::new();
        let mut reported_clk_data: HashSet<(String, String)> = HashSet::new();
        let mut reported_rst_data: HashSet<(String, String)> = HashSet::new();

        for drv in &ir.drivers {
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

            let is_declared_clk = constraints.is_some_and(|c| {
                c.is_declared_clock(&format!("{}.{}", inst.hier, drv.target_net))
                    || c.is_declared_clock(&drv.target_net)
            });

            // A) Ripple clock: sequential flop driving a downstream clock pin without SGDC `clock`.
            if drv.is_sequential
                && nets_driving_clock_pins.contains(&drv.target_net)
                && !is_declared_clk
                && reported_ripple.insert(drv.target_net.clone())
            {
                issues.ripple_clks.push(RippleClkIssue {
                    hier_path: format!("{}.{}", inst.hier, drv.target_net),
                    module_name: clean_mod.clone(),
                    clock_net: drv.target_net.clone(),
                    driver_hier: drv.driver_hier.clone(),
                    span: drv.span.clone(),
                });
            }

            // B) Non-ICG combinational gated clock: combinational multi-signal expression driving a clock net.
            if !drv.is_sequential
                && nets_driving_clock_pins.contains(&drv.target_net)
                && !icg_driven_nets.contains(&drv.target_net)
                && !is_declared_clk
                && has_multi_input_comb_op(line, line_loads)
                && reported_gated.insert(drv.target_net.clone())
            {
                issues.gated_clk_non_icg.push(GatedClkNonIcgIssue {
                    hier_path: format!("{}.{}", inst.hier, drv.target_net),
                    module_name: clean_mod.clone(),
                    gated_net: drv.target_net.clone(),
                    span: drv.span.clone(),
                });
            }

            // C) Combinational glitch on async reset: multi-operand combinational expression driving async reset.
            if !drv.is_sequential
                && nets_driving_async_rst_pins.contains(&drv.target_net)
                && has_multi_input_comb_op(line, line_loads)
                && !is_case_masked_line(line, &inst.hier, constraints)
                && reported_glitch.insert(drv.target_net.clone())
            {
                issues.rst_comb_glitches.push(RstCombGlitchIssue {
                    hier_path: format!("{}.{}", inst.hier, drv.target_net),
                    module_name: clean_mod.clone(),
                    reset_net: drv.target_net.clone(),
                    span: drv.span.clone(),
                });
            }

            // D) Clock-as-data & Reset-as-data:
            let target_is_clk = clock_nets.contains(&drv.target_net)
                || nets_driving_clock_pins.contains(&drv.target_net);
            let target_is_rst = all_async_rst.contains(drv.target_net.as_str())
                || nets_driving_async_rst_pins.contains(&drv.target_net);

            for load in line_loads {
                // Clock read on RHS of a sequential data assignment or non-clock data path.
                if clock_nets.contains(&load.source_net)
                    && !target_is_clk
                    && (drv.is_sequential || !output_ports.contains(drv.target_net.as_str()))
                    && reported_clk_data.insert((load.source_net.clone(), drv.target_net.clone()))
                {
                    issues.clk_as_data.push(ClkAsDataIssue {
                        hier_path: format!("{}.{}", inst.hier, drv.target_net),
                        module_name: clean_mod.clone(),
                        clock_net: load.source_net.clone(),
                        target_net: drv.target_net.clone(),
                        span: drv.span.clone(),
                    });
                }

                // Async reset read on RHS of regular combinational data assignment (not reset logic).
                if all_async_rst.contains(load.source_net.as_str())
                    && !drv.is_sequential
                    && !target_is_rst
                    && !line.trim_start().starts_with("if")
                    && reported_rst_data.insert((load.source_net.clone(), drv.target_net.clone()))
                {
                    issues.rst_as_data.push(RstAsDataIssue {
                        hier_path: format!("{}.{}", inst.hier, drv.target_net),
                        module_name: clean_mod.clone(),
                        reset_net: load.source_net.clone(),
                        target_net: drv.target_net.clone(),
                        span: drv.span.clone(),
                    });
                }
            }
        }

        // Also check `.lib` sequential flop driving a downstream clock pin (ripple clock via stdcell).
        for (net, drv_hier) in seq_lib_driven_nets {
            let is_declared_clk = constraints.is_some_and(|c| {
                c.is_declared_clock(&format!("{}.{net}", inst.hier)) || c.is_declared_clock(&net)
            });
            if nets_driving_clock_pins.contains(&net)
                && !is_declared_clk
                && reported_ripple.insert(net.clone())
            {
                let span = ir
                    .nets
                    .iter()
                    .find(|n| n.name == net)
                    .map(|n| n.span.clone())
                    .unwrap_or_else(|| ir.span.clone());
                issues.ripple_clks.push(RippleClkIssue {
                    hier_path: format!("{}.{net}", inst.hier),
                    module_name: clean_mod.clone(),
                    clock_net: net,
                    driver_hier: drv_hier,
                    span,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_always_blocks_for_clk_rst(
    inst: &InstNode,
    ir: &ModuleIr,
    src_text: &str,
    clock_nets: &mut HashSet<String>,
    nets_driving_clock_pins: &mut HashSet<String>,
    async_rst_low_nets: &mut HashSet<String>,
    async_rst_high_nets: &mut HashSet<String>,
    nets_driving_async_rst_pins: &mut HashSet<String>,
    net_rst_polarities: &mut HashMap<String, (bool, bool)>,
    issues: &mut GraphIssues,
) {
    // Locate this module's text slice (`module <name>` .. `endmodule`) so multi-module files
    // do not attribute blocks across modules.
    let lines: Vec<&str> = src_text.lines().collect();
    let mut in_mod = false;
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if !in_mod {
            if is_module_start(trimmed, &ir.module_name) {
                in_mod = true;
            }
            i += 1;
            continue;
        }
        if trimmed.starts_with("endmodule") {
            break;
        }

        if (trimmed.starts_with("always_ff") || trimmed.starts_with("always"))
            && let Some(at_pos) = trimmed.find("@(")
        {
            let rest = &trimmed[at_pos + 2..];
            if let Some(close) = rest.find(')') {
                let sens = &rest[..close];
                let events = parse_edge_events(sens);
                if !events.is_empty() {
                    let has_async_rst = events.len() >= 2;
                    for (idx, (edge, sig)) in events.iter().enumerate() {
                        let lower = sig.to_ascii_lowercase();
                        let looks_reset =
                            idx > 0 || lower.contains("rst") || lower.contains("reset");
                        if looks_reset {
                            nets_driving_async_rst_pins.insert(sig.clone());
                            if edge == "negedge" {
                                async_rst_low_nets.insert(sig.clone());
                                net_rst_polarities
                                    .entry(sig.clone())
                                    .or_insert((false, false))
                                    .0 = true;
                            } else {
                                async_rst_high_nets.insert(sig.clone());
                                net_rst_polarities
                                    .entry(sig.clone())
                                    .or_insert((false, false))
                                    .1 = true;
                            }
                        } else {
                            clock_nets.insert(sig.clone());
                            nets_driving_clock_pins.insert(sig.clone());
                        }
                    }

                    // Check for flop-without-reset on single-edge `always_ff` blocks without a
                    // synchronous `if (!rst...)` / `if (rst...)` guard in the following lines.
                    if !has_async_rst && trimmed.starts_with("always_ff") {
                        let mut has_sync_rst = false;
                        let mut first_lhs: Option<String> = None;
                        let lookahead_end = (i + 12).min(lines.len());
                        for &body_line in &lines[i..lookahead_end] {
                            let bt = body_line.trim();
                            let b_low = bt.to_ascii_lowercase();
                            if b_low.contains("if")
                                && (b_low.contains("rst") || b_low.contains("reset"))
                            {
                                has_sync_rst = true;
                                break;
                            }
                            if first_lhs.is_none()
                                && let Some((lhs, _)) = bt.split_once("<=")
                            {
                                let name = lhs
                                    .trim()
                                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                                    .next()
                                    .unwrap_or("")
                                    .to_string();
                                if !name.is_empty() {
                                    first_lhs = Some(name);
                                }
                            }
                            if bt == "end" || bt.starts_with("endmodule") {
                                break;
                            }
                        }
                        if !has_sync_rst && let Some(target) = first_lhs {
                            let line_no = (i + 1) as u32;
                            issues.flops_without_reset.push(FlopNoResetIssue {
                                hier_path: format!("{}.{target}", inst.hier),
                                module_name: clean_module_name(&inst.module_name),
                                target_net: target,
                                span: vericore_ir::SourceSpan::clamped(
                                    &ir.source_file,
                                    line_no,
                                    1,
                                    line_no,
                                    trimmed.len().max(1) as u32,
                                ),
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

fn is_module_start(trimmed: &str, module_name: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("module") else {
        return false;
    };
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let after = rest.trim_start();
    let ident: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    ident == module_name
}

fn parse_edge_events(sens: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let tokens: Vec<&str> = sens
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .collect();
    let mut i = 0;
    while i < tokens.len() {
        if matches!(tokens[i], "posedge" | "negedge")
            && let Some(&sig) = tokens.get(i + 1)
        {
            out.push((tokens[i].to_string(), sig.to_string()));
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn has_multi_input_comb_op(line: &str, loads: &[&vericore_ir::BitLoadEdge]) -> bool {
    let distinct: HashSet<&str> = loads.iter().map(|l| l.source_net.as_str()).collect();
    if distinct.len() >= 2 {
        return true;
    }
    let rhs = line.split_once('=').map_or(line, |(_, r)| r);
    rhs.contains('&') || rhs.contains('|') || rhs.contains('^') || rhs.contains('?')
}

fn is_case_masked_line(line: &str, hier: &str, constraints: Option<&ConstraintSet>) -> bool {
    let Some(cs) = constraints else {
        return false;
    };
    if cs.case_analyses.is_empty() {
        return false;
    }
    let rhs = line.split_once('=').map_or(line, |(_, r)| r);
    for id in crate::comb_loop::extract_identifiers(rhs) {
        if cs
            .case_value(&format!("{hier}.{id}"))
            .or_else(|| cs.case_value(&id))
            .is_some()
        {
            return true;
        }
    }
    false
}
