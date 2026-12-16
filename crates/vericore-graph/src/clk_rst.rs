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
    sources: &mut vericore_ir::span::SourceLines<'_>,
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
        let src_lines = sources.get(&ir.source_file);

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
            src_lines,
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

        // Most assignments cannot affect a clock or reset. Retain all loads
        // for clock/reset targets (gate detection), and only clock/reset reads
        // elsewhere. Use the legacy line grouping for unnumbered drivers.
        let mut targets = HashSet::new();
        let mut target_lines = HashSet::new();
        let mut needs_lines = false;
        for d in &ir.drivers {
            let id = d
                .driver_hier
                .strip_suffix("!init")
                .unwrap_or(&d.driver_hier);
            needs_lines |= !id.contains('@');
            if nets_driving_clock_pins.contains(&d.target_net)
                || nets_driving_async_rst_pins.contains(&d.target_net)
            {
                if id.contains('@') {
                    targets.insert(id);
                } else {
                    target_lines.insert(d.span.start_line);
                }
            }
        }
        let mut loads_by_consumer: HashMap<&str, Vec<&vericore_ir::BitLoadEdge>> = HashMap::new();
        let mut loads_by_line: HashMap<u32, Vec<&vericore_ir::BitLoadEdge>> = HashMap::new();
        for load in &ir.loads {
            let role = clock_nets.contains(&load.source_net)
                || async_rst_low_nets.contains(&load.source_net)
                || async_rst_high_nets.contains(&load.source_net);
            if (role || targets.contains(load.consumer.as_str())) && load.consumer.contains('@') {
                loads_by_consumer
                    .entry(&load.consumer)
                    .or_default()
                    .push(load);
            }
            if needs_lines && (role || target_lines.contains(&load.span.start_line)) {
                loads_by_line
                    .entry(load.span.start_line)
                    .or_default()
                    .push(load);
            }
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
                let trimmed_low = line.trim_start().to_ascii_lowercase();
                if all_async_rst.contains(load.source_net.as_str())
                    && !drv.is_sequential
                    && !target_is_rst
                    && !trimmed_low.starts_with("if")
                    && !trimmed_low.starts_with("elsif")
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
    lines: &[&str],
    clock_nets: &mut HashSet<String>,
    nets_driving_clock_pins: &mut HashSet<String>,
    async_rst_low_nets: &mut HashSet<String>,
    async_rst_high_nets: &mut HashSet<String>,
    nets_driving_async_rst_pins: &mut HashSet<String>,
    net_rst_polarities: &mut HashMap<String, (bool, bool)>,
    issues: &mut GraphIssues,
) {
    let f_low = ir.source_file.to_ascii_lowercase();
    if f_low.ends_with(".vhd") || f_low.ends_with(".vhdl") {
        scan_vhdl_processes_for_clk_rst(
            inst,
            ir,
            lines,
            clock_nets,
            nets_driving_clock_pins,
            async_rst_low_nets,
            async_rst_high_nets,
            nets_driving_async_rst_pins,
            net_rst_polarities,
            issues,
        );
        return;
    }

    // Locate this module's text slice (`module <name>` .. `endmodule`) so multi-module files
    // do not attribute blocks across modules.
    let mut in_mod = false;
    let start = ir.span.start_line.saturating_sub(1) as usize;
    let mut i = if lines
        .get(start)
        .is_some_and(|line| is_module_start(line.trim(), &ir.module_name))
    {
        start
    } else {
        0
    };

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

        // Strip leading Verilog-2001/SV attributes `(* ... *)` (e.g. GHDL/Yosys `(* src="..." *)`).
        let mut line_body = trimmed;
        while let Some(after_open) = line_body.strip_prefix("(*") {
            if let Some(end_attr) = after_open.find("*)") {
                line_body = after_open[end_attr + 2..].trim_start();
            } else {
                break;
            }
        }

        if (line_body.starts_with("always_ff") || line_body.starts_with("always"))
            && let Some(at_pos) = line_body.find("@(")
        {
            let rest = &line_body[at_pos + 2..];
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

                    // Check for flop-without-reset on single-edge `always_ff` / Verilog-2001
                    // `always @(posedge/negedge ...)` blocks without a synchronous reset guard.
                    if !has_async_rst {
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

pub(super) fn has_multi_input_comb_op(line: &str, loads: &[&vericore_ir::BitLoadEdge]) -> bool {
    let distinct: HashSet<&str> = loads.iter().map(|l| l.source_net.as_str()).collect();
    if distinct.len() >= 2 {
        return true;
    }
    let rhs = line
        .split_once("<=")
        .or_else(|| line.split_once('='))
        .map_or(line, |(_, r)| r);
    if rhs.contains('&') || rhs.contains('|') || rhs.contains('^') || rhs.contains('?') {
        return true;
    }
    let rhs_l = format!(" {} ", rhs.to_ascii_lowercase());
    rhs_l.contains(" and ")
        || rhs_l.contains(" or ")
        || rhs_l.contains(" xor ")
        || rhs_l.contains(" nand ")
        || rhs_l.contains(" nor ")
        || rhs_l.contains(" xnor ")
        || rhs_l.contains(" when ")
}

fn is_case_masked_line(line: &str, hier: &str, constraints: Option<&ConstraintSet>) -> bool {
    let Some(cs) = constraints else {
        return false;
    };
    if cs.case_analyses.is_empty() {
        return false;
    }
    let rhs = line
        .split_once("<=")
        .or_else(|| line.split_once('='))
        .map_or(line, |(_, r)| r);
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

/// VHDL equivalent of `scan_always_blocks_for_clk_rst`: extracts clocked process clock nets,
/// async reset nets & polarities, mixed reset polarity, and flops without reset.
#[allow(clippy::too_many_arguments)]
fn scan_vhdl_processes_for_clk_rst(
    inst: &InstNode,
    ir: &ModuleIr,
    lines: &[&str],
    clock_nets: &mut HashSet<String>,
    nets_driving_clock_pins: &mut HashSet<String>,
    async_rst_low_nets: &mut HashSet<String>,
    async_rst_high_nets: &mut HashSet<String>,
    nets_driving_async_rst_pins: &mut HashSet<String>,
    net_rst_polarities: &mut HashMap<String, (bool, bool)>,
    issues: &mut GraphIssues,
) {
    let mut canon_by_lower: HashMap<String, String> = HashMap::new();
    for p in &ir.ilm.ports {
        canon_by_lower.insert(p.name.to_ascii_lowercase(), p.name.clone());
    }
    for n in &ir.nets {
        canon_by_lower.insert(n.name.to_ascii_lowercase(), n.name.clone());
    }

    let target_ent = ir.module_name.to_ascii_lowercase();
    let mut in_arch = false;
    let mut arch_lines: Vec<(usize, &str)> = Vec::new();
    for (idx, &raw) in lines.iter().enumerate() {
        let code = raw.split("--").next().unwrap_or(raw).trim();
        let low = code.to_ascii_lowercase();
        if !in_arch {
            if low.starts_with("architecture ")
                && let Some(of_pos) = low.find(" of ")
            {
                let ent_tok: String = low[of_pos + 4..]
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ent_tok == target_ent {
                    in_arch = true;
                }
            }
            continue;
        }
        if low.starts_with("end architecture") {
            break;
        }
        arch_lines.push((idx, code));
    }
    if arch_lines.is_empty() {
        arch_lines = lines
            .iter()
            .enumerate()
            .map(|(idx, &raw)| (idx, raw.split("--").next().unwrap_or(raw).trim()))
            .collect();
    }

    let mut pos = 0usize;
    while pos < arch_lines.len() {
        let (proc_line_idx, code) = arch_lines[pos];
        let low = code.to_ascii_lowercase();
        let after_lbl = low
            .split_once(':')
            .map_or(low.as_str(), |(_, r)| r.trim_start());
        let is_proc = !low.starts_with("end")
            && (after_lbl.starts_with("process")
                && after_lbl
                    .as_bytes()
                    .get("process".len())
                    .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_'));
        if !is_proc {
            pos += 1;
            continue;
        }

        // Gather process lines until `end process`.
        let mut end_pos = pos;
        while end_pos < arch_lines.len() {
            let l = arch_lines[end_pos].1.to_ascii_lowercase();
            if l.starts_with("end ") && l.contains("process") {
                break;
            }
            end_pos += 1;
        }
        let proc_slice = &arch_lines[pos..=end_pos.min(arch_lines.len().saturating_sub(1))];

        // Find clock net (`rising_edge(clk)` / `falling_edge(clk)` / `clk'event`).
        let mut proc_clk: Option<String> = None;
        let mut edge_line_pos: Option<usize> = None;
        for (rel_i, &(_, pline)) in proc_slice.iter().enumerate() {
            let pl = pline.to_ascii_lowercase();
            for fn_kw in ["rising_edge", "falling_edge"] {
                if let Some(p) = pl.find(fn_kw) {
                    let rest = pl[p + fn_kw.len()..].trim_start();
                    if let Some(inner) = rest.strip_prefix('(').and_then(|s| s.split(')').next()) {
                        let sig_l = inner.trim();
                        let canon = canon_by_lower
                            .get(sig_l)
                            .cloned()
                            .unwrap_or_else(|| sig_l.to_string());
                        if !canon.is_empty() {
                            clock_nets.insert(canon.clone());
                            nets_driving_clock_pins.insert(canon.clone());
                            proc_clk = Some(canon);
                            edge_line_pos.get_or_insert(rel_i);
                        }
                    }
                }
            }
            if let Some(tick) = pl.find("'event") {
                let sig_l: String = pl[..tick]
                    .trim_end()
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect();
                if !sig_l.is_empty() {
                    let canon = canon_by_lower.get(&sig_l).cloned().unwrap_or(sig_l);
                    clock_nets.insert(canon.clone());
                    nets_driving_clock_pins.insert(canon.clone());
                    proc_clk = Some(canon);
                    edge_line_pos.get_or_insert(rel_i);
                }
            }
        }

        if proc_clk.is_some() {
            let edge_idx = edge_line_pos.unwrap_or(proc_slice.len());
            let mut has_async_rst = false;
            let mut has_sync_rst = false;
            let mut first_lhs: Option<String> = None;

            // Inspect lines BEFORE `rising_edge` for async reset (`if rst = '0' then` / `if rst = '1' then`).
            for &(_, pline) in &proc_slice[..edge_idx] {
                let pl = pline.to_ascii_lowercase();
                if let Some(after_if) = pl.strip_prefix("if ")
                    && let Some(then_p) = after_if.find("then")
                {
                    let cond = after_if[..then_p].trim();
                    if let Some((lhs, rhs)) = cond.split_once('=') {
                        let sig_l = lhs.trim().trim_matches(['(', ')']).trim();
                        let val = rhs.trim().trim_matches(['(', ')']).trim();
                        if !sig_l.is_empty() && (val == "'0'" || val == "'1'") {
                            let canon = canon_by_lower
                                .get(sig_l)
                                .cloned()
                                .unwrap_or_else(|| sig_l.to_string());
                            has_async_rst = true;
                            nets_driving_async_rst_pins.insert(canon.clone());
                            if val == "'0'" {
                                async_rst_low_nets.insert(canon.clone());
                                net_rst_polarities.entry(canon).or_insert((false, false)).0 = true;
                            } else {
                                async_rst_high_nets.insert(canon.clone());
                                net_rst_polarities.entry(canon).or_insert((false, false)).1 = true;
                            }
                        }
                    }
                }
            }

            // Inspect lines AT/AFTER `rising_edge` for sync reset and first sequential target.
            for &(_, pline) in &proc_slice[edge_idx..] {
                let pl = pline.to_ascii_lowercase();
                if pl.contains("if") && (pl.contains("rst") || pl.contains("reset")) {
                    has_sync_rst = true;
                }
                if first_lhs.is_none()
                    && !pl.starts_with("if ")
                    && !pl.starts_with("elsif ")
                    && let Some((lhs, _)) = pline.split_once("<=")
                {
                    let raw_t = lhs
                        .trim()
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("");
                    if !raw_t.is_empty() {
                        let canon = canon_by_lower
                            .get(&raw_t.to_ascii_lowercase())
                            .cloned()
                            .unwrap_or_else(|| raw_t.to_string());
                        first_lhs = Some(canon);
                    }
                }
            }

            if !has_async_rst
                && !has_sync_rst
                && let Some(target) = first_lhs
            {
                let line_no = (proc_line_idx + 1) as u32;
                issues.flops_without_reset.push(FlopNoResetIssue {
                    hier_path: format!("{}.{target}", inst.hier),
                    module_name: clean_module_name(&inst.module_name),
                    target_net: target,
                    span: vericore_ir::SourceSpan::clamped(
                        &ir.source_file,
                        line_no,
                        1,
                        line_no,
                        code.len().max(1) as u32,
                    ),
                });
            }
        }

        pos = end_pos + 1;
    }
}
