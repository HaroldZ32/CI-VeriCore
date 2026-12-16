//! Bit-accurate combinational dependency graph, SGDC `set_case_analysis` branch pruning,
//! Tarjan SCC combinational loop detection, and combinational logic depth estimation.

use crate::model::{CombLoopIssue, EdgeKind, GraphBuildOptions, GraphEdge, LogicDepthIssue};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use vericore_ir::{BitDriverEdge, BitLoadEdge, LintIlm, ModuleIr, PortDirection, SourceSpan};
use vericore_sgdc::ConstraintSet;

/// Instance node expanded during bounded hierarchical traversal.
#[derive(Clone, Debug)]
pub(crate) struct InstNode {
    pub(crate) hier: String,
    pub(crate) module_name: String,
}

/// Strips internal `$p_<hash>` parameter-specialization suffix for user-facing module names.
#[must_use]
pub(crate) fn clean_module_name(m: &str) -> String {
    m.split("$p_").next().unwrap_or(m).to_string()
}

/// Edge weight bitflag marking bidirectional `inout` port bindings (`parent <-> child.inout`).
/// Used to keep cross-pad loops detectable while ignoring trivial 2-hop `inout` pin bounces.
const INOUT_BIND_EDGE: u8 = 0x80;

/// Compact integer-indexed weighted bit-level directed graph (`u32` vertex IDs, zero per-edge `String` clones).
/// Edge weights (low 7 bits) distinguish combinational logic (`1`) from pure hierarchy port crossings (`0`).
struct BitGraph {
    sig_ids: HashMap<String, HashMap<String, u32>>,
    sigs: Vec<(String, String)>,
    bit_ids: HashMap<(u32, u32), u32>,
    bits: Vec<(u32, u32)>,
    adj: Vec<Vec<(u32, u8)>>,
}

#[derive(Clone, Copy, Debug)]
struct ProcInit {
    seq: Option<u64>,
    line: u32,
    lo: u32,
    hi: u32,
}

pub(super) fn comb_assign_logic_weight(
    is_procedural: bool,
    is_vhdl: bool,
    src_lines: &[&str],
    start_line: u32,
    end_line: u32,
) -> u8 {
    if is_procedural || src_lines.is_empty() {
        return 1;
    }
    let lo = start_line.saturating_sub(1) as usize;
    if lo >= src_lines.len() {
        return 1;
    }
    let hi = end_line
        .max(start_line)
        .min(start_line.saturating_add(24))
        .saturating_sub(1) as usize;
    let hi = hi.min(src_lines.len() - 1);

    // Join the assignment lines stripping line comments (`//` or `--`) and preprocessor directives.
    let mut joined = std::borrow::Cow::Borrowed("");
    for &raw in &src_lines[lo..=hi] {
        let code = if is_vhdl {
            raw.split("--").next().unwrap_or(raw).trim()
        } else {
            raw.split("//").next().unwrap_or(raw).trim()
        };
        if code.is_empty() || (!is_vhdl && code.starts_with('`')) {
            continue;
        }
        if joined.is_empty() {
            joined = std::borrow::Cow::Borrowed(code);
        } else {
            let buffer = joined.to_mut();
            buffer.push(' ');
            buffer.push_str(code);
        }
        if code.contains(';') {
            break;
        }
    }

    let rhs_with_tail = if is_vhdl {
        let Some((_, r)) = joined.split_once("<=") else {
            return 1;
        };
        r
    } else {
        let Some((_, r)) = joined.split_once('=') else {
            return 1;
        };
        r
    };
    let Some((rhs, _)) = rhs_with_tail.split_once(';') else {
        return 1;
    };
    let rhs = rhs.trim();
    if rhs.is_empty() {
        return 1;
    }
    if is_vhdl {
        let low = format!(" {} ", rhs.to_ascii_lowercase());
        let has_vhdl_op = low.contains(" not ")
            || low.contains(" and ")
            || low.contains(" or ")
            || low.contains(" xor ")
            || low.contains(" nand ")
            || low.contains(" nor ")
            || low.contains(" xnor ")
            || low.contains(" when ")
            || rhs.contains(['+', '-', '*', '/', '&']);
        return if has_vhdl_op { 1 } else { 0 };
    }
    let is_pure_wire = rhs.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'.'
                    | b'['
                    | b']'
                    | b':'
                    | b'{'
                    | b'}'
                    | b','
                    | b'('
                    | b')'
                    | b'\''
                    | b' '
                    | b'\t'
            )
    });
    if is_pure_wire { 0 } else { 1 }
}

fn strip_init_marker(driver_hier: &str) -> (&str, bool) {
    match driver_hier.strip_suffix("!init") {
        Some(stripped) => (stripped, true),
        None => (driver_hier, false),
    }
}

fn driver_seq_id(hier_without_init: &str) -> Option<u64> {
    hier_without_init
        .rsplit_once('@')
        .and_then(|(_, seq)| seq.parse::<u64>().ok())
}

fn is_bit_range_covered_by_prior_inits(
    inits: &[ProcInit],
    cur_seq: Option<u64>,
    cur_line: u32,
    req_lo: u32,
    req_hi: u32,
) -> bool {
    let mut intervals: Vec<(u32, u32)> = inits
        .iter()
        .filter(|init| match (init.seq, cur_seq) {
            (Some(init_seq), Some(cs)) => init_seq < cs,
            _ => init.line < cur_line,
        })
        .filter(|init| init.lo <= req_hi && init.hi >= req_lo)
        .map(|init| (init.lo, init.hi))
        .collect();
    if intervals.is_empty() {
        return false;
    }
    intervals.sort_unstable_by_key(|&(lo, hi)| (lo, hi));
    let mut covered_need = req_lo;
    for (lo, hi) in intervals {
        if lo > covered_need {
            return false;
        }
        if hi >= req_hi {
            return true;
        }
        covered_need = covered_need.max(hi.saturating_add(1));
    }
    false
}

impl BitGraph {
    fn new() -> Self {
        Self {
            sig_ids: HashMap::new(),
            sigs: Vec::new(),
            bit_ids: HashMap::new(),
            bits: Vec::new(),
            adj: Vec::new(),
        }
    }

    fn intern_sig(&mut self, hier: &str, net: &str) -> u32 {
        // Look up borrowed names on hits. Most loads reference a signal
        // already interned for another assignment in this instance.
        let names = if let Some(names) = self.sig_ids.get_mut(hier) {
            names
        } else {
            self.sig_ids.entry(hier.to_owned()).or_default()
        };
        if let Some(&id) = names.get(net) {
            return id;
        }
        let id = self.sigs.len() as u32;
        self.sigs.push((hier.to_owned(), net.to_owned()));
        names.insert(net.to_owned(), id);
        id
    }

    fn intern_bit(&mut self, sig_id: u32, bit: u32) -> u32 {
        let key = (sig_id, bit);
        if let Some(&vid) = self.bit_ids.get(&key) {
            return vid;
        }
        let vid = self.bits.len() as u32;
        self.bits.push(key);
        self.adj.push(Vec::new());
        self.bit_ids.insert(key, vid);
        vid
    }

    fn add_edge(&mut self, u: u32, v: u32, weight: u8) {
        self.adj[u as usize].push((v, weight));
    }

    fn len(&self) -> usize {
        self.bits.len()
    }

    fn node_sig(&self, vid: u32) -> (&str, &str, u32) {
        let (sig_id, bit) = self.bits[vid as usize];
        let (ref h, ref n) = self.sigs[sig_id as usize];
        (h.as_str(), n.as_str(), bit)
    }
}

/// Analyzes bit-level combinational edges across all elaborated hierarchy instances, detects true
/// combinational loops via Tarjan's SCC (with zero false positives on distinct vector bit slices),
/// and estimates combinational logic depth.
#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_comb_loops_and_depth(
    instances: &[InstNode],
    irs: &BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    constraints: Option<&ConstraintSet>,
    sources: &mut vericore_ir::span::SourceLines<'_>,
    opts: &GraphBuildOptions,
    word_edges: &mut Vec<GraphEdge>,
    node_spans: &mut BTreeMap<(String, String), SourceSpan>,
) -> (Vec<CombLoopIssue>, Vec<LogicDepthIssue>) {
    let mut graph = BitGraph::new();
    add_instances(
        instances,
        irs,
        ilms,
        constraints,
        sources,
        opts,
        word_edges,
        None,
        node_spans,
        &mut graph,
    );
    let hier_to_module = instances
        .iter()
        .map(|inst| (inst.hier.clone(), clean_module_name(&inst.module_name)))
        .collect();
    let adj = std::mem::take(&mut graph.adj);
    let nodes = (0..graph.len()).map(|v| graph.node_sig(v as u32)).collect();
    solve(
        RegionGraph { nodes, adj },
        &hier_to_module,
        &|key| node_spans.get(key).cloned(),
        opts.max_logic_depth,
    )
}

#[allow(clippy::too_many_arguments)]
fn add_instances<'a>(
    instances: &[InstNode],
    irs: &'a BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    constraints: Option<&ConstraintSet>,
    sources: &mut vericore_ir::span::SourceLines<'_>,
    opts: &GraphBuildOptions,
    word_edges: &mut Vec<GraphEdge>,
    mut assignments: Option<&mut Vec<Assignment<'a>>>,
    node_spans: &mut BTreeMap<(String, String), SourceSpan>,
    graph: &mut BitGraph,
) {
    // 1. Add intra-module combinational edges & cross-module port bindings + child feedthroughs.
    for inst in instances {
        let Some(ir) = irs.get(&inst.module_name) else {
            continue;
        };
        let is_vhdl = {
            let fl = ir.source_file.to_ascii_lowercase();
            fl.ends_with(".vhd") || fl.ends_with(".vhdl")
        };
        let src_lines = sources.get(&ir.source_file);

        // Group loads by `consumer` sorted by `start_line` to match single- and multi-line assigns.
        let mut loads_by_consumer: HashMap<&str, Vec<&BitLoadEdge>> = HashMap::new();
        for load in &ir.loads {
            loads_by_consumer
                .entry(load.consumer.as_str())
                .or_default()
                .push(load);
        }
        for list in loads_by_consumer.values_mut() {
            list.sort_by_key(|l| l.span.start_line);
        }

        // Track unconditional top-level procedural initializations (`!init` from Slang bridge,
        // emitted only when `conditionalDepth == 0 && loopDepth == 0 && !readsSelf`) together with
        // their exact written bit intervals so blocking `for`-loop accumulators (`acc = 0; for (...)
        // acc = acc | x[j];`) do not trigger false self-loops while conditional or partial
        // initializations (`if (en) acc = 0; else acc = ~acc;`) STILL fire true combinational loops.
        let mut proc_inits: HashMap<(&str, &str), Vec<ProcInit>> = HashMap::new();
        for drv in &ir.drivers {
            let (clean_hier, is_uncond_init) = strip_init_marker(&drv.driver_hier);
            let base_hier = clean_hier.split('@').next().unwrap_or(clean_hier);
            if drv.is_sequential || !is_uncond_init || base_hier.ends_with(".assign") {
                continue;
            }
            let stmt_loads = loads_for_driver(&loads_by_consumer, drv);
            let (drv_lo, drv_hi) = (drv.lsb.min(drv.msb), drv.lsb.max(drv.msb));
            let reads_self_overlap = stmt_loads.iter().any(|l| {
                if l.source_net != drv.target_net {
                    return false;
                }
                let (l_lo, l_hi) = (l.lsb.min(l.msb), l.lsb.max(l.msb));
                l_lo <= drv_hi && drv_lo <= l_hi
            });
            if !reads_self_overlap {
                proc_inits
                    .entry((base_hier, drv.target_net.as_str()))
                    .or_default()
                    .push(ProcInit {
                        seq: driver_seq_id(clean_hier),
                        line: drv.span.start_line,
                        lo: drv_lo,
                        hi: drv_hi,
                    });
            }
        }

        // Track port & net widths for accurate bit range clamping.
        let mut width_map: HashMap<&str, u32> = HashMap::new();
        for p in &ir.ilm.ports {
            width_map.insert(p.name.as_str(), p.width.max(1));
            node_spans
                .entry((inst.hier.clone(), p.name.clone()))
                .or_insert_with(|| p.span.clone());
        }
        for n in &ir.nets {
            width_map.insert(n.name.as_str(), n.width.max(1));
            node_spans
                .entry((inst.hier.clone(), n.name.clone()))
                .or_insert_with(|| n.span.clone());
        }

        // Intra-module assignments (combinational for loops/depth, sequential recorded in word_edges for RCA).
        for drv in &ir.drivers {
            // Port and net declarations already supplied the preferred anchor.
            if !width_map.contains_key(drv.target_net.as_str()) {
                node_spans
                    .entry((inst.hier.clone(), drv.target_net.clone()))
                    .or_insert_with(|| drv.span.clone());
            }

            // Case analysis: if target itself is pinned to a constant, sever incoming comb edges.
            if !drv.is_sequential
                && is_case_constant(constraints, &inst.hier, &drv.target_net).is_some()
            {
                continue;
            }

            let line_text = src_lines
                .get(drv.span.start_line.saturating_sub(1) as usize)
                .copied()
                .unwrap_or("");

            // Check if SGDC `set_case_analysis` prunes an inactive ternary/AND branch on this line.
            let pruned_idents =
                pruned_rhs_idents_from_case_analysis(line_text, &inst.hier, constraints);

            let stmt_loads = loads_for_driver(&loads_by_consumer, drv);

            let (clean_hier, _) = strip_init_marker(&drv.driver_hier);
            let base_hier = clean_hier.split('@').next().unwrap_or(clean_hier);
            let cur_seq = driver_seq_id(clean_hier);
            let is_procedural = !base_hier.ends_with(".assign");
            let prior_inits = if is_procedural {
                proc_inits
                    .get(&(base_hier, drv.target_net.as_str()))
                    .map(Vec::as_slice)
            } else {
                None
            };

            let dst_sig = if !drv.is_sequential {
                Some(graph.intern_sig(&inst.hier, &drv.target_net))
            } else {
                None
            };

            let mut weight = None;
            for load in stmt_loads {
                if pruned_idents.contains(&load.source_net) {
                    continue;
                }
                if is_case_constant(constraints, &inst.hier, &load.source_net).is_some() {
                    continue;
                }

                let assignment = Assignment { drv, load };
                if let Some(batch) = &mut assignments {
                    batch.push(assignment);
                } else {
                    word_edges.push(assignment.edge(&inst.hier));
                }

                if let Some(dst_sig_id) = dst_sig {
                    if load.source_net == drv.target_net
                        && let Some(inits) = prior_inits
                    {
                        let (l_lo, l_hi) = (load.lsb.min(load.msb), load.lsb.max(load.msb));
                        if is_bit_range_covered_by_prior_inits(
                            inits,
                            cur_seq,
                            drv.span.start_line,
                            l_lo,
                            l_hi,
                        ) {
                            continue;
                        }
                    }
                    let src_sig_id = graph.intern_sig(&inst.hier, &load.source_net);
                    let weight = *weight.get_or_insert_with(|| {
                        comb_assign_logic_weight(
                            is_procedural,
                            is_vhdl,
                            src_lines,
                            drv.span.start_line,
                            drv.span.end_line,
                        )
                    });
                    add_bit_edges(
                        graph,
                        src_sig_id,
                        load.msb,
                        load.lsb,
                        dst_sig_id,
                        drv.msb,
                        drv.lsb,
                        opts.max_bit_expand,
                        weight,
                    );
                }
            }
        }

        // Cross-module child instance connections + Lint-ILM feedthrough stitching!
        for child in &ir.instances {
            let child_hier = format!("{}.{}", inst.hier, child.instance_name);
            let Some(child_ilm) = ilms.get(&child.module_name) else {
                continue;
            };
            let child_has_ir = irs.contains_key(&child.module_name);

            let port_dirs: HashMap<&str, (PortDirection, u32)> = child_ilm
                .ports
                .iter()
                .map(|p| (p.name.as_str(), (p.direction, p.width.max(1))))
                .collect();

            // Record port-binding edges parent <-> child.
            for conn in &child.connections {
                let Some(&(dir, pwidth)) = port_dirs.get(conn.port_name.as_str()) else {
                    continue;
                };
                let expr_signals = extract_conn_signals(conn);
                let p_msb = pwidth.saturating_sub(1);
                let child_sig_id = graph.intern_sig(&child_hier, &conn.port_name);

                for (sig, s_msb, s_lsb) in expr_signals {
                    if is_case_constant(constraints, &inst.hier, &sig).is_some() {
                        continue;
                    }
                    let (eff_msb, eff_lsb) = match (s_msb, s_lsb) {
                        (Some(h), Some(l)) => (h, l),
                        _ => {
                            let w = width_map.get(sig.as_str()).copied().unwrap_or(pwidth);
                            (w.saturating_sub(1), 0)
                        }
                    };
                    node_spans
                        .entry((child_hier.clone(), conn.port_name.clone()))
                        .or_insert_with(|| conn.span.clone());
                    let parent_sig_id = graph.intern_sig(&inst.hier, &sig);

                    match dir {
                        PortDirection::Input => {
                            word_edges.push(GraphEdge {
                                from_hier: inst.hier.clone(),
                                from_net: sig.clone(),
                                from_msb: eff_msb,
                                from_lsb: eff_lsb,
                                to_hier: child_hier.clone(),
                                to_net: conn.port_name.clone(),
                                to_msb: p_msb,
                                to_lsb: 0,
                                kind: EdgeKind::PortBindIn,
                                span: conn.span.clone(),
                                label: format!("{}.{}", child.instance_name, conn.port_name),
                            });
                            add_bit_edges(
                                graph,
                                parent_sig_id,
                                eff_msb,
                                eff_lsb,
                                child_sig_id,
                                p_msb,
                                0,
                                opts.max_bit_expand,
                                0,
                            );
                        }
                        PortDirection::Output => {
                            word_edges.push(GraphEdge {
                                from_hier: child_hier.clone(),
                                from_net: conn.port_name.clone(),
                                from_msb: p_msb,
                                from_lsb: 0,
                                to_hier: inst.hier.clone(),
                                to_net: sig.clone(),
                                to_msb: eff_msb,
                                to_lsb: eff_lsb,
                                kind: EdgeKind::PortBindOut,
                                span: conn.span.clone(),
                                label: format!("{}.{}", child.instance_name, conn.port_name),
                            });
                            add_bit_edges(
                                graph,
                                child_sig_id,
                                p_msb,
                                0,
                                parent_sig_id,
                                eff_msb,
                                eff_lsb,
                                opts.max_bit_expand,
                                0,
                            );
                        }
                        PortDirection::Inout => {
                            add_bit_edges(
                                graph,
                                parent_sig_id,
                                eff_msb,
                                eff_lsb,
                                child_sig_id,
                                p_msb,
                                0,
                                opts.max_bit_expand,
                                INOUT_BIND_EDGE,
                            );
                            add_bit_edges(
                                graph,
                                child_sig_id,
                                p_msb,
                                0,
                                parent_sig_id,
                                eff_msb,
                                eff_lsb,
                                opts.max_bit_expand,
                                INOUT_BIND_EDGE,
                            );
                        }
                        _ => {}
                    }
                }
            }

            // If child is a `.lib` cell or cached Lint-ILM without an expanded RTL `ModuleIr`,
            // stitch its `feedthroughs` directly so cross-boundary loops through stdcells/abstracts
            // are detected identically to RTL children!
            if !child_has_ir {
                let clean_child_mod = clean_module_name(&child.module_name);
                for ft in &child_ilm.feedthroughs {
                    word_edges.push(GraphEdge {
                        from_hier: child_hier.clone(),
                        from_net: ft.in_port.clone(),
                        from_msb: ft.in_msb,
                        from_lsb: ft.in_lsb,
                        to_hier: child_hier.clone(),
                        to_net: ft.out_port.clone(),
                        to_msb: ft.out_msb,
                        to_lsb: ft.out_lsb,
                        kind: EdgeKind::PortFeedthrough,
                        span: child.span.clone(),
                        label: format!("{clean_child_mod} ({} -> {})", ft.in_port, ft.out_port),
                    });
                    let in_sig_id = graph.intern_sig(&child_hier, &ft.in_port);
                    let out_sig_id = graph.intern_sig(&child_hier, &ft.out_port);
                    let ft_weight = opts
                        .feedthrough_depths
                        .get(&(
                            clean_child_mod.clone(),
                            ft.in_port.clone(),
                            ft.out_port.clone(),
                        ))
                        .copied()
                        .unwrap_or(1)
                        .clamp(1, 127);
                    add_bit_edges(
                        graph,
                        in_sig_id,
                        ft.in_msb,
                        ft.in_lsb,
                        out_sig_id,
                        ft.out_msb,
                        ft.out_lsb,
                        opts.max_bit_expand,
                        ft_weight,
                    );
                }
            }
        }
    }
}

fn solve(
    mut graph: RegionGraph<'_>,
    hier_to_module: &HashMap<String, String>,
    lookup: &impl Fn(&(String, String)) -> Option<SourceSpan>,
    budget: u32,
) -> (Vec<CombLoopIssue>, Vec<LogicDepthIssue>) {
    graph.finalize();
    // 2. Run Tarjan's SCC over compact integer graph to find all true bit-level combinational loops.
    let sccs = tarjan_scc(&graph);
    let mut loop_issues = Vec::new();
    let mut reported_loop_sigs: HashSet<(String, String)> = HashSet::new();
    let mut is_loop_vid: Vec<bool> = vec![false; graph.len()];

    let mut scc_stamp: Vec<u32> = vec![0; graph.len()];
    let mut cur_stamp: u32 = 0;

    for scc in sccs {
        let is_cycle = if scc.len() > 1 {
            // Require at least one directed non-`inout` edge inside the SCC so trivial
            // `parent_net <-> child.inout_pad` port bindings do not report false loops.
            cur_stamp = cur_stamp.wrapping_add(1).max(1);
            for &vid in &scc {
                scc_stamp[vid as usize] = cur_stamp;
            }
            scc.iter().any(|&u| {
                graph.adj[u as usize]
                    .iter()
                    .any(|&(v, w)| scc_stamp[v as usize] == cur_stamp && (w & INOUT_BIND_EDGE) == 0)
            })
        } else if scc.len() == 1 {
            let v = scc[0];
            graph.adj[v as usize]
                .binary_search_by_key(&v, |&(dst, _)| dst)
                .ok()
                .is_some_and(|idx| (graph.adj[v as usize][idx].1 & INOUT_BIND_EDGE) == 0)
        } else {
            false
        };
        if !is_cycle {
            continue;
        }
        for &vid in &scc {
            is_loop_vid[vid as usize] = true;
        }

        // Canonicalize cycle anchor to the lexicographically smallest `(hier, net, bit)` node so
        // multi-bit buses collapse into one deterministic finding.
        let mut sorted_scc = scc;
        sorted_scc.sort_by(|&a, &b| graph.node_sig(a).cmp(&graph.node_sig(b)));
        let (anchor_h, anchor_n, _) = graph.node_sig(sorted_scc[0]);
        let anchor_hier = anchor_h.to_string();
        let anchor_net = anchor_n.to_string();
        if !reported_loop_sigs.insert((anchor_hier.clone(), anchor_net.clone())) {
            continue;
        }

        let mut cycle_names: Vec<String> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        for &vid in &sorted_scc {
            let (h, n, b) = graph.node_sig(vid);
            let label = format!("{h}.{n}[{b}]");
            if seen_names.insert(label.clone()) && cycle_names.len() < 16 {
                cycle_names.push(label);
            }
        }

        let module_name = hier_to_module
            .get(&anchor_hier)
            .cloned()
            .unwrap_or_else(|| {
                anchor_hier
                    .rsplit('.')
                    .next()
                    .unwrap_or(&anchor_hier)
                    .to_string()
            });
        let span = lookup(&(anchor_hier.clone(), anchor_net.clone()))
            .unwrap_or_else(|| SourceSpan::synthetic("<graph>"));

        loop_issues.push(CombLoopIssue {
            hier_path: format!("{anchor_hier}.{anchor_net}"),
            module_name,
            signal: anchor_net,
            cycle_nodes: cycle_names,
            span,
        });
    }

    // 3. Estimate longest acyclic combinational depth per net using Kahn's topological order.
    let depth_issues = compute_logic_depth(&graph, &is_loop_vid, hier_to_module, lookup, budget);

    (loop_issues, depth_issues)
}

fn loads_for_driver<'a, 'b>(
    loads_by_consumer: &'b HashMap<&'a str, Vec<&'a BitLoadEdge>>,
    drv: &vericore_ir::BitDriverEdge,
) -> &'b [&'a BitLoadEdge] {
    let (lookup_hier, _) = strip_init_marker(drv.driver_hier.as_str());
    let all = loads_by_consumer
        .get(lookup_hier)
        .map_or(&[][..], Vec::as_slice);
    // Unique `@<seq>` statement IDs emitted by Slang bridge map 1:1 to exact statement RHS loads
    // (avoiding quadratic cross-products across unrolled `generate for` loops sharing one line).
    if lookup_hier.contains('@') {
        return all;
    }
    slice_loads_for_range(all, drv.span.start_line, drv.span.end_line)
}

fn slice_loads_for_range<'a, 'b>(
    sorted_loads: &'b [&'a BitLoadEdge],
    start_line: u32,
    end_line: u32,
) -> &'b [&'a BitLoadEdge] {
    let eff_end = end_line.max(start_line);
    let lo = sorted_loads.partition_point(|l| l.span.start_line < start_line);
    let hi = sorted_loads[lo..].partition_point(|l| l.span.start_line <= eff_end) + lo;
    &sorted_loads[lo..hi]
}

#[allow(clippy::too_many_arguments)]
fn add_bit_edges(
    graph: &mut BitGraph,
    src_sig: u32,
    from_msb: u32,
    from_lsb: u32,
    dst_sig: u32,
    to_msb: u32,
    to_lsb: u32,
    max_expand: u32,
    weight: u8,
) {
    let (f_hi, f_lo) = if from_msb >= from_lsb {
        (from_msb, from_lsb)
    } else {
        (from_lsb, from_msb)
    };
    let (t_hi, t_lo) = if to_msb >= to_lsb {
        (to_msb, to_lsb)
    } else {
        (to_lsb, to_msb)
    };
    let f_w = f_hi - f_lo + 1;
    let t_w = t_hi - t_lo + 1;

    if f_w > max_expand || t_w > max_expand {
        let u = graph.intern_bit(src_sig, 0);
        let v = graph.intern_bit(dst_sig, 0);
        graph.add_edge(u, v, weight);
        return;
    }

    if f_w == t_w {
        // Bit-lane accurate 1:1 wiring (crucial so `assign v[1] = v[0]` is NOT a false loop!).
        for offset in 0..f_w {
            let u = graph.intern_bit(src_sig, f_lo + offset);
            let v = graph.intern_bit(dst_sig, t_lo + offset);
            graph.add_edge(u, v, weight);
        }
    } else if f_w == 1 {
        let u = graph.intern_bit(src_sig, f_lo);
        for tb in t_lo..=t_hi {
            let v = graph.intern_bit(dst_sig, tb);
            graph.add_edge(u, v, weight);
        }
    } else if t_w == 1 {
        let v = graph.intern_bit(dst_sig, t_lo);
        for fb in f_lo..=f_hi {
            let u = graph.intern_bit(src_sig, fb);
            graph.add_edge(u, v, weight);
        }
    } else {
        // Different non-unit widths: align overlapping lower bits.
        let common = f_w.min(t_w);
        for offset in 0..common {
            let u = graph.intern_bit(src_sig, f_lo + offset);
            let v = graph.intern_bit(dst_sig, t_lo + offset);
            graph.add_edge(u, v, weight);
        }
    }
}

fn is_case_constant(constraints: Option<&ConstraintSet>, hier: &str, net: &str) -> Option<u8> {
    let cs = constraints?;
    cs.case_value(&format!("{hier}.{net}"))
        .or_else(|| cs.case_value(net))
}

/// Inspects an assignment line for ternary muxes (`cond ? t_expr : f_expr`) or AND-gates
/// (`cond & expr`) where `cond` is constrained by SGDC `set_case_analysis`, returning identifiers
/// on the disabled branch so false DFT/scan loops are cleanly pruned.
fn pruned_rhs_idents_from_case_analysis(
    line_text: &str,
    hier: &str,
    constraints: Option<&ConstraintSet>,
) -> HashSet<String> {
    let mut pruned = HashSet::new();
    let Some(cs) = constraints else {
        return pruned;
    };
    if cs.case_analyses.is_empty() {
        return pruned;
    }

    let rhs = line_text
        .split_once("<=")
        .or_else(|| line_text.split_once('='))
        .map_or(line_text, |(_, r)| r)
        .trim()
        .trim_end_matches(';');

    // Case 0 (VHDL): Conditional concurrent assignment `t_expr when cond = '1' else f_expr`
    let rhs_low = rhs.to_ascii_lowercase();
    if let Some(when_pos) = rhs_low.find(" when ")
        && let Some(else_rel) = rhs_low[when_pos + 6..].find(" else ")
    {
        let true_part = rhs[..when_pos].trim();
        let cond_raw = rhs[when_pos + 6..when_pos + 6 + else_rel].trim();
        let false_part = rhs[when_pos + 6 + else_rel + 6..].trim();
        if let Some((clhs, crhs)) = cond_raw.split_once('=') {
            let cond_sig = clhs.trim().trim_matches(['(', ')']).trim();
            let expect_val = match crhs.trim().trim_matches(['(', ')']).trim() {
                "'0'" => Some(0u8),
                "'1'" => Some(1u8),
                _ => None,
            };
            if let (Some(actual_v), Some(exp_v)) =
                (is_case_constant(Some(cs), hier, cond_sig), expect_val)
            {
                let cond_true = actual_v == exp_v;
                let dead_branch = if cond_true { false_part } else { true_part };
                let live_branch = if cond_true { true_part } else { false_part };
                let live_idents: HashSet<String> =
                    extract_identifiers(live_branch).into_iter().collect();
                for id in extract_identifiers(dead_branch) {
                    if !live_idents.contains(&id) {
                        pruned.insert(id);
                    }
                }
            }
        }
    }

    // Case 1: Ternary mux `cond ? true_branch : false_branch`
    if let Some((cond_part, rest)) = rhs.split_once('?')
        && let Some((true_part, false_part)) = rest.split_once(':')
    {
        let cond_trim = cond_part.trim().trim_matches(|c| c == '(' || c == ')');
        let (negated, cond_sig) = if let Some(inner) = cond_trim
            .strip_prefix('!')
            .or_else(|| cond_trim.strip_prefix('~'))
        {
            (true, inner.trim())
        } else {
            (false, cond_trim)
        };
        if let Some(mut val) = is_case_constant(Some(cs), hier, cond_sig) {
            if negated {
                val = 1 - val;
            }
            let dead_branch = if val == 0 { true_part } else { false_part };
            let live_branch = if val == 0 { false_part } else { true_part };
            let live_idents: HashSet<String> =
                extract_identifiers(live_branch).into_iter().collect();
            for id in extract_identifiers(dead_branch) {
                if !live_idents.contains(&id) {
                    pruned.insert(id);
                }
            }
        }
    }

    // Case 2: Bitwise/logical AND with a signal pinned to 0 (`scan_mode & fb`)
    if !rhs.contains('|') && !rhs.contains('?') && rhs.contains('&') {
        let factors: Vec<&str> = rhs.split('&').filter(|s| !s.trim().is_empty()).collect();
        let mut pinned_zero = false;
        for f in &factors {
            let t = f.trim().trim_matches(|c| c == '(' || c == ')');
            let (neg, sig) =
                if let Some(inner) = t.strip_prefix('!').or_else(|| t.strip_prefix('~')) {
                    (true, inner.trim())
                } else {
                    (false, t)
                };
            if let Some(mut v) = is_case_constant(Some(cs), hier, sig) {
                if neg {
                    v = 1 - v;
                }
                if v == 0 {
                    pinned_zero = true;
                    break;
                }
            }
        }
        if pinned_zero {
            for id in extract_identifiers(rhs) {
                pruned.insert(id);
            }
        }
    }

    pruned
}

pub(crate) fn extract_identifiers(expr: &str) -> Vec<String> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            // Skip Verilog sized literal radices like `8'hff`, `1'b0`.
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
            out.push(expr[start..i].to_string());
        } else {
            i += 1;
        }
    }
    out
}

pub(crate) fn extract_conn_signals(
    conn: &vericore_ir::PortConnection,
) -> Vec<(String, Option<u32>, Option<u32>)> {
    let expr = conn.expr_text.trim();
    if let Some(sig) = &conn.connected_signal {
        if let Some((msb, lsb)) = parse_simple_slice(expr, sig) {
            return vec![(sig.clone(), Some(msb), Some(lsb))];
        }
        return vec![(sig.clone(), None, None)];
    }
    let mut out = Vec::new();
    for id in extract_identifiers(expr) {
        let slice = parse_simple_slice(expr, &id);
        out.push((id, slice.map(|s| s.0), slice.map(|s| s.1)));
    }
    out
}

fn parse_simple_slice(expr: &str, sig: &str) -> Option<(u32, u32)> {
    let idx = expr.find(sig)?;
    let rest = expr[idx + sig.len()..].trim_start();
    if let Some(bracket_rest) = rest.strip_prefix('[') {
        let inner = bracket_rest.split(']').next()?.trim();
        if let Some((a, b)) = inner.split_once(':') {
            let hi = a.trim().parse::<u32>().ok()?;
            let lo = b.trim().parse::<u32>().ok()?;
            return Some((hi, lo));
        }
        let bit = inner.parse::<u32>().ok()?;
        return Some((bit, bit));
    }
    if let Some(paren_rest) = rest.strip_prefix('(') {
        let inner = paren_rest.split(')').next()?.trim();
        let inner_l = inner.to_ascii_lowercase();
        if let Some(pos) = inner_l.find("downto") {
            let hi = inner[..pos].trim().parse::<u32>().ok()?;
            let lo = inner[pos + 6..].trim().parse::<u32>().ok()?;
            return Some((hi, lo));
        }
        if let Some(pos) = inner_l.find("to") {
            let lo = inner[..pos].trim().parse::<u32>().ok()?;
            let hi = inner[pos + 2..].trim().parse::<u32>().ok()?;
            return Some((hi, lo));
        }
        let bit = inner.parse::<u32>().ok()?;
        return Some((bit, bit));
    }
    None
}

/// Iterative Tarjan's Strongly Connected Components algorithm over compact `u32` vertices.
fn tarjan_scc(graph: &RegionGraph<'_>) -> Vec<Vec<u32>> {
    let n = graph.len();
    let mut index_counter: usize = 0;
    let mut index: Vec<usize> = vec![usize::MAX; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<u32> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut sccs: Vec<Vec<u32>> = Vec::new();

    for start in 0..n {
        if index[start] != usize::MAX {
            continue;
        }
        index[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start as u32);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_i)) = call_stack.last_mut() {
            let v_val = *v;
            if *next_i < graph.adj[v_val].len() {
                let w = graph.adj[v_val][*next_i].0 as usize;
                *next_i += 1;
                if index[w] == usize::MAX {
                    index[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w as u32);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v_val] = lowlink[v_val].min(index[w]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_val]);
                }
                if lowlink[v_val] == index[v_val] {
                    // A singleton without a self-edge cannot be a loop.
                    // Avoid a heap allocation for each acyclic vertex.
                    if tarjan_stack.last() == Some(&(v_val as u32))
                        && !graph.adj[v_val].iter().any(|&(w, _)| w as usize == v_val)
                    {
                        tarjan_stack.pop();
                        on_stack[v_val] = false;
                        continue;
                    }
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w as usize] = false;
                        comp.push(w);
                        if w as usize == v_val {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }

    sccs
}

fn compute_logic_depth(
    graph: &RegionGraph<'_>,
    is_loop_vid: &[bool],
    hier_to_module: &HashMap<String, String>,
    lookup: &impl Fn(&(String, String)) -> Option<SourceSpan>,
    budget: u32,
) -> Vec<LogicDepthIssue> {
    if budget == 0 {
        return Vec::new();
    }

    let n = graph.len();
    let mut indeg: Vec<u32> = vec![0; n];
    for (u, nbrs) in graph.adj.iter().enumerate() {
        if is_loop_vid[u] {
            continue;
        }
        for &(v_u32, w) in nbrs {
            let v = v_u32 as usize;
            if is_loop_vid[v] || u == v || (w & INOUT_BIND_EDGE) != 0 {
                continue;
            }
            indeg[v] = indeg[v].saturating_add(1);
        }
    }

    let mut queue: Vec<usize> = Vec::new();
    for (u, &d) in indeg.iter().enumerate() {
        if !is_loop_vid[u] && d == 0 {
            queue.push(u);
        }
    }
    let mut depth: Vec<u32> = vec![0; n];

    let mut head = 0usize;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        let du = depth[u];
        for &(v_u32, w) in &graph.adj[u] {
            let v = v_u32 as usize;
            if is_loop_vid[v] || u == v || (w & INOUT_BIND_EDGE) != 0 {
                continue;
            }
            let cand = du.saturating_add(u32::from(w & !INOUT_BIND_EDGE));
            if cand > depth[v] {
                depth[v] = cand;
            }
            indeg[v] = indeg[v].saturating_sub(1);
            if indeg[v] == 0 {
                queue.push(v);
            }
        }
    }

    // Collapse per `(hier, net)` keeping maximum depth.
    let mut max_per_net: BTreeMap<(String, String), u32> = BTreeMap::new();
    for (vid, &d) in depth.iter().enumerate() {
        if d > budget {
            let (h, net, _) = graph.node_sig(vid as u32);
            let entry = max_per_net
                .entry((h.to_string(), net.to_string()))
                .or_insert(0);
            if d > *entry {
                *entry = d;
            }
        }
    }

    max_per_net
        .into_iter()
        .map(|((hier, net), d)| {
            let module_name = hier_to_module
                .get(&hier)
                .cloned()
                .unwrap_or_else(|| hier.rsplit('.').next().unwrap_or(&hier).to_string());
            let span = lookup(&(hier.clone(), net.clone()))
                .unwrap_or_else(|| SourceSpan::synthetic("<graph>"));
            LogicDepthIssue {
                hier_path: format!("{hier}.{net}"),
                module_name,
                net,
                depth: d,
                budget,
                span,
            }
        })
        .collect()
}

// Per-instance extraction and per-connected-region SCC/depth cache. Keep all
// bits of a net together because loop anchors and maximum depths are per net.
struct Part {
    id: u64,
    vertices: Vec<usize>,
}
struct InstanceGraph {
    module: String,
    bits: BitGraph,
    parts: Vec<Part>,
    topology: Arc<FragmentTopology>,
    local: crate::GraphIssues,
}

// In a fragment all intra-module assignments precede the binding edges.
// Compare borrowed IR records before allocating path strings for every edge.
// Pages are immutable across published, pending and undo snapshots.
const EDGE_PAGE: usize = 256;
type EdgePage = Arc<[GraphEdge]>;

struct Assignment<'a> {
    drv: &'a BitDriverEdge,
    load: &'a BitLoadEdge,
}

impl Assignment<'_> {
    fn kind(&self) -> EdgeKind {
        if self.drv.is_sequential {
            EdgeKind::SeqAssign
        } else {
            EdgeKind::CombAssign
        }
    }

    fn edge(&self, hier: &str) -> GraphEdge {
        GraphEdge {
            from_hier: hier.to_owned(),
            from_net: self.load.source_net.clone(),
            from_msb: self.load.msb,
            from_lsb: self.load.lsb,
            to_hier: hier.to_owned(),
            to_net: self.drv.target_net.clone(),
            to_msb: self.drv.msb,
            to_lsb: self.drv.lsb,
            kind: self.kind(),
            span: self.drv.span.clone(),
            label: strip_init_marker(&self.drv.driver_hier).0.to_owned(),
        }
    }

    fn matches(&self, edge: &GraphEdge, hier: &str) -> bool {
        edge.from_hier == hier
            && edge.to_hier == hier
            && edge.from_net == self.load.source_net
            && edge.from_msb == self.load.msb
            && edge.from_lsb == self.load.lsb
            && edge.to_net == self.drv.target_net
            && edge.to_msb == self.drv.msb
            && edge.to_lsb == self.drv.lsb
            && edge.kind == self.kind()
            && edge.span == self.drv.span
            && edge.label == strip_init_marker(&self.drv.driver_hier).0
    }
}

fn assignment_pages(hier: &str, assignments: &[Assignment<'_>], old: &[EdgePage]) -> Vec<EdgePage> {
    let matches = |page: &EdgePage, chunk: &[Assignment<'_>]| {
        page.len() == chunk.len()
            && chunk
                .iter()
                .zip(page.iter())
                .all(|(a, e)| a.matches(e, hier))
    };
    // Adding an operand changes page alignment, but the remaining drivers
    // usually keep their labels and spans. Match whole pages from the end.
    // Don't accumulate tiny interior pages after repeated insertions.
    let mut end = assignments.len();
    let mut tail = old.len();
    if end != old.iter().map(|p| p.len()).sum::<usize>() {
        for page in old.iter().rev() {
            if (page.len() < EDGE_PAGE / 2 && tail != old.len())
                || page.len() > end
                || !matches(page, &assignments[end - page.len()..])
            {
                break;
            }
            end -= page.len();
            tail -= 1;
        }
    }
    let mut pages = Vec::with_capacity(end.div_ceil(EDGE_PAGE) + old.len() - tail);
    for (i, chunk) in assignments[..end].chunks(EDGE_PAGE).enumerate() {
        if let Some(page) = old[..tail].get(i)
            && matches(page, chunk)
        {
            pages.push(Arc::clone(page));
        } else {
            pages.push(chunk.iter().map(|a| a.edge(hier)).collect());
        }
    }
    pages.extend_from_slice(&old[tail..]);
    pages
}

#[derive(Clone)]
struct FragmentTopology {
    assignments: Vec<EdgePage>,
    edges: Vec<GraphEdge>,
    spans: BTreeMap<(String, String), SourceSpan>,
}

/// Immutable word-level connectivity in hierarchy traversal order. Ordinary
/// diagnostic pushes only consume bit-level results. Share unchanged fragments
/// with the next generation until RCA or a topology query needs a flat graph.
#[derive(Clone, Default)]
pub struct DeferredTopology(Vec<Arc<FragmentTopology>>);

impl DeferredTopology {
    pub fn materialize(self, graph: &mut crate::DesignGraph) {
        graph.edges.reserve(
            self.0
                .iter()
                .map(|part| {
                    part.edges.len() + part.assignments.iter().map(|p| p.len()).sum::<usize>()
                })
                .sum(),
        );
        for part in self.0 {
            for page in &part.assignments {
                graph.edges.extend_from_slice(page);
            }
            graph.edges.extend_from_slice(&part.edges);
            for (key, span) in &part.spans {
                graph
                    .node_spans
                    .entry(key.clone())
                    .or_insert_with(|| span.clone());
            }
        }
    }
}

#[derive(Default)]
struct Regions(Vec<usize>);
impl Regions {
    fn add(&mut self) -> usize {
        let id = self.0.len();
        self.0.push(id);
        id
    }
    fn root(&mut self, mut n: usize) -> usize {
        while self.0[n] != n {
            self.0[n] = self.0[self.0[n]];
            n = self.0[n];
        }
        n
    }
    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.root(a), self.root(b));
        self.0[a.max(b)] = a.min(b);
    }
}

impl BitGraph {
    fn parts(&self, next: &mut u64) -> Vec<Part> {
        let mut regions = Regions((0..self.sigs.len()).collect());
        for (i, edges) in self.adj.iter().enumerate() {
            for &(j, _) in edges {
                regions.join(self.bits[i].0 as usize, self.bits[j as usize].0 as usize);
            }
        }
        let mut by_root = BTreeMap::new();
        for (i, &(signal, _)) in self.bits.iter().enumerate() {
            let part = by_root
                .entry(regions.root(signal as usize))
                .or_insert_with(|| {
                    *next += 1;
                    Part {
                        id: *next,
                        vertices: Vec::new(),
                    }
                });
            part.vertices.push(i);
        }
        by_root.into_values().collect()
    }
}

// Solving a region only requires adjacency and the names of each bit. Borrow
// names from the instance fragments instead of building a second interner.
type Node<'a> = (&'a str, &'a str, u32);

struct RegionGraph<'a> {
    nodes: Vec<Node<'a>>,
    adj: Vec<Vec<(u32, u8)>>,
}

impl<'a> RegionGraph<'a> {
    fn merge(group: &[(&'a BitGraph, &Part)], remap: &mut Vec<u32>) -> Self {
        let capacity = group.iter().map(|(_, p)| p.vertices.len()).sum();
        let mut ids = HashMap::with_capacity(capacity);
        let mut nodes = Vec::with_capacity(capacity);
        let mut adj = Vec::with_capacity(capacity);
        for &(source, part) in group {
            if remap.len() < source.len() {
                remap.resize(source.len(), 0);
            }
            for &v in &part.vertices {
                let node = source.node_sig(v as u32);
                remap[v] = *ids.entry(node).or_insert_with(|| {
                    let id = nodes.len() as u32;
                    nodes.push(node);
                    adj.push(Vec::with_capacity(source.adj[v].len()));
                    id
                });
            }
            for &v in &part.vertices {
                adj[remap[v] as usize]
                    .extend(source.adj[v].iter().map(|&(u, w)| (remap[u as usize], w)));
            }
        }
        Self { nodes, adj }
    }

    fn len(&self) -> usize {
        self.nodes.len()
    }

    fn node_sig(&self, vid: u32) -> Node<'a> {
        self.nodes[vid as usize]
    }

    fn finalize(&mut self) {
        for nbrs in &mut self.adj {
            // Sort by target ascending, non-inout before inout, and logic weight descending so
            // dedup always preserves real directed edges and the highest logic weight.
            nbrs.sort_unstable_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| (a.1 & INOUT_BIND_EDGE).cmp(&(b.1 & INOUT_BIND_EDGE)))
                    .then_with(|| (b.1 & !INOUT_BIND_EDGE).cmp(&(a.1 & !INOUT_BIND_EDGE)))
            });
            nbrs.dedup_by_key(|edge| edge.0);
        }
    }
}

type RegionIssues = (Vec<CombLoopIssue>, Vec<LogicDepthIssue>);

/// Persistent graph for a single workspace, policy, library and constraint
/// configuration. Callers must invalidate modules changed since the last update.
#[derive(Default)]
pub struct IncrementalGraph {
    instances: HashMap<String, InstanceGraph>,
    solved: HashMap<Vec<u64>, RegionIssues>,
    next: u64,
}

impl IncrementalGraph {
    /// Move spans in unchanged fragments before replacing the edited module.
    pub fn relocate(&mut self, shift: vericore_ir::span::LineShift<'_>) {
        for fragment in self.instances.values_mut() {
            let part = &mut fragment.topology;
            // Arc::make_mut would otherwise copy every untouched hierarchy
            // fragment when the last published topology is still in use.
            let affected = |page: &EdgePage| page.iter().any(|edge| shift.affects(&edge.span));
            if !part.assignments.iter().any(affected)
                && !part.edges.iter().any(|edge| shift.affects(&edge.span))
                && !part.spans.values().any(|span| shift.affects(span))
            {
                crate::relocate_fragment(&mut [], &mut BTreeMap::new(), &mut fragment.local, shift);
                continue;
            }
            let part = Arc::make_mut(part);
            for page in &mut part.assignments {
                if affected(page) {
                    for edge in Arc::make_mut(page) {
                        shift.apply(&mut edge.span);
                    }
                }
            }
            crate::relocate_fragment(&mut part.edges, &mut part.spans, &mut fragment.local, shift);
        }
        for (loops, depths) in self.solved.values_mut() {
            for issue in loops {
                shift.apply(&mut issue.span);
            }
            for issue in depths {
                shift.apply(&mut issue.span);
            }
        }
    }

    /// Replace dirty instance fragments and reconnect at shared nets. Components
    /// that split or merge get different keys, so their old results cannot leak.
    #[allow(clippy::too_many_arguments)]
    pub fn update(
        &mut self,
        irs: &BTreeMap<String, ModuleIr>,
        ilms: &BTreeMap<String, LintIlm>,
        library: Option<&vericore_libdb::LibDb>,
        constraints: Option<&ConstraintSet>,
        sources: &BTreeMap<String, String>,
        tops: &[String],
        opts: &GraphBuildOptions,
        dirty: &std::collections::BTreeSet<String>,
        obsolete: impl Fn() -> bool,
    ) -> Option<crate::DesignGraph> {
        let (mut result, topology) = self.update_deferred(
            irs,
            ilms,
            library,
            constraints,
            sources,
            tops,
            opts,
            dirty,
            obsolete,
        )?;
        topology.materialize(&mut result);
        Some(result)
    }

    /// Return issue data immediately and defer flattening edges and spans.
    #[allow(clippy::too_many_arguments)]
    pub fn update_deferred(
        &mut self,
        irs: &BTreeMap<String, ModuleIr>,
        ilms: &BTreeMap<String, LintIlm>,
        library: Option<&vericore_libdb::LibDb>,
        constraints: Option<&ConstraintSet>,
        sources: &BTreeMap<String, String>,
        tops: &[String],
        opts: &GraphBuildOptions,
        dirty: &std::collections::BTreeSet<String>,
        obsolete: impl Fn() -> bool,
    ) -> Option<(crate::DesignGraph, DeferredTopology)> {
        let mut topology = DeferredTopology::default();
        let top_modules = crate::resolve_top_modules(irs, constraints, tops);
        let nodes = crate::expand_hierarchy(&top_modules, irs);
        let mut lines = vericore_ir::span::SourceLines::new(sources);
        let mut result = crate::DesignGraph {
            top_modules,
            ..Default::default()
        };
        let mut active = HashMap::new();
        let mut seen = HashSet::new();
        for inst in &nodes {
            if obsolete() {
                return None;
            }
            let Some(ir) = irs.get(&inst.module_name) else {
                continue;
            };
            let previous = self.instances.remove(&inst.hier);
            let cached = previous.as_ref().is_some_and(|old| {
                old.module == inst.module_name
                    && !dirty.contains(&inst.module_name)
                    && !ir.instances.iter().any(|c| dirty.contains(&c.module_name))
            });
            let fragment = if cached {
                previous.expect("checked cached instance")
            } else {
                let mut bits = BitGraph::new();
                let mut spans = BTreeMap::new();
                let mut edges = vec![];
                let mut assignments = Vec::with_capacity(ir.loads.len());
                let one = std::slice::from_ref(inst);
                add_instances(
                    one,
                    irs,
                    ilms,
                    constraints,
                    &mut lines,
                    opts,
                    &mut edges,
                    Some(&mut assignments),
                    &mut spans,
                    &mut bits,
                );
                let assignments = assignment_pages(
                    &inst.hier,
                    &assignments,
                    previous
                        .as_ref()
                        .map_or(&[], |old| &old.topology.assignments),
                );
                // These lookup tables are build scratch. Cached fragments are
                // traversed exclusively by vertex ID.
                bits.sig_ids = HashMap::new();
                bits.bit_ids = HashMap::new();
                let mut parts = bits.parts(&mut self.next);
                if let Some(old) = previous.filter(|old| old.module == inst.module_name) {
                    // Even within a dirty instance, independent unchanged cones
                    // keep their SCC/depth results. Vertex order is deterministic.
                    // Reject reuse on a split, merge, remap or changed anchor.
                    let prior: HashMap<_, _> =
                        old.parts.iter().map(|p| (p.vertices[0], p)).collect();
                    for part in &mut parts {
                        if let Some(p) = prior.get(&part.vertices[0])
                            && p.vertices == part.vertices
                            && part.vertices.iter().all(|&v| {
                                let key = &bits.sigs[bits.bits[v].0 as usize];
                                bits.node_sig(v as u32) == old.bits.node_sig(v as u32)
                                    && bits.adj[v] == old.bits.adj[v]
                                    && spans.get(key) == old.topology.spans.get(key)
                            })
                        {
                            part.id = p.id;
                        }
                    }
                }
                let mut local = crate::GraphIssues::default();
                if constraints.is_none() {
                    crate::connectivity::analyze_connectivity(
                        one, irs, ilms, library, None, &mut lines, &mut local,
                    );
                    crate::clk_rst::analyze_clock_reset_hygiene(
                        one, irs, ilms, library, None, &mut lines, &mut local,
                    );
                }
                InstanceGraph {
                    module: inst.module_name.clone(),
                    bits,
                    parts,
                    topology: Arc::new(FragmentTopology {
                        assignments,
                        edges,
                        spans,
                    }),
                    local,
                }
            };
            topology.0.push(fragment.topology.clone());
            if constraints.is_none() && seen.insert(&inst.module_name) {
                macro_rules! append {
                    ($($field:ident),*)=>{$(result.issues.$field.extend_from_slice(&fragment.local.$field);)*};
                }
                append!(
                    hier_multi_driven,
                    undriven_in_terms,
                    unloaded_out_terms,
                    unresolved_bboxes,
                    dont_use_cells,
                    clk_as_data,
                    rst_as_data,
                    gated_clk_non_icg,
                    ripple_clks,
                    rst_comb_glitches,
                    flops_without_reset,
                    mixed_rst_polarities,
                    const_flops
                );
            }
            active.insert(inst.hier.clone(), fragment);
        }
        self.instances = active;
        if constraints.is_some() {
            crate::connectivity::analyze_connectivity(
                &nodes,
                irs,
                ilms,
                library,
                constraints,
                &mut lines,
                &mut result.issues,
            );
            crate::clk_rst::analyze_clock_reset_hygiene(
                &nodes,
                irs,
                ilms,
                library,
                constraints,
                &mut lines,
                &mut result.issues,
            );
        }
        let mut regions = Regions::default();
        let mut boundary = HashMap::new();
        let mut parts = Vec::new();
        let mut names = HashMap::new();
        for inst in &nodes {
            let Some(fragment) = self.instances.get(&inst.hier) else {
                continue;
            };
            names.insert(inst.hier.clone(), clean_module_name(&inst.module_name));
            for part in &fragment.parts {
                let key = regions.add();
                for &v in &part.vertices {
                    let sig = &fragment.bits.sigs[fragment.bits.bits[v].0 as usize];
                    if let Some(other) = boundary.insert(sig, key) {
                        regions.join(key, other);
                    }
                }
                parts.push((&fragment.bits, part));
            }
        }
        let mut groups = BTreeMap::new();
        for (i, part) in parts.into_iter().enumerate() {
            groups
                .entry(regions.root(i))
                .or_insert_with(Vec::new)
                .push(part);
        }
        // Parent binding sites take precedence over child port declarations,
        // exactly as in a cold graph. Build this index only on an actual issue.
        let spans = std::cell::OnceCell::new();
        let lookup = |key: &(String, String)| {
            let index = spans.get_or_init(|| {
                let mut index = HashMap::new();
                for part in &topology.0 {
                    for (name, span) in &part.spans {
                        index.entry(name).or_insert(span);
                    }
                }
                index
            });
            index.get(key).copied().cloned()
        };
        let mut solved = HashMap::new();
        let mut remap = Vec::new();
        for group in groups.into_values() {
            if obsolete() {
                return None;
            }
            let key: Vec<_> = group.iter().map(|(_, p)| p.id).collect();
            let issues = self.solved.remove(&key).unwrap_or_else(|| {
                let bits = RegionGraph::merge(&group, &mut remap);
                solve(bits, &names, &lookup, opts.max_logic_depth)
            });
            result.issues.comb_loops.extend_from_slice(&issues.0);
            result.issues.logic_depth.extend_from_slice(&issues.1);
            solved.insert(key, issues);
        }
        self.solved = solved;
        result
            .issues
            .logic_depth
            .sort_by(|a, b| a.hier_path.cmp(&b.hier_path));
        Some((result, topology))
    }
}
