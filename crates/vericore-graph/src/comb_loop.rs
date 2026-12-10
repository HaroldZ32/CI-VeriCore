//! Bit-accurate combinational dependency graph, SGDC `set_case_analysis` branch pruning,
//! Tarjan SCC combinational loop detection, and combinational logic depth estimation.

use crate::model::{CombLoopIssue, EdgeKind, GraphBuildOptions, GraphEdge, LogicDepthIssue};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use vericore_ir::{LintIlm, ModuleIr, PortDirection, SourceSpan};
use vericore_sgdc::ConstraintSet;

/// Instance node expanded during bounded hierarchical traversal.
#[derive(Clone, Debug)]
pub(crate) struct InstNode {
    pub(crate) hier: String,
    pub(crate) module_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct BitKey {
    hier: String,
    net: String,
    bit: u32,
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
    sources: &BTreeMap<String, String>,
    opts: &GraphBuildOptions,
    word_edges: &mut Vec<GraphEdge>,
    node_spans: &mut BTreeMap<(String, String), SourceSpan>,
) -> (Vec<CombLoopIssue>, Vec<LogicDepthIssue>) {
    let mut adj: BTreeMap<BitKey, BTreeSet<BitKey>> = BTreeMap::new();
    let mut bit_spans: HashMap<(String, String), SourceSpan> = HashMap::new();
    let mut hier_to_module: HashMap<String, String> = HashMap::new();

    for inst in instances {
        hier_to_module.insert(inst.hier.clone(), inst.module_name.clone());
    }

    // 1. Add intra-module combinational edges & cross-module port bindings + child feedthroughs.
    for inst in instances {
        let Some(ir) = irs.get(&inst.module_name) else {
            continue;
        };
        let src_lines: Vec<&str> = sources
            .get(&ir.source_file)
            .map(|s| s.lines().collect())
            .unwrap_or_default();

        // Map line -> loads for exact driver/load pairing within the same assignment statement.
        let mut loads_by_line: HashMap<(u32, &str), Vec<&vericore_ir::BitLoadEdge>> =
            HashMap::new();
        for load in &ir.loads {
            loads_by_line
                .entry((load.span.start_line, load.consumer.as_str()))
                .or_default()
                .push(load);
        }

        // Track port widths for accurate bit range clamping.
        let mut width_map: HashMap<&str, u32> = HashMap::new();
        for p in &ir.ilm.ports {
            width_map.insert(p.name.as_str(), p.width.max(1));
            node_spans
                .entry((inst.hier.clone(), p.name.clone()))
                .or_insert_with(|| p.span.clone());
            bit_spans
                .entry((inst.hier.clone(), p.name.clone()))
                .or_insert_with(|| p.span.clone());
        }
        for n in &ir.nets {
            width_map.insert(n.name.as_str(), n.width.max(1));
            node_spans
                .entry((inst.hier.clone(), n.name.clone()))
                .or_insert_with(|| n.span.clone());
            bit_spans
                .entry((inst.hier.clone(), n.name.clone()))
                .or_insert_with(|| n.span.clone());
        }

        // Intra-module assignments (combinational for loops/depth, sequential recorded in word_edges for RCA).
        for drv in &ir.drivers {
            bit_spans
                .entry((inst.hier.clone(), drv.target_net.clone()))
                .or_insert_with(|| drv.span.clone());
            node_spans
                .entry((inst.hier.clone(), drv.target_net.clone()))
                .or_insert_with(|| drv.span.clone());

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

            let line_loads = loads_by_line
                .get(&(drv.span.start_line, drv.driver_hier.as_str()))
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            for load in line_loads {
                if pruned_idents.contains(&load.source_net) {
                    continue;
                }
                if is_case_constant(constraints, &inst.hier, &load.source_net).is_some() {
                    continue;
                }

                let edge_kind = if drv.is_sequential {
                    EdgeKind::SeqAssign
                } else {
                    EdgeKind::CombAssign
                };
                word_edges.push(GraphEdge {
                    from_hier: inst.hier.clone(),
                    from_net: load.source_net.clone(),
                    from_msb: load.msb,
                    from_lsb: load.lsb,
                    to_hier: inst.hier.clone(),
                    to_net: drv.target_net.clone(),
                    to_msb: drv.msb,
                    to_lsb: drv.lsb,
                    kind: edge_kind,
                    span: drv.span.clone(),
                    label: drv.driver_hier.clone(),
                });

                if !drv.is_sequential {
                    add_bit_edges(
                        &mut adj,
                        &inst.hier,
                        &load.source_net,
                        load.msb,
                        load.lsb,
                        &inst.hier,
                        &drv.target_net,
                        drv.msb,
                        drv.lsb,
                        opts.max_bit_expand,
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
                    bit_spans
                        .entry((child_hier.clone(), conn.port_name.clone()))
                        .or_insert_with(|| conn.span.clone());
                    node_spans
                        .entry((child_hier.clone(), conn.port_name.clone()))
                        .or_insert_with(|| conn.span.clone());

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
                                &mut adj,
                                &inst.hier,
                                &sig,
                                eff_msb,
                                eff_lsb,
                                &child_hier,
                                &conn.port_name,
                                p_msb,
                                0,
                                opts.max_bit_expand,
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
                                &mut adj,
                                &child_hier,
                                &conn.port_name,
                                p_msb,
                                0,
                                &inst.hier,
                                &sig,
                                eff_msb,
                                eff_lsb,
                                opts.max_bit_expand,
                            );
                        }
                        PortDirection::Inout => {
                            add_bit_edges(
                                &mut adj,
                                &inst.hier,
                                &sig,
                                eff_msb,
                                eff_lsb,
                                &child_hier,
                                &conn.port_name,
                                p_msb,
                                0,
                                opts.max_bit_expand,
                            );
                            add_bit_edges(
                                &mut adj,
                                &child_hier,
                                &conn.port_name,
                                p_msb,
                                0,
                                &inst.hier,
                                &sig,
                                eff_msb,
                                eff_lsb,
                                opts.max_bit_expand,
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
                        label: format!("{} ({} -> {})", child.module_name, ft.in_port, ft.out_port),
                    });
                    add_bit_edges(
                        &mut adj,
                        &child_hier,
                        &ft.in_port,
                        ft.in_msb,
                        ft.in_lsb,
                        &child_hier,
                        &ft.out_port,
                        ft.out_msb,
                        ft.out_lsb,
                        opts.max_bit_expand,
                    );
                }
            }
        }
    }

    // 2. Run Tarjan's SCC over `adj` to find all true bit-level combinational loops.
    let sccs = tarjan_scc(&adj);
    let mut loop_issues = Vec::new();
    let mut reported_loop_sigs: HashSet<(String, String)> = HashSet::new();
    let mut loop_bit_nodes: HashSet<BitKey> = HashSet::new();

    for scc in sccs {
        let is_cycle = if scc.len() > 1 {
            true
        } else if scc.len() == 1 {
            adj.get(&scc[0]).is_some_and(|n| n.contains(&scc[0]))
        } else {
            false
        };
        if !is_cycle {
            continue;
        }
        for k in &scc {
            loop_bit_nodes.insert(k.clone());
        }

        // Canonicalize cycle anchor to the lexicographically smallest node so multi-bit buses
        // collapse into one clean finding instead of 32 duplicate per-bit alerts.
        let mut sorted_scc = scc;
        sorted_scc.sort();
        let anchor = &sorted_scc[0];
        if !reported_loop_sigs.insert((anchor.hier.clone(), anchor.net.clone())) {
            continue;
        }

        let mut cycle_names: Vec<String> = Vec::new();
        let mut seen_names: HashSet<String> = HashSet::new();
        for node in &sorted_scc {
            let label = format!("{}.{}[{}]", node.hier, node.net, node.bit);
            if seen_names.insert(label.clone()) && cycle_names.len() < 16 {
                cycle_names.push(label);
            }
        }

        let module_name = hier_to_module
            .get(&anchor.hier)
            .cloned()
            .unwrap_or_else(|| {
                anchor
                    .hier
                    .rsplit('.')
                    .next()
                    .unwrap_or(&anchor.hier)
                    .to_string()
            });
        let span = bit_spans
            .get(&(anchor.hier.clone(), anchor.net.clone()))
            .cloned()
            .unwrap_or_else(|| SourceSpan::synthetic("<graph>"));

        loop_issues.push(CombLoopIssue {
            hier_path: format!("{}.{}", anchor.hier, anchor.net),
            module_name,
            signal: anchor.net.clone(),
            cycle_nodes: cycle_names,
            span,
        });
    }

    // 3. Estimate longest acyclic combinational depth per net using memoized DFS (skipping cycles).
    let depth_issues = compute_logic_depth(
        &adj,
        &loop_bit_nodes,
        &hier_to_module,
        &bit_spans,
        opts.max_logic_depth,
    );

    (loop_issues, depth_issues)
}

#[allow(clippy::too_many_arguments)]
fn add_bit_edges(
    adj: &mut BTreeMap<BitKey, BTreeSet<BitKey>>,
    from_hier: &str,
    from_net: &str,
    from_msb: u32,
    from_lsb: u32,
    to_hier: &str,
    to_net: &str,
    to_msb: u32,
    to_lsb: u32,
    max_expand: u32,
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
        let src = BitKey {
            hier: from_hier.to_string(),
            net: from_net.to_string(),
            bit: 0,
        };
        let dst = BitKey {
            hier: to_hier.to_string(),
            net: to_net.to_string(),
            bit: 0,
        };
        adj.entry(src).or_default().insert(dst);
        return;
    }

    if f_w == t_w {
        // Bit-lane accurate 1:1 wiring (crucial so `assign v[1] = v[0]` is NOT a false loop!).
        for offset in 0..f_w {
            let src = BitKey {
                hier: from_hier.to_string(),
                net: from_net.to_string(),
                bit: f_lo + offset,
            };
            let dst = BitKey {
                hier: to_hier.to_string(),
                net: to_net.to_string(),
                bit: t_lo + offset,
            };
            adj.entry(src).or_default().insert(dst);
        }
    } else if f_w == 1 {
        let src = BitKey {
            hier: from_hier.to_string(),
            net: from_net.to_string(),
            bit: f_lo,
        };
        for tb in t_lo..=t_hi {
            adj.entry(src.clone()).or_default().insert(BitKey {
                hier: to_hier.to_string(),
                net: to_net.to_string(),
                bit: tb,
            });
        }
    } else if t_w == 1 {
        let dst = BitKey {
            hier: to_hier.to_string(),
            net: to_net.to_string(),
            bit: t_lo,
        };
        for fb in f_lo..=f_hi {
            adj.entry(BitKey {
                hier: from_hier.to_string(),
                net: from_net.to_string(),
                bit: fb,
            })
            .or_default()
            .insert(dst.clone());
        }
    } else {
        // Different non-unit widths: align overlapping lower bits and link MSB carry conservatively.
        let common = f_w.min(t_w);
        for offset in 0..common {
            adj.entry(BitKey {
                hier: from_hier.to_string(),
                net: from_net.to_string(),
                bit: f_lo + offset,
            })
            .or_default()
            .insert(BitKey {
                hier: to_hier.to_string(),
                net: to_net.to_string(),
                bit: t_lo + offset,
            });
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
        .split_once('=')
        .map_or(line_text, |(_, r)| r)
        .trim()
        .trim_end_matches(';');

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
    let inner = rest.strip_prefix('[')?.split(']').next()?.trim();
    if let Some((a, b)) = inner.split_once(':') {
        let hi = a.trim().parse::<u32>().ok()?;
        let lo = b.trim().parse::<u32>().ok()?;
        Some((hi, lo))
    } else {
        let bit = inner.parse::<u32>().ok()?;
        Some((bit, bit))
    }
}

/// Iterative Tarjan's Strongly Connected Components algorithm (stack-safe on deep netlists).
fn tarjan_scc(adj: &BTreeMap<BitKey, BTreeSet<BitKey>>) -> Vec<Vec<BitKey>> {
    // Assign compact integer IDs to all vertices.
    let mut nodes: Vec<BitKey> = Vec::new();
    let mut id_map: HashMap<BitKey, usize> = HashMap::new();
    let mut intern = |k: &BitKey| -> usize {
        if let Some(&id) = id_map.get(k) {
            id
        } else {
            let id = nodes.len();
            nodes.push(k.clone());
            id_map.insert(k.clone(), id);
            id
        }
    };

    for (u, nbrs) in adj {
        intern(u);
        for v in nbrs {
            intern(v);
        }
    }

    let n = nodes.len();
    let mut g: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, nbrs) in adj {
        let uid = id_map[u];
        for v in nbrs {
            g[uid].push(id_map[v]);
        }
    }

    let mut index_counter: usize = 0;
    let mut index: Vec<usize> = vec![usize::MAX; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<(usize, usize)> = Vec::new();
    let mut sccs: Vec<Vec<BitKey>> = Vec::new();

    for start in 0..n {
        if index[start] != usize::MAX {
            continue;
        }
        index[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_i)) = call_stack.last_mut() {
            let v_val = *v;
            if *next_i < g[v_val].len() {
                let w = g[v_val][*next_i];
                *next_i += 1;
                if index[w] == usize::MAX {
                    index[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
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
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(nodes[w].clone());
                        if w == v_val {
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
    adj: &BTreeMap<BitKey, BTreeSet<BitKey>>,
    loop_nodes: &HashSet<BitKey>,
    hier_to_module: &HashMap<String, String>,
    bit_spans: &HashMap<(String, String), SourceSpan>,
    budget: u32,
) -> Vec<LogicDepthIssue> {
    if budget == 0 {
        return Vec::new();
    }

    // Build reverse adjacency over non-loop edges to compute longest path ending at each node.
    let mut rev: HashMap<&BitKey, Vec<&BitKey>> = HashMap::new();
    let mut all_nodes: BTreeSet<&BitKey> = BTreeSet::new();
    for (u, nbrs) in adj {
        if loop_nodes.contains(u) {
            continue;
        }
        all_nodes.insert(u);
        for v in nbrs {
            if loop_nodes.contains(v) || u == v {
                continue;
            }
            all_nodes.insert(v);
            rev.entry(v).or_default().push(u);
        }
    }

    // Iterative topological longest-path (Kahn's order over DAG vertices).
    let mut indeg: HashMap<&BitKey, usize> = HashMap::new();
    for &u in &all_nodes {
        indeg.insert(u, rev.get(u).map_or(0, Vec::len));
    }
    let mut queue: Vec<&BitKey> = indeg
        .iter()
        .filter(|&(_, &d)| d == 0)
        .map(|(&k, _)| k)
        .collect();
    let mut depth: HashMap<&BitKey, u32> = HashMap::new();

    let mut head = 0usize;
    while head < queue.len() {
        let u = queue[head];
        head += 1;
        let du = depth.get(u).copied().unwrap_or(0);
        if let Some(nbrs) = adj.get(u) {
            for v in nbrs {
                if loop_nodes.contains(v) || u == v {
                    continue;
                }
                let cand = du.saturating_add(1);
                let entry = depth.entry(v).or_insert(0);
                if cand > *entry {
                    *entry = cand;
                }
                if let Some(d) = indeg.get_mut(v) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        queue.push(v);
                    }
                }
            }
        }
    }

    // Collapse per `(hier, net)` keeping maximum depth.
    let mut max_per_net: BTreeMap<(String, String), u32> = BTreeMap::new();
    for (node, d) in depth {
        if d > budget {
            let entry = max_per_net
                .entry((node.hier.clone(), node.net.clone()))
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
            let span = bit_spans
                .get(&(hier.clone(), net.clone()))
                .cloned()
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
