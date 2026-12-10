//! Hierarchical `.vcilm` interface abstraction composer (`lint_abstract`).
//!
//! Given an elaborated subsystem `top_module` and its descendant `ModuleIr`/`LintIlm` tree,
//! computes the exact transitive boundary abstraction:
//! - Multi-level bit-accurate combinational `BitFeedthrough` paths + per-feedthrough logic depth
//! - Transitive `PortClkRst` roles propagated upward from internal flops/children/lib cells
//! - Transitive `ConstPortSlice` constant outputs propagated upward from children/case-analysis
//! - Deterministic provenance metadata and embedded block waivers for Block-to-Top promotion.

use crate::comb_loop::{
    InstNode, analyze_comb_loops_and_depth, clean_module_name, extract_conn_signals,
};
use crate::model::{EdgeKind, GraphBuildOptions, GraphEdge};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use vericore_ir::{
    BitFeedthrough, ClkRstRole, ConstPortSlice, Fnv1a64, LintIlm, ModuleIr, ModuleStub, PortClkRst,
    PortDirection, VcIlmArchive, VcIlmFeedthroughDepth, VcIlmMetadata, VcIlmWaiver,
};
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;

const MAX_COMPOSE_INSTANCES: usize = 50_000;
const MAX_FEEDTHROUGH_HOPS: usize = 64;

/// Composes a formal hierarchical `.vcilm` abstraction archive for `top_module` from its
/// elaborated RTL subtree, optional Liberty library, SGDC constraints, and block-level waivers.
#[allow(clippy::too_many_arguments)]
pub fn compose_hierarchical_vcilm(
    top_module: &str,
    irs: &BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    stub: ModuleStub,
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    sources: &BTreeMap<String, String>,
    opts: &GraphBuildOptions,
    waivers: Vec<VcIlmWaiver>,
) -> Result<VcIlmArchive, String> {
    let top_ir = irs
        .get(top_module)
        .ok_or_else(|| format!("cannot export .vcilm: module '{top_module}' is not elaborated"))?;

    // 1. Expand strictly the hierarchy subtree rooted at `top_module`.
    let mut subtree_instances = Vec::new();
    let mut active_stack = HashSet::new();
    expand_subtree(
        top_module,
        top_module,
        irs,
        &mut active_stack,
        &mut subtree_instances,
    );

    let mut abstracted_set: BTreeSet<String> = BTreeSet::new();
    for inst in &subtree_instances {
        abstracted_set.insert(clean_module_name(&inst.module_name));
    }
    let abstracted_modules: Vec<String> = abstracted_set.into_iter().collect();

    // 2. Build cross-hierarchy word/slice edges and compute internal combinational depth.
    let mut word_edges = Vec::new();
    let mut node_spans = BTreeMap::new();
    let (_loops, _depth_issues) = analyze_comb_loops_and_depth(
        &subtree_instances,
        irs,
        ilms,
        constraints,
        sources,
        opts,
        &mut word_edges,
        &mut node_spans,
    );

    let mut composed_ilm = top_ir.ilm.clone();
    composed_ilm.module_name = top_module.to_string();

    // 3. Compute transitive bit-accurate combinational feedthroughs + per-feedthrough max depth.
    let (transitive_fts, ft_depths, max_internal_depth) =
        compute_transitive_feedthroughs(top_module, top_ir, &word_edges, opts);
    merge_feedthroughs(&mut composed_ilm.feedthroughs, transitive_fts);

    // 4. Propagate transitive clock/reset roles from descendants & Liberty cells to top input ports.
    let propagated_roles = propagate_clock_reset_roles(
        top_module,
        top_ir,
        &subtree_instances,
        irs,
        ilms,
        lib_db,
        constraints,
        &word_edges,
    );
    merge_clk_rst_roles(&mut composed_ilm.clock_reset_roles, propagated_roles);

    // 5. Propagate transitive constant outputs from descendants & SGDC `set_case_analysis`.
    let propagated_consts = propagate_const_outputs(
        top_module,
        top_ir,
        &subtree_instances,
        irs,
        ilms,
        constraints,
        sources,
    );
    merge_const_outputs(&mut composed_ilm.const_outputs, propagated_consts);

    composed_ilm.compute_hashes();

    // 6. Compute deterministic source digest across all abstracted modules in the subtree.
    let mut hasher = Fnv1a64::new();
    hasher.update_str(top_module);
    for mod_name in &abstracted_modules {
        hasher.update_str(mod_name);
        if let Some(m_ilm) = ilms.get(mod_name) {
            hasher.update_u64(m_ilm.summary_hash);
        }
    }

    let metadata = VcIlmMetadata {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        abstracted_module_count: abstracted_modules.len(),
        abstracted_modules,
        source_digest: hasher.finish(),
        max_internal_comb_depth: max_internal_depth,
    };

    Ok(VcIlmArchive::new(
        top_module,
        composed_ilm,
        stub,
        ft_depths,
        waivers,
        metadata,
    ))
}

fn expand_subtree(
    hier: &str,
    module_name: &str,
    irs: &BTreeMap<String, ModuleIr>,
    active_stack: &mut HashSet<String>,
    out: &mut Vec<InstNode>,
) {
    if out.len() >= MAX_COMPOSE_INSTANCES || !active_stack.insert(module_name.to_string()) {
        return;
    }
    out.push(InstNode {
        hier: hier.to_string(),
        module_name: module_name.to_string(),
    });
    if let Some(ir) = irs.get(module_name) {
        for child in &ir.instances {
            if irs.contains_key(&child.module_name) {
                let child_hier = format!("{hier}.{}", child.instance_name);
                expand_subtree(&child_hier, &child.module_name, irs, active_stack, out);
            }
        }
    }
    active_stack.remove(module_name);
}

#[derive(Default)]
struct CompactBitDag {
    sig_ids: HashMap<(String, String), u32>,
    bit_ids: HashMap<(u32, u32), u32>,
    bits: Vec<(u32, u32)>,
    adj: Vec<Vec<(u32, u32)>>,
}

impl CompactBitDag {
    fn intern_sig(&mut self, hier: &str, net: &str) -> u32 {
        let key = (hier.to_string(), net.to_string());
        if let Some(&id) = self.sig_ids.get(&key) {
            return id;
        }
        let id = self.sig_ids.len() as u32;
        self.sig_ids.insert(key, id);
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

    #[allow(clippy::too_many_arguments)]
    fn add_slice_edge(
        &mut self,
        src_sig: u32,
        src_msb: u32,
        src_lsb: u32,
        dst_sig: u32,
        dst_msb: u32,
        dst_lsb: u32,
        max_expand: u32,
        weight: u32,
    ) {
        let (s_lo, s_hi) = (src_lsb.min(src_msb), src_lsb.max(src_msb));
        let (d_lo, d_hi) = (dst_lsb.min(dst_msb), dst_lsb.max(dst_msb));
        let s_w = (s_hi - s_lo + 1).min(max_expand);
        let d_w = (d_hi - d_lo + 1).min(max_expand);

        if s_w == d_w {
            for k in 0..s_w {
                let u = self.intern_bit(src_sig, s_lo + k);
                let v = self.intern_bit(dst_sig, d_lo + k);
                self.adj[u as usize].push((v, weight));
            }
        } else if s_w == 1 {
            let u = self.intern_bit(src_sig, s_lo);
            for k in 0..d_w {
                let v = self.intern_bit(dst_sig, d_lo + k);
                self.adj[u as usize].push((v, weight));
            }
        } else if d_w == 1 {
            let v = self.intern_bit(dst_sig, d_lo);
            for k in 0..s_w {
                let u = self.intern_bit(src_sig, s_lo + k);
                self.adj[u as usize].push((v, weight));
            }
        } else {
            let cap_s = s_w.min(32);
            let cap_d = d_w.min(32);
            for ks in 0..cap_s {
                let u = self.intern_bit(src_sig, s_lo + ks);
                for kd in 0..cap_d {
                    let v = self.intern_bit(dst_sig, d_lo + kd);
                    self.adj[u as usize].push((v, weight));
                }
            }
        }
    }
}

fn compute_transitive_feedthroughs(
    top_module: &str,
    top_ir: &ModuleIr,
    word_edges: &[GraphEdge],
    opts: &GraphBuildOptions,
) -> (Vec<BitFeedthrough>, Vec<VcIlmFeedthroughDepth>, u32) {
    let mut dag = CompactBitDag::default();

    for e in word_edges {
        let weight = match e.kind {
            EdgeKind::PortBindIn | EdgeKind::PortBindOut => 0u32,
            EdgeKind::CombAssign => 1u32,
            EdgeKind::PortFeedthrough => {
                let clean_mod = e
                    .label
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                u32::from(
                    opts.feedthrough_depths
                        .get(&(clean_mod, e.from_net.clone(), e.to_net.clone()))
                        .copied()
                        .unwrap_or(1),
                )
            }
            EdgeKind::SeqAssign | EdgeKind::ClockDrive | EdgeKind::ResetDrive => continue,
        };
        let src_sig = dag.intern_sig(&e.from_hier, &e.from_net);
        let dst_sig = dag.intern_sig(&e.to_hier, &e.to_net);
        dag.add_slice_edge(
            src_sig,
            e.from_msb,
            e.from_lsb,
            dst_sig,
            e.to_msb,
            e.to_lsb,
            opts.max_bit_expand,
            weight,
        );
    }

    // Deduplicate outgoing adjacency retaining highest logic weight per neighbor.
    for nbrs in &mut dag.adj {
        nbrs.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        nbrs.dedup_by_key(|x| x.0);
    }

    // Index top-level output port bit vertices: `vid -> (out_port_name, bit)`.
    let mut out_port_bits: HashMap<u32, (String, u32)> = HashMap::new();
    for p in &top_ir.ilm.ports {
        if matches!(p.direction, PortDirection::Output | PortDirection::Inout)
            && let Some(&sig_id) = dag.sig_ids.get(&(top_module.to_string(), p.name.clone()))
        {
            let w = p.width.max(1).min(opts.max_bit_expand);
            for b in 0..w {
                if let Some(&vid) = dag.bit_ids.get(&(sig_id, b)) {
                    out_port_bits.insert(vid, (p.name.clone(), b));
                }
            }
        }
    }

    // `(in_port, out_port) -> Vec<(b_in, b_out)>` and max combinational depth.
    let mut pairs_by_ports: BTreeMap<(String, String), BTreeSet<(u32, u32)>> = BTreeMap::new();
    let mut max_depth_by_ports: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut global_max_depth = 0u32;

    for p in &top_ir.ilm.ports {
        if !matches!(p.direction, PortDirection::Input | PortDirection::Inout) {
            continue;
        }
        let Some(&in_sig_id) = dag.sig_ids.get(&(top_module.to_string(), p.name.clone())) else {
            continue;
        };
        let w = p.width.max(1).min(opts.max_bit_expand);

        for b_in in 0..w {
            let Some(&start_vid) = dag.bit_ids.get(&(in_sig_id, b_in)) else {
                continue;
            };
            // Bounded Bellman/BFS relaxation tracking longest simple-hop combinational depth.
            let mut best_depth: HashMap<u32, u32> = HashMap::new();
            let mut queue: VecDeque<(u32, u32, usize)> = VecDeque::new();
            best_depth.insert(start_vid, 0);
            queue.push_back((start_vid, 0, 0));

            while let Some((u, depth, hops)) = queue.pop_front() {
                if hops >= MAX_FEEDTHROUGH_HOPS {
                    continue;
                }
                if let Some(&recorded) = best_depth.get(&u)
                    && depth < recorded
                {
                    continue;
                }
                for &(v, w_edge) in &dag.adj[u as usize] {
                    if v == start_vid {
                        continue;
                    }
                    let next_depth = depth.saturating_add(w_edge);
                    let improved = best_depth.get(&v).is_none_or(|&prev| next_depth > prev);
                    if improved {
                        best_depth.insert(v, next_depth);
                        queue.push_back((v, next_depth, hops + 1));
                    }
                }
            }

            for (vid, depth) in best_depth {
                if vid == start_vid {
                    continue;
                }
                if let Some((out_port, b_out)) = out_port_bits.get(&vid) {
                    if out_port == &p.name && *b_out == b_in {
                        continue;
                    }
                    let key = (p.name.clone(), out_port.clone());
                    pairs_by_ports
                        .entry(key.clone())
                        .or_default()
                        .insert((b_in, *b_out));
                    let eff_depth = depth.max(1);
                    let entry = max_depth_by_ports.entry(key).or_insert(0);
                    if eff_depth > *entry {
                        *entry = eff_depth;
                    }
                    if eff_depth > global_max_depth {
                        global_max_depth = eff_depth;
                    }
                }
            }
        }
    }

    let mut feedthroughs = Vec::new();
    for ((in_port, out_port), bit_pairs) in pairs_by_ports {
        feedthroughs.extend(coalesce_bit_feedthroughs(&in_port, &out_port, &bit_pairs));
    }

    let ft_depths: Vec<VcIlmFeedthroughDepth> = max_depth_by_ports
        .into_iter()
        .map(
            |((in_port, out_port), max_comb_depth)| VcIlmFeedthroughDepth {
                in_port,
                out_port,
                max_comb_depth,
            },
        )
        .collect();

    (feedthroughs, ft_depths, global_max_depth)
}

/// Coalesces exact reachable `(b_in, b_out)` bit pairs into compact [`BitFeedthrough`] slices
/// without introducing false cross-slice dependencies.
fn coalesce_bit_feedthroughs(
    in_port: &str,
    out_port: &str,
    pairs: &BTreeSet<(u32, u32)>,
) -> Vec<BitFeedthrough> {
    if pairs.is_empty() {
        return Vec::new();
    }

    // Group inputs reaching each output bit: `b_out -> sorted Vec<b_in>`.
    let mut inputs_per_out: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for &(b_in, b_out) in pairs {
        inputs_per_out.entry(b_out).or_default().push(b_in);
    }

    // Fast path: pure 1-to-1 lane mapping (each output bit depends on a single input bit).
    if inputs_per_out.values().all(|ins| ins.len() == 1) {
        let mut runs: Vec<BitFeedthrough> = Vec::new();
        for (b_out, ins) in &inputs_per_out {
            let b_in = ins[0];
            if let Some(last) = runs.last_mut()
                && b_out == &(last.out_msb + 1)
                && b_in == last.in_msb + 1
            {
                last.in_msb = b_in;
                last.out_msb = *b_out;
                continue;
            }
            runs.push(BitFeedthrough {
                in_port: in_port.to_string(),
                in_msb: b_in,
                in_lsb: b_in,
                out_port: out_port.to_string(),
                out_msb: *b_out,
                out_lsb: *b_out,
            });
        }
        return runs;
    }

    // General path: group outputs that depend on the exact same contiguous input slice `[in_lo..=in_hi]`.
    let mut out_groups: BTreeMap<(u32, u32), Vec<u32>> = BTreeMap::new();
    for (b_out, ins) in inputs_per_out {
        // Decompose `ins` into maximal contiguous intervals so disjoint input bits stay separate.
        let mut start = ins[0];
        let mut prev = ins[0];
        for &b in ins.iter().skip(1) {
            if b == prev + 1 {
                prev = b;
            } else {
                out_groups.entry((start, prev)).or_default().push(b_out);
                start = b;
                prev = b;
            }
        }
        out_groups.entry((start, prev)).or_default().push(b_out);
    }

    let mut out = Vec::new();
    for ((in_lo, in_hi), mut outs) in out_groups {
        outs.sort_unstable();
        outs.dedup();
        if in_hi > in_lo {
            // Multi-bit input fan-in: keep each output bit as a 1-bit slice (`out_msb == out_lsb`)
            // so `comb_loop::add_bit_edges` enters its `t_w == 1` fan-in branch and preserves every
            // cross-bit dependency (`in[in_lo..=in_hi] -> out[b_out]`) instead of collapsing into
            // a lane-wise 1:1 slice (`0->0, 1->1`).
            for b_out in outs {
                out.push(BitFeedthrough {
                    in_port: in_port.to_string(),
                    in_msb: in_hi,
                    in_lsb: in_lo,
                    out_port: out_port.to_string(),
                    out_msb: b_out,
                    out_lsb: b_out,
                });
            }
            continue;
        }
        // Single-bit input fan-out (`in_lo == in_hi`): coalescing contiguous output bits is exact
        // because `add_bit_edges` hits its `f_w == 1` broadcast branch.
        let mut o_start = outs[0];
        let mut o_prev = outs[0];
        for &o in outs.iter().skip(1) {
            if o == o_prev + 1 {
                o_prev = o;
            } else {
                out.push(BitFeedthrough {
                    in_port: in_port.to_string(),
                    in_msb: in_hi,
                    in_lsb: in_lo,
                    out_port: out_port.to_string(),
                    out_msb: o_prev,
                    out_lsb: o_start,
                });
                o_start = o;
                o_prev = o;
            }
        }
        out.push(BitFeedthrough {
            in_port: in_port.to_string(),
            in_msb: in_hi,
            in_lsb: in_lo,
            out_port: out_port.to_string(),
            out_msb: o_prev,
            out_lsb: o_start,
        });
    }
    out
}

fn merge_feedthroughs(dst: &mut Vec<BitFeedthrough>, added: Vec<BitFeedthrough>) {
    if !added.is_empty() {
        // Replace direct-only feedthroughs with the full transitive closure when available, while
        // preserving any direct feedthrough whose `(in_port, out_port)` was not observed in edges.
        let covered_pairs: HashSet<(String, String)> = added
            .iter()
            .map(|ft| (ft.in_port.clone(), ft.out_port.clone()))
            .collect();
        dst.retain(|ft| !covered_pairs.contains(&(ft.in_port.clone(), ft.out_port.clone())));
        dst.extend(added);
    }
    dst.sort_by(|a, b| {
        a.in_port
            .cmp(&b.in_port)
            .then_with(|| a.out_port.cmp(&b.out_port))
            .then_with(|| a.in_lsb.cmp(&b.in_lsb))
            .then_with(|| a.out_lsb.cmp(&b.out_lsb))
    });
    dst.dedup();
}

#[allow(clippy::too_many_arguments)]
fn propagate_clock_reset_roles(
    top_module: &str,
    top_ir: &ModuleIr,
    subtree_instances: &[InstNode],
    irs: &BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    word_edges: &[GraphEdge],
) -> Vec<PortClkRst> {
    // Build reverse signal-level adjacency for pure port bindings and 1-bit combinational edges.
    let mut rev_adj: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
    for e in word_edges {
        if matches!(
            e.kind,
            EdgeKind::PortBindIn
                | EdgeKind::PortBindOut
                | EdgeKind::CombAssign
                | EdgeKind::PortFeedthrough
        ) {
            rev_adj
                .entry((e.to_hier.clone(), e.to_net.clone()))
                .or_default()
                .push((e.from_hier.clone(), e.from_net.clone()));
        }
    }

    // Collect clock/reset seeds across every instance in the subtree.
    let mut seeds: Vec<(String, String, ClkRstRole)> = Vec::new();

    for inst in subtree_instances {
        let Some(ir) = irs.get(&inst.module_name) else {
            continue;
        };
        for r in &ir.ilm.clock_reset_roles {
            if !matches!(r.role, ClkRstRole::Data | ClkRstRole::Unknown) {
                seeds.push((inst.hier.clone(), r.port_name.clone(), r.role));
            }
        }
        // Inspect child instances (including `.lib` cells & nested `.vcilm` abstracts).
        for child in &ir.instances {
            let clean_child = clean_module_name(&child.module_name);
            let lib_cell = lib_db.and_then(|db| db.get_cell(&clean_child));
            let child_ilm = ilms.get(&child.module_name);

            for conn in &child.connections {
                let sigs = extract_conn_signals(conn);
                let Some((sig, _, _)) = sigs.first() else {
                    continue;
                };
                if let Some(cell) = lib_cell
                    && let Some(pin) = cell.pins.iter().find(|p| p.name == conn.port_name)
                    && (pin.is_clock || pin.is_clock_gate_clock)
                {
                    seeds.push((inst.hier.clone(), sig.clone(), ClkRstRole::Clock));
                }
                if let Some(c_ilm) = child_ilm
                    && let Some(r) = c_ilm
                        .clock_reset_roles
                        .iter()
                        .find(|r| r.port_name == conn.port_name)
                    && !matches!(r.role, ClkRstRole::Data | ClkRstRole::Unknown)
                {
                    seeds.push((inst.hier.clone(), sig.clone(), r.role));
                }
            }
        }
    }

    if let Some(cs) = constraints {
        for p in &top_ir.ilm.ports {
            if p.direction == PortDirection::Input {
                if cs.is_declared_clock(&p.name)
                    || cs.is_declared_clock(&format!("{top_module}.{}", p.name))
                {
                    seeds.push((top_module.to_string(), p.name.clone(), ClkRstRole::Clock));
                }
                if let Some(rst) = cs
                    .resets
                    .iter()
                    .find(|r| r.name == p.name || r.name == format!("{top_module}.{}", p.name))
                {
                    let role = if rst.is_sync {
                        ClkRstRole::SyncReset
                    } else if rst.active_value == Some(0) {
                        ClkRstRole::AsyncResetActiveLow
                    } else {
                        ClkRstRole::AsyncResetActiveHigh
                    };
                    seeds.push((top_module.to_string(), p.name.clone(), role));
                }
            }
        }
    }

    let top_inputs: HashSet<&str> = top_ir
        .ilm
        .ports
        .iter()
        .filter(|p| matches!(p.direction, PortDirection::Input | PortDirection::Inout))
        .map(|p| p.name.as_str())
        .collect();

    let mut roles_by_port: BTreeMap<String, ClkRstRole> = BTreeMap::new();
    for (seed_hier, seed_net, role) in seeds {
        let mut visited: HashSet<(String, String)> = HashSet::new();
        let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
        visited.insert((seed_hier.clone(), seed_net.clone()));
        queue.push_back((seed_hier, seed_net, 0));

        while let Some((h, net, hops)) = queue.pop_front() {
            if h == top_module && top_inputs.contains(net.as_str()) {
                roles_by_port.entry(net.clone()).or_insert(role);
            }
            if hops >= MAX_FEEDTHROUGH_HOPS {
                continue;
            }
            if let Some(preds) = rev_adj.get(&(h, net)) {
                for pred in preds {
                    if visited.insert(pred.clone()) {
                        queue.push_back((pred.0.clone(), pred.1.clone(), hops + 1));
                    }
                }
            }
        }
    }

    roles_by_port
        .into_iter()
        .map(|(port_name, role)| PortClkRst { port_name, role })
        .collect()
}

fn merge_clk_rst_roles(dst: &mut Vec<PortClkRst>, added: Vec<PortClkRst>) {
    let mut by_port: BTreeMap<String, ClkRstRole> = BTreeMap::new();
    for r in dst.drain(..) {
        by_port.insert(r.port_name, r.role);
    }
    for r in added {
        by_port.entry(r.port_name).or_insert(r.role);
    }
    *dst = by_port
        .into_iter()
        .map(|(port_name, role)| PortClkRst { port_name, role })
        .collect();
}

#[allow(clippy::too_many_arguments)]
fn propagate_const_outputs(
    top_module: &str,
    top_ir: &ModuleIr,
    subtree_instances: &[InstNode],
    irs: &BTreeMap<String, ModuleIr>,
    ilms: &BTreeMap<String, LintIlm>,
    constraints: Option<&ConstraintSet>,
    sources: &BTreeMap<String, String>,
) -> Vec<ConstPortSlice> {
    // Sort instances bottom-up (deepest hierarchy first).
    let mut sorted_insts: Vec<&InstNode> = subtree_instances.iter().collect();
    sorted_insts.sort_by(|a, b| {
        b.hier
            .matches('.')
            .count()
            .cmp(&a.hier.matches('.').count())
            .then_with(|| a.hier.cmp(&b.hier))
    });

    // `(inst.hier, out_port) -> ConstPortSlice` computed bottom-up.
    let mut inst_const_outputs: HashMap<(String, String), ConstPortSlice> = HashMap::new();

    for inst in sorted_insts {
        let Some(ir) = irs.get(&inst.module_name) else {
            continue;
        };

        // Track constant values of nets inside `inst`.
        let mut const_nets: HashMap<String, String> = HashMap::new();
        let mut non_const_driven_nets: HashSet<String> = HashSet::new();

        for co in &ir.ilm.const_outputs {
            const_nets.insert(co.port_name.clone(), co.const_value.clone());
            inst_const_outputs.insert((inst.hier.clone(), co.port_name.clone()), co.clone());
        }

        if let Some(cs) = constraints {
            for p in &ir.ilm.ports {
                if let Some(v) = cs
                    .case_value(&format!("{}.{}", inst.hier, p.name))
                    .or_else(|| cs.case_value(&p.name))
                {
                    const_nets.insert(p.name.clone(), format!("1'b{v}"));
                }
            }
            for n in &ir.nets {
                if let Some(v) = cs
                    .case_value(&format!("{}.{}", inst.hier, n.name))
                    .or_else(|| cs.case_value(&n.name))
                {
                    const_nets.insert(n.name.clone(), format!("1'b{v}"));
                }
            }
        }

        // Collect child output bindings driving nets in `inst`.
        for child in &ir.instances {
            let child_hier = format!("{}.{}", inst.hier, child.instance_name);
            let child_ilm = ilms.get(&child.module_name);
            for conn in &child.connections {
                let is_out = child_ilm.is_some_and(|c| {
                    c.ports
                        .iter()
                        .any(|p| p.name == conn.port_name && p.direction == PortDirection::Output)
                });
                if !is_out {
                    continue;
                }
                let sigs = extract_conn_signals(conn);
                if sigs.len() != 1 {
                    for (s, _, _) in sigs {
                        non_const_driven_nets.insert(s);
                    }
                    continue;
                }
                let sig = &sigs[0].0;
                let child_const = inst_const_outputs
                    .get(&(child_hier.clone(), conn.port_name.clone()))
                    .map(|c| c.const_value.clone())
                    .or_else(|| {
                        child_ilm.and_then(|c| {
                            c.const_outputs
                                .iter()
                                .find(|co| co.port_name == conn.port_name)
                                .map(|co| co.const_value.clone())
                        })
                    });
                if let Some(val) = child_const {
                    const_nets.entry(sig.clone()).or_insert(val);
                } else {
                    non_const_driven_nets.insert(sig.clone());
                }
            }
        }

        // Build consumer -> loads map to recognize simple wire pass-through `assign out = const_w;`.
        let mut loads_by_consumer: HashMap<&str, Vec<&str>> = HashMap::new();
        for load in &ir.loads {
            loads_by_consumer
                .entry(load.consumer.as_str())
                .or_default()
                .push(load.source_net.as_str());
        }
        let mut drivers_by_target: HashMap<&str, Vec<&vericore_ir::BitDriverEdge>> = HashMap::new();
        for drv in &ir.drivers {
            drivers_by_target
                .entry(drv.target_net.as_str())
                .or_default()
                .push(drv);
        }

        let src_lines: Vec<&str> = sources
            .get(&ir.source_file)
            .map(|s| s.lines().collect())
            .unwrap_or_default();
        let is_vhdl = ir.source_file.to_ascii_lowercase().ends_with(".vhd")
            || ir.source_file.to_ascii_lowercase().ends_with(".vhdl");

        // Fixed-point propagate through pure single-source identity wire pass-throughs
        // (`assign y = x;` / `y <= x;`), rejecting value-transforming expressions like `y = ~x;`.
        let mut changed = true;
        let mut rounds = 0usize;
        while changed && rounds < 8 {
            changed = false;
            rounds += 1;
            for (&target, drvs) in &drivers_by_target {
                if const_nets.contains_key(target) || non_const_driven_nets.contains(target) {
                    continue;
                }
                if drvs.len() == 1 && !drvs[0].is_sequential {
                    let clean_hier = drvs[0]
                        .driver_hier
                        .strip_suffix("!init")
                        .unwrap_or(&drvs[0].driver_hier);
                    if let Some(srcs) = loads_by_consumer.get(clean_hier)
                        && srcs.len() == 1
                        && let Some(val) = const_nets.get(srcs[0]).cloned()
                        && is_pure_identity_assign(
                            &src_lines,
                            &drvs[0].span,
                            target,
                            srcs[0],
                            is_vhdl,
                        )
                    {
                        const_nets.insert(target.to_string(), val);
                        changed = true;
                    }
                }
            }
        }
        for (&target, drvs) in &drivers_by_target {
            if !const_nets.contains_key(target) && !drvs.is_empty() {
                non_const_driven_nets.insert(target.to_string());
            }
        }

        // Record constant output ports for `inst`.
        for p in &ir.ilm.ports {
            if p.direction == PortDirection::Output
                && !non_const_driven_nets.contains(&p.name)
                && let Some(val) = const_nets.get(&p.name)
            {
                let width = p.width.max(1);
                inst_const_outputs.insert(
                    (inst.hier.clone(), p.name.clone()),
                    ConstPortSlice {
                        port_name: p.name.clone(),
                        msb: width - 1,
                        lsb: 0,
                        const_value: val.clone(),
                    },
                );
            }
        }
    }

    let mut out = Vec::new();
    for p in &top_ir.ilm.ports {
        if p.direction == PortDirection::Output
            && let Some(co) = inst_const_outputs.get(&(top_module.to_string(), p.name.clone()))
        {
            out.push(co.clone());
        }
    }
    out
}

fn merge_const_outputs(dst: &mut Vec<ConstPortSlice>, added: Vec<ConstPortSlice>) {
    let mut by_port: BTreeMap<String, ConstPortSlice> = BTreeMap::new();
    for c in dst.drain(..) {
        by_port.insert(c.port_name.clone(), c);
    }
    for c in added {
        by_port.entry(c.port_name.clone()).or_insert(c);
    }
    *dst = by_port.into_values().collect();
}

/// Verifies that the assignment at `span` is a pure identity wire pass-through from `src` to
/// `target` (`assign target = src;`, `target = src;`, or `target <= src;` with optional outer
/// matching parentheses only), rejecting inversions/shifts/slices/operators such as `y = ~x;`.
fn is_pure_identity_assign(
    src_lines: &[&str],
    span: &vericore_ir::SourceSpan,
    target: &str,
    src: &str,
    is_vhdl: bool,
) -> bool {
    if src_lines.is_empty() || span.start_line == 0 {
        return false;
    }
    let lo = span.start_line.saturating_sub(1) as usize;
    if lo >= src_lines.len() {
        return false;
    }
    let hi = span
        .end_line
        .max(span.start_line)
        .min(span.start_line.saturating_add(12))
        .saturating_sub(1) as usize;
    let hi = hi.min(src_lines.len() - 1);

    let mut joined = String::new();
    for &raw in &src_lines[lo..=hi] {
        let no_comment = if is_vhdl {
            raw.split("--").next().unwrap_or(raw)
        } else {
            raw.split("//").next().unwrap_or(raw)
        };
        let t = no_comment.trim();
        if t.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(t);
    }

    let ident_eq = |a: &str, b: &str| {
        if is_vhdl {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };

    for raw_stmt in joined.split(';') {
        let stmt = raw_stmt.trim();
        if stmt.is_empty() {
            continue;
        }
        let (lhs_raw, rhs_raw) = if let Some((l, r)) = stmt.split_once("<=") {
            (l.trim(), r.trim())
        } else if let Some((l, r)) = stmt.split_once('=') {
            // Reject relational `==` / `!=` / `>=`.
            if l.ends_with(['=', '!', '>', '<']) || r.starts_with('=') {
                continue;
            }
            (l.trim(), r.trim())
        } else {
            continue;
        };

        let lhs = if !is_vhdl {
            lhs_raw
                .strip_prefix("assign")
                .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
                .map(str::trim)
                .unwrap_or(lhs_raw)
        } else {
            // Strip optional VHDL concurrent statement label `lbl: target <= src`.
            lhs_raw.rsplit(':').next().unwrap_or(lhs_raw).trim()
        };

        let rhs = strip_outer_matching_parens(rhs_raw);
        if ident_eq(lhs, target) && ident_eq(rhs, src) {
            return true;
        }
    }
    false
}

fn strip_outer_matching_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if !(t.starts_with('(') && t.ends_with(')')) {
            return t;
        }
        let mut depth = 0i32;
        let mut wraps_all = true;
        for (i, b) in t.bytes().enumerate() {
            match b {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 && i + 1 < t.len() {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && depth == 0 {
            s = &t[1..t.len() - 1];
        } else {
            return t;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DesignGraph;
    use vericore_ir::{BitDriverEdge, BitLoadEdge, SourceSpan};

    #[test]
    fn coalesce_preserves_cross_bit_many_to_many_feedthroughs() {
        // Every output bit in out[1:0] depends on BOTH input bits in[1:0] (e.g., `out = {a[0]^a[1], a[0]|a[1]}`).
        let pairs: BTreeSet<(u32, u32)> = [(0, 0), (1, 0), (0, 1), (1, 1)].into_iter().collect();
        let fts = coalesce_bit_feedthroughs("in_bus", "out_bus", &pairs);
        // Must NOT merge into a single equal-width [1:0]->[1:0] slice (which loses 0->1 and 1->0).
        assert_eq!(fts.len(), 2);
        assert!(
            fts.iter()
                .all(|ft| ft.in_msb == 1 && ft.in_lsb == 0 && ft.out_msb == ft.out_lsb)
        );

        // Verify `DesignGraph` detects a cross-bit external feedback loop `out_bus[1] -> in_bus[0]`.
        let mut child_ilm = LintIlm::new("cross_blk", 0);
        child_ilm.ports = vec![
            vericore_ir::PortSummary {
                name: "in_bus".to_string(),
                direction: PortDirection::Input,
                width: 2,
                msb: 1,
                lsb: 0,
                is_signed: false,
                logic_kind: vericore_ir::LogicValueKind::FourState,
                type_text: "logic [1:0]".to_string(),
                span: SourceSpan::synthetic("cross_blk.sv"),
            },
            vericore_ir::PortSummary {
                name: "out_bus".to_string(),
                direction: PortDirection::Output,
                width: 2,
                msb: 1,
                lsb: 0,
                is_signed: false,
                logic_kind: vericore_ir::LogicValueKind::FourState,
                type_text: "logic [1:0]".to_string(),
                span: SourceSpan::synthetic("cross_blk.sv"),
            },
        ];
        child_ilm.feedthroughs = fts;

        let mut top_ir = ModuleIr {
            module_name: "top".to_string(),
            param_hash: 0,
            source_file: "top.sv".to_string(),
            span: SourceSpan::synthetic("top.sv"),
            ilm: LintIlm::new("top", 0),
            instances: Vec::new(),
            nets: Vec::new(),
            drivers: Vec::new(),
            loads: Vec::new(),
            symbols: Vec::new(),
            references: Vec::new(),
            diagnostics: Vec::new(),
        };
        top_ir.ilm.ports = vec![vericore_ir::PortSummary {
            name: "ext_in".to_string(),
            direction: PortDirection::Input,
            width: 1,
            msb: 0,
            lsb: 0,
            is_signed: false,
            logic_kind: vericore_ir::LogicValueKind::FourState,
            type_text: "logic".to_string(),
            span: SourceSpan::synthetic("top.sv"),
        }];
        top_ir.nets = vec![
            vericore_ir::NetDecl {
                name: "in_bus".to_string(),
                width: 2,
                is_signed: false,
                logic_kind: vericore_ir::LogicValueKind::FourState,
                span: SourceSpan::synthetic("top.sv"),
            },
            vericore_ir::NetDecl {
                name: "out_bus".to_string(),
                width: 2,
                is_signed: false,
                logic_kind: vericore_ir::LogicValueKind::FourState,
                span: SourceSpan::synthetic("top.sv"),
            },
        ];
        top_ir.instances.push(vericore_ir::ChildInstance {
            instance_name: "u_cross".to_string(),
            module_name: "cross_blk".to_string(),
            param_overrides: Vec::new(),
            connections: vec![
                vericore_ir::PortConnection {
                    port_name: "in_bus".to_string(),
                    expr_text: "in_bus".to_string(),
                    connected_signal: Some("in_bus".to_string()),
                    span: SourceSpan::synthetic("top.sv"),
                },
                vericore_ir::PortConnection {
                    port_name: "out_bus".to_string(),
                    expr_text: "out_bus".to_string(),
                    connected_signal: Some("out_bus".to_string()),
                    span: SourceSpan::synthetic("top.sv"),
                },
            ],
            span: SourceSpan::synthetic("top.sv"),
        });
        // External cross-bit feedback: `in_bus[0] = out_bus[1]`.
        top_ir.drivers.push(BitDriverEdge {
            target_net: "in_bus".to_string(),
            msb: 0,
            lsb: 0,
            driver_hier: "top.assign@1".to_string(),
            is_sequential: false,
            span: SourceSpan::clamped("top.sv", 5, 1, 5, 25),
        });
        top_ir.loads.push(BitLoadEdge {
            source_net: "out_bus".to_string(),
            msb: 1,
            lsb: 1,
            consumer: "top.assign@1".to_string(),
            span: SourceSpan::clamped("top.sv", 5, 1, 5, 25),
        });

        let mut irs = BTreeMap::new();
        irs.insert("top".to_string(), top_ir);
        let mut ilms = BTreeMap::new();
        ilms.insert("cross_blk".to_string(), child_ilm);
        let graph = DesignGraph::build(
            &irs,
            &ilms,
            None,
            None,
            &BTreeMap::new(),
            &["top".to_string()],
            &GraphBuildOptions::default(),
        );
        assert!(
            !graph.issues.comb_loops.is_empty(),
            "cross-bit loop out_bus[1] -> in_bus[0] -> out_bus[1] must be detected through .vcilm"
        );
    }

    #[test]
    fn pure_identity_check_rejects_inverted_const_propagation() {
        let lines = vec![
            "module inv_sub(output logic y_inv, output logic y_pass);",
            "  assign y_inv = ~n;",
            "  assign y_pass = (n);",
            "endmodule",
        ];
        assert!(!is_pure_identity_assign(
            &lines,
            &SourceSpan::clamped("inv.sv", 2, 1, 2, 20),
            "y_inv",
            "n",
            false
        ));
        assert!(is_pure_identity_assign(
            &lines,
            &SourceSpan::clamped("inv.sv", 3, 1, 3, 22),
            "y_pass",
            "n",
            false
        ));
    }
}
