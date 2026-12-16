//! Deterministic Graph-RCA root-cause clustering and Cone-of-Influence extraction for CI-VeriCore.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use vericore_graph::{DesignGraph, EdgeKind, GraphEdge};
use vericore_ir::SourceSpan;
use vericore_rules::RuleFinding;

/// Direction for [`extract_cone_of_influence`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConeDirection {
    Fanin,
    Fanout,
    #[default]
    Both,
    Loop,
}

/// Request payload for extracting a localized Cone-of-Influence subgraph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConeRequest {
    pub hier_path: String,
    #[serde(default)]
    pub direction: ConeDirection,
    #[serde(default = "default_cone_depth")]
    pub max_depth: usize,
    #[serde(default = "default_cone_nodes")]
    pub max_nodes: usize,
}

const fn default_cone_depth() -> usize {
    4
}

const fn default_cone_nodes() -> usize {
    80
}

/// Node in an exported localized Cone-of-Influence subgraph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConeNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub hier_path: String,
    pub span: SourceSpan,
    pub highlight: String,
}

/// Directed edge in an exported localized Cone-of-Influence subgraph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConeEdge {
    pub from: String,
    pub to: String,
    pub signal: String,
    pub width: u32,
    pub is_loop_edge: bool,
}

/// Compact localized Cone-of-Influence JSON subgraph for external schematic / LLM consumers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConeGraph {
    pub anchor: String,
    pub direction: ConeDirection,
    pub nodes: Vec<ConeNode>,
    pub edges: Vec<ConeEdge>,
}

/// Deterministic root-cause cluster folding cascading downstream findings under one upstream root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCauseCluster {
    pub cluster_id: String,
    pub root_finding_index: usize,
    pub root_rule_id: String,
    pub root_hier_path: String,
    pub root_message: String,
    pub derived_finding_indices: Vec<usize>,
    pub affected_modules: Vec<String>,
}

/// Is there a possible distinct root and derived finding? Standalone
/// loops and multiple-driver roots need no edge or node index.
pub fn needs_topology(findings: &[RuleFinding]) -> bool {
    let Some((i, root)) = findings
        .iter()
        .enumerate()
        .find(|(_, f)| has_derivable_children(&f.rule_id))
    else {
        return false;
    };
    findings.iter().enumerate().any(|(j, f)| {
        i != j
            && (has_derivable_children(&f.rule_id) || is_derivable_from(&root.rule_id, &f.rule_id))
    })
}

/// Folds cascading downstream findings under upstream root causes along [`DesignGraph`] edges.
///
/// Returns `(clusters, finding_index_to_cluster_id)`.
#[must_use]
pub fn cluster_findings(
    graph: &DesignGraph,
    findings: &[RuleFinding],
) -> (Vec<RootCauseCluster>, BTreeMap<usize, String>) {
    // Identify candidate root-cause findings (upstream sources of cascading issues).
    let mut root_candidates: Vec<usize> = findings
        .iter()
        .enumerate()
        .filter(|(_, f)| is_root_cause_rule(&f.rule_id))
        .map(|(idx, _)| idx)
        .collect();
    // Deterministic ordering: prefer upstream undriven/bbox/const sources first.
    root_candidates.sort_by_key(|&idx| (rule_priority(&findings[idx].rule_id), idx));

    if root_candidates.is_empty() {
        return (Vec::new(), BTreeMap::new());
    }

    let need_graph = needs_topology(findings);
    // Build O(1) net -> hierarchies index once to avoid O(|findings| * |node_spans|) scans.
    let mut net_to_hiers: HashMap<&str, Vec<&str>> = HashMap::new();
    if need_graph {
        for (gh, gn) in graph.node_spans.keys() {
            net_to_hiers
                .entry(gn.as_str())
                .or_default()
                .push(gh.as_str());
        }
    }
    // Build forward reachability index `(hier_mod, net) -> Vec<(to_hier, to_net)>` from graph edges.
    let mut fwd = HashMap::new();
    let mut derivable_cands = Vec::new();
    if need_graph {
        for edge in &graph.edges {
            fwd.entry((edge.from_hier.as_str(), edge.from_net.as_str()))
                .or_insert_with(Vec::new)
                .push((edge.to_hier.as_str(), edge.to_net.as_str()));
        }
        derivable_cands.extend(
            findings
                .iter()
                .enumerate()
                .filter(|(_, f)| is_any_derivable_target(&f.rule_id))
                .map(|(idx, f)| (idx, finding_node_keys(f, graph, &net_to_hiers))),
        );
    }

    let mut assigned_to_cluster: HashSet<usize> = HashSet::new();
    let mut clusters: Vec<RootCauseCluster> = Vec::new();
    let mut finding_to_cluster: BTreeMap<usize, String> = BTreeMap::new();

    for root_idx in root_candidates {
        if assigned_to_cluster.contains(&root_idx) {
            continue;
        }
        let root_f = &findings[root_idx];
        let mut derived = Vec::new();
        let mut affected_mods: BTreeSet<String> = BTreeSet::new();
        let root_mod_prefix = extract_module_prefix(root_f.hier_path.as_str());
        affected_mods.insert(root_mod_prefix.clone());

        if has_derivable_children(&root_f.rule_id) && !derivable_cands.is_empty() {
            let seed_keys = finding_node_keys(root_f, graph, &net_to_hiers);
            let reachable = bfs_forward(&fwd, &seed_keys, 6);

            for (cand_idx, cand_keys) in &derivable_cands {
                let cand_idx = *cand_idx;
                if cand_idx == root_idx || assigned_to_cluster.contains(&cand_idx) {
                    continue;
                }
                let cand_f = &findings[cand_idx];
                if !is_derivable_from(&root_f.rule_id, &cand_f.rule_id) {
                    continue;
                }
                let cand_mod_prefix = extract_module_prefix(cand_f.hier_path.as_str());
                let same_signal_hit = root_f.signal.is_some()
                    && root_f.signal == cand_f.signal
                    && root_mod_prefix == cand_mod_prefix;
                let graph_hit = cand_keys
                    .iter()
                    .any(|(a, b)| reachable.contains(&(a.as_str(), b.as_str())));

                if same_signal_hit || graph_hit {
                    derived.push(cand_idx);
                    affected_mods.insert(cand_mod_prefix);
                }
            }
        }

        if derived.is_empty() && !is_always_cluster_rule(&root_f.rule_id) {
            continue;
        }

        let cluster_id = format!("rca-{:04}", clusters.len() + 1);
        assigned_to_cluster.insert(root_idx);
        finding_to_cluster.insert(root_idx, cluster_id.clone());
        for &d_idx in &derived {
            assigned_to_cluster.insert(d_idx);
            finding_to_cluster.insert(d_idx, cluster_id.clone());
        }

        clusters.push(RootCauseCluster {
            cluster_id,
            root_finding_index: root_idx,
            root_rule_id: root_f.rule_id.clone(),
            root_hier_path: root_f.hier_path.as_str().to_string(),
            root_message: root_f.message.clone(),
            derived_finding_indices: derived,
            affected_modules: affected_mods.into_iter().collect(),
        });
    }

    (clusters, finding_to_cluster)
}

/// Extracts a bounded Cone-of-Influence subgraph around `req.hier_path` from `graph`.
#[must_use]
pub fn extract_cone_of_influence(graph: &DesignGraph, req: &ConeRequest) -> ConeGraph {
    let mut net_to_hiers: HashMap<&str, Vec<&str>> = HashMap::new();
    for (gh, gn) in graph.node_spans.keys() {
        net_to_hiers
            .entry(gn.as_str())
            .or_default()
            .push(gh.as_str());
    }
    let (seed_hier, seed_net) = split_hier_and_net(&req.hier_path, graph, &net_to_hiers);
    let max_depth = req.max_depth.clamp(1, 16);
    let max_nodes = req.max_nodes.clamp(4, 200);

    let mut fwd: HashMap<(String, String), Vec<&GraphEdge>> = HashMap::new();
    let mut rev: HashMap<(String, String), Vec<&GraphEdge>> = HashMap::new();
    for edge in &graph.edges {
        fwd.entry((edge.from_hier.clone(), edge.from_net.clone()))
            .or_default()
            .push(edge);
        rev.entry((edge.to_hier.clone(), edge.to_net.clone()))
            .or_default()
            .push(edge);
    }

    // Identify loop member anchors for highlighting.
    let mut loop_members: HashSet<String> = HashSet::new();
    for lp in &graph.issues.comb_loops {
        loop_members.insert(lp.hier_path.clone());
        for n in &lp.cycle_nodes {
            let clean = n.split('[').next().unwrap_or(n);
            loop_members.insert(clean.to_string());
        }
    }

    let seed = (seed_hier.clone(), seed_net.clone());
    let mut visited: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut collected_edges: Vec<&GraphEdge> = Vec::new();
    let mut seen_edges: HashSet<(String, String, String, String)> = HashSet::new();

    visited.insert(seed.clone(), 0);
    let mut queue: VecDeque<((String, String), usize)> = VecDeque::new();
    queue.push_back((seed.clone(), 0));

    let traverse_fwd = matches!(
        req.direction,
        ConeDirection::Fanout | ConeDirection::Both | ConeDirection::Loop
    );
    let traverse_rev = matches!(
        req.direction,
        ConeDirection::Fanin | ConeDirection::Both | ConeDirection::Loop
    );

    while let Some((curr, depth)) = queue.pop_front() {
        if depth >= max_depth || visited.len() >= max_nodes {
            continue;
        }
        if traverse_fwd && let Some(edges) = fwd.get(&curr) {
            for &e in edges {
                if req.direction == ConeDirection::Loop && e.kind == EdgeKind::SeqAssign {
                    continue;
                }
                let next = (e.to_hier.clone(), e.to_net.clone());
                let ekey = (
                    e.from_hier.clone(),
                    e.from_net.clone(),
                    e.to_hier.clone(),
                    e.to_net.clone(),
                );
                if seen_edges.insert(ekey) {
                    collected_edges.push(e);
                }
                if !visited.contains_key(&next) && visited.len() < max_nodes {
                    visited.insert(next.clone(), depth + 1);
                    queue.push_back((next, depth + 1));
                }
            }
        }
        if traverse_rev && let Some(edges) = rev.get(&curr) {
            for &e in edges {
                if req.direction == ConeDirection::Loop && e.kind == EdgeKind::SeqAssign {
                    continue;
                }
                let prev = (e.from_hier.clone(), e.from_net.clone());
                let ekey = (
                    e.from_hier.clone(),
                    e.from_net.clone(),
                    e.to_hier.clone(),
                    e.to_net.clone(),
                );
                if seen_edges.insert(ekey) {
                    collected_edges.push(e);
                }
                if !visited.contains_key(&prev) && visited.len() < max_nodes {
                    visited.insert(prev.clone(), depth + 1);
                    queue.push_back((prev, depth + 1));
                }
            }
        }
    }

    let mut id_map: HashMap<(String, String), String> = HashMap::new();
    let mut nodes: Vec<ConeNode> = Vec::with_capacity(visited.len());
    for (idx, (key, _depth)) in visited.into_iter().enumerate() {
        let id = format!("n{}", idx + 1);
        let full_hier = format!("{}.{}", key.0, key.1);
        let span = graph
            .node_spans
            .get(&key)
            .cloned()
            .unwrap_or_else(|| SourceSpan::synthetic("<graph>"));
        let highlight = if key == seed {
            "anchor".to_string()
        } else if loop_members.contains(&full_hier) {
            "loop_member".to_string()
        } else {
            "cone".to_string()
        };
        let kind = if loop_members.contains(&full_hier) {
            "comb_loop_net"
        } else {
            "signal"
        };
        id_map.insert(key.clone(), id.clone());
        nodes.push(ConeNode {
            id,
            kind: kind.to_string(),
            label: format!("{} ({})", key.1, key.0),
            hier_path: full_hier,
            span,
            highlight,
        });
    }

    let mut edges: Vec<ConeEdge> = Vec::new();
    for e in collected_edges {
        let from_key = (e.from_hier.clone(), e.from_net.clone());
        let to_key = (e.to_hier.clone(), e.to_net.clone());
        if let (Some(from_id), Some(to_id)) = (id_map.get(&from_key), id_map.get(&to_key)) {
            let from_full = format!("{}.{}", e.from_hier, e.from_net);
            let to_full = format!("{}.{}", e.to_hier, e.to_net);
            let is_loop_edge = loop_members.contains(&from_full) && loop_members.contains(&to_full);
            let width = e.from_msb.abs_diff(e.from_lsb).saturating_add(1);
            edges.push(ConeEdge {
                from: from_id.clone(),
                to: to_id.clone(),
                signal: e.from_net.clone(),
                width,
                is_loop_edge,
            });
        }
    }

    ConeGraph {
        anchor: req.hier_path.clone(),
        direction: req.direction,
        nodes,
        edges,
    }
}

fn is_root_cause_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "VC-L2-UNDRIVEN-SIGNAL"
            | "VC-L2-UNDRIVEN-PORT"
            | "VC-L3-UNRESOLVED-BBOX"
            | "VC-L3-COMB-LOOP"
            | "VC-L3-CONST-FLOP"
            | "VC-L3-HIER-MULTI-DRIVEN"
    )
}

fn is_always_cluster_rule(rule_id: &str) -> bool {
    matches!(rule_id, "VC-L3-COMB-LOOP" | "VC-L3-HIER-MULTI-DRIVEN")
}

fn rule_priority(rule_id: &str) -> u8 {
    match rule_id {
        "VC-L2-UNDRIVEN-SIGNAL" => 0,
        "VC-L3-UNRESOLVED-BBOX" => 1,
        "VC-L3-COMB-LOOP" => 2,
        "VC-L3-HIER-MULTI-DRIVEN" => 3,
        "VC-L2-UNDRIVEN-PORT" => 4,
        "VC-L3-CONST-FLOP" => 5,
        _ => 9,
    }
}

fn has_derivable_children(root_rule: &str) -> bool {
    matches!(
        root_rule,
        "VC-L2-UNDRIVEN-SIGNAL"
            | "VC-L2-UNDRIVEN-PORT"
            | "VC-L3-UNRESOLVED-BBOX"
            | "VC-L3-CONST-FLOP"
    )
}

fn is_any_derivable_target(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "VC-L3-UNDRIVEN-IN-TERM"
            | "VC-L2-UNDRIVEN-PORT"
            | "VC-L2-UNDRIVEN-SIGNAL"
            | "VC-L3-CONST-FLOP"
            | "VC-L3-UNLOADED-OUT-TERM"
    )
}

fn is_derivable_from(root_rule: &str, cand_rule: &str) -> bool {
    match root_rule {
        "VC-L2-UNDRIVEN-SIGNAL" | "VC-L2-UNDRIVEN-PORT" | "VC-L3-UNRESOLVED-BBOX" => matches!(
            cand_rule,
            "VC-L3-UNDRIVEN-IN-TERM"
                | "VC-L2-UNDRIVEN-PORT"
                | "VC-L2-UNDRIVEN-SIGNAL"
                | "VC-L3-CONST-FLOP"
                | "VC-L3-UNLOADED-OUT-TERM"
        ),
        "VC-L3-CONST-FLOP" => matches!(cand_rule, "VC-L3-CONST-FLOP" | "VC-L3-UNLOADED-OUT-TERM"),
        _ => false,
    }
}

fn finding_node_keys(
    f: &RuleFinding,
    graph: &DesignGraph,
    net_to_hiers: &HashMap<&str, Vec<&str>>,
) -> Vec<(String, String)> {
    let mut keys = Vec::new();
    let (h, n) = split_hier_and_net(f.hier_path.as_str(), graph, net_to_hiers);
    if !n.is_empty() {
        keys.push((h, n));
    }
    if let Some(sig) = &f.signal {
        // Also match expanded hierarchical instances ending in the finding's module name.
        let mod_name = extract_module_prefix(f.hier_path.as_str());
        keys.push((mod_name.clone(), sig.clone()));
        if let Some(hiers) = net_to_hiers.get(sig.as_str()) {
            let suffix = format!(".{mod_name}");
            for &gh in hiers {
                if gh == mod_name || gh.ends_with(&suffix) {
                    keys.push((gh.to_string(), sig.clone()));
                }
            }
        }
    }
    keys
}

fn split_hier_and_net(
    hier_path: &str,
    graph: &DesignGraph,
    net_to_hiers: &HashMap<&str, Vec<&str>>,
) -> (String, String) {
    let trimmed = hier_path.trim();
    if let Some((prefix, net)) = trimmed.rsplit_once('.') {
        if graph
            .node_spans
            .contains_key(&(prefix.to_string(), net.to_string()))
        {
            return (prefix.to_string(), net.to_string());
        }
        // Fallback: match by suffix if `hier_path` omitted top instance prefix.
        if let Some(hiers) = net_to_hiers.get(net) {
            let suffix = format!(".{prefix}");
            for &gh in hiers {
                if gh == prefix || gh.ends_with(&suffix) {
                    return (gh.to_string(), net.to_string());
                }
            }
        }
        return (prefix.to_string(), net.to_string());
    }
    (trimmed.to_string(), String::new())
}

fn extract_module_prefix(hier_path: &str) -> String {
    hier_path.split('.').next().unwrap_or(hier_path).to_string()
}

type Node<'a> = (&'a str, &'a str);
fn bfs_forward<'a>(
    fwd: &HashMap<Node<'a>, Vec<Node<'a>>>,
    seeds: &'a [(String, String)],
    max_depth: usize,
) -> HashSet<Node<'a>> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    for (a, b) in seeds {
        let s = (a.as_str(), b.as_str());
        if visited.insert(s) {
            queue.push_back((s, 0usize));
        }
    }
    while let Some((curr, d)) = queue.pop_front() {
        if d >= max_depth {
            continue;
        }
        if let Some(nbrs) = fwd.get(&curr) {
            for &next in nbrs {
                if visited.insert(next) {
                    queue.push_back((next, d + 1));
                }
            }
        }
    }
    visited
}

/// Returns the crate name for workspace verification.
#[must_use]
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
