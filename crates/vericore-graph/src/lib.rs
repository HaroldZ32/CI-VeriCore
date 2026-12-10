//! Cross-module bit-level driver/load topology, combinational loop, connectivity, and
//! clock/reset structural hygiene graph for CI-VeriCore.

#![forbid(unsafe_code)]

mod clk_rst;
mod comb_loop;
mod connectivity;
mod model;
mod vcilm_compose;

pub use model::{
    ClkAsDataIssue, CombLoopIssue, ConstFlopIssue, DontUseCellIssue, EdgeKind, FlopNoResetIssue,
    GatedClkNonIcgIssue, GraphBuildOptions, GraphEdge, GraphIssues, HierMultiDrivenIssue,
    LogicDepthIssue, MixedRstPolarityIssue, RippleClkIssue, RstAsDataIssue, RstCombGlitchIssue,
    UndrivenInTermIssue, UnloadedOutTermIssue, UnresolvedBboxIssue,
};
pub use vcilm_compose::compose_hierarchical_vcilm;

use comb_loop::InstNode;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use vericore_ir::{LintIlm, ModuleIr, SourceSpan};
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;

const MAX_EXPANDED_INSTANCES: usize = 50_000;

/// Elaborated cross-hierarchy netlist graph supporting L3 lint analyses, deterministic Graph-RCA,
/// and Cone-of-Influence extraction.
#[derive(Clone, Debug, Default)]
pub struct DesignGraph {
    pub top_modules: Vec<String>,
    pub edges: Vec<GraphEdge>,
    pub node_spans: BTreeMap<(String, String), SourceSpan>,
    pub issues: GraphIssues,
}

impl DesignGraph {
    /// Builds a [`DesignGraph`] across all elaborated `irs` and `ilms` (including optional
    /// Liberty technology cells and SGDC/SDC constraints).
    #[must_use]
    pub fn build(
        irs: &BTreeMap<String, ModuleIr>,
        ilms: &BTreeMap<String, LintIlm>,
        lib_db: Option<&LibDb>,
        constraints: Option<&ConstraintSet>,
        sources: &BTreeMap<String, String>,
        explicit_tops: &[String],
        opts: &GraphBuildOptions,
    ) -> Self {
        let top_modules = resolve_top_modules(irs, constraints, explicit_tops);
        let instances = expand_hierarchy(&top_modules, irs);

        let mut edges = Vec::new();
        let mut node_spans = BTreeMap::new();

        let (comb_loops, logic_depth) = comb_loop::analyze_comb_loops_and_depth(
            &instances,
            irs,
            ilms,
            constraints,
            sources,
            opts,
            &mut edges,
            &mut node_spans,
        );

        let mut issues = GraphIssues {
            comb_loops,
            logic_depth,
            ..GraphIssues::default()
        };

        connectivity::analyze_connectivity(
            &instances,
            irs,
            ilms,
            lib_db,
            constraints,
            sources,
            &mut issues,
        );

        clk_rst::analyze_clock_reset_hygiene(
            &instances,
            irs,
            ilms,
            lib_db,
            constraints,
            sources,
            &mut issues,
        );

        Self {
            top_modules,
            edges,
            node_spans,
            issues,
        }
    }

    /// Returns all outgoing directed edges from `(hier_mod, net)`.
    pub fn edges_from<'a>(&'a self, hier_mod: &'a str, net: &'a str) -> Vec<&'a GraphEdge> {
        self.edges
            .iter()
            .filter(|e| e.from_hier == hier_mod && e.from_net == net)
            .collect()
    }

    /// Returns all incoming directed edges driving `(hier_mod, net)`.
    pub fn edges_to<'a>(&'a self, hier_mod: &'a str, net: &'a str) -> Vec<&'a GraphEdge> {
        self.edges
            .iter()
            .filter(|e| e.to_hier == hier_mod && e.to_net == net)
            .collect()
    }
}

fn resolve_top_modules(
    irs: &BTreeMap<String, ModuleIr>,
    constraints: Option<&ConstraintSet>,
    explicit_tops: &[String],
) -> Vec<String> {
    let mut tops: Vec<String> = explicit_tops
        .iter()
        .filter(|m| irs.contains_key(*m))
        .cloned()
        .collect();

    if tops.is_empty()
        && let Some(cs) = constraints
        && let Some(cd) = &cs.current_design
        && irs.contains_key(cd)
    {
        tops.push(cd.clone());
    }

    if !tops.is_empty() {
        return tops;
    }

    // Auto-detect DAG roots (modules never instantiated by another elaborated module).
    let mut instantiated: BTreeSet<&str> = BTreeSet::new();
    for ir in irs.values() {
        for child in &ir.instances {
            if child.module_name != ir.module_name {
                instantiated.insert(child.module_name.as_str());
            }
        }
    }
    let roots: Vec<String> = irs
        .keys()
        .filter(|m| !instantiated.contains(m.as_str()))
        .cloned()
        .collect();
    if roots.is_empty() {
        irs.keys().cloned().collect()
    } else {
        roots
    }
}

fn expand_hierarchy(top_modules: &[String], irs: &BTreeMap<String, ModuleIr>) -> Vec<InstNode> {
    let mut out = Vec::new();
    let mut visited_modules_in_tree: HashSet<String> = HashSet::new();

    for top in top_modules {
        let mut stack_path = HashSet::new();
        expand_recursive(
            top,
            top,
            irs,
            &mut stack_path,
            &mut visited_modules_in_tree,
            &mut out,
        );
    }

    // Ensure any unreferenced RTL modules still get analyzed at their own module root.
    for mod_name in irs.keys() {
        if !visited_modules_in_tree.contains(mod_name) && out.len() < MAX_EXPANDED_INSTANCES {
            out.push(InstNode {
                hier: mod_name.clone(),
                module_name: mod_name.clone(),
            });
        }
    }

    out
}

fn expand_recursive(
    hier: &str,
    module_name: &str,
    irs: &BTreeMap<String, ModuleIr>,
    active_stack: &mut HashSet<String>,
    visited_modules: &mut HashSet<String>,
    out: &mut Vec<InstNode>,
) {
    if out.len() >= MAX_EXPANDED_INSTANCES || !active_stack.insert(module_name.to_string()) {
        return;
    }
    visited_modules.insert(module_name.to_string());
    out.push(InstNode {
        hier: hier.to_string(),
        module_name: module_name.to_string(),
    });

    if let Some(ir) = irs.get(module_name) {
        for child in &ir.instances {
            if irs.contains_key(&child.module_name) {
                let child_hier = format!("{hier}.{}", child.instance_name);
                expand_recursive(
                    &child_hier,
                    &child.module_name,
                    irs,
                    active_stack,
                    visited_modules,
                    out,
                );
            }
        }
    }

    active_stack.remove(module_name);
}

/// Returns the crate name for workspace verification.
#[must_use]
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
