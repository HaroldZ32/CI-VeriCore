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
pub use comb_loop::{DeferredTopology, IncrementalGraph};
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
    /// Relocate diagnostic anchors after inserting or removing trivia. The
    /// existing connectivity, SCCs and depth analysis remain valid.
    pub fn relocate(&mut self, shift: vericore_ir::span::LineShift<'_>) {
        relocate_fragment(
            &mut self.edges,
            self.node_spans.values_mut(),
            &mut self.issues,
            shift,
        );
    }

    /// Given identical IR, no parameter specialization and no case constraints,
    /// test whether a source edit also preserves the text-derived graph inputs.
    /// Only accept complete single-line continuous assignments. A changed wire
    /// alias, clock expression or sequential assignment may change L3 results.
    #[must_use]
    pub fn unchanged_assignment_inputs(
        before: &str,
        after: &str,
        line_has_finding: impl Fn(u32) -> bool,
    ) -> bool {
        fn assignment(line: &str) -> Option<(&str, u8, bool)> {
            let code = line.split("//").next()?.trim_end();
            let (lhs, rhs) = code.split_once('=')?;
            let statement = lhs.rsplit(';').next()?.trim_start();
            if !(statement.starts_with("assign ") || statement.starts_with("wire "))
                || !rhs.ends_with(';')
                || rhs.matches(';').count() != 1
                || ["always", "if", "posedge", "negedge"]
                    .iter()
                    .any(|kw| code.contains(kw))
                || code.contains(['@', '`', '"'])
                || code.contains("/*")
                || code.contains("<=")
            {
                return None;
            }
            Some((
                lhs,
                comb_loop::comb_assign_logic_weight(false, false, &[line], 1, 1),
                clk_rst::has_multi_input_comb_op(line, &[]),
            ))
        }
        let mut other = after.lines();
        for (idx, old) in before.lines().enumerate() {
            let Some(new) = other.next() else {
                return false;
            };
            if old != new
                && (line_has_finding(idx as u32 + 1)
                    || assignment(old).is_none_or(|prev| Some(prev) != assignment(new)))
            {
                return false;
            }
        }
        other.next().is_none()
    }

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

        let sources = &mut vericore_ir::span::SourceLines::new(sources);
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

fn relocate_fragment<'a>(
    edges: &mut [GraphEdge],
    spans: impl IntoIterator<Item = &'a mut SourceSpan>,
    issues: &mut GraphIssues,
    shift: vericore_ir::span::LineShift<'_>,
) {
    for edge in edges {
        shift.apply(&mut edge.span);
    }
    for span in spans {
        shift.apply(span);
    }
    macro_rules! relocate_issues {
            ($($field:ident),*) => { $(for issue in &mut issues.$field { shift.apply(&mut issue.span); })* };
        }
    relocate_issues!(
        comb_loops,
        hier_multi_driven,
        undriven_in_terms,
        unloaded_out_terms,
        unresolved_bboxes,
        dont_use_cells,
        logic_depth,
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
