//! Translation from cross-module [`vericore_graph::DesignGraph`] structural L3 issues into
//! normalized [`RuleFinding`] entries with deterministic object-anchored fingerprints.

use crate::catalog::{RuleMetadata, lookup_rule};
use crate::config::PolicyConfig;
use crate::finding::{RuleFinding, compute_ast_fingerprint};
use std::collections::BTreeMap;
use vericore_graph::DesignGraph;
use vericore_ir::{HierPath, SourceSpan};

/// Evaluates all enabled L3 structural rules against a built [`DesignGraph`].
#[must_use]
pub fn evaluate_design_l3(
    graph: &DesignGraph,
    policy: &PolicyConfig,
    sources: &BTreeMap<String, String>,
) -> Vec<RuleFinding> {
    let mut out = Vec::new();
    let issues = &graph.issues;
    let sources = &mut vericore_ir::span::SourceLines::new(sources);

    // 41. VC-L3-COMB-LOOP
    if let Some(meta) = enabled_meta(policy, "VC-L3-COMB-LOOP") {
        for item in &issues.comb_loops {
            let chain = item.cycle_nodes.join(" -> ");
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.signal.clone()),
                format!(
                    "Combinational feedback loop involving '{}': {}",
                    item.hier_path, chain
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 42. VC-L3-HIER-MULTI-DRIVEN
    if let Some(meta) = enabled_meta(policy, "VC-L3-HIER-MULTI-DRIVEN") {
        for item in &issues.hier_multi_driven {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.net.clone()),
                format!(
                    "Net '{}' has multiple conflicting hierarchical drivers: {}",
                    item.net,
                    item.drivers.join(", ")
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 43. VC-L3-UNDRIVEN-IN-TERM
    if let Some(meta) = enabled_meta(policy, "VC-L3-UNDRIVEN-IN-TERM") {
        for item in &issues.undriven_in_terms {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.net.clone()),
                format!(
                    "Input port '{}.{}' ({}) is connected to undriven net '{}'.",
                    item.instance_name, item.port_name, item.child_module, item.net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 44. VC-L3-UNLOADED-OUT-TERM
    if let Some(meta) = enabled_meta(policy, "VC-L3-UNLOADED-OUT-TERM") {
        for item in &issues.unloaded_out_terms {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.net.clone()),
                format!(
                    "Output port '{}.{}' ({}) drives unloaded internal net '{}'.",
                    item.instance_name, item.port_name, item.child_module, item.net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 45. VC-L3-UNRESOLVED-BBOX
    if let Some(meta) = enabled_meta(policy, "VC-L3-UNRESOLVED-BBOX") {
        for item in &issues.unresolved_bboxes {
            if policy.blackboxes.iter().any(|b| b == &item.child_module) {
                continue;
            }
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.child_module.clone()),
                format!(
                    "Instance '{}' references unresolved module '{}' (not in RTL, .libdb, or SGDC blackbox).",
                    item.instance_name, item.child_module
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 46. VC-L3-LIB-DONT-USE
    if let Some(meta) = enabled_meta(policy, "VC-L3-LIB-DONT-USE") {
        for item in &issues.dont_use_cells {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.cell_name.clone()),
                format!(
                    "Instance '{}' uses Liberty cell '{}' marked 'dont_use : true'.",
                    item.instance_name, item.cell_name
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 47. VC-L3-LOGIC-DEPTH
    if let Some(meta) = enabled_meta(policy, "VC-L3-LOGIC-DEPTH") {
        for item in &issues.logic_depth {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.net.clone()),
                format!(
                    "Combinational cone driving '{}' has estimated logic depth {} (budget: {}).",
                    item.net, item.depth, item.budget
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 48. VC-L3-CLK-AS-DATA
    if let Some(meta) = enabled_meta(policy, "VC-L3-CLK-AS-DATA") {
        for item in &issues.clk_as_data {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.clock_net.clone()),
                format!(
                    "Clock signal '{}' is used as non-clock data input driving '{}'.",
                    item.clock_net, item.target_net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 49. VC-L3-RST-AS-DATA
    if let Some(meta) = enabled_meta(policy, "VC-L3-RST-AS-DATA") {
        for item in &issues.rst_as_data {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.reset_net.clone()),
                format!(
                    "Asynchronous reset '{}' is used in combinational data expression driving '{}'.",
                    item.reset_net, item.target_net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 50. VC-L3-GATED-CLK-NON-ICG
    if let Some(meta) = enabled_meta(policy, "VC-L3-GATED-CLK-NON-ICG") {
        for item in &issues.gated_clk_non_icg {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.gated_net.clone()),
                format!(
                    "Clock net '{}' is gated with RTL combinational logic instead of an approved Liberty ICG cell.",
                    item.gated_net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 51. VC-L3-RIPPLE-CLK
    if let Some(meta) = enabled_meta(policy, "VC-L3-RIPPLE-CLK") {
        for item in &issues.ripple_clks {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.clock_net.clone()),
                format!(
                    "Sequential output '{}' ({}) directly drives a downstream clock pin without SGDC clock constraint.",
                    item.clock_net, item.driver_hier
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 52. VC-L3-RST-COMB-GLITCH
    if let Some(meta) = enabled_meta(policy, "VC-L3-RST-COMB-GLITCH") {
        for item in &issues.rst_comb_glitches {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.reset_net.clone()),
                format!(
                    "Asynchronous reset '{}' is driven by multi-input combinational logic prone to glitches.",
                    item.reset_net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 53. VC-L3-FLOP-NO-RESET
    if let Some(meta) = enabled_meta(policy, "VC-L3-FLOP-NO-RESET") {
        for item in &issues.flops_without_reset {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.target_net.clone()),
                format!(
                    "Sequential register '{}' lacks an asynchronous or synchronous reset.",
                    item.target_net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 54. VC-L3-MIXED-RST-POLARITY
    if let Some(meta) = enabled_meta(policy, "VC-L3-MIXED-RST-POLARITY") {
        for item in &issues.mixed_rst_polarities {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.reset_net.clone()),
                format!(
                    "Reset net '{}' is used with both active-high (posedge) and active-low (negedge) sensitivity.",
                    item.reset_net
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    // 55. VC-L3-CONST-FLOP
    if let Some(meta) = enabled_meta(policy, "VC-L3-CONST-FLOP") {
        for item in &issues.const_flops {
            push_l3(
                &mut out,
                meta,
                policy,
                &item.module_name,
                &item.hier_path,
                Some(item.target_net.clone()),
                format!(
                    "Sequential register '{}' is driven exclusively by constant value '{}'.",
                    item.target_net, item.const_value
                ),
                item.span.clone(),
                sources,
            );
        }
    }

    out
}

fn enabled_meta(policy: &PolicyConfig, rule_id: &str) -> Option<&'static RuleMetadata> {
    let meta = lookup_rule(rule_id)?;
    policy.is_rule_enabled(meta).then_some(meta)
}

#[allow(clippy::too_many_arguments)]
fn push_l3(
    out: &mut Vec<RuleFinding>,
    meta: &'static RuleMetadata,
    policy: &PolicyConfig,
    module_name: &str,
    hier_path: &str,
    signal: Option<String>,
    message: String,
    span: SourceSpan,
    sources: &mut vericore_ir::span::SourceLines<'_>,
) {
    let snippet = sources
        .get(&span.file)
        .get(span.start_line.saturating_sub(1) as usize)
        .copied()
        .unwrap_or(&message);
    let fp = compute_ast_fingerprint(meta.id, module_name, signal.as_deref(), snippet);
    out.push(RuleFinding {
        rule_id: meta.id.to_string(),
        rule_name: meta.name.to_string(),
        tier: meta.tier,
        severity: policy.effective_severity(meta),
        message,
        span,
        hier_path: HierPath::new(hier_path),
        signal,
        ast_fingerprint: fp,
        ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
        quick_fix: None,
    });
}
