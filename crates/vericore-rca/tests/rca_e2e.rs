#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use vericore_graph::{DesignGraph, GraphBuildOptions};
use vericore_ir::{LintIlm, ModuleIr, fnv1a_64};
use vericore_rca::{ConeDirection, ConeRequest, cluster_findings, extract_cone_of_influence};
use vericore_rules::{PolicyConfig, RuleEngine};
use vericore_slang_bridge::{ChildStubInput, SandboxElabRequest, SlangSession};

#[test]
fn graph_rca_folds_cascading_undriven_and_extracts_cone_of_influence() {
    let mut session = SlangSession::new().expect("session");
    let sink_sv =
        "module sink_blk(input logic in_a, output logic out_y); assign out_y = ~in_a; endmodule\n";
    let top_sv = r#"
module top_rca (
    input  logic en,
    output logic y0,
    output logic y1,
    output logic loop_out
);
    logic dead_root;
    logic mid_wire;
    assign mid_wire = dead_root;

    sink_blk u_s0 (.in_a(dead_root), .out_y(y0));
    sink_blk u_s1 (.in_a(mid_wire), .out_y(y1));

    logic fb_a, fb_b;
    assign fb_a = en & fb_b;
    assign fb_b = ~fb_a;
    assign loop_out = fb_b;
endmodule
"#;

    let mut sources = BTreeMap::new();
    sources.insert("sink_blk.sv".to_string(), sink_sv.to_string());
    sources.insert("top_rca.sv".to_string(), top_sv.to_string());

    let sink_sum = session
        .upsert_file("sink_blk.sv", sink_sv, &[], &[])
        .unwrap();
    let _top_sum = session.upsert_file("top_rca.sv", top_sv, &[], &[]).unwrap();
    let sink_stub_txt = sink_sum.module_stubs[0].to_sv_stub();
    let sink_stub_hash = fnv1a_64(sink_stub_txt.as_bytes());

    let sink_ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: "sink_blk",
            target_file: "sink_blk.sv",
            package_files: &[],
            child_stubs: &[],
            param_overrides: &[],
        })
        .unwrap();
    let top_ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: "top_rca",
            target_file: "top_rca.sv",
            package_files: &[],
            child_stubs: &[ChildStubInput {
                module_name: "sink_blk",
                stub_text: &sink_stub_txt,
                stub_text_hash: sink_stub_hash,
            }],
            param_overrides: &[],
        })
        .unwrap();

    let mut irs: BTreeMap<String, ModuleIr> = BTreeMap::new();
    let mut ilms: BTreeMap<String, LintIlm> = BTreeMap::new();
    ilms.insert("sink_blk".to_string(), sink_ir.ilm.clone());
    ilms.insert("top_rca".to_string(), top_ir.ilm.clone());
    irs.insert("sink_blk".to_string(), sink_ir);
    irs.insert("top_rca".to_string(), top_ir);

    let graph = DesignGraph::build(
        &irs,
        &ilms,
        None,
        None,
        &sources,
        &["top_rca".to_string()],
        &GraphBuildOptions::default(),
    );

    let engine = RuleEngine::new(PolicyConfig::default());
    let mut findings = Vec::new();
    for ir in irs.values() {
        findings
            .extend(engine.evaluate_module(ir, sources.get(&ir.source_file).map(String::as_str)));
    }
    findings.extend(engine.evaluate_design_l3(&graph, &sources));

    let (clusters, map) = cluster_findings(&graph, &findings);
    assert!(
        clusters
            .iter()
            .any(|c| c.root_rule_id == "VC-L2-UNDRIVEN-SIGNAL"
                && !c.derived_finding_indices.is_empty()),
        "expected root undriven cluster folding downstream UndrivenInTerm findings, got {clusters:?}"
    );
    assert!(
        clusters.iter().any(|c| c.root_rule_id == "VC-L3-COMB-LOOP"),
        "expected CombLoop cluster"
    );
    assert!(!map.is_empty());

    // Cone-of-Influence extraction on the combinational loop anchor returns nodes with real SourceSpans!
    let loop_anchor = &graph.issues.comb_loops[0].hier_path;
    let cone = extract_cone_of_influence(
        &graph,
        &ConeRequest {
            hier_path: loop_anchor.clone(),
            direction: ConeDirection::Loop,
            max_depth: 4,
            max_nodes: 40,
        },
    );
    assert!(
        cone.nodes.len() >= 2,
        "expected >= 2 loop nodes, got {:?}",
        cone.nodes
    );
    assert!(!cone.edges.is_empty(), "expected loop edges");
    assert!(cone.edges.iter().any(|e| e.is_loop_edge));
    assert!(cone.nodes.iter().all(|n| n.span.is_valid()));
}

#[test]
fn cluster_findings_scales_linearly_on_large_graph() {
    use std::time::Instant;
    use vericore_ir::{DiagSeverity, HierPath, SourceSpan};
    use vericore_rules::{RuleFinding, RuleTier};

    let mut graph = DesignGraph::default();
    for i in 0..2000usize {
        let h = format!("soc_top.u_blk_{}", i / 20);
        let n = format!("net_{i}");
        graph
            .node_spans
            .insert((h, n), SourceSpan::synthetic("a.v"));
    }

    let mut findings = Vec::with_capacity(2000);
    for i in 0..1900usize {
        findings.push(RuleFinding {
            rule_id: "VC-L1-LINE-STYLE".to_string(),
            rule_name: "Line style".to_string(),
            tier: RuleTier::L1,
            severity: DiagSeverity::Info,
            message: "line too long".to_string(),
            span: SourceSpan::synthetic("a.v"),
            hier_path: HierPath::new(format!("soc_top.u_blk_{}", i / 20)),
            signal: None,
            ast_fingerprint: format!("fp_style_{i}"),
            ref_tags: Vec::new(),
            quick_fix: None,
        });
    }
    for i in 0..100usize {
        findings.push(RuleFinding {
            rule_id: "VC-L2-UNDRIVEN-SIGNAL".to_string(),
            rule_name: "Undriven".to_string(),
            tier: RuleTier::L2,
            severity: DiagSeverity::Warning,
            message: format!("net_{i} undriven"),
            span: SourceSpan::synthetic("a.v"),
            hier_path: HierPath::new(format!("soc_top.u_blk_{}.net_{i}", i / 20)),
            signal: Some(format!("net_{i}")),
            ast_fingerprint: format!("fp_undrv_{i}"),
            ref_tags: Vec::new(),
            quick_fix: None,
        });
    }

    let t0 = Instant::now();
    let (_clusters, _map) = cluster_findings(&graph, &findings);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        elapsed_ms < 250.0,
        "cluster_findings took {elapsed_ms:.2} ms on 2000 nodes/findings (expected <250ms)"
    );
}
