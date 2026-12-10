#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use vericore_graph::{DesignGraph, GraphBuildOptions};
use vericore_ir::{LintIlm, ModuleIr, fnv1a_64};
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;
use vericore_slang_bridge::{ChildStubInput, SandboxElabRequest, SlangSession};

fn build_graph_from_modules(
    modules: &[(&str, &str)],
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    tops: &[String],
) -> DesignGraph {
    let mut session = SlangSession::new().expect("session");
    let mut stubs: BTreeMap<String, (String, u64)> = BTreeMap::new();
    let mut ilms: BTreeMap<String, LintIlm> = BTreeMap::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();

    if let Some(lib) = lib_db {
        for (name, cell) in &lib.cells {
            let sv = cell.to_module_stub().to_sv_stub();
            let h = fnv1a_64(sv.as_bytes());
            stubs.insert(name.clone(), (sv, h));
            ilms.insert(name.clone(), cell.to_lint_ilm());
        }
    }

    for (mod_name, sv) in modules {
        let fname = format!("{mod_name}.sv");
        let sum = session.upsert_file(&fname, sv, &[], &[]).expect("upsert");
        sources.insert(fname, (*sv).to_string());
        for st in &sum.module_stubs {
            let txt = st.to_sv_stub();
            let h = fnv1a_64(txt.as_bytes());
            stubs.insert(st.module_name.clone(), (txt, h));
        }
    }

    let mut irs: BTreeMap<String, ModuleIr> = BTreeMap::new();
    for (mod_name, _) in modules {
        let fname = format!("{mod_name}.sv");
        let child_inputs: Vec<ChildStubInput<'_>> = stubs
            .iter()
            .filter(|(k, _)| k.as_str() != *mod_name)
            .map(|(k, (txt, h))| ChildStubInput {
                module_name: k.as_str(),
                stub_text: txt.as_str(),
                stub_text_hash: *h,
            })
            .collect();
        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: mod_name,
                target_file: &fname,
                package_files: &[],
                child_stubs: &child_inputs,
                param_overrides: &[],
            })
            .expect("elab");
        ilms.insert((*mod_name).to_string(), ir.ilm.clone());
        irs.insert((*mod_name).to_string(), ir);
    }

    DesignGraph::build(
        &irs,
        &ilms,
        lib_db,
        constraints,
        &sources,
        tops,
        &GraphBuildOptions::default(),
    )
}

#[test]
fn bit_level_comb_loop_no_false_positive_on_distinct_slices_and_catches_3level_loop() {
    // 1. Negative: distinct bit slices of the SAME vector must NOT trigger a false CombLoop!
    let clean_slice_sv = r#"
module distinct_slice (
    input  logic       din,
    output logic [3:0] v
);
    assign v[0] = din;
    assign v[1] = v[0];
    assign v[2] = v[1];
    assign v[3] = v[2];
endmodule
"#;
    let g_clean = build_graph_from_modules(
        &[("distinct_slice", clean_slice_sv)],
        None,
        None,
        &["distinct_slice".to_string()],
    );
    assert!(
        g_clean.issues.comb_loops.is_empty(),
        "distinct slices must not produce CombLoop: {:?}",
        g_clean.issues.comb_loops
    );

    // 2. Positive: 3-level cross-module combinational loop (top -> mid -> leaf -> mid -> top)!
    let leaf_sv = "module leaf_ft(input logic a, output logic y); assign y = ~a; endmodule\n";
    let mid_sv =
        "module mid_ft(input logic a, output logic y); leaf_ft u_l(.a(a), .y(y)); endmodule\n";
    let top_sv = r#"
module top_loop (
    input  logic en,
    output logic out_y
);
    logic loop_w;
    logic mid_y;
    mid_ft u_m (.a(loop_w), .y(mid_y));
    assign loop_w = en & mid_y;
    assign out_y = mid_y;
endmodule
"#;
    let g_loop = build_graph_from_modules(
        &[
            ("leaf_ft", leaf_sv),
            ("mid_ft", mid_sv),
            ("top_loop", top_sv),
        ],
        None,
        None,
        &["top_loop".to_string()],
    );
    assert!(
        !g_loop.issues.comb_loops.is_empty(),
        "expected 3-level cross-module CombLoop to be detected"
    );

    // 3. Negative: SGDC `set_case_analysis -name scan_mode -value 0` breaks DFT scan mux loop!
    let scan_sv = r#"
module dft_mux (
    input  logic scan_mode,
    input  logic din,
    output logic y
);
    logic fb;
    assign fb = scan_mode ? y : din;
    assign y = ~fb;
endmodule
"#;
    let g_unconstrained = build_graph_from_modules(
        &[("dft_mux", scan_sv)],
        None,
        None,
        &["dft_mux".to_string()],
    );
    assert!(!g_unconstrained.issues.comb_loops.is_empty());

    let sgdc = ConstraintSet::parse_str("dft.sgdc", "set_case_analysis -name scan_mode -value 0\n")
        .unwrap();
    let g_constrained = build_graph_from_modules(
        &[("dft_mux", scan_sv)],
        None,
        Some(&sgdc),
        &["dft_mux".to_string()],
    );
    assert!(
        g_constrained.issues.comb_loops.is_empty(),
        "set_case_analysis=0 must break scan mux loop: {:?}",
        g_constrained.issues.comb_loops
    );
}

#[test]
fn clock_reset_hygiene_icg_vs_rtl_gating_ripple_clock_and_dont_use() {
    let lib_text = r#"
library (clk_lib) {
    cell (ICG_OK) {
        clock_gating_integrated_cell : latch_posedge_precontrol;
        pin (CK)  { direction : input; clock : true; clock_gate_clock_pin : true; }
        pin (EN)  { direction : input; clock_gate_enable_pin : true; }
        pin (GCK) { direction : output; clock_gate_out_pin : true; }
    }
    cell (BUF_FORBIDDEN) {
        dont_use : true;
        pin (A) { direction : input; }
        pin (Z) { direction : output; function : "A"; }
    }
}
"#;
    let mut lib_db = LibDb::new();
    lib_db.merge_library(LibDb::parse_lib_str("clk.lib", lib_text).unwrap());

    let sv = r#"
module clk_bad (
    input  logic clk,
    input  logic rst_n,
    input  logic en,
    input  logic d,
    output logic q_good,
    output logic q_bad_gate,
    output logic q_ripple,
    output logic q_clk_data,
    output logic z_buf
);
    logic gclk_icg;
    logic gclk_rtl;
    logic div_clk;

    ICG_OK u_icg (.CK(clk), .EN(en), .GCK(gclk_icg));
    BUF_FORBIDDEN u_bad_buf (.A(d), .Z(z_buf));

    assign gclk_rtl = clk & en;

    always_ff @(posedge gclk_icg or negedge rst_n) begin
        if (!rst_n) q_good <= 1'b0;
        else q_good <= d;
    end

    always_ff @(posedge gclk_rtl or negedge rst_n) begin
        if (!rst_n) q_bad_gate <= 1'b0;
        else q_bad_gate <= d;
    end

    always_ff @(posedge clk or posedge rst_n) begin
        if (rst_n) div_clk <= 1'b0;
        else div_clk <= ~div_clk;
    end

    always_ff @(posedge div_clk) begin
        q_ripple <= d;
    end

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) q_clk_data <= 1'b0;
        else q_clk_data <= clk ^ d;
    end
endmodule
"#;

    let g = build_graph_from_modules(
        &[("clk_bad", sv)],
        Some(&lib_db),
        None,
        &["clk_bad".to_string()],
    );

    assert!(
        g.issues
            .gated_clk_non_icg
            .iter()
            .any(|i| i.gated_net == "gclk_rtl"),
        "expected non-ICG gated clock on gclk_rtl"
    );
    assert!(
        !g.issues
            .gated_clk_non_icg
            .iter()
            .any(|i| i.gated_net == "gclk_icg"),
        "approved .lib ICG gclk_icg must NOT be flagged"
    );
    assert!(
        g.issues
            .ripple_clks
            .iter()
            .any(|i| i.clock_net == "div_clk"),
        "expected ripple clock on div_clk"
    );
    assert!(
        g.issues
            .clk_as_data
            .iter()
            .any(|i| i.clock_net == "clk" && i.target_net == "q_clk_data"),
        "expected ClockAsData on q_clk_data"
    );
    assert!(
        g.issues
            .mixed_rst_polarities
            .iter()
            .any(|i| i.reset_net == "rst_n"),
        "expected mixed reset polarity on rst_n"
    );
    assert!(
        g.issues
            .flops_without_reset
            .iter()
            .any(|i| i.target_net == "q_ripple"),
        "expected FlopWithoutReset on q_ripple"
    );
    assert!(
        g.issues
            .dont_use_cells
            .iter()
            .any(|i| i.cell_name == "BUF_FORBIDDEN"),
        "expected dont_use violation on BUF_FORBIDDEN"
    );
}
