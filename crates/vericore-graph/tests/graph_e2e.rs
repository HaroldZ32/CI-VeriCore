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

#[test]
fn verilog2001_net_init_lhs_concat_generate_unpacked_array_and_param_spec_no_false_positives() {
    let dff_v = r#"
module dff_elem (
    input        clk,
    input        rst_n,
    input        en,
    input  [7:0] d,
    output [7:0] q
);
    reg [7:0] q_r;
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) q_r <= 8'd0;
        else if (en) q_r <= d;
    end
    assign q = q_r;
endmodule
"#;

    let pipe_v = r#"
module child_pipe #(
    parameter BYPASS = 1
) (
    input  clk,
    input  rst_n,
    input  in_v,
    output out_v
);
    generate
        if (BYPASS == 1) begin : gen_byp
            assign out_v = in_v;
        end else begin : gen_reg
            reg v_r;
            always @(posedge clk or negedge rst_n) begin
                if (!rst_n) v_r <= 1'b0;
                else v_r <= in_v;
            end
            assign out_v = v_r;
        end
    endgenerate
endmodule
"#;

    let top_v = r#"
module v2k_top #(
    parameter USE_ALT = 0
) (
    input        clk,
    input        rst_n,
    input  [1:0] in_bus,
    input  [7:0] din,
    output [7:0] rf_out,
    output       acc_out,
    output       pipe_out
);
    // 1. Inline net initializer (`wire x = expr;`) must count as driven.
    wire en_init = in_bus[0] | in_bus[1];

    // 2. LHS concatenation (`assign {a, b} = rhs;`) must drive both nets.
    wire lane_a;
    wire lane_b;
    assign {lane_a, lane_b} = in_bus;

    // 3. Uninstantiated `generate if` branch must NOT emit fake bbox or multi-driver.
    wire alt_out;
    generate
        if (USE_ALT == 1) begin : gen_dead
            missing_dead_bbox u_dead (.a(lane_a), .y(alt_out));
        end else begin : gen_live
            assign alt_out = lane_a & lane_b;
        end
    endgenerate

    // 4. `generate for` driving disjoint unpacked array elements (`rf[0]` vs `rf[1..3]`).
    wire [7:0] rf [3:0];
    genvar i;
    generate
        for (i = 0; i < 4; i = i + 1) begin : gen_rf
            if (i == 0) begin : gen_rf0
                assign rf[i] = 8'd0;
            end else begin : gen_rfn
                dff_elem u_dff (
                    .clk   (clk),
                    .rst_n (rst_n),
                    .en    (en_init),
                    .d     (din),
                    .q     (rf[i])
                );
            end
        end
    endgenerate
    assign rf_out = rf[1] | rf[2] | rf[3] | {7'd0, alt_out};

    // 5. Blocking accumulator loop inside `always @(*)` must NOT be a false 1-node CombLoop.
    reg acc_r;
    integer j;
    always @(*) begin : acc_proc
        acc_r = 1'b0;
        for (j = 0; j < 2; j = j + 1) begin
            acc_r = acc_r | in_bus[j];
        end
    end
    assign acc_out = acc_r;

    // 6. Parameterized child overriding default `BYPASS = 1` -> `BYPASS = 0` breaks comb feedback.
    wire fb_in;
    wire fb_out;
    assign fb_in = fb_out ^ lane_a;
    child_pipe #(.BYPASS(0)) u_pipe (
        .clk   (clk),
        .rst_n (rst_n),
        .in_v  (fb_in),
        .out_v (fb_out)
    );
    assign pipe_out = fb_out;
endmodule
"#;

    // Elaborate with parameter specialization (`child_pipe` specialized with `BYPASS=0`).
    let mut session = SlangSession::new().expect("session");
    let mut sources = BTreeMap::new();
    let mut stubs = BTreeMap::new();
    for (name, src) in [
        ("dff_elem", dff_v),
        ("child_pipe", pipe_v),
        ("v2k_top", top_v),
    ] {
        let fname = format!("{name}.v");
        sources.insert(fname.clone(), src.to_string());
        let sum = session.upsert_file(&fname, src, &[], &[]).expect("upsert");
        for st in sum.module_stubs {
            let txt = st.to_sv_stub();
            let hash = fnv1a_64(txt.as_bytes());
            stubs.insert(st.module_name, (txt, hash));
        }
    }

    let dff_ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: "dff_elem",
            target_file: "dff_elem.v",
            package_files: &[],
            child_stubs: &[],
            param_overrides: &[],
        })
        .expect("elab dff_elem");
    let pipe_spec_ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: "child_pipe",
            target_file: "child_pipe.v",
            package_files: &[],
            child_stubs: &[],
            param_overrides: &[("BYPASS", "0")],
        })
        .expect("elab child_pipe BYPASS=0");
    let child_stub_inputs: Vec<ChildStubInput<'_>> = ["dff_elem", "child_pipe"]
        .into_iter()
        .map(|m| {
            let (txt, hash) = &stubs[m];
            ChildStubInput {
                module_name: m,
                stub_text: txt.as_str(),
                stub_text_hash: *hash,
            }
        })
        .collect();
    let mut top_ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: "v2k_top",
            target_file: "v2k_top.v",
            package_files: &[],
            child_stubs: &child_stub_inputs,
            param_overrides: &[],
        })
        .expect("elab v2k_top");

    let spec_key = "child_pipe$p_0000000000000001".to_string();
    for c in &mut top_ir.instances {
        if c.module_name == "child_pipe" {
            c.module_name = spec_key.clone();
        }
    }

    let mut irs = BTreeMap::new();
    let mut ilms = BTreeMap::new();
    ilms.insert("dff_elem".to_string(), dff_ir.ilm.clone());
    ilms.insert(spec_key.clone(), pipe_spec_ir.ilm.clone());
    ilms.insert("v2k_top".to_string(), top_ir.ilm.clone());
    irs.insert("dff_elem".to_string(), dff_ir);
    irs.insert(spec_key, pipe_spec_ir);
    irs.insert("v2k_top".to_string(), top_ir);

    let g = DesignGraph::build(
        &irs,
        &ilms,
        None,
        None,
        &sources,
        &["v2k_top".to_string()],
        &GraphBuildOptions::default(),
    );

    assert!(
        g.issues.unresolved_bboxes.is_empty(),
        "dead generate branch bbox must not fire: {:?}",
        g.issues.unresolved_bboxes
    );
    assert!(
        g.issues.hier_multi_driven.is_empty(),
        "disjoint unpacked array elements must not trigger HierMultiDriven: {:?}",
        g.issues.hier_multi_driven
    );
    assert!(
        g.issues.undriven_in_terms.is_empty(),
        "inline wire initializer & LHS concat must drive inputs: {:?}",
        g.issues.undriven_in_terms
    );
    assert!(
        g.issues.comb_loops.is_empty(),
        "procedural accumulator & BYPASS=0 pipe must not trigger CombLoop: {:?}",
        g.issues.comb_loops
    );
}

#[test]
fn wide_generate_for_binary_tree_stays_linear_and_fast() {
    use std::time::Instant;

    let sv = r#"
module wide_tree (
    input  logic [2:0] in_v [511:0],
    output logic [2:0] out_v
);
    logic [2:0] lvl1 [255:0];
    logic [2:0] lvl2 [127:0];
    genvar i;
    generate
        for (i = 0; i < 256; i = i + 1) begin : g_l1
            assign lvl1[i] = (in_v[2*i] > in_v[2*i+1]) ? in_v[2*i] : in_v[2*i+1];
        end
        for (i = 0; i < 128; i = i + 1) begin : g_l2
            assign lvl2[i] = (lvl1[2*i] > lvl1[2*i+1]) ? lvl1[2*i] : lvl1[2*i+1];
        end
    endgenerate
    assign out_v = lvl2[0];
endmodule
"#;
    let t0 = Instant::now();
    let g = build_graph_from_modules(&[("wide_tree", sv)], None, None, &["wide_tree".to_string()]);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        g.edges.len() < 4000,
        "expected linear graph edge count (<4000), got {} (quadratic cross-product regression?)",
        g.edges.len()
    );
    assert!(
        elapsed_ms < 500.0,
        "wide generate-for tree took {elapsed_ms:.1} ms (expected <500ms)"
    );
    assert!(g.issues.comb_loops.is_empty());
}
