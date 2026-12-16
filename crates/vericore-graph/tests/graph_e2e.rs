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
    build_graph_with_opts(
        modules,
        lib_db,
        constraints,
        tops,
        &GraphBuildOptions::default(),
    )
}

fn build_graph_with_opts(
    modules: &[(&str, &str)],
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    tops: &[String],
    opts: &GraphBuildOptions,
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

    let cold = DesignGraph::build(&irs, &ilms, lib_db, constraints, &sources, tops, opts);
    let mut cache = vericore_graph::IncrementalGraph::default();
    for dirty in [
        Default::default(),
        std::collections::BTreeSet::from([modules[0].0.to_owned()]),
        Default::default(),
    ] {
        let live = cache
            .update(
                &irs,
                &ilms,
                lib_db,
                constraints,
                &sources,
                tops,
                opts,
                &dirty,
                || false,
            )
            .unwrap();
        assert_eq!(live.edges, cold.edges);
        assert_eq!(live.node_spans, cold.node_spans);
        assert_eq!(live.issues, cold.issues);
    }
    cold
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

#[test]
fn codex_conditional_and_partial_proc_init_still_flags_comb_loop() {
    let sv = r#"
module proc_loop_cases (
    input  logic       en,
    input  logic [1:0] din,
    output logic       cond_v2k,
    output logic       cond_sv,
    output logic [1:0] partial_v,
    output logic [1:0] full_ok,
    output logic       after_loop
);
    // 1. Conditional init in Verilog-2001 `always @(*)` must NOT suppress `else` self-loop!
    always @(*) begin
        if (en) cond_v2k = 1'b0;
        else    cond_v2k = ~cond_v2k;
    end

    // 2. Conditional init in SystemVerilog `always_comb` must NOT suppress `else` self-loop!
    always_comb begin
        if (en) cond_sv = 1'b0;
        else    cond_sv = ~cond_sv;
    end

    // 3. Partial bit init (`[0]` only) must NOT suppress self-loop on uninitialized bit `[1]`!
    always @(*) begin
        partial_v[0] = 1'b0;
        partial_v[1] = ~partial_v[1];
    end

    // 4. Full covering bit inits (`[0]` + `[1]`) BEFORE self-read MUST suppress false loop!
    always @(*) begin
        full_ok[0] = 1'b0;
        full_ok[1] = 1'b0;
        full_ok = full_ok | din;
    end

    // 5. Self-read BEFORE loop-guarded init must STILL fire CombLoop!
    integer k;
    always @(*) begin
        after_loop = ~after_loop;
        for (k = 0; k < 2; k = k + 1) begin
            after_loop = 1'b0;
        end
    end
endmodule
"#;

    let g = build_graph_from_modules(
        &[("proc_loop_cases", sv)],
        None,
        None,
        &["proc_loop_cases".to_string()],
    );
    let looped: Vec<&str> = g
        .issues
        .comb_loops
        .iter()
        .map(|i| i.signal.as_str())
        .collect();
    assert!(
        looped.contains(&"cond_v2k"),
        "conditional v2k init must not hide loop: {looped:?}"
    );
    assert!(
        looped.contains(&"cond_sv"),
        "conditional sv init must not hide loop: {looped:?}"
    );
    assert!(
        looped.contains(&"partial_v"),
        "partial bit init must not hide loop on bit 1: {looped:?}"
    );
    assert!(
        looped.contains(&"after_loop"),
        "post-read/loop init must not hide loop: {looped:?}"
    );
    assert!(
        !looped.contains(&"full_ok"),
        "merged full unconditional bit inits must suppress benign accumulator: {looped:?}"
    );
}

#[test]
fn codex_lhs_concat_maps_exact_rhs_bit_slices_without_false_loop() {
    let sv = r#"
module concat_slice_cases (
    input  logic [3:0] din,
    output logic [3:0] a,
    output logic [3:0] b,
    output logic [3:0] c,
    output logic [3:0] d,
    output logic [3:0] x
);
    // Clean non-looping shift via LHS/RHS concat: `b <= din`, `a <= b` (must NOT flag `b`!).
    assign {a, b} = {b, din};

    // Genuine self-loop on `c` inside LHS/RHS concat (`c` aligned with `c`).
    assign {c, d} = {c, din};

    // Disjoint bit-slice shift via LHS/RHS concat: `x[1:0] <= x[3:2]`, `x[3:2] <= din[1:0]`.
    assign {x[3:2], x[1:0]} = {din[1:0], x[3:2]};
endmodule
"#;

    let g = build_graph_from_modules(
        &[("concat_slice_cases", sv)],
        None,
        None,
        &["concat_slice_cases".to_string()],
    );
    let looped: Vec<&str> = g
        .issues
        .comb_loops
        .iter()
        .map(|i| i.signal.as_str())
        .collect();
    assert!(
        !looped.contains(&"a") && !looped.contains(&"b") && !looped.contains(&"x"),
        "exact concat bit-slice mapping must not create false loops: {looped:?}"
    );
    assert!(
        looped.contains(&"c"),
        "aligned self-dependency in concat must still fire CombLoop on `c`: {looped:?}"
    );
}

#[test]
fn const_flop_ignores_toggling_constants_and_catches_single_constant() {
    let sv = r#"
module const_flop_cases (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       set_en,
    input  logic       clr_en,
    output logic       busy_flag,
    output logic [3:0] stuck_zero,
    output logic       stuck_one
);
    // Set/clear toggling flag: writes distinct constants `1'b0` and `1'b1` -> NOT constant!
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)      busy_flag <= 1'b0;
        else if (set_en) busy_flag <= 1'b1;
        else if (clr_en) busy_flag <= 1'b0;
    end

    // Truly stuck at zero across all branches (`4'b0000` and `4'h0` normalize to `0`).
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n)      stuck_zero <= 4'b0000;
        else if (set_en) stuck_zero <= 4'h0;
    end

    // Truly stuck at one across all branches (`1'b1` and `1'd1` normalize to `1`).
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) stuck_one <= 1'b1;
        else        stuck_one <= 1'd1;
    end
endmodule
"#;

    let g = build_graph_from_modules(
        &[("const_flop_cases", sv)],
        None,
        None,
        &["const_flop_cases".to_string()],
    );
    let consts: Vec<&str> = g
        .issues
        .const_flops
        .iter()
        .map(|i| i.target_net.as_str())
        .collect();
    assert!(
        !consts.contains(&"busy_flag"),
        "set/clear toggling flag must NOT be flagged as const flop: {consts:?}"
    );
    assert!(
        consts.contains(&"stuck_zero") && consts.contains(&"stuck_one"),
        "single-value constant flops must still be caught: {consts:?}"
    );
}

#[test]
fn logic_depth_treats_hierarchy_port_crossings_as_zero_weight() {
    let leaf_shallow = r#"
module d_leaf (
    input  logic i,
    output logic o
);
    assign o = ~i;
endmodule
"#;
    let leaf_deep = r#"
module d_leaf (
    input  logic i,
    output logic o
);
    logic w1, w2;
    assign w1 = ~i;
    assign w2 = ~w1;
    assign o  = ~w2;
endmodule
"#;
    let mid2 = r#"
module d_l2 (
    input  logic i,
    output logic o
);
    d_leaf u_leaf (.i(i), .o(o));
endmodule
"#;
    let mid1 = r#"
module d_l1 (
    input  logic i,
    output logic o
);
    d_l2 u_l2 (.i(i), .o(o));
endmodule
"#;
    let top = r#"
module d_top (
    input  logic i,
    output logic o
);
    d_l1 u_l1 (.i(i), .o(o));
endmodule
"#;

    let opts = GraphBuildOptions {
        max_logic_depth: 2,
        ..GraphBuildOptions::default()
    };

    // 4-level pure hierarchy wrapper around 1 logic stage -> depth must be 1 (<= budget 2).
    let g_shallow = build_graph_with_opts(
        &[
            ("d_leaf", leaf_shallow),
            ("d_l2", mid2),
            ("d_l1", mid1),
            ("d_top", top),
        ],
        None,
        None,
        &["d_top".to_string()],
        &opts,
    );
    assert!(
        g_shallow.issues.logic_depth.is_empty(),
        "pure hierarchy port hops must add 0 depth: {:?}",
        g_shallow.issues.logic_depth
    );

    // Same 4-level wrapper around 3 chained comb stages -> depth must be 3 (> budget 2).
    let g_deep = build_graph_with_opts(
        &[
            ("d_leaf", leaf_deep),
            ("d_l2", mid2),
            ("d_l1", mid1),
            ("d_top", top),
        ],
        None,
        None,
        &["d_top".to_string()],
        &opts,
    );
    assert!(
        g_deep.issues.logic_depth.iter().any(|d| d.depth == 3),
        "3 chained logic ops must report exact depth 3 (not inflated by port hops): {:?}",
        g_deep.issues.logic_depth
    );

    // Pure wire alias / concat chain + inferred D-latch (`always @(*) if (!clk) enb = en;`)
    // must NOT inflate logic depth, while a gated self-oscillation (`if (en) osc = ~osc;`)
    // must STILL fire CombLoop.
    let wire_and_latch = r#"
module wire_latch_case (
    input  logic       clk,
    input  logic       en,
    input  logic [3:0] din,
    output logic [3:0] dout,
    output logic       gclk,
    output logic       osc
);
    logic [3:0] w1, w2, w3, w4;
    assign w1 = din;
    assign w2 = {w1[3:2], w1[1:0]};
    assign w3 = w2;
    assign w4 = ~w3;
    assign dout = w4;

    logic enb;
    always @(*)
        if (!clk)
            enb = en;
    assign gclk = enb & clk;

    always @(*)
        if (en)
            osc = ~osc;
endmodule
"#;
    let g_wl = build_graph_with_opts(
        &[("wire_latch_case", wire_and_latch)],
        None,
        None,
        &["wire_latch_case".to_string()],
        &opts,
    );
    assert!(
        g_wl.issues.logic_depth.is_empty(),
        "pure wire aliases and inferred latch must stay within depth budget 2: {:?}",
        g_wl.issues.logic_depth
    );
    assert!(
        g_wl.issues.comb_loops.iter().any(|l| l.signal == "osc"),
        "self-referencing gated always@(*) must still fire CombLoop: {:?}",
        g_wl.issues.comb_loops
    );
}

#[test]
fn functions_initial_blocks_and_inout_pads_do_not_trigger_false_l3_issues() {
    let lib_text = r#"
library (pdk_io_sram) {
    cell (BI_PAD) {
        pad_cell : true;
        dont_use : true;
        pin (A)   { direction : input; }
        pin (OE)  { direction : input; }
        pin (IE)  { direction : input; }
        pin (PAD) { direction : inout; function : "A"; three_state : "!OE"; }
        pin (Y)   { direction : output; function : "IE & PAD"; }
    }
    cell (SRAM_MACRO) {
        dont_use : TRUE;
        memory() { address_width : 4; word_width : 8; }
        pin (CLK) { direction : input; clock : true; }
        pin (D)   { direction : input; }
        pin (Q)   { direction : output; }
    }
    cell (BAD_STDCELL) {
        dont_use : true;
        pin (A) { direction : input; }
        pin (Y) { direction : output; function : "A"; }
    }
}
"#;
    let mut lib = LibDb::new();
    let parsed_lib = LibDb::parse_lib_str("pdk_io_sram.lib", lib_text).expect("parse lib");
    lib.merge_library(parsed_lib);

    // 1. Clean chip with Verilog function locals, initial block, inout IO pad, and SRAM macro:
    //    - No false CombLoop or HierMultiDriven from function/initial/inout pad bounce
    //    - No false DontUseCell on pad/macro (only on standard cell BAD_STDCELL)
    let clean_chip = r#"
module clean_chip (
    input  logic       clk,
    input  logic [7:0] din,
    output logic [7:0] dout,
    inout  wire        bidir_pad,
    output logic       q_out
);
    function [7:0] fold_fn;
        input [7:0] x;
        integer i;
        reg [7:0] acc;
        begin
            acc = 8'd0;
            for (i = 0; i < 8; i = i + 1) begin
                acc[i] = x[i] ^ acc[0];
            end
            if (x[0]) fold_fn = acc;
            else fold_fn = ~acc;
        end
    endfunction

    reg [7:0] r;
    initial begin
        r = 8'd0;
    end
    always @(posedge clk) begin
        r <= fold_fn(din);
    end
    assign dout = r;

    wire pad_in;
    BI_PAD u_pad (.A(r[0]), .OE(1'b1), .IE(1'b1), .PAD(bidir_pad), .Y(pad_in));
    SRAM_MACRO u_sram (.CLK(clk), .D(pad_in), .Q(q_out));
endmodule
"#;
    let g_clean = build_graph_from_modules(
        &[("clean_chip", clean_chip)],
        Some(&lib),
        None,
        &["clean_chip".to_string()],
    );
    assert!(
        g_clean.issues.comb_loops.is_empty(),
        "function/initial/inout pad must not trigger false CombLoop: {:?}",
        g_clean.issues.comb_loops
    );
    assert!(
        g_clean.issues.hier_multi_driven.is_empty(),
        "function locals/return must not trigger false HierMultiDriven: {:?}",
        g_clean.issues.hier_multi_driven
    );
    assert!(
        g_clean.issues.dont_use_cells.is_empty(),
        "IO pad and SRAM macro marked dont_use must not trigger DontUseCell: {:?}",
        g_clean.issues.dont_use_cells
    );

    // 2. Real loop THROUGH an inout pad (`Y -> A -> PAD -> Y`) + dont_use standard cell MUST still fire!
    let bad_chip = r#"
module bad_chip (
    inout  wire  bidir_pad,
    input  logic a_in,
    output logic y_out
);
    wire pad_y;
    BI_PAD u_pad (.A(~pad_y), .OE(1'b1), .IE(1'b1), .PAD(bidir_pad), .Y(pad_y));
    BAD_STDCELL u_bad (.A(a_in), .Y(y_out));
endmodule
"#;
    let g_bad = build_graph_from_modules(
        &[("bad_chip", bad_chip)],
        Some(&lib),
        None,
        &["bad_chip".to_string()],
    );
    assert!(
        !g_bad.issues.comb_loops.is_empty(),
        "real combinational feedback through inout pad (Y -> A -> PAD -> Y) must still fire CombLoop"
    );
    assert!(
        g_bad
            .issues
            .dont_use_cells
            .iter()
            .any(|d| d.cell_name == "BAD_STDCELL"),
        "standard cell marked dont_use must still fire DontUseCell: {:?}",
        g_bad.issues.dont_use_cells
    );
}

#[test]
fn cached_scc_split_merge_and_interrupted_update_match_cold_build() {
    let mut session = SlangSession::new().unwrap();
    let mut cache = vericore_graph::IncrementalGraph::default();
    let opts = GraphBuildOptions {
        max_logic_depth: 1,
        ..Default::default()
    };
    let mut irs = BTreeMap::new();
    let mut ilms = BTreeMap::new();
    let mut sources = BTreeMap::new();
    for (step, rhs) in ["a", "z", "b", "z", "a"].into_iter().enumerate() {
        for name in ["edited", "independent"] {
            if step > 0 && name == "independent" {
                continue;
            }
            let file = format!("{name}.sv");
            let src = format!(
                "module {name}(input logic a,b,output logic y,z);\nassign y = ~{rhs};\nassign z = y & b;\nendmodule\n"
            );
            session.upsert_file(&file, &src, &[], &[]).unwrap();
            let ir = session
                .elaborate_module_sandbox(SandboxElabRequest {
                    target_module: name,
                    target_file: &file,
                    package_files: &[],
                    child_stubs: &[],
                    param_overrides: &[],
                })
                .unwrap();
            ilms.insert(name.to_owned(), ir.ilm.clone());
            irs.insert(name.to_owned(), ir);
            sources.insert(file, src);
        }
        let dirty = std::collections::BTreeSet::from(["edited".to_string()]);
        if step == 2 {
            let calls = std::cell::Cell::new(0);
            assert!(
                cache
                    .update(
                        &irs,
                        &ilms,
                        None,
                        None,
                        &sources,
                        &[],
                        &opts,
                        &dirty,
                        || {
                            calls.set(calls.get() + 1);
                            calls.get() > 1
                        }
                    )
                    .is_none()
            );
        }
        let live = cache
            .update(
                &irs,
                &ilms,
                None,
                None,
                &sources,
                &[],
                &opts,
                &dirty,
                || false,
            )
            .unwrap();
        let cold = DesignGraph::build(&irs, &ilms, None, None, &sources, &[], &opts);
        assert_eq!(!live.issues.comb_loops.is_empty(), rhs == "z");
        assert_eq!(live.issues, cold.issues);
        assert_eq!(live.edges, cold.edges);
        assert_eq!(live.node_spans, cold.node_spans);
    }
}

#[test]
fn pending_topology_survives_rewires_page_boundaries_and_line_shifts() {
    use std::fmt::Write;
    use vericore_ir::span::LineShift;

    let mut session = SlangSession::new().unwrap();
    let mut cache = vericore_graph::IncrementalGraph::default();
    let opts = GraphBuildOptions::default();
    let dirty = std::collections::BTreeSet::from(["leaf".to_owned()]);
    let mut snapshots = Vec::new();
    let file = "leaf.sv";
    for (wire, rhs) in [
        (0, "a"),
        (255, "b"),
        (256, "q256"),
        (512, "a ^ b"),
        (512, "b"),
        (0, "a ^ b"),
    ] {
        let mut source = String::from("module leaf(input logic a, b, clk, output logic y);\n");
        for i in 0..520 {
            let input = if i == wire { rhs } else { "a" };
            writeln!(source, "wire q{i} = {input};").unwrap();
        }
        source.push_str("always_ff @(posedge clk) y <= q512;\nendmodule\n");
        session.upsert_file(file, &source, &[], &[]).unwrap();
        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "leaf",
                target_file: file,
                package_files: &[],
                child_stubs: &[],
                param_overrides: &[],
            })
            .unwrap();
        let ilms = BTreeMap::from([("leaf".to_owned(), ir.ilm.clone())]);
        let irs = BTreeMap::from([("leaf".to_owned(), ir)]);
        let sources = BTreeMap::from([(file.to_owned(), source)]);
        let cold = DesignGraph::build(&irs, &ilms, None, None, &sources, &[], &opts);
        assert_eq!(!cold.issues.comb_loops.is_empty(), rhs == "q256");
        let (live, topology) = cache
            .update_deferred(
                &irs,
                &ilms,
                None,
                None,
                &sources,
                &[],
                &opts,
                &dirty,
                || false,
            )
            .unwrap();
        snapshots.push((live, topology, cold));
        if wire == 0 && rhs == "a ^ b" {
            // Keep published snapshots alive while relocating a shared page.
            let shift = LineShift {
                file,
                canonical: file,
                after: 300,
                delta: 7,
            };
            cache.relocate(shift);
            let mut moved = irs;
            moved.get_mut("leaf").unwrap().relocate(shift);
            let mut shifted_sources = sources;
            let text = shifted_sources.get_mut(file).unwrap();
            *text = text.replacen("wire q299", "\n\n\n\n\n\n\nwire q299", 1);
            let shifted = cache
                .update(
                    &moved,
                    &ilms,
                    None,
                    None,
                    &shifted_sources,
                    &[],
                    &opts,
                    &Default::default(),
                    || false,
                )
                .unwrap();
            let expected =
                DesignGraph::build(&moved, &ilms, None, None, &shifted_sources, &[], &opts);
            assert_eq!(shifted.edges, expected.edges);
            assert_eq!(shifted.node_spans, expected.node_spans);
            assert_eq!(shifted.issues, expected.issues);
        }
    }
    for (mut live, topology, cold) in snapshots {
        topology.materialize(&mut live);
        assert_eq!(live.edges.len(), cold.edges.len());
        for (idx, (actual, expected)) in live.edges.iter().zip(&cold.edges).enumerate() {
            assert_eq!(actual, expected, "edge {idx}");
        }
        assert_eq!(live.node_spans, cold.node_spans);
        assert_eq!(live.issues, cold.issues);
    }
}

#[test]
fn scalar_leaf_rechecks_weights_components_and_anchors() {
    let mut session = SlangSession::new().unwrap();
    let mut cache = vericore_graph::IncrementalGraph::default();
    let opts = GraphBuildOptions {
        max_logic_depth: 1,
        ..Default::default()
    };
    let dirty = std::collections::BTreeSet::from(["leaf".to_owned()]);
    let file = "leaf.sv";
    // Keep vertex order stable while changing weights, closing a cycle,
    // merging independent regions and splitting them again. Move the anchor
    // for the same cycle to force re-extraction of the declaration spans.
    for (pad, rhs, feedback, depth, cycle) in [
        ("", "x", "z", false, false),
        ("", "~x", "z", true, false),
        ("", "x", "z", false, false),
        ("", "x ^ z", "z", true, false),
        ("", "x", "y", false, false),
        ("", "x", "w", false, true),
        ("\n", "x", "w", false, true),
        ("\n", "x", "z", false, false),
    ] {
        let source = format!(
            "{pad}module leaf(input wire a, b, output wire y, w);\nwire x = ~a;\nwire z = ~b;\nassign y = {rhs};\nassign w = {feedback};\nendmodule\n"
        );
        session.upsert_file(file, &source, &[], &[]).unwrap();
        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "leaf",
                target_file: file,
                package_files: &[],
                child_stubs: &[],
                param_overrides: &[],
            })
            .unwrap();
        let ilms = BTreeMap::from([("leaf".to_owned(), ir.ilm.clone())]);
        let irs = BTreeMap::from([("leaf".to_owned(), ir)]);
        let sources = BTreeMap::from([(file.to_owned(), source)]);
        let live = cache
            .update(
                &irs,
                &ilms,
                None,
                None,
                &sources,
                &[],
                &opts,
                &dirty,
                || false,
            )
            .unwrap();
        let cold = DesignGraph::build(&irs, &ilms, None, None, &sources, &[], &opts);
        assert_eq!(!cold.issues.logic_depth.is_empty(), depth);
        assert_eq!(!cold.issues.comb_loops.is_empty(), cycle);
        assert_eq!(live.issues, cold.issues);
        assert_eq!(live.edges, cold.edges);
        assert_eq!(live.node_spans, cold.node_spans);
    }
}

#[test]
fn sink_rewires_respect_parent_arrival_cycles_and_published_topology() {
    // x already has two levels of logic from the top input. An inversion
    // of x fits the leaf's budget in isolation but exceeds it in the design.
    check_leaf_rewires(
        true,
        2,
        &[
            ("x", false, false, false),
            ("a", true, false, false),
            ("b | a", true, false, false),
            ("x", true, false, false),
            ("~x", false, true, false),
            ("b", false, false, false),
            ("z ^ b", false, false, true),
            ("a", false, false, false),
            ("x", true, false, false),
        ],
    );
}

#[test]
fn combinational_leaf_rewires_require_equal_depth_on_every_signal() {
    // ext arrives one level later than b. The existing x warning survives
    // all edits, while z and the parent output change exactly with its depth.
    check_leaf_rewires(
        false,
        1,
        &[
            ("a ^ b", false, true, false),
            ("~a", true, true, false),
            ("b ^ b", false, true, false),
            ("~b", true, true, false),
            ("~a", false, true, false),
            ("x", false, true, false),
            ("~x", false, true, false),
            ("x | b", true, true, false),
            ("z ^ b", false, true, true),
            ("a ^ b", false, true, false),
            ("a & a", true, true, false),
        ],
    );
}

fn check_leaf_rewires(sink: bool, budget: u32, cases: &[(&str, bool, bool, bool)]) {
    use vericore_graph::{DeferredTopology, IncrementalGraph};

    let mut session = SlangSession::new().unwrap();
    let mut cache = IncrementalGraph::default();
    let opts = GraphBuildOptions {
        max_logic_depth: budget,
        ..Default::default()
    };
    let dirty = std::collections::BTreeSet::from(["leaf".to_owned()]);
    let parent = "module top(input logic clk, a, b, output logic y);\nwire ext = a & b;\nleaf u(.a(ext), .b(b), .clk(clk), .y(y));\nendmodule\n";
    session.upsert_file("top.sv", parent, &[], &[]).unwrap();
    let mut previous: Option<(DesignGraph, DeferredTopology)> = None;
    let mut samples = Vec::new();
    let mut changes = Vec::new();
    let output = if sink {
        "always_ff @(posedge clk) y <= z;"
    } else {
        "assign y = z;"
    };
    for &(rhs, reuse, deep, cycle) in cases {
        let source = format!(
            "module leaf(input logic clk, a, b, output logic y);\nwire x = a ^ b;\nwire z = {rhs};\n{output}\nendmodule\n"
        );
        let summary = session.upsert_file("leaf.sv", &source, &[], &[]).unwrap();
        let stub = summary.module_stubs[0].to_sv_stub();
        let child = ChildStubInput {
            module_name: "leaf",
            stub_text: &stub,
            stub_text_hash: fnv1a_64(stub.as_bytes()),
        };
        let mut irs = BTreeMap::new();
        let mut ilms = BTreeMap::new();
        for (name, file, stubs) in [
            ("top", "top.sv", std::slice::from_ref(&child)),
            ("leaf", "leaf.sv", &[][..]),
        ] {
            let ir = session
                .elaborate_module_sandbox(SandboxElabRequest {
                    target_module: name,
                    target_file: file,
                    package_files: &[],
                    child_stubs: stubs,
                    param_overrides: &[],
                })
                .unwrap();
            ilms.insert(name.to_owned(), ir.ilm.clone());
            irs.insert(name.to_owned(), ir);
        }
        let sources = BTreeMap::from([
            ("leaf.sv".to_owned(), source),
            ("top.sv".to_owned(), parent.to_owned()),
        ]);
        let cold = DesignGraph::build(&irs, &ilms, None, None, &sources, &[], &opts);
        assert_eq!(!cold.issues.logic_depth.is_empty(), deep, "{rhs}");
        assert_eq!(!cold.issues.comb_loops.is_empty(), cycle, "{rhs}");
        let ir = &irs["leaf"];
        let reused = previous.as_mut().is_some_and(|(_, topology)| {
            cache.try_rewire_leaf(ir, &sources["leaf.sv"], &changes, sink, topology)
        });
        assert_eq!(reused, reuse, "{rhs}");
        if !reused {
            previous = cache.update_rewired_deferred(
                &irs,
                &ilms,
                None,
                None,
                &sources,
                &[],
                &opts,
                &dirty,
                &changes,
                || false,
            );
        }
        let start = ir.loads.partition_point(|l| l.span.start_line < 3);
        let end = ir.loads.partition_point(|l| l.span.start_line <= 3);
        changes = vec![(1, start..end)];
        samples.push((previous.clone().unwrap(), cold));
    }
    for ((mut live, topology), cold) in samples {
        topology.materialize(&mut live);
        assert_eq!(live.issues, cold.issues);
        assert_eq!(live.edges, cold.edges);
        assert_eq!(live.node_spans, cold.node_spans);
    }
}
