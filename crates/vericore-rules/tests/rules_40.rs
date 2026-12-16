#![forbid(unsafe_code)]

use std::collections::HashSet;
use vericore_ir::{DiagSeverity, fnv1a_64};
use vericore_rules::{
    ALL_RULES, ConfigSeverity, PolicyConfig, RuleEngine, RuleFinding, RuleOverride,
};
use vericore_slang_bridge::{ChildStubInput, SandboxElabRequest, SlangSession};

/// Evaluates a single-module SystemVerilog snippet end-to-end through `SlangSession` + `RuleEngine`.
fn eval_sv(module_name: &str, sv: &str, policy: PolicyConfig) -> Vec<RuleFinding> {
    eval_sv_with_children(module_name, sv, &[], policy)
}

/// Evaluates `module_name` with optional child module definitions stubbed in a Slang sandbox.
fn eval_sv_with_children(
    module_name: &str,
    sv: &str,
    children: &[(&str, &str)],
    policy: PolicyConfig,
) -> Vec<RuleFinding> {
    let mut session = SlangSession::new().expect("create SlangSession");

    let mut rendered_stubs: Vec<(String, String, u64)> = Vec::new();
    for (idx, (child_mod, child_sv)) in children.iter().enumerate() {
        let fname = format!("child_{idx}_{child_mod}.sv");
        let sum = session
            .upsert_file(&fname, child_sv, &[], &[])
            .expect("upsert child");
        let stub = sum
            .module_stubs
            .iter()
            .find(|s| s.module_name == *child_mod)
            .expect("child stub extracted");
        let stub_text = stub.to_sv_stub();
        let hash = fnv1a_64(stub_text.as_bytes());
        rendered_stubs.push(((*child_mod).to_string(), stub_text, hash));
    }

    let child_inputs: Vec<ChildStubInput<'_>> = rendered_stubs
        .iter()
        .map(|(m, txt, h)| ChildStubInput {
            module_name: m.as_str(),
            stub_text: txt.as_str(),
            stub_text_hash: *h,
        })
        .collect();

    let fname = format!("{module_name}.sv");
    session
        .upsert_file(&fname, sv, &[], &[])
        .expect("upsert target sv");

    let ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: module_name,
            target_file: &fname,
            package_files: &[],
            child_stubs: &child_inputs,
            param_overrides: &[],
        })
        .expect("elaborate sandbox");

    let engine = RuleEngine::new(policy);
    engine.evaluate_module(&ir, Some(sv))
}

fn assert_rule_fires(rule_id: &str, module_name: &str, sv: &str) -> Vec<RuleFinding> {
    assert_rule_fires_with_children(rule_id, module_name, sv, &[])
}

fn assert_rule_fires_with_children(
    rule_id: &str,
    module_name: &str,
    sv: &str,
    children: &[(&str, &str)],
) -> Vec<RuleFinding> {
    let findings = eval_sv_with_children(module_name, sv, children, PolicyConfig::default());
    assert!(
        findings.iter().any(|f| f.rule_id == rule_id),
        "expected rule {rule_id} to fire on module `{module_name}`, got findings: {findings:#?}"
    );
    findings
}

fn assert_rule_silent(rule_id: &str, module_name: &str, sv: &str) {
    assert_rule_silent_with_children(rule_id, module_name, sv, &[]);
}

fn assert_rule_silent_with_children(
    rule_id: &str,
    module_name: &str,
    sv: &str,
    children: &[(&str, &str)],
) {
    let findings = eval_sv_with_children(module_name, sv, children, PolicyConfig::default());
    let matching: Vec<&RuleFinding> = findings.iter().filter(|f| f.rule_id == rule_id).collect();
    assert!(
        matching.is_empty(),
        "expected rule {rule_id} NOT to fire on clean module `{module_name}`, got: {matching:#?}"
    );
}

// ============================================================================
// Group A: Expression, Width & Type Safety (Rules 1–10)
// ============================================================================

#[test]
fn rule_01_width_trunc_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-WIDTH-TRUNC",
        "r01_pos",
        r#"
module r01_pos (input logic [7:0] a, output logic [3:0] y);
    assign y = a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-WIDTH-TRUNC",
        "r01_neg",
        r#"
module r01_neg (input logic [7:0] a, output logic [3:0] y);
    assign y = a[3:0];
endmodule
"#,
    );
}

#[test]
fn rule_02_width_expand_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-WIDTH-EXPAND",
        "r02_pos",
        r#"
module r02_pos (input logic [3:0] a, output logic [7:0] y);
    assign y = a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-WIDTH-EXPAND",
        "r02_neg",
        r#"
module r02_neg (input logic [3:0] a, output logic [7:0] y);
    assign y = {4'b0, a};
endmodule
"#,
    );
}

#[test]
fn rule_03_port_width_trunc_positive_and_negative() {
    let child = r#"
module sub_w4 (input logic [3:0] d, output logic [3:0] q);
    assign q = d;
endmodule
"#;
    assert_rule_fires_with_children(
        "VC-L2-PORT-WIDTH-TRUNC",
        "r03_pos",
        r#"
module r03_pos (input logic [7:0] a, output logic [3:0] y);
    sub_w4 u_sub (.d(a), .q(y));
endmodule
"#,
        &[("sub_w4", child)],
    );
    assert_rule_silent_with_children(
        "VC-L2-PORT-WIDTH-TRUNC",
        "r03_neg",
        r#"
module r03_neg (input logic [7:0] a, output logic [3:0] y);
    sub_w4 u_sub (.d(a[3:0]), .q(y));
endmodule
"#,
        &[("sub_w4", child)],
    );
}

#[test]
fn rule_04_port_width_expand_positive_and_negative() {
    let child = r#"
module sub_w8 (input logic [7:0] d, output logic [7:0] q);
    assign q = d;
endmodule
"#;
    assert_rule_fires_with_children(
        "VC-L2-PORT-WIDTH-EXPAND",
        "r04_pos",
        r#"
module r04_pos (input logic [3:0] a, output logic [7:0] y);
    sub_w8 u_sub (.d(a), .q(y));
endmodule
"#,
        &[("sub_w8", child)],
    );
    assert_rule_silent_with_children(
        "VC-L2-PORT-WIDTH-EXPAND",
        "r04_neg",
        r#"
module r04_neg (input logic [3:0] a, output logic [7:0] y);
    sub_w8 u_sub (.d({4'b0, a}), .q(y));
endmodule
"#,
        &[("sub_w8", child)],
    );
}

#[test]
fn rule_05_sign_compare_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-SIGN-COMPARE",
        "r05_pos",
        r#"
module r05_pos (input logic signed [7:0] a, input logic [7:0] b, output logic gt);
    assign gt = (a > b);
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-SIGN-COMPARE",
        "r05_neg",
        r#"
module r05_neg (input logic signed [7:0] a, input logic signed [7:0] b, output logic gt);
    assign gt = (a > b);
endmodule
"#,
    );
}

#[test]
fn rule_06_arith_op_mismatch_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-ARITH-OP-MISMATCH",
        "r06_pos",
        r#"
module r06_pos (input logic [7:0] a, input logic [3:0] b, output logic [7:0] y);
    assign y = a + b;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-ARITH-OP-MISMATCH",
        "r06_neg",
        r#"
module r06_neg (input logic [7:0] a, input logic [3:0] b, output logic [7:0] y);
    assign y = a + {4'b0, b};
endmodule
"#,
    );
}

#[test]
fn rule_07_unsized_concat_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-UNSIZED-CONCAT",
        "r07_pos",
        r#"
module r07_pos (input logic [3:0] a, output logic [35:0] y);
    assign y = {0, a};
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-UNSIZED-CONCAT",
        "r07_neg",
        r#"
module r07_neg (input logic [3:0] a, output logic [7:0] y);
    assign y = {4'd0, a};
endmodule
"#,
    );
}

#[test]
fn rule_08_shift_hazard_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-SHIFT-HAZARD",
        "r08_pos",
        r#"
module r08_pos (input logic [7:0] a, output logic [7:0] y);
    assign y = a >>> 2;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-SHIFT-HAZARD",
        "r08_neg",
        r#"
module r08_neg (input logic signed [7:0] a, output logic signed [7:0] y);
    assign y = a >>> 2;
endmodule
"#,
    );
}

#[test]
fn rule_09_index_oob_static_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-INDEX-OOB-STATIC",
        "r09_pos",
        r#"
module r09_pos (input logic [3:0] a, output logic y);
    assign y = a[5];
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-INDEX-OOB-STATIC",
        "r09_neg",
        r#"
module r09_neg (input logic [3:0] a, output logic y);
    assign y = a[3];
endmodule
"#,
    );
}

#[test]
fn rule_10_div_by_zero_static_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-DIV-BY-ZERO-STATIC",
        "r10_pos",
        r#"
module r10_pos (input logic [7:0] a, output logic [7:0] y);
    assign y = a / 8'd0;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-DIV-BY-ZERO-STATIC",
        "r10_neg",
        r#"
module r10_neg (input logic [7:0] a, output logic [7:0] y);
    assign y = a / 8'd2;
endmodule
"#,
    );
}

// ============================================================================
// Group B: Procedural Blocks, Latches & Case Hygiene (Rules 11–20)
// ============================================================================

#[test]
fn rule_11_infer_latch_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-INFER-LATCH",
        "r11_pos",
        r#"
module r11_pos (input logic en, input logic d, output logic q);
    always_comb begin
        if (en) begin
            q = d;
        end
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-INFER-LATCH",
        "r11_neg",
        r#"
module r11_neg (input logic en, input logic d, output logic q);
    always_comb begin
        q = 1'b0;
        if (en) begin
            q = d;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_12_infer_comb_in_latch_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-INFER-COMB-IN-LATCH",
        "r12_pos",
        r#"
module r12_pos (input logic d, output logic q);
    always_latch begin
        q <= d;
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-INFER-COMB-IN-LATCH",
        "r12_neg",
        r#"
module r12_neg (input logic en, input logic d, output logic q);
    always_latch begin
        if (en) begin
            q <= d;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_13_blk_in_seq_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-BLK-IN-SEQ",
        "r13_pos",
        r#"
module r13_pos (input logic clk, input logic d, output logic q);
    always_ff @(posedge clk) begin
        q = d;
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-BLK-IN-SEQ",
        "r13_neg",
        r#"
module r13_neg (input logic clk, input logic [3:0] d, output logic [3:0] q);
    always_ff @(posedge clk) begin
        for (int i = 0; i < 4; i = i + 1) begin
            q[i] <= d[i];
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_14_nba_in_comb_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-NBA-IN-COMB",
        "r14_pos",
        r#"
module r14_pos (input logic a, output logic y);
    always_comb begin
        y <= a;
    end
endmodule
"#,
    );
    // Relational `<=` inside `if (...)` condition must NOT false-fire VC-L2-NBA-IN-COMB.
    assert_rule_silent(
        "VC-L2-NBA-IN-COMB",
        "r14_neg",
        r#"
module r14_neg (input logic [3:0] a, input logic [3:0] b, output logic y);
    always_comb begin
        if (a <= b) begin
            y = 1'b1;
        end else begin
            y = 1'b0;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_15_mixed_blk_nba_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-MIXED-BLK-NBA",
        "r15_pos",
        r#"
module r15_pos (input logic clk, input logic rst_n, input logic d, output logic q);
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            q = 1'b0;
        end else begin
            q <= d;
        end
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-MIXED-BLK-NBA",
        "r15_neg",
        r#"
module r15_neg (input logic clk, input logic rst_n, input logic d, output logic q);
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            q <= 1'b0;
        end else begin
            q <= d;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_16_case_incomplete_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-CASE-INCOMPLETE",
        "r16_pos",
        r#"
module r16_pos (input logic [1:0] raw_st, output logic y);
    typedef enum logic [1:0] { S_IDLE = 2'd0, S_RUN = 2'd1, S_DONE = 2'd2 } state_e;
    state_e st;
    assign st = state_e'(raw_st);
    always_comb begin
        y = 1'b0;
        case (st)
            S_IDLE: y = 1'b0;
            S_RUN:  y = 1'b1;
        endcase
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-CASE-INCOMPLETE",
        "r16_neg",
        r#"
module r16_neg (input logic [1:0] raw_st, output logic y);
    typedef enum logic [1:0] { S_IDLE = 2'd0, S_RUN = 2'd1, S_DONE = 2'd2 } state_e;
    state_e st;
    assign st = state_e'(raw_st);
    always_comb begin
        y = 1'b0;
        case (st)
            S_IDLE: y = 1'b0;
            S_RUN:  y = 1'b1;
            S_DONE: y = 1'b0;
            default: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
}

#[test]
fn rule_17_case_overlap_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-CASE-OVERLAP",
        "r17_pos",
        r#"
module r17_pos (input logic [1:0] sel, output logic y);
    always_comb begin
        unique case (sel)
            2'b00: y = 1'b1;
            2'b00: y = 1'b0;
            default: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-CASE-OVERLAP",
        "r17_neg",
        r#"
module r17_neg (input logic [1:0] sel, output logic y);
    always_comb begin
        unique case (sel)
            2'b00: y = 1'b1;
            2'b01: y = 1'b0;
            default: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
}

#[test]
fn rule_18_case_no_default_positive_and_negative() {
    let findings = assert_rule_fires(
        "VC-L2-CASE-NO-DEFAULT",
        "r18_pos",
        r#"
module r18_pos (input logic [1:0] sel, output logic y);
    always_comb begin
        y = 1'b0;
        case (sel)
            2'b00: y = 1'b1;
            2'b01: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "VC-L2-CASE-NO-DEFAULT" && f.quick_fix.is_some()),
        "VC-L2-CASE-NO-DEFAULT should attach a QuickFix"
    );

    assert_rule_silent(
        "VC-L2-CASE-NO-DEFAULT",
        "r18_neg",
        r#"
module r18_neg (input logic [1:0] sel, output logic y);
    always_comb begin
        case (sel)
            2'b00: y = 1'b1;
            default: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
}

#[test]
fn rule_19_dangling_else_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-DANGLING-ELSE",
        "r19_pos",
        r#"
module r19_pos (input logic a, input logic b, output logic y);
    always_comb begin
        y = 1'b0;
        if (a)
            if (b)
                y = 1'b1;
        else
            y = 1'b0;
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-DANGLING-ELSE",
        "r19_neg",
        r#"
module r19_neg (input logic a, input logic b, output logic y);
    always_comb begin
        y = 1'b0;
        if (a) begin
            if (b) begin
                y = 1'b1;
            end
        end else begin
            y = 1'b0;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_20_incomplete_func_return_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-INCOMPLETE-FUNC-RETURN",
        "r20_pos",
        r#"
module r20_pos (input logic a, output logic y);
    function automatic logic f(input logic x);
        if (x) begin
            return 1'b1;
        end
    endfunction
    assign y = f(a);
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-INCOMPLETE-FUNC-RETURN",
        "r20_neg",
        r#"
module r20_neg (input logic a, output logic y);
    function automatic logic f(input logic x);
        if (x) begin
            return 1'b1;
        end else begin
            return 1'b0;
        end
    endfunction
    assign y = f(a);
endmodule
"#,
    );
}

// ============================================================================
// Group C: Drivers, Connectivity & Unused Symbols (Rules 21–30)
// ============================================================================

#[test]
fn rule_21_multi_driven_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-MULTI-DRIVEN",
        "r21_pos",
        r#"
module r21_pos (input logic a, input logic b, output logic y);
    always_comb y = a;
    always_comb y = b;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-MULTI-DRIVEN",
        "r21_neg",
        r#"
module r21_neg (input logic a, input logic b, output logic y);
    always_comb y = a & b;
endmodule
"#,
    );
}

#[test]
fn rule_22_multi_write_expr_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-MULTI-WRITE-EXPR",
        "r22_pos",
        r#"
module r22_pos (input logic clk, output logic [7:0] y);
    always_ff @(posedge clk) begin
        int x;
        x = 1;
        y <= 8'(x++ + ++x);
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-MULTI-WRITE-EXPR",
        "r22_neg",
        r#"
module r22_neg (input logic clk, input logic [7:0] a, output logic [7:0] y);
    always_ff @(posedge clk) begin
        y <= a + 8'd1;
    end
endmodule
"#,
    );
}

#[test]
fn rule_23_unused_port_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-UNUSED-PORT",
        "r23_pos",
        r#"
module r23_pos (input logic used_i, input logic dead_i, output logic y);
    assign y = used_i;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-UNUSED-PORT",
        "r23_neg",
        r#"
module r23_neg (input logic a, input logic b, output logic y);
    assign y = a ^ b;
endmodule
"#,
    );
}

#[test]
fn rule_24_undriven_port_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-UNDRIVEN-PORT",
        "r24_pos",
        r#"
module r24_pos (input logic a, output logic y, output logic float_o);
    assign y = a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-UNDRIVEN-PORT",
        "r24_neg",
        r#"
module r24_neg (input logic a, output logic y, output logic z);
    assign y = a;
    assign z = ~a;
endmodule
"#,
    );
}

#[test]
fn rule_25_unused_signal_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-UNUSED-SIGNAL",
        "r25_pos",
        r#"
module r25_pos (input logic a, output logic y);
    logic orphan_sig;
    assign y = a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-UNUSED-SIGNAL",
        "r25_neg",
        r#"
module r25_neg (input logic a, output logic y);
    logic mid_sig;
    assign mid_sig = a;
    assign y = mid_sig;
endmodule
"#,
    );
}

#[test]
fn rule_26_set_but_not_read_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-SET-BUT-NOT-READ",
        "r26_pos",
        r#"
module r26_pos (input logic a, output logic y);
    logic dead_write;
    assign dead_write = a;
    assign y = ~a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-SET-BUT-NOT-READ",
        "r26_neg",
        r#"
module r26_neg (input logic a, output logic y);
    logic live_sig;
    assign live_sig = a;
    assign y = ~live_sig;
endmodule
"#,
    );
}

#[test]
fn rule_27_undriven_signal_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-UNDRIVEN-SIGNAL",
        "r27_pos",
        r#"
module r27_pos (output logic y);
    logic never_driven;
    assign y = never_driven;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-UNDRIVEN-SIGNAL",
        "r27_neg",
        r#"
module r27_neg (input logic a, output logic y);
    logic driven_sig;
    assign driven_sig = a;
    assign y = driven_sig;
endmodule
"#,
    );
}

#[test]
fn rule_28_unconnected_port_positive_and_negative() {
    let child = r#"
module sub_p2 (input logic a, input logic b, output logic y);
    assign y = a & b;
endmodule
"#;
    assert_rule_fires_with_children(
        "VC-L2-UNCONNECTED-PORT",
        "r28_pos",
        r#"
module r28_pos (input logic a, output logic y);
    sub_p2 u_sub (.a(a), .y(y));
endmodule
"#,
        &[("sub_p2", child)],
    );
    assert_rule_silent_with_children(
        "VC-L2-UNCONNECTED-PORT",
        "r28_neg",
        r#"
module r28_neg (input logic a, input logic b, output logic y);
    sub_p2 u_sub (.a(a), .b(b), .y(y));
endmodule
"#,
        &[("sub_p2", child)],
    );
}

#[test]
fn rule_29_port_coercion_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-PORT-COERCION",
        "r29_pos",
        r#"
module r29_pos (input wire a, output wire y);
    assign a = 1'b1;
    assign y = a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-PORT-COERCION",
        "r29_neg",
        r#"
module r29_neg (input wire a, output wire y);
    assign y = a;
endmodule
"#,
    );
}

#[test]
fn rule_30_shadow_decl_positive_and_negative() {
    assert_rule_fires(
        "VC-L2-SHADOW-DECL",
        "r30_pos",
        r#"
module r30_pos (input logic a, output logic y);
    logic v;
    assign v = a;
    always_comb begin : blk
        logic v;
        v = ~a;
        y = v;
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L2-SHADOW-DECL",
        "r30_neg",
        r#"
module r30_neg (input logic a, output logic y);
    logic v_outer;
    assign v_outer = a;
    always_comb begin : blk
        logic v_inner;
        v_inner = ~v_outer;
        y = v_inner;
    end
endmodule
"#,
    );
}

// ============================================================================
// Group D: Synthesizability, Language Hygiene & Style L1 (Rules 31–40)
// ============================================================================

#[test]
fn rule_31_no_casex_positive_and_negative() {
    let findings = assert_rule_fires(
        "VC-L1-NO-CASEX",
        "r31_pos",
        r#"
module r31_pos (input logic [1:0] sel, output logic y);
    always_comb begin
        casex (sel)
            2'b1?: y = 1'b1;
            default: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "VC-L1-NO-CASEX" && f.quick_fix.is_some()),
        "VC-L1-NO-CASEX should attach a QuickFix"
    );
    assert_rule_silent(
        "VC-L1-NO-CASEX",
        "r31_neg",
        r#"
module r31_neg (input logic [1:0] sel, output logic y);
    // Mentioning casex inside a comment must never trigger.
    always_comb begin
        casez (sel)
            2'b1?: y = 1'b1;
            default: y = 1'b0;
        endcase
    end
endmodule
"#,
    );
}

#[test]
fn rule_32_no_defparam_positive_and_negative() {
    let child = r#"
module sub_p #(parameter int W = 4) (input logic [W-1:0] a, output logic [W-1:0] y);
    assign y = a;
endmodule
"#;
    assert_rule_fires_with_children(
        "VC-L1-NO-DEFPARAM",
        "r32_pos",
        r#"
module r32_pos (input logic [7:0] a, output logic [7:0] y);
    sub_p u_sub (.a(a), .y(y));
    defparam u_sub.W = 8;
endmodule
"#,
        &[("sub_p", child)],
    );
    assert_rule_silent_with_children(
        "VC-L1-NO-DEFPARAM",
        "r32_neg",
        r#"
module r32_neg (input logic [7:0] a, output logic [7:0] y);
    sub_p #(.W(8)) u_sub (.a(a), .y(y));
endmodule
"#,
        &[("sub_p", child)],
    );
}

#[test]
fn rule_33_no_delay_in_rtl_positive_and_negative() {
    assert_rule_fires(
        "VC-L1-NO-DELAY-IN-RTL",
        "r33_pos",
        r#"
module r33_pos (input logic a, output logic y);
    assign #5 y = a;
endmodule
"#,
    );
    // Parameterized `#(...)` must NOT fire VC-L1-NO-DELAY-IN-RTL.
    assert_rule_silent(
        "VC-L1-NO-DELAY-IN-RTL",
        "r33_neg",
        r#"
module r33_neg #(parameter int W = 4) (input logic [W-1:0] a, output logic [W-1:0] y);
    assign y = a;
endmodule
"#,
    );
}

#[test]
fn rule_34_no_initial_in_rtl_positive_and_negative() {
    assert_rule_fires(
        "VC-L1-NO-INITIAL-IN-RTL",
        "r34_pos",
        r#"
module r34_pos (input logic clk, input logic d, output logic q);
    initial q = 1'b0;
    always_ff @(posedge clk) q <= d;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L1-NO-INITIAL-IN-RTL",
        "r34_neg",
        r#"
module r34_neg (input logic clk, input logic rst_n, input logic d, output logic q);
    // Explicit reset replaces initial block.
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            q <= 1'b0;
        end else begin
            q <= d;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_35_no_assign_x_positive_and_negative() {
    assert_rule_fires(
        "VC-L1-NO-ASSIGN-X",
        "r35_pos",
        r#"
module r35_pos (input logic sel, input logic a, output logic y);
    always_comb begin
        if (sel) begin
            y = a;
        end else begin
            y = 1'bx;
        end
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L1-NO-ASSIGN-X",
        "r35_neg",
        r#"
module r35_neg (input logic sel, input logic a, output logic y);
    always_comb begin
        if (sel) begin
            y = a;
        end else begin
            y = 1'b0;
        end
    end
endmodule
"#,
    );
}

#[test]
fn rule_36_implicit_net_positive_and_negative() {
    assert_rule_fires(
        "VC-L1-IMPLICIT-NET",
        "r36_pos",
        r#"
module r36_pos (input logic a, output logic y);
    assign implicit_w = a;
    assign y = implicit_w;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L1-IMPLICIT-NET",
        "r36_neg",
        r#"
module r36_neg (input logic a, output logic y);
    logic explicit_w;
    assign explicit_w = a;
    assign y = explicit_w;
endmodule
"#,
    );
}

#[test]
fn rule_37_no_positional_port_positive_and_negative() {
    let child = r#"
module sub_pos (input logic a, output logic y);
    assign y = a;
endmodule
"#;
    assert_rule_fires_with_children(
        "VC-L1-NO-POSITIONAL-PORT",
        "r37_pos",
        r#"
module r37_pos (input logic a, output logic y);
    sub_pos u_sub (a, y);
endmodule
"#,
        &[("sub_pos", child)],
    );
    assert_rule_silent_with_children(
        "VC-L1-NO-POSITIONAL-PORT",
        "r37_neg",
        r#"
module r37_neg (input logic a, output logic y);
    sub_pos u_sub (.a(a), .y(y));
endmodule
"#,
        &[("sub_pos", child)],
    );
}

#[test]
fn rule_38_unnamed_generate_positive_and_negative() {
    assert_rule_fires(
        "VC-L1-UNNAMED-GENERATE",
        "r38_pos",
        r#"
module r38_pos (input logic [1:0] a, output logic [1:0] y);
    for (genvar i = 0; i < 2; i = i + 1) begin
        assign y[i] = a[i];
    end
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L1-UNNAMED-GENERATE",
        "r38_neg",
        r#"
module r38_neg (input logic [1:0] a, output logic [1:0] y);
    for (genvar i = 0; i < 2; i = i + 1) begin : gen_bit
        assign y[i] = a[i];
    end
endmodule
"#,
    );
}

#[test]
fn rule_39_naming_convention_positive_and_negative() {
    assert_rule_fires(
        "VC-L1-NAMING-CONVENTION",
        "BadCamelMod",
        r#"
module BadCamelMod #(parameter int badParam = 4) (
    input  logic [badParam-1:0] a,
    output logic [badParam-1:0] y
);
    assign y = a;
endmodule
"#,
    );
    assert_rule_silent(
        "VC-L1-NAMING-CONVENTION",
        "good_snake_mod",
        r#"
module good_snake_mod #(parameter int DATA_W = 4) (
    input  logic [DATA_W-1:0] a,
    output logic [DATA_W-1:0] y
);
    assign y = a;
endmodule
"#,
    );
}

#[test]
fn rule_40_line_style_positive_and_negative() {
    let findings = assert_rule_fires(
        "VC-L1-LINE-STYLE",
        "r40_pos",
        "module r40_pos (input logic a, output logic y);\n\tassign y = a;   \nendmodule\n",
    );
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "VC-L1-LINE-STYLE" && f.quick_fix.is_some()),
        "VC-L1-LINE-STYLE should attach QuickFix edits"
    );
    assert_rule_silent(
        "VC-L1-LINE-STYLE",
        "r40_neg",
        "module r40_neg (input logic a, output logic y);\n    assign y = a;\nendmodule\n",
    );
}

// ============================================================================
// Engine Meta-Tests: Coverage of all 40 IDs, Policy Overrides & Fingerprint Stability
// ============================================================================

#[test]
fn policy_override_and_fingerprint_stability_across_line_shifts() {
    // 1. Disabling rule and overriding severity via PolicyConfig.
    let mut policy = PolicyConfig::default();
    policy.rules.insert(
        "VC-L2-WIDTH-TRUNC".to_string(),
        RuleOverride {
            enabled: Some(false),
            severity: None,
        },
    );
    policy.rules.insert(
        "VC-L2-INFER-LATCH".to_string(),
        RuleOverride {
            enabled: Some(true),
            severity: Some(ConfigSeverity::Error),
        },
    );

    let sv = r#"
module override_probe (input logic en, input logic [7:0] a, output logic [3:0] y, output logic q);
    assign y = a;
    always_comb begin
        if (en) q = a[0];
    end
endmodule
"#;
    let findings = eval_sv("override_probe", sv, policy);
    assert!(!findings.iter().any(|f| f.rule_id == "VC-L2-WIDTH-TRUNC"));
    let latch = findings
        .iter()
        .find(|f| f.rule_id == "VC-L2-INFER-LATCH")
        .expect("latch finding");
    assert_eq!(latch.severity, DiagSeverity::Error);

    // 2. Shifting line numbers with blank lines and comments must preserve `ast_fingerprint`.
    let sv_shifted = format!("\n\n// Added header comment\n\n{sv}");
    let findings_a = eval_sv("override_probe", sv, PolicyConfig::default());
    let findings_b = eval_sv("override_probe", &sv_shifted, PolicyConfig::default());

    let fp_a = findings_a
        .iter()
        .find(|f| f.rule_id == "VC-L2-WIDTH-TRUNC")
        .expect("trunc A");
    let fp_b = findings_b
        .iter()
        .find(|f| f.rule_id == "VC-L2-WIDTH-TRUNC")
        .expect("trunc B");
    assert_ne!(fp_a.span.start_line, fp_b.span.start_line);
    assert_eq!(fp_a.ast_fingerprint, fp_b.ast_fingerprint);

    // 3. Sanity-check catalog has exactly 108 unique rules (85 L1/L2 + 15 L3 + 8 L4).
    let ids: HashSet<&str> = ALL_RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), 108);
}

#[test]
fn frontend_hazards_have_positive_and_negative_rtl() {
    for (rule, bad, good) in [
        (
            "VC-L2-LITERAL-OVERFLOW",
            "assign y = 1'b101",
            "assign y = 1'b1",
        ),
        (
            "VC-L2-CHAINED-COMPARISON",
            "assign y = a < b < c",
            "assign y = (a < b) && (b < c)",
        ),
        (
            "VC-L2-BITWISE-PRECEDENCE",
            "assign y = a & b | c",
            "assign y = (a & b) | c",
        ),
        (
            "VC-L2-LOGICAL-PRECEDENCE",
            "assign y = a && b || c",
            "assign y = (a && b) || c",
        ),
        (
            "VC-L2-SHIFT-PRECEDENCE",
            "assign y = a << b + c",
            "assign y = a << (b + c)",
        ),
        (
            "VC-L2-NOT-PRECEDENCE",
            "wire [1:0] v={a,b}; assign y = !v == 2",
            "wire [1:0] v={a,b}; assign y = !(v == 2)",
        ),
        (
            "VC-L2-MASK-PRECEDENCE",
            "wire [1:0] v={a,b}; assign y = v & 2'b10 == 2'b10",
            "wire [1:0] v={a,b}; assign y = (v & 2'b10) == 2'b10",
        ),
        (
            "VC-L2-CONSTANT-EVENT",
            "always @(1) y <= a",
            "always @(posedge b) y <= a",
        ),
        (
            "VC-L2-CASE-OUTSIDE-RANGE",
            "always_comb case (a) 2'b11: y=b; default: y=c; endcase",
            "always_comb case (a) 1'b1: y=b; default: y=c; endcase",
        ),
        (
            "VC-L2-CASE-TYPE-MISMATCH",
            "always_comb case (a) 2'b11: y=b; default: y=c; endcase",
            "always_comb case (a) 1'b1: y=b; default: y=c; endcase",
        ),
        (
            "VC-L2-CASE-NOT-WILDCARD",
            "always_comb case (a) 1'b?: y=b; default: y=c; endcase",
            "always_comb casez (a) 1'b?: y=b; default: y=c; endcase",
        ),
        (
            "VC-L2-CASE-REDUNDANT-DEFAULT",
            "always_comb unique case(a) 1: y=b; default: y=c; endcase",
            "always_comb case(a) 1: y=b; default: y=c; endcase",
        ),
        (
            "VC-L2-EMPTY-BODY",
            "always_comb begin if (a) ; y=b; end",
            "always_comb begin y=c; if(a) y=b; end",
        ),
        (
            "VC-L2-LOOP-VAR-MODIFIED",
            "always_comb for(int i=0; i<2; i++) begin y=b; i++; end",
            "always_comb for(int i=0; i<2; i++) begin y=b; end",
        ),
        (
            "VC-L2-UNUSED-PARAMETER",
            "localparam logic K=1'b1; assign y=a",
            "localparam logic K=1'b1; assign y=a & K",
        ),
        (
            "VC-L2-UNUSED-TYPEDEF",
            "typedef logic flag_t; assign y=a",
            "typedef logic flag_t; flag_t f; assign f=a; assign y=f",
        ),
        (
            "VC-L2-UNUSED-GENVAR",
            "genvar i; assign y=a",
            "genvar i; for (i=0;i<1;i=i+1) begin : g assign y=a; end",
        ),
        (
            "VC-L2-UNUSED-ARGUMENT",
            "function logic f(input logic arg); return a; endfunction assign y=f(b)",
            "function logic f(input logic arg); return arg; endfunction assign y=f(b)",
        ),
        (
            "VC-L2-UNUSED-SUBROUTINE",
            "function logic f(); return a; endfunction assign y=b",
            "function logic f(); return a; endfunction assign y=f()",
        ),
        (
            "VC-L2-IGNORED-RETURN",
            "function logic f(); return a; endfunction always_comb begin f(); y=b; end",
            "function logic f(); return a; endfunction always_comb y=f()",
        ),
    ] {
        let module = |body: &str| {
            format!("module unit(input logic a,b,c,d, output logic y); {body}; endmodule")
        };
        assert_rule_fires(rule, "unit", &module(bad));
        assert_rule_silent(rule, "unit", &module(good));
    }
}

#[test]
fn conversion_and_synthesis_hazards_have_positive_and_negative_rtl() {
    for (rule, bad, good) in [
        (
            "VC-L2-MULTIBIT-EDGE",
            "wire [1:0] q={a,b}; always @(posedge q) y<=d",
            "wire [1:0] q={a,b}; always @(posedge q[0]) y<=d",
        ),
        (
            "VC-L2-REVERSED-SELECT",
            "wire [1:0] q={a,b}; assign y=q[0:1]",
            "wire [1:0] q={a,b}; assign y=q[1:0]",
        ),
        (
            "VC-L2-REVERSED-RANGE",
            "wire [1:0] q={a,b}; assign y=q inside {[2:1]}",
            "wire [1:0] q={a,b}; assign y=q inside {[1:2]}",
        ),
        (
            "VC-L2-VECTOR-TO-BOOL",
            "wire [1:0] q={a,b}; assign y=q ? a : b",
            "wire [1:0] q={a,b}; assign y=(|q) ? a : b",
        ),
        (
            "VC-L2-CONDITIONAL-PRECEDENCE",
            "wire [1:0] q={a,b}; assign y=q + 2'b11 ? a : b",
            "wire [1:0] q={a,b}; assign y=(q + 2'b11) ? a : b",
        ),
        (
            "VC-L2-REDUNDANT-CAST",
            "assign y = logic'(a)",
            "assign y = a",
        ),
        (
            "VC-L2-REAL-UNDERFLOW",
            "assign y = 1e-500",
            "assign y = 1.0",
        ),
        (
            "VC-L2-NESTED-COMMENT",
            "assign y = a; /* start /* nested */",
            "assign y = a; /* comment */",
        ),
        (
            "VC-L2-DUPLICATE-ATTRIBUTE",
            "(* keep=1,keep=0 *) wire v = a; assign y=v",
            "(* keep=1 *) wire v = a; assign y=v",
        ),
        (
            "VC-L2-SELF-INITIALIZATION",
            "logic v=v; assign y=v",
            "logic v=1'b1; assign y=v",
        ),
        (
            "VC-L2-STATIC-INIT-VALUE",
            "logic v=a; assign y=v",
            "wire v=a; assign y=v",
        ),
        (
            "VC-L2-REAL-TO-INTEGER",
            "real v; always_comb begin v=a; y=v; end",
            "real v; always_comb begin v=a; y=(v>0.0); end",
        ),
        (
            "VC-L2-INTEGER-TO-REAL",
            "real v; always_comb begin v=a; y=v; end",
            "real v; always_comb begin v=real'(a); y=v; end",
        ),
        (
            "VC-L2-REAL-TO-BOOL",
            "real v; always_comb begin v=a; y=v?b:c; end",
            "real v; always_comb begin v=a; y=(v!=0.0)?b:c; end",
        ),
        (
            "VC-L2-REAL-NARROW",
            "real v; shortreal s; always_comb begin v=a; s=v; y=s; end",
            "real v,s; always_comb begin v=a; s=v; y=s; end",
        ),
        (
            "VC-L2-PACKED-ARRAY-CONVERSION",
            "wire [1:0][1:0] v; assign v={a,b,c,d}; assign y=&v",
            "wire [3:0] v; assign v={a,b,c,d}; assign y=&v",
        ),
        (
            "VC-L2-SINGLE-BIT-COUNTER",
            "always_comb begin y=a; y++; end",
            "always_comb begin y=a; y=!a; end",
        ),
        (
            "VC-L2-DUPLICATE-GENERATE-CASE",
            "generate case (1) 1: assign y=b; 1: assign y=a; endcase endgenerate",
            "generate case (1) 1: assign y=b; 0: assign y=a; endcase endgenerate",
        ),
        (
            "VC-L2-UNUSED-ASSERTION",
            "assign y=a; property p; @(posedge a) b; endproperty",
            "assign y=a; property p; @(posedge a) b; endproperty assert property (p)",
        ),
        (
            "VC-L2-REDUNDANT-VOID-CAST",
            "assign y=a; function void f(); endfunction always_comb void'(f())",
            "assign y=a; function void f(); endfunction always_comb f()",
        ),
    ] {
        let module = |body: &str| {
            format!("module unit(input logic a,b,c,d, output logic y); {body}; endmodule")
        };
        assert_rule_fires(rule, "unit", &module(bad));
        assert_rule_silent(rule, "unit", &module(good));
    }
}
