#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use vericore_graph::{DesignGraph, GraphBuildOptions};
use vericore_ir::{LintIlm, ModuleIr, fnv1a_64};
use vericore_libdb::LibDb;
use vericore_rules::{PolicyConfig, RuleEngine, RuleFinding};
use vericore_sgdc::ConstraintSet;
use vericore_slang_bridge::{ChildStubInput, SandboxElabRequest, SlangSession};

fn eval_design(
    modules: &[(&str, &str)],
    lib_db: Option<&LibDb>,
    constraints: Option<&ConstraintSet>,
    tops: &[&str],
    policy: PolicyConfig,
) -> Vec<RuleFinding> {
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

    let opts = GraphBuildOptions {
        max_logic_depth: policy.max_logic_depth,
        ..GraphBuildOptions::default()
    };
    let top_vec: Vec<String> = tops.iter().map(|s| (*s).to_string()).collect();
    let graph = DesignGraph::build(&irs, &ilms, lib_db, constraints, &sources, &top_vec, &opts);

    let engine = RuleEngine::new(policy);
    let mut findings = Vec::new();
    for ir in irs.values() {
        let src = sources.get(&ir.source_file).map(String::as_str);
        findings.extend(engine.evaluate_module(ir, src));
    }
    findings.extend(engine.evaluate_design_l3(&graph, &sources));
    findings
}

fn has_rule(findings: &[RuleFinding], id: &str) -> bool {
    findings.iter().any(|f| f.rule_id == id)
}

#[test]
fn l3_connectivity_loop_bbox_dont_use_and_depth_pos_neg() {
    let lib_text = r#"
library (r_lib) {
    cell (OLD_BUF) {
        dont_use : true;
        pin (A) { direction : input; }
        pin (Z) { direction : output; function : "A"; }
    }
    cell (GOOD_BUF) {
        pin (A) { direction : input; }
        pin (Z) { direction : output; function : "A"; }
    }
    cell (TIE_ZERO) {
        pin (Z) { direction : output; function : "0"; }
    }
}
"#;
    let mut lib_db = LibDb::new();
    lib_db.merge_library(LibDb::parse_lib_str("r.lib", lib_text).unwrap());

    // 41. VC-L3-COMB-LOOP pos vs neg
    let pos_loop = eval_design(
        &[(
            "m_loop",
            "module m_loop(input logic e, output logic y);\n  logic a, b;\n  assign a = e & b;\n  assign b = ~a;\n  assign y = b;\nendmodule\n",
        )],
        None,
        None,
        &["m_loop"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_loop, "VC-L3-COMB-LOOP"));
    let neg_loop = eval_design(
        &[(
            "m_noloop",
            "module m_noloop(input logic e, output logic [1:0] v);\n  assign v[0] = e;\n  assign v[1] = v[0];\nendmodule\n",
        )],
        None,
        None,
        &["m_noloop"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_loop, "VC-L3-COMB-LOOP"));

    // 42. VC-L3-HIER-MULTI-DRIVEN pos vs neg
    let child_drv = "module c_drv(input logic a, output logic y); assign y = a; endmodule\n";
    let pos_md = eval_design(
        &[
            ("c_drv", child_drv),
            (
                "top_md",
                "module top_md(input logic a, input logic b, output logic y);\n  logic shared_w;\n  c_drv u1(.a(a), .y(shared_w));\n  c_drv u2(.a(b), .y(shared_w));\n  assign y = shared_w;\nendmodule\n",
            ),
        ],
        None,
        None,
        &["top_md"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_md, "VC-L3-HIER-MULTI-DRIVEN"));
    let neg_md = eval_design(
        &[
            ("c_drv", child_drv),
            (
                "top_ok",
                "module top_ok(input logic a, output logic y);\n  logic w;\n  c_drv u1(.a(a), .y(w));\n  assign y = w;\nendmodule\n",
            ),
        ],
        None,
        None,
        &["top_ok"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_md, "VC-L3-HIER-MULTI-DRIVEN"));

    // 43. VC-L3-UNDRIVEN-IN-TERM & 44. VC-L3-UNLOADED-OUT-TERM pos vs neg
    let pos_terms = eval_design(
        &[
            ("c_drv", child_drv),
            (
                "top_terms",
                "module top_terms;\n  logic float_in;\n  logic dead_out;\n  c_drv u1(.a(float_in), .y(dead_out));\nendmodule\n",
            ),
        ],
        None,
        None,
        &["top_terms"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_terms, "VC-L3-UNDRIVEN-IN-TERM"));
    assert!(has_rule(&pos_terms, "VC-L3-UNLOADED-OUT-TERM"));
    assert!(!has_rule(&neg_md, "VC-L3-UNDRIVEN-IN-TERM"));
    assert!(!has_rule(&neg_md, "VC-L3-UNLOADED-OUT-TERM"));

    // 45. VC-L3-UNRESOLVED-BBOX pos vs SGDC-declared neg
    let pos_bbox = eval_design(
        &[(
            "top_bb",
            "module top_bb(input logic a, output logic y);\n  MYSTERY_IP u_m(.a(a), .y(y));\nendmodule\n",
        )],
        None,
        None,
        &["top_bb"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_bbox, "VC-L3-UNRESOLVED-BBOX"));
    let sgdc_bb = ConstraintSet::parse_str("bb.sgdc", "blackbox -module MYSTERY_IP\n").unwrap();
    let neg_bbox = eval_design(
        &[(
            "top_bb",
            "module top_bb(input logic a, output logic y);\n  MYSTERY_IP u_m(.a(a), .y(y));\nendmodule\n",
        )],
        None,
        Some(&sgdc_bb),
        &["top_bb"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_bbox, "VC-L3-UNRESOLVED-BBOX"));

    // 46. VC-L3-LIB-DONT-USE pos vs neg
    let pos_du = eval_design(
        &[(
            "top_du",
            "module top_du(input logic a, output logic y);\n  OLD_BUF u_b(.A(a), .Z(y));\nendmodule\n",
        )],
        Some(&lib_db),
        None,
        &["top_du"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_du, "VC-L3-LIB-DONT-USE"));
    let neg_du = eval_design(
        &[(
            "top_good",
            "module top_good(input logic a, output logic y);\n  GOOD_BUF u_b(.A(a), .Z(y));\nendmodule\n",
        )],
        Some(&lib_db),
        None,
        &["top_good"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_du, "VC-L3-LIB-DONT-USE"));

    // 47. VC-L3-LOGIC-DEPTH pos (budget=2) vs neg (default budget=32)
    let depth_sv = "module deep_m(input logic a, output logic y);\n  logic w1, w2, w3;\n  assign w1 = ~a;\n  assign w2 = ~w1;\n  assign w3 = ~w2;\n  assign y = ~w3;\nendmodule\n";
    let tight = PolicyConfig {
        max_logic_depth: 2,
        ..PolicyConfig::default()
    };
    let pos_depth = eval_design(&[("deep_m", depth_sv)], None, None, &["deep_m"], tight);
    assert!(has_rule(&pos_depth, "VC-L3-LOGIC-DEPTH"));
    let neg_depth = eval_design(
        &[("deep_m", depth_sv)],
        None,
        None,
        &["deep_m"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_depth, "VC-L3-LOGIC-DEPTH"));

    // 55. VC-L3-CONST-FLOP pos (from TIE_ZERO cell) vs neg
    let pos_cf = eval_design(
        &[(
            "top_cf",
            "module top_cf(input logic clk, input logic rst_n, output logic q);\n  logic tied;\n  TIE_ZERO u_t(.Z(tied));\n  always_ff @(posedge clk or negedge rst_n) begin\n    if (!rst_n) q <= 1'b0;\n    else q <= tied;\n  end\nendmodule\n",
        )],
        Some(&lib_db),
        None,
        &["top_cf"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_cf, "VC-L3-CONST-FLOP"));
    let neg_cf = eval_design(
        &[(
            "top_ncf",
            "module top_ncf(input logic clk, input logic rst_n, input logic d, output logic q);\n  always_ff @(posedge clk or negedge rst_n) begin\n    if (!rst_n) q <= 1'b0;\n    else q <= d;\n  end\nendmodule\n",
        )],
        Some(&lib_db),
        None,
        &["top_ncf"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_cf, "VC-L3-CONST-FLOP"));
}

#[test]
fn l3_clock_reset_hygiene_7_rules_pos_neg() {
    // 48-54 positive case
    let bad_cr = r#"
module cr_bad (
    input  logic clk,
    input  logic rst_n,
    input  logic rst_b,
    input  logic en,
    input  logic d,
    output logic q_data,
    output logic q_gated,
    output logic q_rip,
    output logic q_glitch,
    output logic rst_mix_out
);
    logic gclk, div_clk, rst_comb;
    assign gclk = clk & en;
    assign rst_comb = rst_n & rst_b;
    assign rst_mix_out = rst_n ^ d;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) q_data <= 1'b0;
        else q_data <= clk ^ d;
    end
    always_ff @(posedge gclk or posedge rst_n) begin
        if (rst_n) q_gated <= 1'b0;
        else q_gated <= d;
    end
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) div_clk <= 1'b0;
        else div_clk <= ~div_clk;
    end
    always_ff @(posedge div_clk) begin
        q_rip <= d;
    end
    always_ff @(posedge clk or negedge rst_comb) begin
        if (!rst_comb) q_glitch <= 1'b0;
        else q_glitch <= d;
    end
endmodule
"#;
    let pos = eval_design(
        &[("cr_bad", bad_cr)],
        None,
        None,
        &["cr_bad"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos, "VC-L3-CLK-AS-DATA"));
    assert!(has_rule(&pos, "VC-L3-RST-AS-DATA"));
    assert!(has_rule(&pos, "VC-L3-GATED-CLK-NON-ICG"));
    assert!(has_rule(&pos, "VC-L3-RIPPLE-CLK"));
    assert!(has_rule(&pos, "VC-L3-RST-COMB-GLITCH"));
    assert!(has_rule(&pos, "VC-L3-FLOP-NO-RESET"));
    assert!(has_rule(&pos, "VC-L3-MIXED-RST-POLARITY"));

    // Clean negative case: none of 48-54 fire.
    let clean_cr = r#"
module cr_clean (
    input  logic clk,
    input  logic rst_n,
    input  logic d,
    output logic q
);
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) q <= 1'b0;
        else q <= d;
    end
endmodule
"#;
    let neg = eval_design(
        &[("cr_clean", clean_cr)],
        None,
        None,
        &["cr_clean"],
        PolicyConfig::default(),
    );
    for id in [
        "VC-L3-CLK-AS-DATA",
        "VC-L3-RST-AS-DATA",
        "VC-L3-GATED-CLK-NON-ICG",
        "VC-L3-RIPPLE-CLK",
        "VC-L3-RST-COMB-GLITCH",
        "VC-L3-FLOP-NO-RESET",
        "VC-L3-MIXED-RST-POLARITY",
    ] {
        assert!(!has_rule(&neg, id), "clean module must not fire {id}");
    }
}

#[test]
fn l2_xprop_and_consistency_5_rules_pos_neg() {
    // 56. VC-L2-SYNTH-OFF-PRAGMA
    let pos_pragma = eval_design(
        &[(
            "m_p",
            "module m_p(input logic a, output logic y);\n  // synopsys translate_off\n  assign y = a;\nendmodule\n",
        )],
        None,
        None,
        &["m_p"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_pragma, "VC-L2-SYNTH-OFF-PRAGMA"));
    let neg_pragma = eval_design(
        &[(
            "m_np",
            "module m_np(input logic a, output logic y);\n  // normal comment\n  assign y = a;\nendmodule\n",
        )],
        None,
        None,
        &["m_np"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_pragma, "VC-L2-SYNTH-OFF-PRAGMA"));

    // 57. VC-L2-CASEZ-WITH-X
    let pos_cz = eval_design(
        &[(
            "m_cz",
            "module m_cz(input logic [1:0] s, output logic y);\n  always_comb begin\n    casez (s)\n      2'b1x: y = 1'b1;\n      default: y = 1'b0;\n    endcase\n  end\nendmodule\n",
        )],
        None,
        None,
        &["m_cz"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_cz, "VC-L2-CASEZ-WITH-X"));
    let neg_cz = eval_design(
        &[(
            "m_ncz",
            "module m_ncz(input logic [1:0] s, output logic y);\n  always_comb begin\n    casez (s)\n      2'b1?: y = 1'b1;\n      default: y = 1'b0;\n    endcase\n  end\nendmodule\n",
        )],
        None,
        None,
        &["m_ncz"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_cz, "VC-L2-CASEZ-WITH-X"));

    // 58. VC-L2-TWO-STATE-PORT
    let pos_2s = eval_design(
        &[(
            "m_2s",
            "module m_2s(input bit [3:0] a, output logic [3:0] y);\n  assign y = a;\nendmodule\n",
        )],
        None,
        None,
        &["m_2s"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_2s, "VC-L2-TWO-STATE-PORT"));
    let neg_2s = eval_design(
        &[(
            "m_4s",
            "module m_4s(input logic [3:0] a, output logic [3:0] y);\n  assign y = a;\nendmodule\n",
        )],
        None,
        None,
        &["m_4s"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_2s, "VC-L2-TWO-STATE-PORT"));

    // 59. VC-L2-X-COMPARISON
    let pos_xc = eval_design(
        &[(
            "m_xc",
            "module m_xc(input logic a, output logic y);\n  assign y = (a == 1'bx) ? 1'b1 : 1'b0;\nendmodule\n",
        )],
        None,
        None,
        &["m_xc"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_xc, "VC-L2-X-COMPARISON"));
    let neg_xc = eval_design(
        &[(
            "m_nxc",
            "module m_nxc(input logic a, output logic y);\n  assign y = (a == 1'b1) ? 1'b1 : 1'b0;\nendmodule\n",
        )],
        None,
        None,
        &["m_nxc"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_xc, "VC-L2-X-COMPARISON"));

    // 60. VC-L2-SENSITIVITY-LIST
    let pos_sl = eval_design(
        &[(
            "m_sl",
            "module m_sl(input logic a, input logic b, output logic y);\n  always @(a) begin\n    y = a & b;\n  end\nendmodule\n",
        )],
        None,
        None,
        &["m_sl"],
        PolicyConfig::default(),
    );
    assert!(has_rule(&pos_sl, "VC-L2-SENSITIVITY-LIST"));
    let neg_sl = eval_design(
        &[(
            "m_nsl",
            "module m_nsl(input logic a, input logic b, output logic y);\n  always @(a or b) begin\n    y = a & b;\n  end\nendmodule\n",
        )],
        None,
        None,
        &["m_nsl"],
        PolicyConfig::default(),
    );
    assert!(!has_rule(&neg_sl, "VC-L2-SENSITIVITY-LIST"));
}
