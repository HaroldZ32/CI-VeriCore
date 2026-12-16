#![forbid(unsafe_code)]

use serde_json::Value;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_m2_cli_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn libdb_compile_rule_list_soc_ci_run_and_baseline_diff_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_vericore-cli");
    let ws = temp_dir("diff_lib");

    // 1. `rule-list --format json` outputs all 108 built-in rules (L1/L2/L3/L4).
    let rl_out = Command::new(bin)
        .args(["rule-list", "--format", "json"])
        .output()
        .expect("run rule-list");
    assert!(rl_out.status.success());
    let rules: Value = serde_json::from_slice(&rl_out.stdout).expect("parse rule-list json");
    assert_eq!(rules.as_array().unwrap().len(), 108);

    // 2. `libdb-compile` compiles a synthetic Liberty `.lib` into `.libdb`.
    let lib_dir = ws.join("libs");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::write(
        lib_dir.join("tech.lib"),
        r#"
library (tech_tt) {
    cell (ICG_CELL) {
        clock_gating_integrated_cell : latch_posedge_precontrol;
        pg_pin (VDD) { pg_type : primary_power; }
        pin (CK)  { direction : input; clock : true; clock_gate_clock_pin : true; }
        pin (EN)  { direction : input; clock_gate_enable_pin : true; }
        pin (GCK) { direction : output; clock_gate_out_pin : true; }
    }
}
"#,
    )
    .unwrap();
    let libdb_path = ws.join("tech.libdb");
    let comp_out = Command::new(bin)
        .args(["libdb-compile", "--lib-dir"])
        .arg(&lib_dir)
        .arg("--out")
        .arg(&libdb_path)
        .output()
        .expect("run libdb-compile");
    assert!(
        comp_out.status.success(),
        "libdb-compile failed: {}",
        String::from_utf8_lossy(&comp_out.stderr)
    );
    assert!(String::from_utf8_lossy(&comp_out.stdout).contains("cells=1 icgs=1"));
    assert!(libdb_path.exists());
    let binary_path = ws.join("tech-binary.libdb");
    let binary = Command::new(bin)
        .args(["libdb-compile", "--binary", "--lib-dir"])
        .arg(&lib_dir)
        .arg("--out")
        .arg(&binary_path)
        .output()
        .unwrap();
    assert!(
        binary.status.success(),
        "{}",
        String::from_utf8_lossy(&binary.stderr)
    );
    assert_ne!(
        fs::read(&libdb_path).unwrap(),
        fs::read(&binary_path).unwrap()
    );
    assert_eq!(
        vericore_libdb::LibDb::load_libdb(&libdb_path).unwrap(),
        vericore_libdb::LibDb::load_libdb(&binary_path).unwrap()
    );

    // 3. `ci-run` with `--libdb`, `--sgdc`, `--allow-blackbox`, `--summary-md`, `--json-out`, `--sarif-out`.
    let rtl_path = ws.join("design.sv");
    fs::write(
        &rtl_path,
        r#"module design_top (
    input  logic       clk,
    input  logic       rst_n,
    input  logic       en,
    input  logic [7:0] a,
    output logic [3:0] y,
    output logic       q
);
    logic gclk;
    logic pll_out;
    ICG_CELL u_icg (.CK(clk), .EN(en), .GCK(gclk));
    MISSING_ANALOG_IP u_ip (.REF(gclk), .OUT(pll_out));
    assign y = a;
    always_ff @(posedge gclk or negedge rst_n) begin
        if (!rst_n) q <= 1'b0;
        else q <= pll_out;
    end
endmodule
"#,
    )
    .unwrap();
    let fl_path = ws.join("chip.f");
    fs::write(&fl_path, "design.sv\n--top design_top\n").unwrap();
    let sgdc_path = ws.join("chip.sgdc");
    fs::write(
        &sgdc_path,
        "current_design design_top\nclock -name clk -period 2.0\n",
    )
    .unwrap();

    let vc_json = ws.join("out/vc.json");
    let vc_sarif = ws.join("out/vc.sarif.json");
    let vc_md = ws.join("out/summary.md");
    let ci_out = Command::new(bin)
        .args(["ci-run", "--filelist"])
        .arg(&fl_path)
        .arg("--libdb")
        .arg(&libdb_path)
        .arg("--sgdc")
        .arg(&sgdc_path)
        .arg("--allow-blackbox")
        .arg("--json-out")
        .arg(&vc_json)
        .arg("--sarif-out")
        .arg(&vc_sarif)
        .arg("--summary-md")
        .arg(&vc_md)
        .output()
        .expect("run ci-run");
    assert!(
        ci_out.status.success(),
        "ci-run --allow-blackbox should succeed (warnings only): stdout={} stderr={}",
        String::from_utf8_lossy(&ci_out.stdout),
        String::from_utf8_lossy(&ci_out.stderr)
    );
    assert!(vc_md.exists());
    let md_text = fs::read_to_string(&vc_md).unwrap();
    assert!(md_text.contains("VC-L2-WIDTH-TRUNC"));
    assert!(md_text.contains("VC-L3-UNRESOLVED-BBOX"));

    // 4. `baseline-diff` against a synthetic moresimple.rpt-style external baseline report.
    let base_rpt = ws.join("moresimple.rpt");
    fs::write(
        &base_rpt,
        "# Synthetic external baseline report\n\
         ============================================================\n\
         [1] W164a          Warning  rtl/design.sv  13  10  LHS width (4) smaller than RHS (8)\n\
         2   ErrorAnalyzeBBox Warning rtl/design.sv 12  10  Unresolved module MISSING_ANALOG_IP\n\
         [3] CustomLegacy99 Warning  rtl/design.sv  5   1   Some unmapped vendor rule\n",
    )
    .unwrap();
    let diff_md = ws.join("out/diff.md");
    let diff_json = ws.join("out/diff.json");
    let diff_out = Command::new(bin)
        .args(["baseline-diff", "--vericore-json"])
        .arg(&vc_json)
        .arg("--baseline")
        .arg(&base_rpt)
        .arg("--markdown-out")
        .arg(&diff_md)
        .arg("--json-out")
        .arg(&diff_json)
        .output()
        .expect("run baseline-diff");
    assert!(
        diff_out.status.success(),
        "baseline-diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_val: Value = serde_json::from_str(&fs::read_to_string(&diff_json).unwrap()).unwrap();
    assert_eq!(diff_val["matched_count"], 2);
    assert_eq!(diff_val["baseline_unmapped_findings"], 1);
    assert_eq!(diff_val["unmapped_baseline_rules"]["CustomLegacy99"], 1);
    assert!(
        fs::read_to_string(&diff_md)
            .unwrap()
            .contains("VC-L2-WIDTH-TRUNC")
    );

    // 5. `baseline-diff` also works against SARIF 2.1.0 baseline (comparing vc_sarif to itself -> 100% match!).
    let sarif_diff_out = Command::new(bin)
        .args(["baseline-diff", "--vericore-sarif"])
        .arg(&vc_sarif)
        .arg("--baseline")
        .arg(&vc_sarif)
        .output()
        .expect("run sarif self-diff");
    assert!(sarif_diff_out.status.success());
    assert!(
        String::from_utf8_lossy(&sarif_diff_out.stdout).contains("precision=100.0% recall=100.0%")
    );

    let _ = fs::remove_dir_all(&ws);
}
