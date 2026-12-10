use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_ir::VcIlmArchive;
use vericore_waiver::WaiverFile;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vericore_cli_m4_{tag}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/m4-vcilm-vhdl")
}

#[test]
fn m4_vcilm_hierarchical_export_top_integration_waiver_promotion_and_mixed_vhdl_e2e() {
    let cli = env!("CARGO_BIN_EXE_vericore-cli");
    let work = temp_dir("vcilm_vhdl_flow");
    let fix = fixture_root();

    let vcilm_path = work.join("ilms/subsys_top.vcilm");
    let export_json = work.join("export_summary.json");

    // 1. Export hierarchical `.vcilm` from 2-level `subsys_top` (+ embedded block waiver).
    let exp_out = Command::new(cli)
        .args([
            "ilm-export",
            "--filelist",
            &fix.join("subsys/subsys.f").to_string_lossy(),
            "--module",
            "subsys_top",
            "--waivers",
            &fix.join("subsys/subsys.vcw.toml").to_string_lossy(),
            "--cache-dir",
            &work.join("cache_subsys").to_string_lossy(),
            "--out",
            &vcilm_path.to_string_lossy(),
            "--json-out",
            &export_json.to_string_lossy(),
        ])
        .output()
        .expect("run ilm-export");
    assert!(
        exp_out.status.success(),
        "ilm-export failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&exp_out.stdout),
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert!(vcilm_path.is_file());

    // Verify `.vcilm` integrity, transitive multi-level feedthroughs, clock/reset propagation,
    // constant output propagation, and embedded waivers.
    let archive = VcIlmArchive::load_from_path(&vcilm_path).expect("load & validate .vcilm");
    assert_eq!(archive.module_name, "subsys_top");
    assert_eq!(archive.metadata.abstracted_module_count, 2);
    assert_eq!(archive.waivers.len(), 1);
    assert!(
        archive
            .ilm
            .feedthroughs
            .iter()
            .any(|ft| ft.in_port == "data_i"
                && ft.out_port == "data_o"
                && ft.in_lsb == 0
                && ft.in_msb == 3
                && ft.out_lsb == 0
                && ft.out_msb == 3),
        "expected bit-exact transitive [3:0] feedthrough in .vcilm, got: {:?}",
        archive.ilm.feedthroughs
    );
    assert!(
        !archive
            .ilm
            .feedthroughs
            .iter()
            .any(|ft| ft.in_port == "data_i" && ft.out_port == "data_o" && ft.out_msb >= 4),
        "registered upper bits [7:4] must NOT appear as combinational feedthroughs: {:?}",
        archive.ilm.feedthroughs
    );
    assert!(
        archive
            .ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "clk_i"),
        "clk_i must propagate upward from leaf_comb flop into .vcilm"
    );
    assert!(
        archive
            .ilm
            .clock_reset_roles
            .iter()
            .any(|r| r.port_name == "rst_ni"),
        "rst_ni must propagate upward from leaf_comb flop into .vcilm"
    );
    assert!(
        archive
            .ilm
            .const_outputs
            .iter()
            .any(|c| c.port_name == "status_const_o"),
        "status_const_o must propagate upward from leaf_comb.tie_const into .vcilm"
    );

    // 2. Top-level CLEAN integration: loads ONLY `subsys_top.vcilm` (NO subsys_top.sv or leaf_comb.sv!)
    //    + mixed-language VHDL `vhdl_filter.vhd` + automatic Block->Top waiver promotion!
    let clean_json = work.join("top_clean.json");
    let promoted_waivers = work.join("top_promoted.vcw.toml");
    let clean_out = Command::new(cli)
        .args([
            "ci-run",
            "--filelist",
            &fix.join("top/top_clean.f").to_string_lossy(),
            "--vcilm-dir",
            &work.join("ilms").to_string_lossy(),
            "--cache-dir",
            &work.join("cache_clean").to_string_lossy(),
            "--promoted-waivers-out",
            &promoted_waivers.to_string_lossy(),
            "--json-out",
            &clean_json.to_string_lossy(),
        ])
        .output()
        .expect("run ci-run top_clean");
    assert!(
        clean_out.status.success(),
        "top_clean ci-run failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let clean_rep: Value = serde_json::from_str(&fs::read_to_string(&clean_json).unwrap()).unwrap();
    assert_eq!(
        clean_rep["total_modules"], 2,
        "ONLY top_clean (SV) and vhdl_filter (VHDL) should be elaborated; subsys_top & leaf_comb come from .vcilm!"
    );
    assert_eq!(clean_rep["abstracted_modules"], 1);
    assert_eq!(clean_rep["vhdl_entities"], 1);
    assert_eq!(clean_rep["promoted_vcilm_waivers"], 1);
    assert_eq!(clean_rep["active_errors"], 0);
    let clean_findings = clean_rep["findings"].as_array().unwrap();
    assert!(
        !clean_findings
            .iter()
            .any(|f| f["finding"]["rule_id"] == "VC-L3-COMB-LOOP"),
        "safe [7:4] registered feedback through .vcilm must NOT produce false CombLoop: {clean_findings:#?}"
    );
    assert!(
        !clean_findings
            .iter()
            .any(|f| f["finding"]["rule_id"] == "VC-L3-UNRESOLVED-BBOX"),
        "both .vcilm module and VHDL entity must resolve cleanly: {clean_findings:#?}"
    );

    // Verify promoted waiver replaced leading `subsys_top.` with `top_clean.u_sub0.` cleanly!
    let promo_wf = WaiverFile::load_from_path(&promoted_waivers).expect("load promoted waivers");
    assert_eq!(promo_wf.waivers.len(), 1);
    assert_eq!(
        promo_wf.waivers[0].hier_path,
        "top_clean.u_sub0.u_leaf.status_reg"
    );
    assert_eq!(
        promo_wf.waivers[0].id,
        "WVR-SUBSYS-CONST-1@top_clean.u_sub0"
    );

    // 3. Top-level BUGGY integration: verifies ZERO accuracy loss across `.vcilm` & SV<->VHDL boundaries!
    let buggy_json = work.join("top_buggy.json");
    let buggy_out = Command::new(cli)
        .args([
            "ci-run",
            "--filelist",
            &fix.join("top/top_buggy.f").to_string_lossy(),
            "--vcilm",
            &vcilm_path.to_string_lossy(),
            "--cache-dir",
            &work.join("cache_buggy").to_string_lossy(),
            "--json-out",
            &buggy_json.to_string_lossy(),
        ])
        .output()
        .expect("run ci-run top_buggy");
    assert!(
        buggy_json.is_file(),
        "stderr={}",
        String::from_utf8_lossy(&buggy_out.stderr)
    );
    let buggy_rep: Value = serde_json::from_str(&fs::read_to_string(&buggy_json).unwrap()).unwrap();
    let buggy_findings = buggy_rep["findings"].as_array().unwrap();
    let has_rule = |rule: &str| {
        buggy_findings
            .iter()
            .any(|f| f["finding"]["rule_id"] == rule)
    };
    let comb_loop_count = buggy_findings
        .iter()
        .filter(|f| f["finding"]["rule_id"] == "VC-L3-COMB-LOOP")
        .count();

    assert!(
        comb_loop_count >= 2,
        "expected >=2 cross-boundary VC-L3-COMB-LOOP findings (one through .vcilm, one through VHDL), got {comb_loop_count}: {buggy_findings:#?}"
    );
    assert!(
        has_rule("VC-L3-CONST-FLOP"),
        "expected VC-L3-CONST-FLOP from .vcilm propagated constant output: {buggy_findings:#?}"
    );
    assert!(
        has_rule("VC-L3-GATED-CLK-NON-ICG"),
        "expected VC-L3-GATED-CLK-NON-ICG from .vcilm propagated clock role: {buggy_findings:#?}"
    );
    assert!(
        has_rule("VC-L2-PORT-WIDTH-EXPAND"),
        "expected VC-L2-PORT-WIDTH-EXPAND across SV <-> VHDL boundary: {buggy_findings:#?}"
    );

    let _ = fs::remove_dir_all(&work);
}
