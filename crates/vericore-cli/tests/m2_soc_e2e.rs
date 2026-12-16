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
        "vericore_m2_soc_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn multi_hierarchy_soc_smoke_with_liberty_sgdc_case_analysis_and_blackbox() {
    let bin = env!("CARGO_BIN_EXE_vericore-cli");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/soc-smoke");
    let work = temp_dir("soc_smoke");

    // 1. Copy clean-room `.liberty.txt` to a temp `.lib` and compile into `.libdb`.
    let tmp_lib = work.join("synth_stdcells.lib");
    let tmp_libdb = work.join("synth_stdcells.libdb");
    fs::copy(fixture.join("tech/synth_stdcells.liberty.txt"), &tmp_lib).expect("copy liberty");

    let compile_out = Command::new(bin)
        .args(["libdb-compile", "--lib"])
        .arg(&tmp_lib)
        .arg("--out")
        .arg(&tmp_libdb)
        .output()
        .expect("run libdb-compile");
    assert!(
        compile_out.status.success(),
        "libdb-compile failed: {}",
        String::from_utf8_lossy(&compile_out.stderr)
    );
    assert!(String::from_utf8_lossy(&compile_out.stdout).contains("cells=2 icgs=1"));

    // 2. Run `ci-run` on `soc-smoke/chip.f` with `--libdb`, `--sgdc`, `--jobs 2`.
    let sarif_out = work.join("out/soc.sarif.json");
    let json_out = work.join("out/soc.json");
    let md_out = work.join("out/soc.md");

    let run_out = Command::new(bin)
        .args(["ci-run", "--filelist"])
        .arg(fixture.join("chip.f"))
        .arg("--libdb")
        .arg(&tmp_libdb)
        .arg("--sgdc")
        .arg(fixture.join("constraints/soc.sgdc"))
        .arg("--jobs")
        .arg("2")
        .arg("--cache-dir")
        .arg(work.join("cache"))
        .arg("--sarif-out")
        .arg(&sarif_out)
        .arg("--json-out")
        .arg(&json_out)
        .arg("--summary-md")
        .arg(&md_out)
        .output()
        .expect("run soc ci-run");

    assert!(
        run_out.status.success(),
        "soc-smoke ci-run must pass with 0 errors: stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    let report: Value =
        serde_json::from_str(&fs::read_to_string(&json_out).expect("read json")).unwrap();
    assert_eq!(report["total_modules"], 5);
    assert_eq!(report["active_errors"], 0);
    assert_eq!(report["lib_stats"]["cells"], 2);
    assert_eq!(report["constraint_summary"]["case_analyses"], 1);
    assert_eq!(report["constraint_summary"]["blackboxes"], 1);

    let findings = report["findings"].as_array().expect("findings array");
    // SGDC `set_case_analysis -name scan_mode_i -value 0` must suppress CombLoop.
    assert!(
        !findings
            .iter()
            .any(|f| f["finding"]["rule_id"] == "VC-L3-COMB-LOOP"),
        "scan_mode_i=0 must suppress false CombLoop: {findings:?}"
    );
    // Approved Liberty ICG `ICG_STD` must NOT trigger VC-L3-GATED-CLK-NON-ICG.
    assert!(
        !findings
            .iter()
            .any(|f| f["finding"]["rule_id"] == "VC-L3-GATED-CLK-NON-ICG"),
        "ICG_STD must not trigger non-ICG gated clock: {findings:?}"
    );
    // SGDC-declared blackbox `PLL_ANALOG_MACRO` must NOT trigger VC-L3-UNRESOLVED-BBOX.
    assert!(
        !findings
            .iter()
            .any(|f| f["finding"]["rule_id"] == "VC-L3-UNRESOLVED-BBOX"),
        "declared blackbox must not trigger unresolved bbox: {findings:?}"
    );

    // SARIF 2.1.0 and Markdown summary generated cleanly.
    let sarif: Value =
        serde_json::from_str(&fs::read_to_string(&sarif_out).expect("read sarif")).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        108
    );
    assert!(
        fs::read_to_string(&md_out)
            .unwrap()
            .contains("CI-VeriCore RTL Lint Summary")
    );

    let _ = fs::remove_dir_all(&work);
}
