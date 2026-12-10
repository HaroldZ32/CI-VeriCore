#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_cli_e2e_{label}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn cli_check_fails_on_cold_and_warm_broken_rtl_and_zero_module_unparseable_rtl() {
    let bin = env!("CARGO_BIN_EXE_vericore-cli");
    let ws = make_temp_dir("check_diags");

    // 1. Broken RTL with valid module header: cold miss AND warm cache hit must both fail non-zero.
    let broken_sv = ws.join("broken.sv");
    fs::write(
        &broken_sv,
        "module broken(\n  input logic a,\n  output logic y\n);\n  assign y = missing_sig;\nendmodule\n",
    )
    .unwrap();
    let err_f = ws.join("err.f");
    fs::write(&err_f, "broken.sv\n").unwrap();
    let err_cache = ws.join("err_cache");

    let cold_out = Command::new(bin)
        .args(["check", "--filelist"])
        .arg(&err_f)
        .arg("--cache-dir")
        .arg(&err_cache)
        .output()
        .expect("run cli check cold");
    assert!(
        !cold_out.status.success(),
        "cold check on broken RTL must fail: stdout={}",
        String::from_utf8_lossy(&cold_out.stdout)
    );
    let cold_stdout = String::from_utf8_lossy(&cold_out.stdout);
    assert!(cold_stdout.contains("cache_misses=1"));
    assert!(!cold_stdout.contains("errors=0"));

    let warm_out = Command::new(bin)
        .args(["check", "--filelist"])
        .arg(&err_f)
        .arg("--cache-dir")
        .arg(&err_cache)
        .output()
        .expect("run cli check warm");
    assert!(
        !warm_out.status.success(),
        "warm check on cached broken RTL must still fail: stdout={}",
        String::from_utf8_lossy(&warm_out.stdout)
    );
    let warm_stdout = String::from_utf8_lossy(&warm_out.stdout);
    assert!(warm_stdout.contains("cache_hits=1 cache_misses=0"));
    assert!(!warm_stdout.contains("errors=0"));

    // 2. Unparseable RTL yielding 0 declared modules must fail non-zero.
    let unparse_sv = ws.join("unparse.sv");
    fs::write(&unparse_sv, "module ??? ;;; (((\n").unwrap();
    let unparse_f = ws.join("unparse.f");
    fs::write(&unparse_f, "unparse.sv\n").unwrap();

    let unparse_out = Command::new(bin)
        .args(["check", "--filelist"])
        .arg(&unparse_f)
        .arg("--cache-dir")
        .arg(ws.join("unparse_cache"))
        .output()
        .expect("run cli check unparseable");
    assert!(
        !unparse_out.status.success(),
        "check on 0-module unparseable RTL must fail: stdout={}",
        String::from_utf8_lossy(&unparse_out.stdout)
    );
    let unparse_stdout = String::from_utf8_lossy(&unparse_out.stdout);
    assert!(unparse_stdout.contains("modules=0"));
    assert!(!unparse_stdout.contains("errors=0"));

    // 3. Clean 100-module fixture passes on both cold and warm runs.
    let bench_f = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/bench-100mod/filelist.f");
    let bench_cache = ws.join("bench_cache");

    let bench_cold = Command::new(bin)
        .args(["check", "--filelist"])
        .arg(&bench_f)
        .arg("--cache-dir")
        .arg(&bench_cache)
        .output()
        .expect("run cli check bench cold");
    assert!(
        bench_cold.status.success(),
        "bench-100mod cold check must pass: stderr={}",
        String::from_utf8_lossy(&bench_cold.stderr)
    );
    assert!(String::from_utf8_lossy(&bench_cold.stdout).contains("errors=0"));

    let bench_warm = Command::new(bin)
        .args(["check", "--filelist"])
        .arg(&bench_f)
        .arg("--cache-dir")
        .arg(&bench_cache)
        .output()
        .expect("run cli check bench warm");
    assert!(
        bench_warm.status.success(),
        "bench-100mod warm check must pass: stderr={}",
        String::from_utf8_lossy(&bench_warm.stderr)
    );
    let bench_warm_stdout = String::from_utf8_lossy(&bench_warm.stdout);
    assert!(bench_warm_stdout.contains("cache_hits=100 cache_misses=0 errors=0"));

    let _ = fs::remove_dir_all(&ws);
}
