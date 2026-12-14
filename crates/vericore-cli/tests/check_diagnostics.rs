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

#[test]
fn shared_filelist_skips_opaque_sources_and_preserves_real_errors() {
    let ws = make_temp_dir("shared_filelist");
    let filelist = ws.join("chip.f");
    let report = ws.join("report.json");
    let top = ws.join("top.sv");
    fs::write(&top, "module top; ENC_IP u_ip(); endmodule\n").unwrap();
    fs::write(ws.join("ENC_IP.v"), [0xff, 0xfe, 0x81]).unwrap();
    fs::write(ws.join("nul.sv"), b"abc\0def").unwrap();
    fs::write(ws.join("ip.f"), "-v ENC_IP.v\nnul.sv\n").unwrap();
    fs::write(
        ws.join("payload.v"),
        "// vendor IP\n`pragma protect begin_protected\n@@@\n`pragma protect end_protected\n",
    )
    .unwrap();
    let mut files = "top.sv\n-F ip.f\n./ENC_IP.v\npayload.v\n".to_owned();
    // Exceed the parallel parsing threshold and place good files after the opaque inputs.
    for i in 0..16 {
        fs::write(
            ws.join(format!("m{i}.v")),
            format!("module m{i}; endmodule\n"),
        )
        .unwrap();
        files.push_str(&format!("m{i}.v\n"));
    }
    fs::write(&filelist, &files).unwrap();
    let run = |command: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_vericore-cli"))
            .args([command, "--filelist"])
            .arg(&filelist)
            .arg("--json-out")
            .arg(&report)
            .args(args)
            .output()
            .unwrap()
    };
    for (command, jobs) in [("check", "1"), ("ci-run", "4")] {
        let out = run(command, &["--jobs", jobs]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        assert_eq!(json["total_modules"], 17);
        assert_eq!(json["active_errors"], 0);
        let skipped: Vec<_> = json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| &entry["finding"])
            .filter(|f| f["rule_id"] == "VC-L1-SOURCE-SKIPPED")
            .collect();
        assert_eq!(skipped.len(), 3);
        for name in ["ENC_IP.v", "nul.sv", "payload.v"] {
            assert!(skipped.iter().any(|f| f["severity"] == "Warning"
                && f["span"]["file"].as_str().unwrap().ends_with(name)));
        }
    }

    // Removing the IP from the filelist must restore strict unknown-module errors on warm cache.
    fs::write(&filelist, "top.sv\n").unwrap();
    let out = run("check", &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("cache_hits=1"));
    assert!(String::from_utf8_lossy(&out.stderr).contains("UnknownModule"));

    fs::write(&filelist, &files).unwrap();
    fs::write(&top, "module top; ENC_IP_typo u_ip(); endmodule\n").unwrap();
    let out = run("check", &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("UnknownModule"));
    assert!(run("check", &["--allow-blackbox"]).status.success());

    // A real implementation wins over any inference from a skipped file's basename.
    fs::write(&top, "module top; ENC_IP u_ip(); endmodule\n").unwrap();
    fs::write(ws.join("model.sv"), "module ENC_IP; endmodule\n").unwrap();
    fs::write(&filelist, format!("{files}model.sv\n")).unwrap();
    let out = run("check", &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("modules=18"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("UNRESOLVED-BBOX"));
    assert!(!run("check", &["--fail-on-warning"]).status.success());

    fs::write(
        ws.join("model.sv"),
        "// `pragma protect begin_protected\nmodule ???\n",
    )
    .unwrap();
    let out = run("check", &["--allow-blackbox"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("VC-L1-SYNTAX-ERR"));
    fs::write(&filelist, "ENC_IP.v\nmissing.v\n").unwrap();
    let out = run("check", &["--allow-blackbox"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing.v"));
    let _ = fs::remove_dir_all(ws);
}
