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

#[test]
fn frontend_errors_reach_cli_rpc_and_editor_and_clear_on_repair() {
    use serde_json::{Value, json};
    use vericore_rpc::{ServerConfig, VeriCoreServer, path_to_uri};

    const CLEAN: &str = "module leaf(\n  input logic a,\n  input logic b,\n  output logic y\n);\n  assign y = a & b;\nendmodule\n";
    let dir = make_temp_dir("frontend");
    let file = dir.join("leaf.sv");
    let fl = dir.join("rtl.f");
    fs::write(&fl, "leaf.sv\n").unwrap();
    let uri = path_to_uri(&file);
    let mut server = VeriCoreServer::new(ServerConfig {
        filelist: Some(fl.clone()),
        ..ServerConfig::default()
    });
    let doc = json!({"uri":uri});
    let check = |server: &mut VeriCoreServer, messages: &[Value], expected: Option<&str>| {
        let push = messages.iter().find(|m| m["params"]["uri"] == uri).unwrap();
        let diags = push["params"]["diagnostics"].as_array().unwrap();
        let (reply, _) = server.handle_message(json!({
            "jsonrpc":"2.0","id":2,"method":"vericore/analysis/getDiagnostics",
            "params":{"rule_id":"VC-L1-SYNTAX-ERR"}
        }));
        let items = reply[0]["result"]["items"].as_array().unwrap();
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d["code"] == "VC-L1-SYNTAX-ERR")
            .collect();
        assert_eq!(items.len(), errors.len(), "{diags:?} {items:?}");
        if let Some(needle) = expected {
            assert!(
                errors
                    .iter()
                    .any(|d| d["message"].as_str().unwrap().contains(needle)),
                "missing {needle} in {diags:?}"
            );
        } else {
            assert!(errors.is_empty(), "{diags:?}");
        }
        for d in errors {
            assert_eq!(d["severity"], 1);
            let matching = items
                .iter()
                .filter(|item| {
                    let f = &item["finding"];
                    f["message"] == d["message"]
                        && f["severity"] == "Error"
                        && f["span"]["start_line"].as_u64().unwrap()
                            == d["range"]["start"]["line"].as_u64().unwrap() + 1
                        && f["span"]["start_col"].as_u64().unwrap()
                            == d["range"]["start"]["character"].as_u64().unwrap() + 1
                })
                .count();
            assert_eq!(matching, 1, "missing or duplicated {d}");
        }
    };
    for (from, to, expected) in [
        ("a,", "a", "expected ','"),
        ("b,", "b", "expected ','"),
        ("b;", "b", "expected ';'"),
        (");", ")", "expected ';'"),
        ("a & b", "a &", "expected expression"),
        ("a & b", "(a & b", "expected ')'"),
        ("a & b", "a & missing_sig", "undeclared identifier"),
        ("endmodule", "", "endmodule"),
        (CLEAN, "module ??? ;;; (((\n", "expected"),
    ] {
        let bad = CLEAN.replace(from, to);
        fs::write(&file, &bad).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_vericore-cli"))
            .args(["check", "--filelist"])
            .arg(&fl)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains(expected),
            "{bad}\n{stderr}"
        );
        let (built, _) = server.handle_message(json!({
            "jsonrpc":"2.0","id":1,"method":"vericore/workspace/buildIndex"
        }));
        check(&mut server, &built, Some(expected));
        for (text, expectation) in [(CLEAN, None), (&bad, Some(expected)), (CLEAN, None)] {
            let (changes, _) = server.handle_message(json!({
                "jsonrpc":"2.0","method":"textDocument/didChange",
                "params":{"textDocument":doc,"contentChanges":[{"text":text}]}
            }));
            check(&mut server, &changes, expectation);
            fs::write(&file, text).unwrap();
            let (saved, _) = server.handle_message(json!({
                "jsonrpc":"2.0","method":"textDocument/didSave","params":{"textDocument":doc}
            }));
            check(&mut server, &saved, expectation);
        }
        server.handle_message(json!({
            "jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":doc}
        }));
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn profiles_file_category_rule_cli_and_formal_overrides() {
    let bin = env!("CARGO_BIN_EXE_vericore-cli");
    let ws = make_temp_dir("lint_profiles");
    let run = |args: &[&str]| {
        Command::new(bin)
            .current_dir(&ws)
            .args(args)
            .output()
            .unwrap()
    };
    for (name, tiers) in [
        ("LINT_RTL", &["L1", "L2"][..]),
        ("LINT_RTL_ENHANCED", &["L1", "L2", "L3"][..]),
        ("LINT_FUNCTIONAL_RTL", &["L4"][..]),
    ] {
        let template = run(&["rule-list", "--profile", name, "--format", "toml"]);
        assert!(template.status.success());
        fs::write(ws.join("policy.toml"), template.stdout).unwrap();
        let list = run(&["rule-list", "--config", "policy.toml", "--format", "json"]);
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&list.stdout).unwrap();
        assert_eq!(rows.len(), vericore_rules::ALL_RULES.len());
        for row in rows {
            assert_eq!(
                row["enabled"],
                tiers.contains(&row["tier"].as_str().unwrap()),
                "{} in {}",
                row["id"],
                name
            );
        }
    }
    fs::write(
        ws.join("top.sv"),
        "module top(input logic [7:0] a, output logic [3:0] y); assign y=a; endmodule\n",
    )
    .unwrap();
    fs::write(ws.join("top.f"), "top.sv\n").unwrap();
    fs::write(
        ws.join(".vericore.toml"),
        r#"profile = "LINT_RTL"
[categories.ExpressionWidth]
enabled = false
[rules.VC-L2-WIDTH-TRUNC]
enabled = true
severity = "error"
"#,
    )
    .unwrap();
    let out = run(&["check", "--filelist", "top.f"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("error[VC-L2-WIDTH-TRUNC]"));
    let out = run(&[
        "ci-run",
        "--filelist",
        "top.f",
        "--rule",
        "VC-L2-WIDTH-TRUNC=off",
    ]);
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("VC-L2-WIDTH-TRUNC"));
    let out = run(&["rule-list", "--rule", "VC-L2-TYPO=off"]);
    assert!(!out.status.success());
    fs::write(ws.join("deep.sv"),"module deep(input logic a,output logic y);\nlogic w1,w2,w3;\nassign w1=~a;\nassign w2=~w1;\nassign w3=~w2;\nassign y=~w3;\nendmodule\n").unwrap();
    fs::write(ws.join("deep.f"), "deep.sv\n").unwrap();
    fs::write(
        ws.join("deep.toml"),
        "max_logic_depth=2\n[rules.VC-L3-LOGIC-DEPTH]\nseverity='error'\n",
    )
    .unwrap();
    for name in ["LINT_RTL", "LINT_RTL_ENHANCED"] {
        let out = run(&[
            "check",
            "--filelist",
            "deep.f",
            "--profile",
            name,
            "--config",
            "deep.toml",
        ]);
        assert_eq!(out.status.success(), name == "LINT_RTL");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr).contains("error[VC-L3-LOGIC-DEPTH]"),
            name == "LINT_RTL_ENHANCED"
        );
    }
    let rtl = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/formal-smoke/oob_bug.sv");
    fs::copy(rtl, ws.join("oob_bug.sv")).unwrap();
    fs::write(ws.join("oob.f"), "oob_bug.sv\n").unwrap();
    for (flag, enabled) in [
        ("VC-L4-DYNAMIC-OOB=on", true),
        ("VC-L4-DYNAMIC-OOB=off", false),
    ] {
        let out = run(&[
            "formal",
            "--profile",
            "LINT_FUNCTIONAL_RTL",
            "--filelist",
            "oob.f",
            "--module",
            "oob_bug",
            "--yosys",
            "./unavailable",
            "--rule",
            flag,
            "--json-out",
            "formal.json",
        ]);
        assert!(out.status.success(), "{:?}", out.stderr);
        let report: serde_json::Value =
            serde_json::from_slice(&fs::read(ws.join("formal.json")).unwrap()).unwrap();
        assert_eq!(
            report["synthesized_properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["rule_id"] == "VC-L4-DYNAMIC-OOB"),
            enabled
        );
    }
    fs::remove_dir_all(ws).unwrap();
}
