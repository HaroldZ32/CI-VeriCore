#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::env;
use std::fs;
use std::io::{BufReader, BufWriter};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_rpc::{read_frame, write_frame};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_m1_cli_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn ci_run_sarif_waiver_and_waiver_audit_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_vericore-cli");
    let ws = temp_dir("ci_sarif");

    let rtl_path = ws.join("trunc.sv");
    fs::write(
        &rtl_path,
        r#"module trunc_blk (
    input  logic [7:0] a,
    output logic [3:0] y
);
    assign y = a;
endmodule
"#,
    )
    .expect("write trunc.sv");
    let fl_path = ws.join("filelist.f");
    fs::write(&fl_path, "trunc.sv\n").expect("write filelist");
    let cache_dir = ws.join("cache");
    let sarif_path = ws.join("out/report.sarif.json");
    let json_path = ws.join("out/report.json");

    // 1. Without waiver, --fail-on-warning fails and exports SARIF 2.1.0 + JSON.
    let run1 = Command::new(bin)
        .args(["ci-run", "--filelist"])
        .arg(&fl_path)
        .arg("--cache-dir")
        .arg(&cache_dir)
        .arg("--sarif-out")
        .arg(&sarif_path)
        .arg("--json-out")
        .arg(&json_path)
        .arg("--fail-on-warning")
        .output()
        .expect("run ci-run 1");
    assert!(
        !run1.status.success(),
        "ci-run --fail-on-warning must fail on unwaived warning: stdout={}",
        String::from_utf8_lossy(&run1.stdout)
    );

    let sarif: Value = serde_json::from_str(&fs::read_to_string(&sarif_path).expect("read sarif"))
        .expect("parse sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(
        sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "VC-L2-WIDTH-TRUNC")
    );

    let report_json: Value =
        serde_json::from_str(&fs::read_to_string(&json_path).expect("read json"))
            .expect("parse json");
    let trunc_finding = report_json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding"]["rule_id"] == "VC-L2-WIDTH-TRUNC")
        .expect("find VC-L2-WIDTH-TRUNC");
    let fp = trunc_finding["finding"]["ast_fingerprint"]
        .as_str()
        .expect("ast_fingerprint");
    let hier = trunc_finding["finding"]["hier_path"]
        .as_str()
        .expect("hier_path");

    // 2. Write object-anchored waiver -> ci-run --fail-on-warning PASSES!
    let waiver_path = ws.join("waivers.vcw.toml");
    fs::write(
        &waiver_path,
        format!(
            "schema_version = 1\n\n\
             [[waiver]]\n\
             id = \"WVR-CLI-1\"\n\
             rule_id = \"VC-L2-WIDTH-TRUNC\"\n\
             hier_path = \"{hier}\"\n\
             ast_fingerprint = \"{fp}\"\n\
             author = \"ci-test\"\n\
             reason = \"Intentional lower-nibble slice\"\n"
        ),
    )
    .expect("write waivers");

    let run2 = Command::new(bin)
        .args(["ci-run", "--filelist"])
        .arg(&fl_path)
        .arg("--cache-dir")
        .arg(&cache_dir)
        .arg("--waivers")
        .arg(&waiver_path)
        .arg("--sarif-out")
        .arg(&sarif_path)
        .arg("--fail-on-warning")
        .output()
        .expect("run ci-run 2");
    assert!(
        run2.status.success(),
        "ci-run with waiver must pass: stdout={} stderr={}",
        String::from_utf8_lossy(&run2.stdout),
        String::from_utf8_lossy(&run2.stderr)
    );
    let stdout2 = String::from_utf8_lossy(&run2.stdout);
    assert!(stdout2.contains("warnings=0 waived=1"));

    // 3. waiver-audit passes with stale=0 and promotes prefix into promoted.vcw.toml.
    let promoted_path = ws.join("promoted.vcw.toml");
    let audit1 = Command::new(bin)
        .args(["waiver-audit", "--filelist"])
        .arg(&fl_path)
        .arg("--cache-dir")
        .arg(&cache_dir)
        .arg("--waivers")
        .arg(&waiver_path)
        .arg("--promote-prefix")
        .arg("soc_top.u_sub")
        .arg("--out")
        .arg(&promoted_path)
        .arg("--fail-on-stale")
        .output()
        .expect("run waiver-audit 1");
    assert!(
        audit1.status.success(),
        "waiver-audit should pass: stdout={} stderr={}",
        String::from_utf8_lossy(&audit1.stdout),
        String::from_utf8_lossy(&audit1.stderr)
    );
    assert!(String::from_utf8_lossy(&audit1.stdout).contains("stale=0"));
    let promoted_toml = fs::read_to_string(&promoted_path).expect("read promoted");
    assert!(promoted_toml.contains("soc_top.u_sub."));

    // 4. Fix RTL so WVR-CLI-1 becomes stale -> waiver-audit --fail-on-stale FAILS!
    fs::write(
        &rtl_path,
        r#"module trunc_blk (
    input  logic [7:0] a,
    output logic [3:0] y
);
    assign y = a[3:0];
endmodule
"#,
    )
    .expect("rewrite clean trunc.sv");

    let audit2 = Command::new(bin)
        .args(["waiver-audit", "--filelist"])
        .arg(&fl_path)
        .arg("--cache-dir")
        .arg(&cache_dir)
        .arg("--waivers")
        .arg(&waiver_path)
        .arg("--fail-on-stale")
        .output()
        .expect("run waiver-audit 2");
    assert!(
        !audit2.status.success(),
        "waiver-audit --fail-on-stale must fail on stale waiver"
    );
    assert!(String::from_utf8_lossy(&audit2.stdout).contains("stale=1"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn cli_lsp_stdio_lifecycle_and_toolchain_status() {
    let bin = env!("CARGO_BIN_EXE_vericore-cli");
    let mut child = Command::new(bin)
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vericore-cli lsp");

    let mut writer = BufWriter::new(child.stdin.take().expect("stdin"));
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));

    // 1. initialize
    write_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": null }
        }),
    )
    .expect("write initialize");
    let init_resp = read_frame(&mut reader).expect("read init").expect("eof");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(
        init_resp["result"]["capabilities"]["definitionProvider"],
        true
    );
    assert_eq!(
        init_resp["result"]["capabilities"]["documentFormattingProvider"],
        true
    );

    // 2. vericore/workspace/toolchainStatus (graceful optional tools)
    write_frame(
        &mut writer,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "vericore/workspace/toolchainStatus",
            "params": {}
        }),
    )
    .expect("write toolchainStatus");
    let tc_resp = read_frame(&mut reader).expect("read tc").expect("eof");
    assert_eq!(tc_resp["id"], 2);
    assert_eq!(tc_resp["result"]["tools"].as_array().unwrap().len(), 3);

    // 3. shutdown + exit
    write_frame(
        &mut writer,
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown", "params": null }),
    )
    .expect("write shutdown");
    let shut_resp = read_frame(&mut reader)
        .expect("read shutdown")
        .expect("eof");
    assert_eq!(shut_resp["id"], 3);

    write_frame(&mut writer, &json!({ "jsonrpc": "2.0", "method": "exit" })).expect("write exit");
    drop(writer);

    let status = child.wait().expect("wait lsp exit");
    assert!(status.success(), "vericore-cli lsp exited with {status}");
}
