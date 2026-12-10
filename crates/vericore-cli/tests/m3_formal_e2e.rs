#![forbid(unsafe_code)]

use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static CLI_FORMAL_SEQ: AtomicU64 = AtomicU64::new(1);

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vericore-cli")
}

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/formal-smoke")
}

fn temp_dir(tag: &str) -> PathBuf {
    let seq = CLI_FORMAL_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_cli_m3_{}_{}_{}",
        std::process::id(),
        seq,
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn write_exec(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, body).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&p).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).expect("chmod");
    }
    p
}

#[test]
fn cli_formal_degrades_gracefully_and_runs_end_to_end_with_mock_solver_and_vcd() {
    let dir = temp_dir("formal_e2e");
    let filelist = fixture_dir().join("formal.f");
    let cache_dir = dir.join("cache");

    // 1. Missing optional formal tools -> exit 0 + degraded_tool_missing + synthesized properties + symbolic CombLoop refutation.
    let degraded_json = dir.join("degraded.json");
    let out1 = Command::new(cli_bin())
        .args([
            "formal",
            "--filelist",
            filelist.to_str().unwrap(),
            "--module",
            "false_loop",
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--yosys",
            dir.join("missing_yosys").to_str().unwrap(),
            "--solver",
            dir.join("missing_solver").to_str().unwrap(),
            "--refute-comb-loops",
            "--json-out",
            degraded_json.to_str().unwrap(),
        ])
        .output()
        .expect("run formal degraded");
    assert!(
        out1.status.success(),
        "degraded formal run must exit 0; stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let rep1: Value =
        serde_json::from_str(&fs::read_to_string(&degraded_json).expect("read degraded json"))
            .expect("parse degraded json");
    assert_eq!(rep1["status"], "degraded_tool_missing");
    assert!(
        rep1["refutations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["verdict"] == "refuted_false_positive"),
        "expected symbolic refutation of false_loop CombLoop: {rep1}"
    );

    // 2. Full mock yosys + rIC3 witness -> VCD + SARIF 2.1.0 + VC-L4-DYNAMIC-OOB + `--fail-on-finding` non-zero exit.
    let fake_yosys = write_exec(
        &dir,
        "yosys",
        "#!/bin/sh\n\
case \"$*\" in\n\
  *-s*)\n\
    cat << 'EOF' > model.btor2\n\
1 sort bitvec 1\n\
2 sort bitvec 4\n\
3 input 1 clk\n\
4 input 1 rst_n\n\
5 input 2 idx\n\
EOF\n\
    exit 0\n\
    ;;\n\
  *)\n\
    exit 1\n\
    ;;\n\
esac\n",
    );
    let fake_ric3 = write_exec(
        &dir,
        "rIC3",
        "#!/bin/sh\n\
cat << 'EOF'\n\
sat\n\
b0\n\
@0\n\
0 0 clk\n\
1 0 rst_n\n\
2 0000 idx\n\
@1\n\
0 1 clk\n\
1 1 rst_n\n\
2 1100 idx\n\
.\n\
EOF\n\
exit 0\n",
    );

    let formal_json = dir.join("oob.json");
    let formal_sarif = dir.join("oob.sarif.json");
    let vcd_dir = dir.join("vcd");
    let out2 = Command::new(cli_bin())
        .args([
            "formal",
            "--filelist",
            filelist.to_str().unwrap(),
            "--module",
            "oob_bug",
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--yosys",
            fake_yosys.to_str().unwrap(),
            "--solver",
            fake_ric3.to_str().unwrap(),
            "--max-depth",
            "12",
            "--vcd-dir",
            vcd_dir.to_str().unwrap(),
            "--json-out",
            formal_json.to_str().unwrap(),
            "--sarif-out",
            formal_sarif.to_str().unwrap(),
            "--fail-on-finding",
        ])
        .output()
        .expect("run formal oob_bug");
    assert!(
        !out2.status.success(),
        "expected --fail-on-finding to return non-zero on falsified VC-L4-DYNAMIC-OOB"
    );

    let rep2: Value =
        serde_json::from_str(&fs::read_to_string(&formal_json).expect("read oob json"))
            .expect("parse oob json");
    assert_eq!(rep2["status"], "completed");
    assert!(
        rep2["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "VC-L4-DYNAMIC-OOB")
    );
    let vcd_path = PathBuf::from(
        rep2["vcd_artifacts"][0]["vcd_path"]
            .as_str()
            .expect("vcd_path"),
    );
    assert!(
        vcd_path.is_file(),
        "VCD artifact missing at {}",
        vcd_path.display()
    );

    let sarif: Value =
        serde_json::from_str(&fs::read_to_string(&formal_sarif).expect("read sarif"))
            .expect("parse sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(
        sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["ruleId"] == "VC-L4-DYNAMIC-OOB")
    );

    // 3. `rule-list --format json` exposes all 68 rules including all 8 L4 formal rules.
    let out3 = Command::new(cli_bin())
        .args(["rule-list", "--format", "json"])
        .output()
        .expect("run rule-list");
    assert!(out3.status.success());
    let rules: Vec<Value> = serde_json::from_slice(&out3.stdout).expect("parse rule-list json");
    assert_eq!(rules.len(), 68);
    let l4_count = rules.iter().filter(|r| r["tier"] == "L4").count();
    assert_eq!(l4_count, 8);

    let _ = fs::remove_dir_all(&dir);
}
