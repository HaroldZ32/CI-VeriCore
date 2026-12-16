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

    // 3. `rule-list --format json` exposes all 108 rules including all 8 L4 formal rules.
    let out3 = Command::new(cli_bin())
        .args(["rule-list", "--format", "json"])
        .output()
        .expect("run rule-list");
    assert!(out3.status.success());
    let rules: Vec<Value> = serde_json::from_slice(&out3.stdout).expect("parse rule-list json");
    assert_eq!(rules.len(), 108);
    let l4_count = rules.iter().filter(|r| r["tier"] == "L4").count();
    assert_eq!(l4_count, 8);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn formal_preserves_project_context_and_reports_solver_errors() {
    let dir = temp_dir("context");
    let inc = dir.join("project headers");
    fs::create_dir(&inc).unwrap();
    fs::write(inc.join("opts.vh"), "`define WIDTH 8\n").unwrap();
    fs::write(
        dir.join("dut.v"),
        r#"`include "opts.vh"
module dut(input clk, input en, input [`WIDTH-1:0] den, output reg [7:0] q);
    always @(posedge clk) begin
        if (en) q <= #1 `VALUE;
    end
endmodule
"#,
    )
    .unwrap();
    fs::write(
        dir.join("dut.f"),
        "\"+incdir+project headers\"\n+define+VALUE=42\ndut.v\n",
    )
    .unwrap();
    let yosys = write_exec(
        &dir,
        "yosys",
        r#"#!/bin/sh
set -eu
test -f inc_1/opts.vh
grep -q -- '-Iinc_1' run.ys
grep -q 'define VALUE 42' dut_formal.sv
grep -Fq "if (1'b1) vc_prop_dead_0: cover" dut_formal.sv
if grep -q '<= #1' dut_formal.sv; then exit 1; fi
grep -q 'write_btor -c covers.btor2' run.ys
echo '2 bad 1 vc_prop_dead_0' > covers.btor2
"#,
    );
    let solver = write_exec(
        &dir,
        "rIC3",
        r#"#!/bin/sh
if [ "$*" != "check --ui false --cex covers.btor2 bmc --end 7 --prop 0" ]; then exit 3; fi
echo 'SAT(p0)'
"#,
    );
    let run = || {
        let output = Command::new(cli_bin())
            .current_dir(&dir)
            .args([
                "formal",
                "--filelist",
                "dut.f",
                "--module",
                "dut",
                "--max-depth",
                "7",
                "--json-out",
                "result.json",
            ])
            .arg("--yosys")
            .arg(&yosys)
            .arg("--solver")
            .arg(&solver)
            .output()
            .unwrap();
        let rep: Value =
            serde_json::from_slice(&fs::read(dir.join("result.json")).unwrap()).unwrap();
        (output.status.success(), rep)
    };
    let (ok, report) = run();
    assert!(ok, "{report}");
    assert_eq!(report["results"][0]["verdict"], "proved");
    assert_eq!(report["findings"], serde_json::json!([]));
    write_exec(
        &dir,
        "rIC3",
        "#!/bin/sh\necho 'invalid argument' >&2\nexit 2\n",
    );
    let (ok, report) = run();
    assert!(!ok);
    assert_eq!(report["status"], "error");
    assert!(
        report["notes"][0]
            .as_str()
            .unwrap()
            .contains("invalid argument")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn ric3_interruption_keeps_completed_verdicts_waveform_and_failure_exit() {
    let dir = temp_dir("partial_ric3");
    fs::write(dir.join("mixed.f"), "mixed.sv\n").unwrap();
    fs::write(
        dir.join("mixed.sv"),
        r#"
module mixed(input [7:0] num, den, input a, b, c, output [7:0] q, output reg y);
    assign q = num / den;
    always @* begin
        y = 0;
        if (a) y = 1;
        if (b) y = 0;
        if (c) y = 1;
    end
endmodule
"#,
    )
    .unwrap();
    let yosys = write_exec(
        &dir,
        "yosys",
        r#"#!/bin/sh
printf '1 sort bitvec 8\n2 input 1 den\n3 bad 2 vc_prop_div0_0\n' > assertions.btor2
printf '2 bad 1 vc_prop_dead_1\n3 bad 1 vc_prop_dead_2\n4 bad 1 vc_prop_dead_3\n' > covers.btor2
"#,
    );
    let solver = write_exec(
        &dir,
        "rIC3",
        r#"#!/bin/sh
case "$*" in
  *assertions.btor2*) printf 'SAT(p0)\nsat\nb0\n@0\n0 00000000 den\n.\n' ;;
  *'--prop 0') echo 'SAT(p0)' ;;
  *'--prop 1') if [ "$STOP" = timed_out ]; then exec sleep 10; fi
               echo 'out of memory' >&2; exit 1 ;;
  *) exit 2 ;;
esac
"#,
    );
    for (status, unfinished) in [
        ("timed_out", "unknown_timeout"),
        ("resource_limit", "resource_limit"),
    ] {
        let output = Command::new(cli_bin())
            .current_dir(&dir)
            .env("STOP", status)
            .args([
                "formal",
                "--filelist",
                "mixed.f",
                "--module",
                "mixed",
                "--timeout",
                "1",
                "--fail-on-finding",
                "--json-out",
                "report.json",
                "--vcd-dir",
                "waves",
            ])
            .arg("--yosys")
            .arg(&yosys)
            .arg("--solver")
            .arg(&solver)
            .output()
            .unwrap();
        let rep: Value =
            serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
        assert_eq!(rep["status"], status);
        assert_eq!(rep["results"][0]["verdict"], "falsified");
        assert_eq!(rep["results"][1]["verdict"], "proved");
        for idx in [2, 3] {
            assert_eq!(rep["results"][idx]["verdict"], unfinished);
            assert!(rep["results"][idx]["counterexample"].is_null());
        }
        assert_eq!(rep["findings"].as_array().unwrap().len(), 1);
        assert_eq!(rep["vcd_artifacts"].as_array().unwrap().len(), 1);
        let trace = &rep["results"][0]["counterexample"];
        assert_eq!(trace, &rep["vcd_artifacts"][0]);
        let waveform = fs::read_to_string(dir.join(trace["vcd_path"].as_str().unwrap())).unwrap();
        assert!(waveform.contains("$enddefinitions"));
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("1 functional violation"));
    }
    fs::remove_dir_all(dir).unwrap();
}
