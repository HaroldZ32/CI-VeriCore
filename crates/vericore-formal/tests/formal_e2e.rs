#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use vericore_formal::{
    FormalConfig, FormalEngine, FormalJobLifecycle, FormalJobManager, FormalModuleRequest,
    FormalPropertyKind, FormalRunStatus, FormalVerdict, RefutationVerdict, comb_loop_candidate,
};
use vericore_ir::SourceSpan;
use vericore_rules::RuleTier;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_formal_e2e_{}_{}_{}",
        std::process::id(),
        seq,
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

fn write_exec_script(dir: &Path, name: &str, body: &str) -> PathBuf {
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

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/formal-smoke")
}

fn load_fixture(file: &str) -> (String, String) {
    let p = fixture_dir().join(file);
    let txt = fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    (p.to_string_lossy().into_owned(), txt)
}

#[test]
fn missing_optional_tools_degrade_gracefully_without_error_or_panic() {
    let dir = temp_dir("degraded");
    let (path, src) = load_fixture("oob_bug.sv");
    let cfg = FormalConfig {
        explicit_yosys: Some(dir.join("nonexistent_yosys")),
        explicit_solver: Some(dir.join("nonexistent_ric3")),
        artifact_dir: Some(dir.join("vcd")),
        ..FormalConfig::default()
    };
    let engine = FormalEngine::new(cfg);
    let report = engine.run_module_formal(&FormalModuleRequest {
        module_name: "oob_bug".to_string(),
        source_file: path,
        source_text: src,
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });

    assert_eq!(report.status, FormalRunStatus::DegradedToolMissing);
    assert!(!report.toolchain.is_ready());
    assert!(
        report
            .synthesized_properties
            .iter()
            .any(|p| p.kind == FormalPropertyKind::DynamicOob)
    );
    assert!(
        report
            .results
            .iter()
            .all(|r| r.verdict == FormalVerdict::DegradedToolMissing)
    );
    assert!(report.findings.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn timeout_and_oom_circuit_breakers_protect_parent_process() {
    let dir = temp_dir("circuit_breakers");
    let (path, src) = load_fixture("div_bug.sv");

    // Fake yosys that emits a minimal BTOR2 model.
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\ncat << 'EOF' > model.btor2\n1 sort bitvec 8\n2 input 1 den\nEOF\nexit 0\n",
    );

    // 1. Deliberate timeout solver (`sleep 10`) with 1s timeout.
    let hang_solver = write_exec_script(&dir, "rIC3", "#!/bin/sh\nsleep 10\n");
    let timeout_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys.clone()),
        explicit_solver: Some(hang_solver),
        timeout_sec: 1,
        max_mem_mb: 512,
        prefer_yosys_slang: false,
        artifact_dir: Some(dir.join("vcd_timeout")),
        ..FormalConfig::default()
    };
    let rep_timeout = FormalEngine::new(timeout_cfg).run_module_formal(&FormalModuleRequest {
        module_name: "div_bug".to_string(),
        source_file: path.clone(),
        source_text: src.clone(),
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });
    assert_eq!(rep_timeout.status, FormalRunStatus::TimedOut);
    assert!(rep_timeout.elapsed_ms < 5000.0);
    assert!(
        rep_timeout
            .results
            .iter()
            .all(|r| r.verdict == FormalVerdict::UnknownTimeout)
    );

    // 2. Deliberate OOM solver with 96 MiB memory cap.
    if Path::new("/usr/bin/python3").is_file() {
        let oom_solver = write_exec_script(
            &dir,
            "bitwuzla",
            "#!/bin/sh\nexec /usr/bin/python3 -c 'a = bytearray(256 * 1024 * 1024); print(len(a))'\n",
        );
        let oom_cfg = FormalConfig {
            explicit_yosys: Some(fake_yosys),
            explicit_solver: Some(oom_solver),
            timeout_sec: 5,
            max_mem_mb: 96,
            prefer_yosys_slang: false,
            artifact_dir: Some(dir.join("vcd_oom")),
            ..FormalConfig::default()
        };
        let rep_oom = FormalEngine::new(oom_cfg).run_module_formal(&FormalModuleRequest {
            module_name: "div_bug".to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep_oom.status, FormalRunStatus::ResourceLimit);
        assert!(
            rep_oom
                .results
                .iter()
                .all(|r| r.verdict == FormalVerdict::ResourceLimit)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_all_five_functional_bug_classes_with_vcd_and_keeps_clean_fixtures_silent() {
    let dir = temp_dir("five_classes");
    let vcd_dir = dir.join("vcd_out");

    // Mock yosys writes a BTOR2 model matching the DUT signals.
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\n\
cat << 'EOF' > model.btor2\n\
1 sort bitvec 1\n\
2 sort bitvec 4\n\
3 sort bitvec 8\n\
4 input 1 clk\n\
5 input 1 rst_n\n\
6 input 2 idx\n\
7 input 3 den\n\
8 state 2 st\n\
EOF\n\
exit 0\n",
    );

    // Mock rIC3 emits a BTOR2 counterexample witness for `b0` (safety) when invoked on bug modules.
    let fake_ric3_sat = write_exec_script(
        &dir,
        "rIC3",
        "#!/bin/sh\n\
cat << 'EOF'\n\
sat\n\
b0\n\
#0\n\
0 0000 st\n\
@0\n\
0 0 clk\n\
1 0 rst_n\n\
2 0000 idx\n\
3 00000001 den\n\
@1\n\
0 1 clk\n\
1 1 rst_n\n\
2 1001 idx\n\
3 00000000 den\n\
.\n\
EOF\n\
exit 0\n",
    );

    let sat_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys.clone()),
        explicit_solver: Some(fake_ric3_sat),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir.clone()),
        ..FormalConfig::default()
    };
    let sat_engine = FormalEngine::new(sat_cfg);

    // 1..4: Safety checks (OOB, DivByZero, CaseFullParallel, TristateContention) via rIC3 BTOR2 witness -> VCD.
    for (mod_name, file, expected_rule) in [
        ("oob_bug", "oob_bug.sv", "VC-L4-DYNAMIC-OOB"),
        ("div_bug", "div_bug.sv", "VC-L4-DIV-BY-ZERO"),
        ("case_bug", "case_bug.sv", "VC-L4-CASE-FULL-PARALLEL"),
        (
            "tristate_bug",
            "tristate_bug.sv",
            "VC-L4-TRISTATE-CONTENTION",
        ),
    ] {
        let (path, src) = load_fixture(file);
        let rep = sat_engine.run_module_formal(&FormalModuleRequest {
            module_name: mod_name.to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep.status, FormalRunStatus::Completed, "module {mod_name}");
        let f = rep
            .findings
            .iter()
            .find(|f| f.rule_id == expected_rule)
            .unwrap_or_else(|| {
                panic!(
                    "expected {expected_rule} on {mod_name}, got findings={:#?}",
                    rep.findings
                )
            });
        assert_eq!(f.tier, RuleTier::L4);
        assert!(
            !rep.vcd_artifacts.is_empty(),
            "expected VCD artifact for {mod_name}"
        );
        let vcd = &rep.vcd_artifacts[0];
        assert!(vcd.vcd_path.is_file());
        assert_eq!(vcd.trigger_cycle, 1);
        let vcd_raw = fs::read_to_string(&vcd.vcd_path).expect("read vcd");
        assert!(vcd_raw.contains("$enddefinitions $end"));
        assert!(vcd_raw.contains("$scope module"));
    }

    // 5: Dead branch reachability cover (`VC-L4-DEAD-BRANCH`) via yosys-smtbmc named cover log.
    let fake_smtbmc = write_exec_script(
        &dir,
        "yosys-smtbmc",
        "#!/bin/sh\n\
echo 'Unreached cover statement in dead_branch_bug: vc_prop_dead_0'\n\
exit 1\n",
    );
    let dead_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys.clone()),
        explicit_solver: Some(fake_smtbmc),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir.clone()),
        ..FormalConfig::default()
    };
    let (dead_path, dead_src) = load_fixture("dead_branch_bug.sv");
    let dead_rep = FormalEngine::new(dead_cfg).run_module_formal(&FormalModuleRequest {
        module_name: "dead_branch_bug".to_string(),
        source_file: dead_path,
        source_text: dead_src,
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: Vec::new(),
    });
    assert!(
        dead_rep
            .findings
            .iter()
            .any(|f| f.rule_id == "VC-L4-DEAD-BRANCH"),
        "expected VC-L4-DEAD-BRANCH, got: {:#?}",
        dead_rep.findings
    );

    // Negative fixtures: clean OOB and clean Div produce zero synthesized hazard properties -> 0 findings!
    let fake_ric3_unsat = write_exec_script(&dir, "rIC3_unsat", "#!/bin/sh\necho unsat\nexit 0\n");
    let clean_cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys),
        explicit_solver: Some(fake_ric3_unsat),
        prefer_yosys_slang: false,
        artifact_dir: Some(vcd_dir),
        ..FormalConfig::default()
    };
    let clean_engine = FormalEngine::new(clean_cfg);
    for (mod_name, file) in [("oob_clean", "oob_clean.sv"), ("div_clean", "div_clean.sv")] {
        let (path, src) = load_fixture(file);
        let rep = clean_engine.run_module_formal(&FormalModuleRequest {
            module_name: mod_name.to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep.status, FormalRunStatus::Completed);
        assert!(
            rep.findings.is_empty(),
            "clean fixture {mod_name} should have 0 formal findings, got: {:#?}",
            rep.findings
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fsm_extraction_formal_checks_and_false_comb_loop_refutation() {
    let dir = temp_dir("fsm_and_refute");
    let fake_yosys = write_exec_script(
        &dir,
        "yosys",
        "#!/bin/sh\necho '1 sort bitvec 2' > model.btor2\nexit 0\n",
    );

    // Custom JSON worker that inspects `properties.json` and marks unreachable S_DEAD and trapped S_TRAP as falsified.
    let fake_fsm_solver = write_exec_script(
        &dir,
        "custom_formal_solver",
        r#"#!/bin/sh
/usr/bin/python3 - << 'PY'
import json
props = json.load(open("properties.json"))
verdicts = []
for p in props:
    desc = p["description"]
    if "S_DEAD" in desc and p["kind"] == "fsm_unreachable_state":
        verdicts.append({"id": p["id"], "verdict": "unreachable", "detail": "State S_DEAD proved unreachable"})
    elif "S_TRAP" in desc and p["kind"] == "fsm_deadlock_state":
        verdicts.append({"id": p["id"], "verdict": "unreachable", "detail": "State S_TRAP has no reachable exit"})
    else:
        verdicts.append({"id": p["id"], "verdict": "proved", "detail": "OK"})
print(json.dumps({"verdicts": verdicts}))
PY
"#,
    );

    if Path::new("/usr/bin/python3").is_file() {
        let cfg = FormalConfig {
            explicit_yosys: Some(fake_yosys.clone()),
            explicit_solver: Some(fake_fsm_solver),
            prefer_yosys_slang: false,
            artifact_dir: Some(dir.join("vcd")),
            ..FormalConfig::default()
        };
        let engine = FormalEngine::new(cfg);

        // Buggy FSM -> both VC-L4-FSM-UNREACHABLE and VC-L4-FSM-DEADLOCK must fire.
        let (bug_path, bug_src) = load_fixture("fsm_bug.sv");
        let rep = engine.run_module_formal(&FormalModuleRequest {
            module_name: "fsm_bug".to_string(),
            source_file: bug_path,
            source_text: bug_src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep.fsms.len(), 1);
        assert_eq!(rep.fsms[0].static_unreachable_states, vec!["S_DEAD"]);
        assert_eq!(rep.fsms[0].static_deadlock_states, vec!["S_TRAP"]);
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "VC-L4-FSM-UNREACHABLE")
        );
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "VC-L4-FSM-DEADLOCK")
        );

        // Clean FSM -> 0 static or formal FSM issues.
        let (clean_path, clean_src) = load_fixture("fsm_clean.sv");
        let rep_clean = engine.run_module_formal(&FormalModuleRequest {
            module_name: "fsm_clean".to_string(),
            source_file: clean_path,
            source_text: clean_src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        });
        assert_eq!(rep_clean.fsms.len(), 1);
        assert!(rep_clean.fsms[0].static_unreachable_states.is_empty());
        assert!(rep_clean.fsms[0].static_deadlock_states.is_empty());
        assert!(rep_clean.findings.is_empty());
    }

    // False CombLoop symbolic refutation works even without solver!
    let (fl_path, fl_src) = load_fixture("false_loop.sv");
    let cand = comb_loop_candidate(
        "false_loop.a",
        Some("a".to_string()),
        SourceSpan::new(&fl_path, 7, 1, 7, 25).expect("span"),
        "Combinational loop detected: a -> b -> a",
    );
    let fl_rep = FormalEngine::new(FormalConfig {
        explicit_yosys: Some(dir.join("missing")),
        explicit_solver: Some(dir.join("missing")),
        ..FormalConfig::default()
    })
    .run_module_formal(&FormalModuleRequest {
        module_name: "false_loop".to_string(),
        source_file: fl_path,
        source_text: fl_src,
        module_ir: None,
        child_stubs: Vec::new(),
        package_sources: Vec::new(),
        constraints: None,
        static_candidates_to_refute: vec![cand],
    });
    assert_eq!(fl_rep.refutations.len(), 1);
    assert_eq!(
        fl_rep.refutations[0].verdict,
        RefutationVerdict::RefutedFalsePositive
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn async_job_manager_is_non_blocking_for_main_thread() {
    let dir = temp_dir("async_mgr");
    let (path, src) = load_fixture("div_bug.sv");
    let fake_yosys = write_exec_script(&dir, "yosys", "#!/bin/sh\necho '' > model.btor2\nexit 0\n");
    let slow_solver =
        write_exec_script(&dir, "rIC3", "#!/bin/sh\nsleep 0.25\necho unsat\nexit 0\n");

    let mgr = FormalJobManager::new(2);
    let cfg = FormalConfig {
        explicit_yosys: Some(fake_yosys),
        explicit_solver: Some(slow_solver),
        prefer_yosys_slang: false,
        artifact_dir: Some(dir.join("vcd")),
        ..FormalConfig::default()
    };

    let t0 = Instant::now();
    let snap = mgr.submit(
        cfg,
        FormalModuleRequest {
            module_name: "div_bug".to_string(),
            source_file: path,
            source_text: src,
            module_ir: None,
            child_stubs: Vec::new(),
            package_sources: Vec::new(),
            constraints: None,
            static_candidates_to_refute: Vec::new(),
        },
    );
    let submit_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        submit_ms < 100.0,
        "submit() must not block caller thread; took {submit_ms:.1}ms"
    );
    assert!(matches!(
        snap.state,
        FormalJobLifecycle::Queued | FormalJobLifecycle::Running
    ));

    // Poll until background worker finishes.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut done = None;
    while Instant::now() < deadline {
        if let Some(cur) = mgr.get(&snap.job_id)
            && cur.state == FormalJobLifecycle::Completed
        {
            done = Some(cur);
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    let finished = done.expect("async formal job should complete");
    assert!(finished.report.is_some());
    assert_eq!(mgr.list().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}
