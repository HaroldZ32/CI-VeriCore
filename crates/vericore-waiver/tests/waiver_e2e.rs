#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_ir::HierPath;
use vericore_rules::{PolicyConfig, RuleEngine, RuleFinding};
use vericore_slang_bridge::{SandboxElabRequest, SlangSession};
use vericore_waiver::{WaiverEntry, WaiverError, WaiverFile, apply_waivers};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_waiver_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn lint_module(mod_name: &str, sv: &str) -> Vec<RuleFinding> {
    let mut session = SlangSession::new().expect("session");
    let fname = format!("{mod_name}.sv");
    session.upsert_file(&fname, sv, &[], &[]).expect("upsert");
    let ir = session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: mod_name,
            target_file: &fname,
            package_files: &[],
            child_stubs: &[],
            param_overrides: &[],
        })
        .expect("elaborate");
    RuleEngine::new(PolicyConfig::default()).evaluate_module(&ir, Some(sv))
}

#[test]
fn waiver_survives_line_shifts_and_flags_stale_after_fix() {
    let buggy_sv = r#"
module alu_blk (
    input  logic [7:0] a,
    output logic [3:0] res
);
    assign res = a;
endmodule
"#;
    let findings_v1 = lint_module("alu_blk", buggy_sv);
    let trunc = findings_v1
        .iter()
        .find(|f| f.rule_id == "VC-L2-WIDTH-TRUNC")
        .expect("expected width truncation finding");

    let mut waivers = WaiverFile::default();
    waivers
        .add_waiver(WaiverEntry {
            id: "WVR-001".to_string(),
            rule_id: trunc.rule_id.clone(),
            hier_path: trunc.hier_path.as_str().to_string(),
            signal: trunc.signal.clone(),
            ast_fingerprint: Some(trunc.ast_fingerprint.clone()),
            author: "rtl-eng".to_string(),
            reason: "Intentional low-nibble truncation verified by spec.".to_string(),
            ticket: Some("ASIC-1042".to_string()),
            expires: None,
        })
        .expect("add waiver");

    // 1. Original file -> waived cleanly, 0 stale waivers.
    let (eval1, audit1) = apply_waivers(&waivers, &findings_v1);
    assert_eq!(audit1.waived_findings, 1);
    assert_eq!(audit1.active_findings, 0);
    assert!(audit1.stale_waivers.is_empty());
    assert_eq!(eval1[0].waived_by.as_deref(), Some("WVR-001"));

    // 2. Shift line numbers by adding comments & blank lines -> 100% still waived!
    let shifted_sv = format!("// Copyright header\n\n// Extra documentation block\n\n\n{buggy_sv}");
    let findings_v2 = lint_module("alu_blk", &shifted_sv);
    let trunc_v2 = findings_v2
        .iter()
        .find(|f| f.rule_id == "VC-L2-WIDTH-TRUNC")
        .expect("trunc finding after shift");
    assert_ne!(trunc_v2.span.start_line, trunc.span.start_line);

    let (_eval2, audit2) = apply_waivers(&waivers, &findings_v2);
    assert_eq!(audit2.waived_findings, 1);
    assert_eq!(audit2.active_findings, 0);
    assert!(audit2.stale_waivers.is_empty());

    // 3. Fix the RTL -> waiver becomes stale and is reported by audit!
    let fixed_sv = r#"
module alu_blk (
    input  logic [7:0] a,
    output logic [3:0] res
);
    assign res = a[3:0];
endmodule
"#;
    let findings_v3 = lint_module("alu_blk", fixed_sv);
    let (_eval3, audit3) = apply_waivers(&waivers, &findings_v3);
    assert_eq!(audit3.total_findings, 0);
    assert_eq!(audit3.stale_waivers.len(), 1);
    assert_eq!(audit3.stale_waivers[0].id, "WVR-001");
    assert_eq!(audit3.usages[0].hit_count, 0);
}

#[test]
fn block_to_top_promotion_and_toml_persistence() {
    let dir = temp_dir("promote");
    let vcw_path = dir.join("block.vcw.toml");

    let mut block_waivers = WaiverFile::default();
    block_waivers
        .add_waiver(WaiverEntry {
            id: "WVR-BLK-1".to_string(),
            rule_id: "VC-L2-WIDTH-*".to_string(),
            hier_path: "alu_blk".to_string(),
            signal: None,
            ast_fingerprint: None,
            author: "block-owner".to_string(),
            reason: "Expected width conversion".to_string(),
            ticket: Some("BLK-7".to_string()),
            expires: None,
        })
        .expect("add block waiver");
    block_waivers
        .add_waiver(WaiverEntry {
            id: "WVR-GLOB".to_string(),
            rule_id: "VC-L1-NO-CASEX".to_string(),
            hier_path: "**.legacy_*".to_string(),
            signal: None,
            ast_fingerprint: None,
            author: "soc-lead".to_string(),
            reason: "Legacy third-party block".to_string(),
            ticket: None,
            expires: None,
        })
        .expect("add global waiver");

    // Save and reload via TOML round-trip.
    block_waivers.save_to_path(&vcw_path).expect("save vcw");
    let reloaded = WaiverFile::load_from_path(&vcw_path).expect("reload vcw");
    assert_eq!(reloaded, block_waivers);

    // Promote block waiver to SoC top path `soc_top.u_core`.
    let promoted = reloaded.promote("soc_top.u_core");
    assert_eq!(promoted.waivers[0].hier_path, "soc_top.u_core.alu_blk");
    assert_eq!(promoted.waivers[1].hier_path, "**.legacy_*");

    // Promoting again with same prefix must be idempotent (no double prefixing).
    let promoted_twice = promoted.promote("soc_top.u_core");
    assert_eq!(promoted_twice, promoted);

    // Verify promoted waiver matches a top-level hierarchical finding.
    let mut findings = lint_module(
        "alu_blk",
        "module alu_blk(input logic [7:0] a, output logic [3:0] res); assign res = a; endmodule\n",
    );
    for f in &mut findings {
        f.hier_path = HierPath::new("soc_top.u_core").join(f.hier_path.as_str());
    }
    let (_eval, audit) = apply_waivers(&promoted, &findings);
    assert_eq!(audit.waived_findings, 1);
    assert_eq!(audit.active_findings, 0);

    // Duplicate ID rejection and remove.
    let mut mut_set = reloaded.clone();
    let dup = mut_set.add_waiver(reloaded.waivers[0].clone());
    assert!(matches!(dup, Err(WaiverError::DuplicateId(_))));
    assert!(mut_set.remove_waiver("WVR-BLK-1"));
    assert!(!mut_set.remove_waiver("WVR-NONEXISTENT"));

    // Missing optional waiver file is OK; malformed existing file errors cleanly.
    let empty = WaiverFile::load_optional(&dir.join("absent.vcw.toml")).expect("missing is ok");
    assert!(empty.waivers.is_empty());

    let bad = dir.join("bad.vcw.toml");
    fs::write(&bad, "[[waiver]\nbroken = true\n").expect("write bad");
    assert!(matches!(
        WaiverFile::load_from_path(&bad),
        Err(WaiverError::Parse { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cached_file_batches_preserve_overlapping_hits_and_policy_changes() {
    let mut cache = vericore_waiver::engine::WaiverCache::default();
    let mut policy = WaiverFile::default();
    let mut findings = lint_module(
        "m",
        "module m(input logic [7:0] x,output logic y); assign y=x; endmodule",
    );
    let mut first = findings.pop().unwrap();
    first.span.file = "a.sv".into();
    let mut second = first.clone();
    second.span.file = "b.sv".into();
    for id in ["a", "b"] {
        policy
            .add_waiver(WaiverEntry {
                id: id.into(),
                rule_id: first.rule_id.clone(),
                hier_path: first.hier_path.as_str().into(),
                signal: None,
                ast_fingerprint: None,
                author: "test".into(),
                reason: "test overlap".into(),
                ticket: None,
                expires: None,
            })
            .unwrap();
    }
    let mut previous = Vec::new();
    for rows in [
        vec![first.clone(), second.clone()],
        vec![second.clone()],
        vec![first, second],
        vec![],
    ] {
        let expected = apply_waivers(&policy, &rows);
        let result = cache.evaluate_sorted(&policy, rows, &previous);
        assert_eq!(result, expected);
        previous = result.0;
        if previous.len() == 1 {
            policy.remove_waiver("a");
        }
    }
}
