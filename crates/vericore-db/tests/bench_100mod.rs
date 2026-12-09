use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_db::{DbConfig, DbError, EditTier, VeriCoreDb};
use vericore_ir::DiagSeverity;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/bench-100mod")
}

fn make_temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "vericore_bench_{label}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn parse_filelist(fixture_root: &Path) -> Vec<PathBuf> {
    let filelist_path = fixture_root.join("filelist.f");
    let raw = fs::read_to_string(&filelist_path).expect("read filelist.f");
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(|line| fixture_root.join(line))
        .collect()
}

fn copy_fixture_to_temp(label: &str) -> (PathBuf, Vec<PathBuf>) {
    let src = fixture_dir();
    let dst = make_temp_dir(label);
    let dst_rtl = dst.join("rtl");
    fs::create_dir_all(&dst_rtl).expect("create dst rtl");
    fs::copy(src.join("filelist.f"), dst.join("filelist.f")).expect("copy filelist.f");
    for entry in fs::read_dir(src.join("rtl")).expect("read rtl dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_file() {
            let name = path.file_name().expect("file name");
            fs::copy(&path, dst_rtl.join(name)).expect("copy rtl file");
        }
    }
    let files = parse_filelist(&dst);
    (dst, files)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    assert!(!sorted.is_empty());
    let idx = ((p * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

#[test]
fn cold_build_warm_restart_and_tier1_after_disk_write() {
    let (ws, source_files) = copy_fixture_to_temp("warm_restart");
    let cache_dir = ws.join(".cache");

    let cfg = DbConfig {
        root_dir: ws.clone(),
        cache_dir: cache_dir.clone(),
        source_files: source_files.clone(),
        include_dirs: vec![],
        defines: vec![],
        ..DbConfig::default()
    };

    // 1. Cold build >= 100 modules.
    let (db, cold) = VeriCoreDb::build_cold(cfg.clone()).expect("cold build");
    assert!(cold.total_modules >= 100);
    assert_eq!(cold.total_modules, 100);
    assert_eq!(cold.cache_hits, 0);
    assert_eq!(cold.cache_misses, 100);

    for module in &db.dag().modules {
        let ir = db.get_ir(module).expect("cold build elaborates module IR");
        assert!(
            ir.diagnostics
                .iter()
                .all(|d| d.severity != DiagSeverity::Error),
            "unexpected diagnostic error in {module}: {:?}",
            ir.diagnostics
        );
    }

    // 2. Immediate warm restart -> 100% cache hit.
    let (mut db_warm, warm) = VeriCoreDb::build_cold(cfg.clone()).expect("warm restart");
    assert_eq!(warm.total_modules, 100);
    assert_eq!(warm.cache_hits, 100);
    assert_eq!(warm.cache_misses, 0);
    assert_eq!(db_warm.bridge_metrics().sandbox_elaborations, 0);
    assert!(db_warm.get_ilm("top").is_some());
    assert!(db_warm.get_ir("top").is_none());

    // 3. Apply Tier 1 body edit to mid_05, write same edit to disk, then warm restart -> 100% hit.
    let mid05_path = ws.join("rtl/mid_05.sv");
    let mid05_orig = fs::read_to_string(&mid05_path).expect("read mid_05.sv");
    let mid05_edited = mid05_orig.replace("MID_MASK = 8'h2b", "MID_MASK = 8'h7e");
    assert_ne!(mid05_orig, mid05_edited);

    let edit = db_warm
        .apply_file_edit(&mid05_path, &mid05_edited)
        .expect("tier 1 edit");
    assert_eq!(edit.tier, EditTier::Tier1BodyOnly);
    assert_eq!(edit.reelaborated_modules, vec!["mid_05".to_string()]);

    fs::write(&mid05_path, &mid05_edited).expect("write edited mid_05.sv to disk");
    let (_db_warm_after_edit, warm_after) =
        VeriCoreDb::build_cold(cfg).expect("warm restart after Tier 1 edit");
    assert_eq!(warm_after.total_modules, 100);
    assert_eq!(
        warm_after.cache_hits, 100,
        "warm restart after Tier 1 edit must keep 100% cache hit"
    );
    assert_eq!(warm_after.cache_misses, 0);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn tier1_25_iterations_and_tier2_port_unknown_and_package_edits() {
    let fixture = fixture_dir();
    let source_files = parse_filelist(&fixture);
    let cache_dir = make_temp_dir("tier1_tier2_cache");

    let cfg = DbConfig {
        root_dir: fixture.clone(),
        cache_dir: cache_dir.clone(),
        source_files,
        include_dirs: vec![],
        defines: vec![],
        ..DbConfig::default()
    };

    let (mut db, cold) = VeriCoreDb::build_cold(cfg).expect("cold build");
    assert_eq!(cold.total_modules, 100);

    // Unknown file check.
    let unknown_err = db
        .apply_file_edit(Path::new("rtl/nonexistent_mod.sv"), "module x; endmodule")
        .expect_err("unknown file must error");
    assert!(matches!(unknown_err, DbError::UnknownFile(_)));

    // Tier 1 body edit across 25 iterations on mid_05.
    let mid05_path = fixture.join("rtl/mid_05.sv");
    let mid05_orig = fs::read_to_string(&mid05_path).expect("read mid_05.sv");
    let mut latencies_ms = Vec::with_capacity(25);

    for iter in 0..25u8 {
        let new_mask = format!("MID_MASK = 8'h{:02x}", 0x80u8.wrapping_add(iter));
        let edited = mid05_orig.replace("MID_MASK = 8'h2b", &new_mask);
        assert_ne!(edited, mid05_orig);

        let report = db
            .apply_file_edit(&mid05_path, &edited)
            .expect("tier 1 edit succeeds");
        assert_eq!(report.tier, EditTier::Tier1BodyOnly);
        assert_eq!(report.reelaborated_modules, vec!["mid_05".to_string()]);
        latencies_ms.push(report.elapsed_ms);
    }

    latencies_ms.sort_by(f64::total_cmp);
    let p95 = percentile(&latencies_ms, 0.95);
    assert!(p95.is_finite() && p95 >= 0.0);

    #[cfg(not(debug_assertions))]
    assert!(
        p95 <= 150.0,
        "Release Tier 1 P95 latency exceeded 150ms: {p95:.3}ms (samples: {latencies_ms:?})"
    );

    // Tier 2 port width edit on leaf_42 -> propagates to parent mid_09 (len >= 2).
    let leaf42_path = fixture.join("rtl/leaf_42.sv");
    let leaf42_orig = fs::read_to_string(&leaf42_path).expect("read leaf_42.sv");
    let leaf42_port_edit = leaf42_orig.replace("output data_t dout", "output logic [15:0] dout");
    assert_ne!(leaf42_orig, leaf42_port_edit);

    let tier2_port = db
        .apply_file_edit(&leaf42_path, &leaf42_port_edit)
        .expect("tier 2 port edit");
    assert_eq!(tier2_port.tier, EditTier::Tier2InterfaceChange);
    assert!(tier2_port.reelaborated_modules.len() >= 2);
    assert_eq!(tier2_port.reelaborated_modules[0], "leaf_42");
    assert!(
        tier2_port
            .reelaborated_modules
            .contains(&"mid_09".to_string()),
        "expected parent mid_09 in reelaborated modules: {:?}",
        tier2_port.reelaborated_modules
    );

    // Package edit propagates across package_dependents.
    let pkg_path = fixture.join("rtl/bench_pkg.sv");
    let pkg_orig = fs::read_to_string(&pkg_path).expect("read bench_pkg.sv");
    let pkg_edited = pkg_orig.replace("localparam int DATA_W = 8;", "localparam int DATA_W = 16;");
    assert_ne!(pkg_orig, pkg_edited);

    let pkg_edit = db
        .apply_file_edit(&pkg_path, &pkg_edited)
        .expect("package edit");
    assert_eq!(pkg_edit.tier, EditTier::Tier2InterfaceChange);
    assert_eq!(
        pkg_edit.reelaborated_modules.len(),
        100,
        "expected all 100 package dependents re-elaborated"
    );

    let _ = fs::remove_dir_all(&cache_dir);
}
