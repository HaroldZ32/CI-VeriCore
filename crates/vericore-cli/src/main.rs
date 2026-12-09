//! Headless CLI entry point for CI-VeriCore.

#![forbid(unsafe_code)]

use serde::Serialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use vericore_db::{BridgeMetrics, ColdBuildReport, DbConfig, EditTier, VeriCoreDb};
use vericore_ir::DiagSeverity;

const P95_BUDGET_MS: f64 = 150.0;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Check {
        filelist: PathBuf,
        cache_dir: Option<PathBuf>,
    },
    BenchM0 {
        fixture: PathBuf,
        iterations: usize,
        json_out: PathBuf,
    },
}

#[derive(Debug, Default)]
struct ParsedFilelist {
    source_files: Vec<PathBuf>,
    include_dirs: Vec<PathBuf>,
    defines: Vec<String>,
}

#[derive(Serialize)]
struct Tier1Summary {
    p50_ms: f64,
    p95_ms: f64,
    min_ms: f64,
    max_ms: f64,
    mean_ms: f64,
    p95_budget_ms: f64,
    all_tier1_body_only: bool,
    all_single_module_reelab: bool,
    passed: bool,
}

#[derive(Serialize)]
struct Tier2Summary {
    target_module: String,
    tier: EditTier,
    reelaborated_modules: Vec<String>,
    elapsed_ms: f64,
    passed: bool,
}

#[derive(Serialize)]
struct PkgEditSummary {
    package_file: String,
    tier: EditTier,
    reelaborated_count: usize,
    elapsed_ms: f64,
    passed: bool,
}

#[derive(Serialize)]
struct BenchM0JsonReport {
    fixture: String,
    iterations: usize,
    total_modules: usize,
    cold_build: ColdBuildReport,
    warm_restart: ColdBuildReport,
    tier1_target_module: String,
    tier1_latencies_ms: Vec<f64>,
    tier1_summary: Tier1Summary,
    tier2_check: Tier2Summary,
    package_edit_check: PkgEditSummary,
    bridge_metrics: BridgeMetrics,
}

fn print_usage() {
    println!(
        "vericore-cli - CI-VeriCore headless RTL Lint & incremental DB CLI\n\n\
         USAGE:\n\
         \x20 vericore-cli check --filelist <filelist.f> [--cache-dir <dir>]\n\
         \x20 vericore-cli bench-m0 --fixture <dir> [--iterations <n>] --json-out <path>"
    );
}

fn parse_args<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut it = args.into_iter();
    let _bin = it.next();
    let Some(sub) = it.next() else {
        return Ok(Command::Help);
    };

    match sub.as_str() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "check" => {
            let mut filelist: Option<PathBuf> = None;
            let mut cache_dir: Option<PathBuf> = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--filelist" => {
                        let val = it
                            .next()
                            .ok_or_else(|| "--filelist requires a path".to_string())?;
                        filelist = Some(PathBuf::from(val));
                    }
                    "--cache-dir" => {
                        let val = it
                            .next()
                            .ok_or_else(|| "--cache-dir requires a path".to_string())?;
                        cache_dir = Some(PathBuf::from(val));
                    }
                    "-h" | "--help" => return Ok(Command::Help),
                    other => return Err(format!("unknown flag for check: {other}")),
                }
            }
            let filelist =
                filelist.ok_or_else(|| "check requires --filelist <path>".to_string())?;
            Ok(Command::Check {
                filelist,
                cache_dir,
            })
        }
        "bench-m0" => {
            let mut fixture: Option<PathBuf> = None;
            let mut iterations: usize = 25;
            let mut json_out: Option<PathBuf> = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--fixture" => {
                        let val = it
                            .next()
                            .ok_or_else(|| "--fixture requires a path".to_string())?;
                        fixture = Some(PathBuf::from(val));
                    }
                    "--iterations" => {
                        let val = it.next().ok_or_else(|| {
                            "--iterations requires a positive integer".to_string()
                        })?;
                        iterations = val
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --iterations '{val}': {e}"))?;
                        if iterations == 0 {
                            return Err("--iterations must be >= 1".to_string());
                        }
                    }
                    "--json-out" => {
                        let val = it
                            .next()
                            .ok_or_else(|| "--json-out requires a path".to_string())?;
                        json_out = Some(PathBuf::from(val));
                    }
                    "-h" | "--help" => return Ok(Command::Help),
                    other => return Err(format!("unknown flag for bench-m0: {other}")),
                }
            }
            let fixture = fixture.ok_or_else(|| "bench-m0 requires --fixture <dir>".to_string())?;
            let json_out =
                json_out.ok_or_else(|| "bench-m0 requires --json-out <path>".to_string())?;
            Ok(Command::BenchM0 {
                fixture,
                iterations,
                json_out,
            })
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_filelist(filelist_path: &Path) -> Result<ParsedFilelist, String> {
    let raw = fs::read_to_string(filelist_path)
        .map_err(|e| format!("failed to read filelist '{}': {e}", filelist_path.display()))?;
    let base_dir = filelist_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut out = ParsedFilelist::default();
    let mut expect_incdir = false;
    let mut expect_define = false;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        for token in trimmed.split_whitespace() {
            if expect_incdir {
                out.include_dirs.push(resolve_rel(base_dir, token));
                expect_incdir = false;
                continue;
            }
            if expect_define {
                out.defines.push(token.to_string());
                expect_define = false;
                continue;
            }
            if let Some(inc) = token.strip_prefix("+incdir+") {
                for dir in inc.split('+').filter(|d| !d.is_empty()) {
                    out.include_dirs.push(resolve_rel(base_dir, dir));
                }
            } else if let Some(def) = token.strip_prefix("+define+") {
                for d in def.split('+').filter(|d| !d.is_empty()) {
                    out.defines.push(d.to_string());
                }
            } else if token == "-I" {
                expect_incdir = true;
            } else if let Some(inc) = token.strip_prefix("-I") {
                out.include_dirs.push(resolve_rel(base_dir, inc));
            } else if token == "-D" {
                expect_define = true;
            } else if let Some(def) = token.strip_prefix("-D") {
                out.defines.push(def.to_string());
            } else {
                out.source_files.push(resolve_rel(base_dir, token));
            }
        }
    }

    Ok(out)
}

fn resolve_rel(base_dir: &Path, token: &str) -> PathBuf {
    let p = Path::new(token);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((p * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn run_check(filelist: PathBuf, cache_dir: Option<PathBuf>) -> Result<(), String> {
    let parsed = parse_filelist(&filelist)?;
    let root_dir = filelist
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let cache_dir = cache_dir.unwrap_or_else(|| root_dir.join(".vericore/cache"));

    let cfg = DbConfig {
        root_dir,
        cache_dir,
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
    };

    let (db, report) =
        VeriCoreDb::build_cold(cfg).map_err(|e| format!("build_cold failed: {e}"))?;

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    for diag in db.collect_diagnostics() {
        match diag.severity {
            DiagSeverity::Error => {
                error_count += 1;
                eprintln!(
                    "error[{}] {}:{}:{}: {}",
                    diag.code,
                    diag.span.file,
                    diag.span.start_line,
                    diag.span.start_col,
                    diag.message
                );
            }
            DiagSeverity::Warning => {
                warning_count += 1;
                eprintln!(
                    "warning[{}] {}:{}:{}: {}",
                    diag.code,
                    diag.span.file,
                    diag.span.start_line,
                    diag.span.start_col,
                    diag.message
                );
            }
            DiagSeverity::Info | DiagSeverity::Hint => {}
        }
    }

    println!(
        "check: modules={} cache_hits={} cache_misses={} errors={} warnings={} elapsed_ms={:.3}",
        report.total_modules,
        report.cache_hits,
        report.cache_misses,
        error_count,
        warning_count,
        report.elapsed_ms
    );

    if error_count > 0 {
        return Err(format!(
            "check failed with {error_count} error diagnostic(s)"
        ));
    }
    Ok(())
}

fn run_bench_m0(fixture: PathBuf, iterations: usize, json_out: PathBuf) -> Result<(), String> {
    let filelist_path = fixture.join("filelist.f");
    let parsed = parse_filelist(&filelist_path)?;

    let cache_dir = env::temp_dir().join(format!("vericore_cli_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&cache_dir);
    fs::create_dir_all(&cache_dir).map_err(|e| format!("failed to create temp cache dir: {e}"))?;

    let result = run_bench_m0_inner(&fixture, &parsed, &cache_dir, iterations, &json_out);
    let _ = fs::remove_dir_all(&cache_dir);
    result
}

fn run_bench_m0_inner(
    fixture: &Path,
    parsed: &ParsedFilelist,
    cache_dir: &Path,
    iterations: usize,
    json_out: &Path,
) -> Result<(), String> {
    let cfg = DbConfig {
        root_dir: fixture.to_path_buf(),
        cache_dir: cache_dir.to_path_buf(),
        source_files: parsed.source_files.clone(),
        include_dirs: parsed.include_dirs.clone(),
        defines: parsed.defines.clone(),
    };

    let (_db_cold, cold_report) =
        VeriCoreDb::build_cold(cfg.clone()).map_err(|e| format!("cold build failed: {e}"))?;

    let (mut db, warm_report) =
        VeriCoreDb::build_cold(cfg).map_err(|e| format!("warm restart failed: {e}"))?;

    if warm_report.cache_misses != 0 || warm_report.cache_hits != warm_report.total_modules {
        return Err(format!(
            "warm restart cache miss: hits={} misses={} total={}",
            warm_report.cache_hits, warm_report.cache_misses, warm_report.total_modules
        ));
    }

    let target_module = "mid_05".to_string();
    let mid05_path = fixture.join("rtl/mid_05.sv");
    let mid05_orig = fs::read_to_string(&mid05_path)
        .map_err(|e| format!("failed to read '{}': {e}", mid05_path.display()))?;

    let mut latencies_ms = Vec::with_capacity(iterations);
    let mut all_tier1 = true;
    let mut all_single = true;

    for iter in 0..iterations {
        let mask_literal = if iter % 2 == 0 { "8'ha5" } else { "8'h5a" };
        let edited = mid05_orig.replace("8'h2b", mask_literal);
        if edited == mid05_orig {
            return Err("failed to mutate mid_05.sv body for Tier 1 benchmark".to_string());
        }
        let report = db
            .apply_file_edit(&mid05_path, &edited)
            .map_err(|e| format!("Tier 1 edit iteration {iter} failed: {e}"))?;

        if report.tier != EditTier::Tier1BodyOnly {
            all_tier1 = false;
        }
        if report.reelaborated_modules.as_slice() != [target_module.as_str()] {
            all_single = false;
        }
        latencies_ms.push(report.elapsed_ms);
    }

    let mut sorted = latencies_ms.clone();
    sorted.sort_by(f64::total_cmp);
    let p50_ms = percentile(&sorted, 0.50);
    let p95_ms = percentile(&sorted, 0.95);
    let min_ms = sorted[0];
    let max_ms = sorted[sorted.len() - 1];
    let mean_ms = latencies_ms.iter().sum::<f64>() / (latencies_ms.len() as f64);
    let tier1_passed = all_tier1 && all_single && p95_ms <= P95_BUDGET_MS;

    // Tier 2 port width edit verification on leaf_42.sv.
    let leaf42_path = fixture.join("rtl/leaf_42.sv");
    let leaf42_orig = fs::read_to_string(&leaf42_path)
        .map_err(|e| format!("failed to read '{}': {e}", leaf42_path.display()))?;
    let leaf42_port_edit = leaf42_orig.replace("output data_t dout", "output logic [15:0] dout");
    let tier2_rep = db
        .apply_file_edit(&leaf42_path, &leaf42_port_edit)
        .map_err(|e| format!("Tier 2 port edit failed: {e}"))?;
    let tier2_passed = tier2_rep.tier == EditTier::Tier2InterfaceChange
        && tier2_rep.reelaborated_modules.len() >= 2
        && tier2_rep
            .reelaborated_modules
            .iter()
            .any(|m| m == "leaf_42")
        && tier2_rep.reelaborated_modules.iter().any(|m| m == "mid_09");

    // Package edit verification on bench_pkg.sv.
    let pkg_path = fixture.join("rtl/bench_pkg.sv");
    let pkg_orig = fs::read_to_string(&pkg_path)
        .map_err(|e| format!("failed to read '{}': {e}", pkg_path.display()))?;
    let pkg_edited = pkg_orig.replace("localparam int DATA_W = 8;", "localparam int DATA_W = 16;");
    let pkg_rep = db
        .apply_file_edit(&pkg_path, &pkg_edited)
        .map_err(|e| format!("package edit failed: {e}"))?;
    let pkg_passed = pkg_rep.tier == EditTier::Tier2InterfaceChange
        && pkg_rep.reelaborated_modules.len() == cold_report.total_modules;

    let bridge_metrics = db.bridge_metrics();

    let json_report = BenchM0JsonReport {
        fixture: fixture.to_string_lossy().into_owned(),
        iterations,
        total_modules: cold_report.total_modules,
        cold_build: cold_report.clone(),
        warm_restart: warm_report.clone(),
        tier1_target_module: target_module,
        tier1_latencies_ms: latencies_ms,
        tier1_summary: Tier1Summary {
            p50_ms,
            p95_ms,
            min_ms,
            max_ms,
            mean_ms,
            p95_budget_ms: P95_BUDGET_MS,
            all_tier1_body_only: all_tier1,
            all_single_module_reelab: all_single,
            passed: tier1_passed,
        },
        tier2_check: Tier2Summary {
            target_module: "leaf_42".to_string(),
            tier: tier2_rep.tier,
            reelaborated_modules: tier2_rep.reelaborated_modules,
            elapsed_ms: tier2_rep.elapsed_ms,
            passed: tier2_passed,
        },
        package_edit_check: PkgEditSummary {
            package_file: "rtl/bench_pkg.sv".to_string(),
            tier: pkg_rep.tier,
            reelaborated_count: pkg_rep.reelaborated_modules.len(),
            elapsed_ms: pkg_rep.elapsed_ms,
            passed: pkg_passed,
        },
        bridge_metrics,
    };

    if let Some(parent) = json_out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let json_bytes = serde_json::to_vec_pretty(&json_report)
        .map_err(|e| format!("failed to serialize JSON report: {e}"))?;
    fs::write(json_out, json_bytes)
        .map_err(|e| format!("failed to write '{}': {e}", json_out.display()))?;

    println!(
        "bench-m0: modules={} cold_ms={:.3} warm_hits={}/{} warm_ms={:.3} \
         tier1_iters={} tier1_p50_ms={:.3} tier1_p95_ms={:.3} tier1_max_ms={:.3} \
         tier2_reelab={} pkg_reelab={}",
        cold_report.total_modules,
        cold_report.elapsed_ms,
        warm_report.cache_hits,
        warm_report.total_modules,
        warm_report.elapsed_ms,
        iterations,
        p50_ms,
        p95_ms,
        max_ms,
        json_report.tier2_check.reelaborated_modules.len(),
        json_report.package_edit_check.reelaborated_count,
    );

    if p95_ms > P95_BUDGET_MS {
        return Err(format!(
            "Tier 1 P95 latency {p95_ms:.3} ms exceeds budget {P95_BUDGET_MS:.1} ms"
        ));
    }
    if !all_tier1 || !all_single {
        return Err(format!(
            "Tier 1 functional invariant failed: all_tier1={all_tier1} all_single={all_single}"
        ));
    }
    if !tier2_passed {
        return Err("Tier 2 port edit propagation check failed".to_string());
    }
    if !pkg_passed {
        return Err("Package edit propagation check failed".to_string());
    }

    Ok(())
}

fn main() -> ExitCode {
    let cmd = match parse_args(env::args()) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    let outcome = match cmd {
        Command::Help => {
            print_usage();
            Ok(())
        }
        Command::Check {
            filelist,
            cache_dir,
        } => run_check(filelist, cache_dir),
        Command::BenchM0 {
            fixture,
            iterations,
            json_out,
        } => run_bench_m0(fixture, iterations, json_out),
    };

    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_check_and_bench_args() {
        let check = parse_args([
            "vericore-cli".to_string(),
            "check".to_string(),
            "--filelist".to_string(),
            "tests/fixtures/bench-100mod/filelist.f".to_string(),
            "--cache-dir".to_string(),
            "/tmp/vc-cache".to_string(),
        ])
        .expect("parse check");
        assert_eq!(
            check,
            Command::Check {
                filelist: PathBuf::from("tests/fixtures/bench-100mod/filelist.f"),
                cache_dir: Some(PathBuf::from("/tmp/vc-cache")),
            }
        );

        let bench = parse_args([
            "vericore-cli".to_string(),
            "bench-m0".to_string(),
            "--fixture".to_string(),
            "tests/fixtures/bench-100mod".to_string(),
            "--iterations".to_string(),
            "25".to_string(),
            "--json-out".to_string(),
            "evidence/local-m0/bench-100mod-raw.json".to_string(),
        ])
        .expect("parse bench-m0");
        assert_eq!(
            bench,
            Command::BenchM0 {
                fixture: PathBuf::from("tests/fixtures/bench-100mod"),
                iterations: 25,
                json_out: PathBuf::from("evidence/local-m0/bench-100mod-raw.json"),
            }
        );
    }

    #[test]
    fn run_check_fails_on_cold_and_warm_broken_rtl_and_zero_module_unparseable_rtl() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let base = env::temp_dir().join(format!(
            "vericore_cli_unit_check_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let broken_sv = base.join("broken.sv");
        fs::write(
            &broken_sv,
            "module broken(input logic a, output logic y);\n  assign y = undeclared_sig;\nendmodule\n",
        )
        .unwrap();
        let broken_f = base.join("err.f");
        fs::write(&broken_f, "broken.sv\n").unwrap();
        let cache_dir = base.join("cache");

        // Cold run must fail.
        assert!(run_check(broken_f.clone(), Some(cache_dir.clone())).is_err());
        // Warm cache-hit run must ALSO fail.
        assert!(run_check(broken_f, Some(cache_dir)).is_err());

        // 0-module unparseable RTL must fail.
        let bad_sv = base.join("bad.sv");
        fs::write(&bad_sv, "module ??? ;;; (((\n").unwrap();
        let bad_f = base.join("bad.f");
        fs::write(&bad_f, "bad.sv\n").unwrap();
        assert!(run_check(bad_f, Some(base.join("bad_cache"))).is_err());

        // Clean 100-module fixture passes.
        let bench_f = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/bench-100mod/filelist.f");
        assert!(run_check(bench_f, Some(base.join("bench_cache"))).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
