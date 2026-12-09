//! Headless CLI & daemon entry point for CI-VeriCore.

#![forbid(unsafe_code)]

use serde::Serialize;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use vericore_db::{BridgeMetrics, ColdBuildReport, DbConfig, EditTier, VeriCoreDb};
use vericore_ir::{DiagSeverity, HierPath};
use vericore_lsp::FormatterConfig;
#[cfg(unix)]
use vericore_rpc::serve_unix;
use vericore_rpc::{
    ServerConfig, ServerHandle, VeriCoreServer, export_sarif, serve_stdio, serve_tcp,
};
use vericore_rules::{
    PolicyConfig, RuleEngine, RuleFinding, RuleTier, compute_ast_fingerprint, discover_config,
};
use vericore_waiver::{EvaluatedFinding, WaiverAuditReport, WaiverFile, apply_waivers};

const P95_BUDGET_MS: f64 = 150.0;

#[derive(Debug, PartialEq, Eq)]
enum DaemonTransport {
    Stdio,
    Tcp(String),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug, PartialEq, Eq)]
struct CheckOptions {
    subcommand: &'static str,
    filelist: PathBuf,
    cache_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    waiver_path: Option<PathBuf>,
    sarif_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
    fail_on_warning: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct DaemonOptions {
    transport: DaemonTransport,
    filelist: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    waiver_path: Option<PathBuf>,
    formatter_bin: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct WaiverAuditOptions {
    filelist: PathBuf,
    waiver_path: PathBuf,
    config_path: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    promote_prefix: Option<String>,
    out_path: Option<PathBuf>,
    json_out: Option<PathBuf>,
    fail_on_stale: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Check(CheckOptions),
    Daemon(DaemonOptions),
    WaiverAudit(WaiverAuditOptions),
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
struct CiJsonReport {
    total_modules: usize,
    cache_hits: usize,
    cache_misses: usize,
    elapsed_ms: f64,
    active_errors: usize,
    active_warnings: usize,
    waived_findings: usize,
    audit: WaiverAuditReport,
    findings: Vec<EvaluatedFinding>,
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
        "vericore-cli - CI-VeriCore headless RTL Lint, LSP 3.17 & incremental DB CLI\n\n\
         USAGE:\n\
         \x20 vericore-cli check --filelist <filelist.f> [--cache-dir <dir>] [--config <.vericore.toml>] [--waivers <.vcw.toml>] [--sarif-out <path>] [--json-out <path>] [--fail-on-warning]\n\
         \x20 vericore-cli ci-run --filelist <filelist.f> [--cache-dir <dir>] [--config <.vericore.toml>] [--waivers <.vcw.toml>] [--sarif-out <path>] [--json-out <path>] [--fail-on-warning]\n\
         \x20 vericore-cli daemon [--stdio | --tcp <addr> | --socket <path>] [--filelist <filelist.f>] [--cache-dir <dir>] [--config <.vericore.toml>] [--waivers <.vcw.toml>] [--formatter <bin>]\n\
         \x20 vericore-cli lsp [--filelist <filelist.f>] [--cache-dir <dir>] [--config <.vericore.toml>] [--waivers <.vcw.toml>] [--formatter <bin>]\n\
         \x20 vericore-cli waiver-audit --filelist <filelist.f> --waivers <.vcw.toml> [--config <.vericore.toml>] [--cache-dir <dir>] [--promote-prefix <prefix>] [--out <path>] [--json-out <path>] [--fail-on-stale]\n\
         \x20 vericore-cli bench-m0 --fixture <dir> [--iterations <n>] --json-out <path>"
    );
}

fn next_flag_value<I>(it: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    it.next().ok_or_else(|| format!("{flag} requires a value"))
}

fn parse_check_args<I>(subcommand: &'static str, mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut filelist: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut waiver_path: Option<PathBuf> = None;
    let mut sarif_out: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut fail_on_warning = false;

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--filelist" => filelist = Some(PathBuf::from(next_flag_value(&mut it, "--filelist")?)),
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_flag_value(&mut it, "--cache-dir")?));
            }
            "--config" => {
                config_path = Some(PathBuf::from(next_flag_value(&mut it, "--config")?));
            }
            "--waivers" => {
                waiver_path = Some(PathBuf::from(next_flag_value(&mut it, "--waivers")?));
            }
            "--sarif-out" => {
                sarif_out = Some(PathBuf::from(next_flag_value(&mut it, "--sarif-out")?));
            }
            "--json-out" => {
                json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?));
            }
            "--fail-on-warning" => fail_on_warning = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for {subcommand}: {other}")),
        }
    }

    let filelist = filelist.ok_or_else(|| format!("{subcommand} requires --filelist <path>"))?;
    Ok(Command::Check(CheckOptions {
        subcommand,
        filelist,
        cache_dir,
        config_path,
        waiver_path,
        sarif_out,
        json_out,
        fail_on_warning,
    }))
}

fn parse_daemon_args<I>(force_stdio: bool, mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut transport = DaemonTransport::Stdio;
    let mut transport_set = false;
    let mut filelist: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut waiver_path: Option<PathBuf> = None;
    let mut formatter_bin: Option<PathBuf> = None;

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--stdio" if !force_stdio => {
                if transport_set {
                    return Err("only one of --stdio, --tcp, or --socket may be specified".into());
                }
                transport = DaemonTransport::Stdio;
                transport_set = true;
            }
            "--tcp" if !force_stdio => {
                if transport_set {
                    return Err("only one of --stdio, --tcp, or --socket may be specified".into());
                }
                transport = DaemonTransport::Tcp(next_flag_value(&mut it, "--tcp")?);
                transport_set = true;
            }
            #[cfg(unix)]
            "--socket" if !force_stdio => {
                if transport_set {
                    return Err("only one of --stdio, --tcp, or --socket may be specified".into());
                }
                transport =
                    DaemonTransport::Unix(PathBuf::from(next_flag_value(&mut it, "--socket")?));
                transport_set = true;
            }
            "--filelist" => filelist = Some(PathBuf::from(next_flag_value(&mut it, "--filelist")?)),
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_flag_value(&mut it, "--cache-dir")?));
            }
            "--config" => {
                config_path = Some(PathBuf::from(next_flag_value(&mut it, "--config")?));
            }
            "--waivers" => {
                waiver_path = Some(PathBuf::from(next_flag_value(&mut it, "--waivers")?));
            }
            "--formatter" => {
                formatter_bin = Some(PathBuf::from(next_flag_value(&mut it, "--formatter")?));
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => {
                let name = if force_stdio { "lsp" } else { "daemon" };
                return Err(format!("unknown flag for {name}: {other}"));
            }
        }
    }

    Ok(Command::Daemon(DaemonOptions {
        transport,
        filelist,
        cache_dir,
        config_path,
        waiver_path,
        formatter_bin,
    }))
}

fn parse_waiver_audit_args<I>(mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut filelist: Option<PathBuf> = None;
    let mut waiver_path: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut promote_prefix: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut fail_on_stale = false;

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--filelist" => filelist = Some(PathBuf::from(next_flag_value(&mut it, "--filelist")?)),
            "--waivers" => {
                waiver_path = Some(PathBuf::from(next_flag_value(&mut it, "--waivers")?));
            }
            "--config" => {
                config_path = Some(PathBuf::from(next_flag_value(&mut it, "--config")?));
            }
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_flag_value(&mut it, "--cache-dir")?));
            }
            "--promote-prefix" => {
                promote_prefix = Some(next_flag_value(&mut it, "--promote-prefix")?);
            }
            "--out" => out_path = Some(PathBuf::from(next_flag_value(&mut it, "--out")?)),
            "--json-out" => {
                json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?));
            }
            "--fail-on-stale" => fail_on_stale = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for waiver-audit: {other}")),
        }
    }

    let filelist = filelist.ok_or_else(|| "waiver-audit requires --filelist <path>".to_string())?;
    let waiver_path =
        waiver_path.ok_or_else(|| "waiver-audit requires --waivers <path>".to_string())?;

    Ok(Command::WaiverAudit(WaiverAuditOptions {
        filelist,
        waiver_path,
        config_path,
        cache_dir,
        promote_prefix,
        out_path,
        json_out,
        fail_on_stale,
    }))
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
        "check" => parse_check_args("check", it),
        "ci-run" => parse_check_args("ci-run", it),
        "daemon" => parse_daemon_args(false, it),
        "lsp" => parse_daemon_args(true, it),
        "waiver-audit" => parse_waiver_audit_args(it),
        "bench-m0" => {
            let mut fixture: Option<PathBuf> = None;
            let mut iterations: usize = 25;
            let mut json_out: Option<PathBuf> = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--fixture" => {
                        fixture = Some(PathBuf::from(next_flag_value(&mut it, "--fixture")?));
                    }
                    "--iterations" => {
                        let val = next_flag_value(&mut it, "--iterations")?;
                        iterations = val
                            .parse::<usize>()
                            .map_err(|e| format!("invalid --iterations '{val}': {e}"))?;
                        if iterations == 0 {
                            return Err("--iterations must be >= 1".to_string());
                        }
                    }
                    "--json-out" => {
                        json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?));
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

fn load_policy(root_dir: &Path, explicit: Option<&Path>) -> Result<PolicyConfig, String> {
    if let Some(path) = explicit {
        return PolicyConfig::load_from_path(path)
            .map_err(|e| format!("failed to load config '{}': {e}", path.display()));
    }
    match discover_config(root_dir) {
        Ok(Some((_, cfg))) => Ok(cfg),
        Ok(None) => Ok(PolicyConfig::default()),
        Err(e) => Err(format!("failed to discover .vericore.toml: {e}")),
    }
}

fn evaluate_db_findings(
    db: &mut VeriCoreDb,
    policy: &PolicyConfig,
    waivers: &WaiverFile,
) -> Result<(Vec<EvaluatedFinding>, WaiverAuditReport), String> {
    let engine = RuleEngine::new(policy.clone());
    let modules: Vec<String> = db.dag().modules.iter().cloned().collect();
    let mut findings: Vec<RuleFinding> = Vec::new();
    let mut covered_error_keys: HashSet<(String, u32, u32, String)> = HashSet::new();

    for module_name in &modules {
        let ir = db
            .ensure_ir(module_name)
            .map_err(|e| format!("failed to elaborate '{module_name}': {e}"))?
            .cloned();
        if let Some(ir) = ir {
            let src = fs::read_to_string(&ir.source_file).ok();
            let mod_findings = engine.evaluate_module(&ir, src.as_deref());
            for f in &mod_findings {
                covered_error_keys.insert((
                    f.span.file.clone(),
                    f.span.start_line,
                    f.span.start_col,
                    f.message.clone(),
                ));
            }
            findings.extend(mod_findings);
        }
    }

    // Preserve file-level parse errors (such as 0-module unparseable files) not tied to any ModuleIr.
    for diag in db.collect_diagnostics() {
        if diag.severity != DiagSeverity::Error {
            continue;
        }
        let key = (
            diag.span.file.clone(),
            diag.span.start_line,
            diag.span.start_col,
            diag.message.clone(),
        );
        if !covered_error_keys.insert(key) {
            continue;
        }
        let fp = compute_ast_fingerprint("VC-L1-SYNTAX-ERR", "<file>", None, &diag.message);
        findings.push(RuleFinding {
            rule_id: "VC-L1-SYNTAX-ERR".to_string(),
            rule_name: "Syntax or elaboration error".to_string(),
            tier: RuleTier::L1,
            severity: DiagSeverity::Error,
            message: format!("[{}] {}", diag.code, diag.message),
            span: diag.span,
            hier_path: diag.hier_path.unwrap_or_else(|| HierPath::new("<file>")),
            signal: None,
            ast_fingerprint: fp,
            ref_tags: Vec::new(),
            quick_fix: None,
        });
    }

    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    Ok(apply_waivers(waivers, &findings))
}

fn write_json_pretty<T: Serialize>(path: &Path, payload: &T) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    let bytes =
        serde_json::to_vec_pretty(payload).map_err(|e| format!("failed to serialize JSON: {e}"))?;
    fs::write(path, bytes).map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

fn run_check(opts: CheckOptions) -> Result<(), String> {
    let parsed = parse_filelist(&opts.filelist)?;
    let root_dir = opts
        .filelist
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let cache_dir = opts
        .cache_dir
        .unwrap_or_else(|| root_dir.join(".vericore/cache"));

    let policy = load_policy(&root_dir, opts.config_path.as_deref())?;
    let waivers = match &opts.waiver_path {
        Some(p) => WaiverFile::load_optional(p)
            .map_err(|e| format!("failed to load waivers '{}': {e}", p.display()))?,
        None => WaiverFile::default(),
    };

    let cfg = DbConfig {
        root_dir,
        cache_dir,
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
        ..DbConfig::default()
    };

    let (mut db, report) =
        VeriCoreDb::build_cold(cfg).map_err(|e| format!("build_cold failed: {e}"))?;
    let (evaluated, audit) = evaluate_db_findings(&mut db, &policy, &waivers)?;

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    for ef in &evaluated {
        if ef.waived_by.is_some() {
            continue;
        }
        let f = &ef.finding;
        match f.severity {
            DiagSeverity::Error => {
                error_count += 1;
                eprintln!(
                    "error[{}] {}:{}:{}: {}",
                    f.rule_id, f.span.file, f.span.start_line, f.span.start_col, f.message
                );
            }
            DiagSeverity::Warning => {
                warning_count += 1;
                eprintln!(
                    "warning[{}] {}:{}:{}: {}",
                    f.rule_id, f.span.file, f.span.start_line, f.span.start_col, f.message
                );
            }
            DiagSeverity::Info | DiagSeverity::Hint => {}
        }
    }

    if let Some(sarif_path) = &opts.sarif_out {
        let sarif = export_sarif(&evaluated);
        write_json_pretty(sarif_path, &sarif)?;
    }

    if let Some(json_path) = &opts.json_out {
        let summary = CiJsonReport {
            total_modules: report.total_modules,
            cache_hits: report.cache_hits,
            cache_misses: report.cache_misses,
            elapsed_ms: report.elapsed_ms,
            active_errors: error_count,
            active_warnings: warning_count,
            waived_findings: audit.waived_findings,
            audit: audit.clone(),
            findings: evaluated,
        };
        write_json_pretty(json_path, &summary)?;
    }

    println!(
        "{}: modules={} cache_hits={} cache_misses={} errors={} warnings={} waived={} elapsed_ms={:.3}",
        opts.subcommand,
        report.total_modules,
        report.cache_hits,
        report.cache_misses,
        error_count,
        warning_count,
        audit.waived_findings,
        report.elapsed_ms
    );

    if error_count > 0 {
        return Err(format!(
            "{} failed with {error_count} error diagnostic(s)",
            opts.subcommand
        ));
    }
    if opts.fail_on_warning && warning_count > 0 {
        return Err(format!(
            "{} failed with {warning_count} active warning(s) (--fail-on-warning)",
            opts.subcommand
        ));
    }
    Ok(())
}

fn run_daemon(opts: DaemonOptions) -> Result<(), String> {
    let mut cfg = ServerConfig {
        cache_dir: opts.cache_dir,
        policy_path: opts.config_path,
        waiver_path: opts.waiver_path,
        formatter: FormatterConfig {
            explicit_bin: opts.formatter_bin,
            ..FormatterConfig::default()
        },
        ..ServerConfig::default()
    };

    let has_filelist = opts.filelist.is_some();
    if let Some(filelist_path) = opts.filelist {
        let parsed = parse_filelist(&filelist_path)?;
        let root_dir = filelist_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        cfg.root_dir = Some(root_dir.clone());
        cfg.formatter.workspace_root = Some(root_dir);
        cfg.source_files = parsed.source_files;
        cfg.include_dirs = parsed.include_dirs;
        cfg.defines = parsed.defines;
    }

    match opts.transport {
        DaemonTransport::Stdio => {
            let mut server = VeriCoreServer::new(cfg);
            if has_filelist {
                let _ = server.build_index()?;
            }
            serve_stdio(&mut server).map_err(|e| format!("stdio transport error: {e}"))
        }
        DaemonTransport::Tcp(addr) => {
            let handle =
                ServerHandle::spawn(cfg).map_err(|e| format!("failed to spawn server: {e}"))?;
            if has_filelist {
                let _ = handle.build_index()?;
            }
            eprintln!("vericore-daemon listening on tcp://{addr}");
            serve_tcp(&addr, handle).map_err(|e| format!("tcp transport error: {e}"))
        }
        #[cfg(unix)]
        DaemonTransport::Unix(path) => {
            let handle =
                ServerHandle::spawn(cfg).map_err(|e| format!("failed to spawn server: {e}"))?;
            if has_filelist {
                let _ = handle.build_index()?;
            }
            eprintln!("vericore-daemon listening on unix://{}", path.display());
            serve_unix(&path, handle).map_err(|e| format!("unix socket transport error: {e}"))
        }
    }
}

fn run_waiver_audit(opts: WaiverAuditOptions) -> Result<(), String> {
    let parsed = parse_filelist(&opts.filelist)?;
    let root_dir = opts
        .filelist
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let cache_dir = opts
        .cache_dir
        .unwrap_or_else(|| root_dir.join(".vericore/cache"));

    let policy = load_policy(&root_dir, opts.config_path.as_deref())?;
    let waivers = WaiverFile::load_from_path(&opts.waiver_path).map_err(|e| {
        format!(
            "failed to load waivers '{}': {e}",
            opts.waiver_path.display()
        )
    })?;

    let cfg = DbConfig {
        root_dir,
        cache_dir,
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
        ..DbConfig::default()
    };

    let (mut db, _report) =
        VeriCoreDb::build_cold(cfg).map_err(|e| format!("build_cold failed: {e}"))?;
    let (_evaluated, audit) = evaluate_db_findings(&mut db, &policy, &waivers)?;

    if let Some(prefix) = &opts.promote_prefix {
        let promoted = waivers.promote(prefix);
        if let Some(out_path) = &opts.out_path {
            promoted
                .save_to_path(out_path)
                .map_err(|e| format!("failed to save promoted waivers: {e}"))?;
        }
    }

    if let Some(json_path) = &opts.json_out {
        write_json_pretty(json_path, &audit)?;
    }

    println!(
        "waiver-audit: total={} active={} waived={} stale={}",
        audit.total_findings,
        audit.active_findings,
        audit.waived_findings,
        audit.stale_waivers.len()
    );
    for stale in &audit.stale_waivers {
        eprintln!("stale waiver: {} ({})", stale.id, stale.rule_id);
    }

    if opts.fail_on_stale && !audit.stale_waivers.is_empty() {
        return Err(format!(
            "waiver-audit found {} stale waiver(s)",
            audit.stale_waivers.len()
        ));
    }
    Ok(())
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((p * sorted.len() as f64).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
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
        ..DbConfig::default()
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

    write_json_pretty(json_out, &json_report)?;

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
        Command::Check(opts) => run_check(opts),
        Command::Daemon(opts) => run_daemon(opts),
        Command::WaiverAudit(opts) => run_waiver_audit(opts),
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
    fn parse_m1_subcommands() {
        let check = parse_args([
            "vericore-cli".to_string(),
            "ci-run".to_string(),
            "--filelist".to_string(),
            "tests/fixtures/bench-100mod/filelist.f".to_string(),
            "--cache-dir".to_string(),
            "/tmp/vc-cache".to_string(),
            "--sarif-out".to_string(),
            "/tmp/out.sarif".to_string(),
            "--fail-on-warning".to_string(),
        ])
        .expect("parse ci-run");
        assert_eq!(
            check,
            Command::Check(CheckOptions {
                subcommand: "ci-run",
                filelist: PathBuf::from("tests/fixtures/bench-100mod/filelist.f"),
                cache_dir: Some(PathBuf::from("/tmp/vc-cache")),
                config_path: None,
                waiver_path: None,
                sarif_out: Some(PathBuf::from("/tmp/out.sarif")),
                json_out: None,
                fail_on_warning: true,
            })
        );

        let daemon = parse_args([
            "vericore-cli".to_string(),
            "daemon".to_string(),
            "--tcp".to_string(),
            "127.0.0.1:9257".to_string(),
        ])
        .expect("parse daemon");
        assert_eq!(
            daemon,
            Command::Daemon(DaemonOptions {
                transport: DaemonTransport::Tcp("127.0.0.1:9257".to_string()),
                filelist: None,
                cache_dir: None,
                config_path: None,
                waiver_path: None,
                formatter_bin: None,
            })
        );

        let lsp = parse_args(["vericore-cli".to_string(), "lsp".to_string()]).expect("parse lsp");
        assert_eq!(
            lsp,
            Command::Daemon(DaemonOptions {
                transport: DaemonTransport::Stdio,
                filelist: None,
                cache_dir: None,
                config_path: None,
                waiver_path: None,
                formatter_bin: None,
            })
        );

        let audit = parse_args([
            "vericore-cli".to_string(),
            "waiver-audit".to_string(),
            "--filelist".to_string(),
            "f.f".to_string(),
            "--waivers".to_string(),
            "w.vcw.toml".to_string(),
            "--promote-prefix".to_string(),
            "soc_top.u_sub".to_string(),
            "--fail-on-stale".to_string(),
        ])
        .expect("parse waiver-audit");
        assert_eq!(
            audit,
            Command::WaiverAudit(WaiverAuditOptions {
                filelist: PathBuf::from("f.f"),
                waiver_path: PathBuf::from("w.vcw.toml"),
                config_path: None,
                cache_dir: None,
                promote_prefix: Some("soc_top.u_sub".to_string()),
                out_path: None,
                json_out: None,
                fail_on_stale: true,
            })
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

        let mk_opts = |f: PathBuf, c: PathBuf| CheckOptions {
            subcommand: "check",
            filelist: f,
            cache_dir: Some(c),
            config_path: None,
            waiver_path: None,
            sarif_out: None,
            json_out: None,
            fail_on_warning: false,
        };

        // Cold run must fail.
        assert!(run_check(mk_opts(broken_f.clone(), cache_dir.clone())).is_err());
        // Warm cache-hit run must ALSO fail.
        assert!(run_check(mk_opts(broken_f, cache_dir)).is_err());

        // 0-module unparseable RTL must fail.
        let bad_sv = base.join("bad.sv");
        fs::write(&bad_sv, "module ??? ;;; (((\n").unwrap();
        let bad_f = base.join("bad.f");
        fs::write(&bad_f, "bad.sv\n").unwrap();
        assert!(run_check(mk_opts(bad_f, base.join("bad_cache"))).is_err());

        // Clean 100-module fixture passes.
        let bench_f = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/bench-100mod/filelist.f");
        assert!(run_check(mk_opts(bench_f, base.join("bench_cache"))).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
