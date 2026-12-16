//! Headless CLI & daemon entry point for CI-VeriCore.

#![forbid(unsafe_code)]

mod baseline_diff;

use baseline_diff::{render_diff_markdown, run_baseline_diff};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;
use vericore_db::{
    BridgeMetrics, ColdBuildReport, DbConfig, EditTier, ParsedFilelist, VeriCoreDb, parse_filelist,
};
use vericore_formal::{
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_MEM_MB, DEFAULT_TIMEOUT_SEC, FormalConfig, FormalEngine,
    FormalModuleRequest, StaticFindingCandidate,
};
use vericore_graph::{DesignGraph, GraphBuildOptions, compose_hierarchical_vcilm};
use vericore_ir::{DiagSeverity, VcIlmArchive, VcIlmWaiver};
use vericore_libdb::{LibDb, LibDbStats};
use vericore_lsp::FormatterConfig;
use vericore_rca::{RootCauseCluster, cluster_findings};
#[cfg(unix)]
use vericore_rpc::serve_unix;
use vericore_rpc::{
    ServerConfig, ServerHandle, export_sarif_with_clusters, serve_stream, serve_tcp,
};
use vericore_rules::{
    ALL_RULES, LintProfile, PolicyConfig, RuleEngine, RuleFinding, discover_config,
};
use vericore_sgdc::ConstraintSet;
use vericore_vhdl::VhdlConfig;
use vericore_waiver::{
    EvaluatedFinding, WaiverAuditReport, WaiverEntry, WaiverFile, apply_waivers,
};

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
    lint: LintOptions,
    subcommand: &'static str,
    filelist: PathBuf,
    cache_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    waiver_path: Option<PathBuf>,
    lib_files: Vec<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    libdb_files: Vec<PathBuf>,
    sgdc_files: Vec<PathBuf>,
    vcilm_files: Vec<PathBuf>,
    vcilm_dirs: Vec<PathBuf>,
    promoted_waivers_out: Option<PathBuf>,
    vhdl_worker_bin: Option<PathBuf>,
    ghdl_bin: Option<PathBuf>,
    top_modules: Vec<String>,
    jobs: usize,
    allow_blackbox: bool,
    sarif_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
    summary_md: Option<PathBuf>,
    fail_on_warning: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct DaemonOptions {
    transport: DaemonTransport,
    filelist: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    waiver_path: Option<PathBuf>,
    lib_files: Vec<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    libdb_files: Vec<PathBuf>,
    sgdc_files: Vec<PathBuf>,
    vcilm_files: Vec<PathBuf>,
    vcilm_dirs: Vec<PathBuf>,
    top_modules: Vec<String>,
    jobs: usize,
    allow_blackbox: bool,
    formatter_bin: Option<PathBuf>,
    yosys_bin: Option<PathBuf>,
    formal_solver_bin: Option<PathBuf>,
    formal_max_depth: u32,
    formal_timeout_sec: u64,
    formal_max_mem_mb: u64,
    formal_vcd_dir: Option<PathBuf>,
    vhdl_worker_bin: Option<PathBuf>,
    ghdl_bin: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct IlmExportOptions {
    filelist: PathBuf,
    module: String,
    out_path: PathBuf,
    cache_dir: Option<PathBuf>,
    config_path: Option<PathBuf>,
    waiver_path: Option<PathBuf>,
    lib_files: Vec<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    libdb_files: Vec<PathBuf>,
    sgdc_files: Vec<PathBuf>,
    vcilm_files: Vec<PathBuf>,
    vcilm_dirs: Vec<PathBuf>,
    vhdl_worker_bin: Option<PathBuf>,
    ghdl_bin: Option<PathBuf>,
    jobs: usize,
    json_out: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
struct FormalOptions {
    config_path: Option<PathBuf>,
    lint: LintOptions,
    filelist: PathBuf,
    module: String,
    cache_dir: Option<PathBuf>,
    lib_files: Vec<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    libdb_files: Vec<PathBuf>,
    sgdc_files: Vec<PathBuf>,
    jobs: usize,
    yosys_bin: Option<PathBuf>,
    solver_bin: Option<PathBuf>,
    max_depth: u32,
    timeout_sec: u64,
    max_mem_mb: u64,
    vcd_dir: Option<PathBuf>,
    refute_comb_loops: bool,
    json_out: Option<PathBuf>,
    sarif_out: Option<PathBuf>,
    fail_on_finding: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct WaiverAuditOptions {
    filelist: PathBuf,
    waiver_path: PathBuf,
    config_path: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    lib_files: Vec<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    libdb_files: Vec<PathBuf>,
    sgdc_files: Vec<PathBuf>,
    top_modules: Vec<String>,
    jobs: usize,
    allow_blackbox: bool,
    promote_prefix: Option<String>,
    out_path: Option<PathBuf>,
    json_out: Option<PathBuf>,
    fail_on_stale: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct LibdbCompileOptions {
    binary: bool,
    lib_files: Vec<PathBuf>,
    lib_dirs: Vec<PathBuf>,
    out_path: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
struct BaselineDiffOptions {
    vericore_path: PathBuf,
    baseline_path: PathBuf,
    line_window: u32,
    markdown_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct LintOptions {
    profile: Option<LintProfile>,
    rules: Vec<String>,
}

impl LintOptions {
    fn apply(&self, policy: &mut PolicyConfig) -> Result<(), String> {
        if let Some(profile) = self.profile {
            policy.profile = profile;
        }
        for entry in &self.rules {
            policy.set_rule(entry)?;
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RuleListFormat {
    Text,
    Json,
    Markdown,
    Toml,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Check(CheckOptions),
    Daemon(DaemonOptions),
    WaiverAudit(WaiverAuditOptions),
    LibdbCompile(LibdbCompileOptions),
    RuleList(RuleListFormat, Option<PathBuf>, LintOptions),
    BaselineDiff(BaselineDiffOptions),
    Formal(FormalOptions),
    IlmExport(IlmExportOptions),
    BenchM0 {
        fixture: PathBuf,
        iterations: usize,
        json_out: PathBuf,
    },
}

#[derive(Serialize)]
struct ConstraintSummary {
    clocks: usize,
    resets: usize,
    case_analyses: usize,
    blackboxes: usize,
    ignored_commands: usize,
}

#[derive(Serialize)]
struct CiJsonReport {
    total_modules: usize,
    cache_hits: usize,
    cache_misses: usize,
    abstracted_modules: usize,
    vhdl_entities: usize,
    vhdl_backend: String,
    promoted_vcilm_waivers: usize,
    elapsed_ms: f64,
    active_errors: usize,
    active_warnings: usize,
    active_infos: usize,
    waived_findings: usize,
    lib_stats: Option<LibDbStats>,
    constraint_summary: Option<ConstraintSummary>,
    clusters: Vec<RootCauseCluster>,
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
        "vericore-cli - CI-VeriCore headless RTL Lint (L1/L2/L3/L4), LSP 3.17 & incremental DB CLI\n\n\
         USAGE:\n\
         \x20 vericore-cli ci-run --filelist <chip.f> [--lib <a.lib>...] [--lib-dir <dir>...] [--libdb <tech.libdb>...]\n\
         \x20                     [--sgdc <chip.sgdc>...] [--vcilm <sub.vcilm>...] [--vcilm-dir <dir>...] [--top <mod>...] [--jobs <N>]\n\
         \x20                     [--allow-blackbox] [--cache-dir <dir>] [--config <.vericore.toml>] [--waivers <.vcw.toml>]\n\
         \x20                     [--promoted-waivers-out <top.vcw.toml>] [--ghdl <bin>] [--vhdl-worker <bin>]\n\
         \x20                     [--sarif-out <out.sarif.json>] [--json-out <out.json>] [--summary-md <out.md>] [--fail-on-warning]\n\
         \x20 vericore-cli check  --filelist <filelist.f> [same options as ci-run]\n\
         \x20 vericore-cli ilm-export --filelist <subsys.f> --module <mod> --out <subsys.vcilm> [--waivers <subsys.vcw.toml>]\n\
         \x20                         [--lib ...] [--lib-dir ...] [--libdb ...] [--sgdc ...] [--vcilm ...] [--vcilm-dir ...]\n\
         \x20                         [--ghdl <bin>] [--vhdl-worker <bin>] [--jobs <N>] [--cache-dir <dir>] [--json-out <out.json>]\n\
         \x20 vericore-cli formal --filelist <chip.f> --module <mod> [--sgdc <chip.sgdc>...] [--lib ...] [--libdb ...]\n\
         \x20                     [--yosys <bin>] [--solver <bin>] [--max-depth <N>] [--timeout <S>] [--max-mem-mb <MB>]\n\
         \x20                     [--vcd-dir <dir>] [--refute-comb-loops] [--json-out <out.json>] [--sarif-out <out.sarif.json>] [--fail-on-finding]\n\
         \x20 vericore-cli libdb-compile [--binary] [--lib <a.lib>...] [--lib-dir <dir>...] --out <tech.libdb>\n\
         \x20 vericore-cli baseline-diff --vericore-json <vc.json> --baseline <report.rpt|sarif|csv> [--line-window <N>]\n\
         \x20                            [--markdown-out <diff.md>] [--json-out <diff.json>]\n\
         \x20 vericore-cli rule-list [--format text|json|markdown|toml] [--config <path>]\n\
         \x20 check, ci-run, formal, rule-list: [--profile LINT_RTL|LINT_RTL_ENHANCED|LINT_FUNCTIONAL_RTL]\n\
         \x20                     [--config <path>] [--rule <ID=on|off|error|warning|info|hint>] ...\n\
         \x20 vericore-cli daemon [--stdio | --tcp <addr> | --socket <path>] [--filelist <chip.f>] [--lib ...] [--libdb ...] [--sgdc ...]\n\
         \x20                     [--vcilm <sub.vcilm>...] [--vcilm-dir <dir>...] [--top <mod>...] [--jobs <N>] [--allow-blackbox]\n\
         \x20                     [--cache-dir <dir>] [--config <.vericore.toml>] [--waivers <.vcw.toml>]\n\
         \x20                     [--formatter <bin>] [--yosys <bin>] [--formal-solver <bin>] [--ghdl <bin>] [--vhdl-worker <bin>]\n\
         \x20 vericore-cli lsp    [same workspace options as daemon, over stdio]\n\
         \x20 vericore-cli waiver-audit --filelist <chip.f> --waivers <.vcw.toml> [--lib ...] [--libdb ...] [--sgdc ...] [--promote-prefix <p>] [--out <path>] [--json-out <path>] [--fail-on-stale]\n\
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
    let mut lib_files: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut libdb_files: Vec<PathBuf> = Vec::new();
    let mut sgdc_files: Vec<PathBuf> = Vec::new();
    let mut vcilm_files: Vec<PathBuf> = Vec::new();
    let mut vcilm_dirs: Vec<PathBuf> = Vec::new();
    let mut promoted_waivers_out: Option<PathBuf> = None;
    let mut vhdl_worker_bin: Option<PathBuf> = None;
    let mut ghdl_bin: Option<PathBuf> = None;
    let mut top_modules: Vec<String> = Vec::new();
    // Default `ci-run` to multi-core auto (`0`), `check` to `1` unless `--jobs` is explicit.
    let mut jobs: usize = if subcommand == "ci-run" { 0 } else { 1 };
    let mut allow_blackbox = false;
    let mut sarif_out: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut summary_md: Option<PathBuf> = None;
    let mut fail_on_warning = false;

    let mut lint = LintOptions::default();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--profile" => lint.profile = Some(next_flag_value(&mut it, &flag)?.parse()?),
            "--rule" => lint.rules.push(next_flag_value(&mut it, &flag)?),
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
            "--lib" => lib_files.push(PathBuf::from(next_flag_value(&mut it, "--lib")?)),
            "--lib-dir" => lib_dirs.push(PathBuf::from(next_flag_value(&mut it, "--lib-dir")?)),
            "--libdb" => libdb_files.push(PathBuf::from(next_flag_value(&mut it, "--libdb")?)),
            "--sgdc" | "--sdc" => {
                sgdc_files.push(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--vcilm" => {
                vcilm_files.push(PathBuf::from(next_flag_value(&mut it, "--vcilm")?));
            }
            "--vcilm-dir" => {
                vcilm_dirs.push(PathBuf::from(next_flag_value(&mut it, "--vcilm-dir")?));
            }
            "--promoted-waivers-out" => {
                promoted_waivers_out = Some(PathBuf::from(next_flag_value(
                    &mut it,
                    "--promoted-waivers-out",
                )?));
            }
            "--vhdl-worker" => {
                vhdl_worker_bin = Some(PathBuf::from(next_flag_value(&mut it, "--vhdl-worker")?));
            }
            "--ghdl" => {
                ghdl_bin = Some(PathBuf::from(next_flag_value(&mut it, "--ghdl")?));
            }
            "--top" => top_modules.push(next_flag_value(&mut it, "--top")?),
            "--jobs" | "-j" => {
                let raw = next_flag_value(&mut it, &flag)?;
                jobs = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --jobs '{raw}': {e}"))?;
            }
            "--allow-blackbox" => allow_blackbox = true,
            "--sarif-out" => {
                sarif_out = Some(PathBuf::from(next_flag_value(&mut it, "--sarif-out")?));
            }
            "--json-out" => {
                json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?));
            }
            "--summary-md" => {
                summary_md = Some(PathBuf::from(next_flag_value(&mut it, "--summary-md")?));
            }
            "--fail-on-warning" => fail_on_warning = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for {subcommand}: {other}")),
        }
    }

    let filelist = filelist.ok_or_else(|| format!("{subcommand} requires --filelist <path>"))?;
    Ok(Command::Check(CheckOptions {
        lint,
        subcommand,
        filelist,
        cache_dir,
        config_path,
        waiver_path,
        lib_files,
        lib_dirs,
        libdb_files,
        sgdc_files,
        vcilm_files,
        vcilm_dirs,
        promoted_waivers_out,
        vhdl_worker_bin,
        ghdl_bin,
        top_modules,
        jobs,
        allow_blackbox,
        sarif_out,
        json_out,
        summary_md,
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
    let mut lib_files: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut libdb_files: Vec<PathBuf> = Vec::new();
    let mut sgdc_files: Vec<PathBuf> = Vec::new();
    let mut vcilm_files: Vec<PathBuf> = Vec::new();
    let mut vcilm_dirs: Vec<PathBuf> = Vec::new();
    let mut top_modules: Vec<String> = Vec::new();
    let mut jobs: usize = 0;
    let mut allow_blackbox = false;
    let mut formatter_bin: Option<PathBuf> = None;
    let mut yosys_bin: Option<PathBuf> = None;
    let mut formal_solver_bin: Option<PathBuf> = None;
    let mut formal_max_depth = DEFAULT_MAX_DEPTH;
    let mut formal_timeout_sec = DEFAULT_TIMEOUT_SEC;
    let mut formal_max_mem_mb = DEFAULT_MAX_MEM_MB;
    let mut formal_vcd_dir: Option<PathBuf> = None;
    let mut vhdl_worker_bin: Option<PathBuf> = None;
    let mut ghdl_bin: Option<PathBuf> = None;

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
            "--lib" => lib_files.push(PathBuf::from(next_flag_value(&mut it, "--lib")?)),
            "--lib-dir" => lib_dirs.push(PathBuf::from(next_flag_value(&mut it, "--lib-dir")?)),
            "--libdb" => libdb_files.push(PathBuf::from(next_flag_value(&mut it, "--libdb")?)),
            "--sgdc" | "--sdc" => {
                sgdc_files.push(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--vcilm" => {
                vcilm_files.push(PathBuf::from(next_flag_value(&mut it, "--vcilm")?));
            }
            "--vcilm-dir" => {
                vcilm_dirs.push(PathBuf::from(next_flag_value(&mut it, "--vcilm-dir")?));
            }
            "--top" => top_modules.push(next_flag_value(&mut it, "--top")?),
            "--jobs" | "-j" => {
                let raw = next_flag_value(&mut it, &flag)?;
                jobs = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --jobs '{raw}': {e}"))?;
            }
            "--allow-blackbox" => allow_blackbox = true,
            "--formatter" => {
                formatter_bin = Some(PathBuf::from(next_flag_value(&mut it, "--formatter")?));
            }
            "--yosys" => {
                yosys_bin = Some(PathBuf::from(next_flag_value(&mut it, "--yosys")?));
            }
            "--formal-solver" => {
                formal_solver_bin =
                    Some(PathBuf::from(next_flag_value(&mut it, "--formal-solver")?));
            }
            "--formal-depth" => {
                let raw = next_flag_value(&mut it, "--formal-depth")?;
                formal_max_depth = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --formal-depth '{raw}': {e}"))?;
            }
            "--formal-timeout" => {
                let raw = next_flag_value(&mut it, "--formal-timeout")?;
                formal_timeout_sec = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --formal-timeout '{raw}': {e}"))?;
            }
            "--formal-mem-mb" => {
                let raw = next_flag_value(&mut it, "--formal-mem-mb")?;
                formal_max_mem_mb = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --formal-mem-mb '{raw}': {e}"))?;
            }
            "--formal-vcd-dir" => {
                formal_vcd_dir = Some(PathBuf::from(next_flag_value(&mut it, "--formal-vcd-dir")?));
            }
            "--vhdl-worker" => {
                vhdl_worker_bin = Some(PathBuf::from(next_flag_value(&mut it, "--vhdl-worker")?));
            }
            "--ghdl" => {
                ghdl_bin = Some(PathBuf::from(next_flag_value(&mut it, "--ghdl")?));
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
        lib_files,
        lib_dirs,
        libdb_files,
        sgdc_files,
        vcilm_files,
        vcilm_dirs,
        top_modules,
        jobs,
        allow_blackbox,
        formatter_bin,
        yosys_bin,
        formal_solver_bin,
        formal_max_depth,
        formal_timeout_sec,
        formal_max_mem_mb,
        formal_vcd_dir,
        vhdl_worker_bin,
        ghdl_bin,
    }))
}

fn parse_ilm_export_args<I>(mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut filelist: Option<PathBuf> = None;
    let mut module: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut waiver_path: Option<PathBuf> = None;
    let mut lib_files: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut libdb_files: Vec<PathBuf> = Vec::new();
    let mut sgdc_files: Vec<PathBuf> = Vec::new();
    let mut vcilm_files: Vec<PathBuf> = Vec::new();
    let mut vcilm_dirs: Vec<PathBuf> = Vec::new();
    let mut vhdl_worker_bin: Option<PathBuf> = None;
    let mut ghdl_bin: Option<PathBuf> = None;
    let mut jobs: usize = 0;
    let mut json_out: Option<PathBuf> = None;

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--filelist" => filelist = Some(PathBuf::from(next_flag_value(&mut it, "--filelist")?)),
            "--module" | "-m" => module = Some(next_flag_value(&mut it, &flag)?),
            "--out" | "-o" => out_path = Some(PathBuf::from(next_flag_value(&mut it, &flag)?)),
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_flag_value(&mut it, "--cache-dir")?));
            }
            "--config" => {
                config_path = Some(PathBuf::from(next_flag_value(&mut it, "--config")?));
            }
            "--waivers" => {
                waiver_path = Some(PathBuf::from(next_flag_value(&mut it, "--waivers")?));
            }
            "--lib" => lib_files.push(PathBuf::from(next_flag_value(&mut it, "--lib")?)),
            "--lib-dir" => lib_dirs.push(PathBuf::from(next_flag_value(&mut it, "--lib-dir")?)),
            "--libdb" => libdb_files.push(PathBuf::from(next_flag_value(&mut it, "--libdb")?)),
            "--sgdc" | "--sdc" => {
                sgdc_files.push(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--vcilm" => vcilm_files.push(PathBuf::from(next_flag_value(&mut it, "--vcilm")?)),
            "--vcilm-dir" => {
                vcilm_dirs.push(PathBuf::from(next_flag_value(&mut it, "--vcilm-dir")?));
            }
            "--vhdl-worker" => {
                vhdl_worker_bin = Some(PathBuf::from(next_flag_value(&mut it, "--vhdl-worker")?));
            }
            "--ghdl" => ghdl_bin = Some(PathBuf::from(next_flag_value(&mut it, "--ghdl")?)),
            "--jobs" | "-j" => {
                let raw = next_flag_value(&mut it, &flag)?;
                jobs = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --jobs '{raw}': {e}"))?;
            }
            "--json-out" => json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?)),
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for ilm-export: {other}")),
        }
    }

    let filelist = filelist.ok_or_else(|| "ilm-export requires --filelist <path>".to_string())?;
    let module = module.ok_or_else(|| "ilm-export requires --module <name>".to_string())?;
    let out_path = out_path.ok_or_else(|| "ilm-export requires --out <path.vcilm>".to_string())?;

    Ok(Command::IlmExport(IlmExportOptions {
        filelist,
        module,
        out_path,
        cache_dir,
        config_path,
        waiver_path,
        lib_files,
        lib_dirs,
        libdb_files,
        sgdc_files,
        vcilm_files,
        vcilm_dirs,
        vhdl_worker_bin,
        ghdl_bin,
        jobs,
        json_out,
    }))
}

fn parse_formal_args<I>(mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut filelist: Option<PathBuf> = None;
    let mut module: Option<String> = None;
    let mut cache_dir: Option<PathBuf> = None;
    let mut lib_files: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut libdb_files: Vec<PathBuf> = Vec::new();
    let mut sgdc_files: Vec<PathBuf> = Vec::new();
    let mut jobs: usize = 0;
    let mut yosys_bin: Option<PathBuf> = None;
    let mut solver_bin: Option<PathBuf> = None;
    let mut max_depth = DEFAULT_MAX_DEPTH;
    let mut timeout_sec = DEFAULT_TIMEOUT_SEC;
    let mut max_mem_mb = DEFAULT_MAX_MEM_MB;
    let mut vcd_dir: Option<PathBuf> = None;
    let mut refute_comb_loops = false;
    let mut json_out: Option<PathBuf> = None;
    let mut sarif_out: Option<PathBuf> = None;
    let mut fail_on_finding = false;

    let mut lint = LintOptions::default();
    let mut config_path = None;
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--profile" => lint.profile = Some(next_flag_value(&mut it, &flag)?.parse()?),
            "--rule" => lint.rules.push(next_flag_value(&mut it, &flag)?),
            "--config" => config_path = Some(PathBuf::from(next_flag_value(&mut it, &flag)?)),
            "--filelist" => filelist = Some(PathBuf::from(next_flag_value(&mut it, "--filelist")?)),
            "--module" | "-m" => module = Some(next_flag_value(&mut it, &flag)?),
            "--cache-dir" => {
                cache_dir = Some(PathBuf::from(next_flag_value(&mut it, "--cache-dir")?));
            }
            "--lib" => lib_files.push(PathBuf::from(next_flag_value(&mut it, "--lib")?)),
            "--lib-dir" => lib_dirs.push(PathBuf::from(next_flag_value(&mut it, "--lib-dir")?)),
            "--libdb" => libdb_files.push(PathBuf::from(next_flag_value(&mut it, "--libdb")?)),
            "--sgdc" | "--sdc" => {
                sgdc_files.push(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--jobs" | "-j" => {
                let raw = next_flag_value(&mut it, &flag)?;
                jobs = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --jobs '{raw}': {e}"))?;
            }
            "--yosys" => yosys_bin = Some(PathBuf::from(next_flag_value(&mut it, "--yosys")?)),
            "--solver" | "--formal-solver" => {
                solver_bin = Some(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--max-depth" | "--depth" => {
                let raw = next_flag_value(&mut it, &flag)?;
                max_depth = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid {flag} '{raw}': {e}"))?;
            }
            "--timeout" => {
                let raw = next_flag_value(&mut it, "--timeout")?;
                timeout_sec = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --timeout '{raw}': {e}"))?;
            }
            "--max-mem-mb" => {
                let raw = next_flag_value(&mut it, "--max-mem-mb")?;
                max_mem_mb = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --max-mem-mb '{raw}': {e}"))?;
            }
            "--vcd-dir" => vcd_dir = Some(PathBuf::from(next_flag_value(&mut it, "--vcd-dir")?)),
            "--refute-comb-loops" => refute_comb_loops = true,
            "--json-out" => json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?)),
            "--sarif-out" => {
                sarif_out = Some(PathBuf::from(next_flag_value(&mut it, "--sarif-out")?));
            }
            "--fail-on-finding" => fail_on_finding = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for formal: {other}")),
        }
    }

    let filelist = filelist.ok_or_else(|| "formal requires --filelist <path>".to_string())?;
    let module = module.ok_or_else(|| "formal requires --module <name>".to_string())?;

    Ok(Command::Formal(FormalOptions {
        lint,
        config_path,
        filelist,
        module,
        cache_dir,
        lib_files,
        lib_dirs,
        libdb_files,
        sgdc_files,
        jobs,
        yosys_bin,
        solver_bin,
        max_depth,
        timeout_sec,
        max_mem_mb,
        vcd_dir,
        refute_comb_loops,
        json_out,
        sarif_out,
        fail_on_finding,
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
    let mut lib_files: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut libdb_files: Vec<PathBuf> = Vec::new();
    let mut sgdc_files: Vec<PathBuf> = Vec::new();
    let mut top_modules: Vec<String> = Vec::new();
    let mut jobs: usize = 0;
    let mut allow_blackbox = false;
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
            "--lib" => lib_files.push(PathBuf::from(next_flag_value(&mut it, "--lib")?)),
            "--lib-dir" => lib_dirs.push(PathBuf::from(next_flag_value(&mut it, "--lib-dir")?)),
            "--libdb" => libdb_files.push(PathBuf::from(next_flag_value(&mut it, "--libdb")?)),
            "--sgdc" | "--sdc" => {
                sgdc_files.push(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--top" => top_modules.push(next_flag_value(&mut it, "--top")?),
            "--jobs" | "-j" => {
                let raw = next_flag_value(&mut it, &flag)?;
                jobs = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --jobs '{raw}': {e}"))?;
            }
            "--allow-blackbox" => allow_blackbox = true,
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
        lib_files,
        lib_dirs,
        libdb_files,
        sgdc_files,
        top_modules,
        jobs,
        allow_blackbox,
        promote_prefix,
        out_path,
        json_out,
        fail_on_stale,
    }))
}

fn parse_libdb_compile_args<I>(mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut binary = false;
    let mut lib_files: Vec<PathBuf> = Vec::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--binary" => binary = true,
            "--lib" => lib_files.push(PathBuf::from(next_flag_value(&mut it, "--lib")?)),
            "--lib-dir" => lib_dirs.push(PathBuf::from(next_flag_value(&mut it, "--lib-dir")?)),
            "--out" => out_path = Some(PathBuf::from(next_flag_value(&mut it, "--out")?)),
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for libdb-compile: {other}")),
        }
    }

    if lib_files.is_empty() && lib_dirs.is_empty() {
        return Err("libdb-compile requires at least one --lib <file> or --lib-dir <dir>".into());
    }
    let out_path =
        out_path.ok_or_else(|| "libdb-compile requires --out <path.libdb>".to_string())?;
    Ok(Command::LibdbCompile(LibdbCompileOptions {
        binary,
        lib_files,
        lib_dirs,
        out_path,
    }))
}

fn parse_rule_list_args<I>(mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut fmt = RuleListFormat::Text;
    let mut lint = LintOptions::default();
    let mut config_path = None;
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--profile" => lint.profile = Some(next_flag_value(&mut it, &flag)?.parse()?),
            "--rule" => lint.rules.push(next_flag_value(&mut it, &flag)?),
            "--config" => config_path = Some(PathBuf::from(next_flag_value(&mut it, &flag)?)),
            "--format" => {
                let raw = next_flag_value(&mut it, "--format")?;
                fmt = match raw.to_ascii_lowercase().as_str() {
                    "text" | "table" => RuleListFormat::Text,
                    "json" => RuleListFormat::Json,
                    "toml" => RuleListFormat::Toml,
                    "markdown" | "md" => RuleListFormat::Markdown,
                    other => {
                        return Err(format!(
                            "invalid --format '{other}' (expected text|json|markdown|toml)"
                        ));
                    }
                };
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for rule-list: {other}")),
        }
    }
    Ok(Command::RuleList(fmt, config_path, lint))
}

fn parse_baseline_diff_args<I>(mut it: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut vericore_path: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut line_window: u32 = 3;
    let mut markdown_out: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--vericore-json" | "--vericore-sarif" => {
                vericore_path = Some(PathBuf::from(next_flag_value(&mut it, &flag)?));
            }
            "--baseline" => {
                baseline_path = Some(PathBuf::from(next_flag_value(&mut it, "--baseline")?));
            }
            "--line-window" => {
                let raw = next_flag_value(&mut it, "--line-window")?;
                line_window = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --line-window '{raw}': {e}"))?;
            }
            "--markdown-out" => {
                markdown_out = Some(PathBuf::from(next_flag_value(&mut it, "--markdown-out")?));
            }
            "--json-out" => {
                json_out = Some(PathBuf::from(next_flag_value(&mut it, "--json-out")?));
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unknown flag for baseline-diff: {other}")),
        }
    }

    let vericore_path =
        vericore_path.ok_or_else(|| "baseline-diff requires --vericore-json <path>".to_string())?;
    let baseline_path =
        baseline_path.ok_or_else(|| "baseline-diff requires --baseline <path>".to_string())?;

    Ok(Command::BaselineDiff(BaselineDiffOptions {
        vericore_path,
        baseline_path,
        line_window,
        markdown_out,
        json_out,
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
        "libdb-compile" => parse_libdb_compile_args(it),
        "rule-list" => parse_rule_list_args(it),
        "baseline-diff" => parse_baseline_diff_args(it),
        "formal" => parse_formal_args(it),
        "ilm-export" => parse_ilm_export_args(it),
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

fn load_policy(
    root_dir: &Path,
    explicit: Option<&Path>,
    allow_blackbox: bool,
) -> Result<PolicyConfig, String> {
    let mut cfg = if let Some(path) = explicit {
        PolicyConfig::load_from_path(path)
            .map_err(|e| format!("failed to load config '{}': {e}", path.display()))?
    } else {
        match discover_config(root_dir) {
            Ok(Some((_, cfg))) => cfg,
            Ok(None) => PolicyConfig::default(),
            Err(e) => return Err(format!("failed to discover .vericore.toml: {e}")),
        }
    };
    if allow_blackbox {
        cfg.allow_unresolved_blackbox = true;
    }
    Ok(cfg)
}

fn load_optional_libdb(
    lib_files: &[PathBuf],
    lib_dirs: &[PathBuf],
    libdb_files: &[PathBuf],
) -> Result<Option<LibDb>, String> {
    if lib_files.is_empty() && lib_dirs.is_empty() && libdb_files.is_empty() {
        return Ok(None);
    }
    let mut db = LibDb::new();
    for p in libdb_files {
        let loaded = LibDb::load_libdb(p)
            .map_err(|e| format!("failed to load libdb '{}': {e}", p.display()))?;
        db.merge_db(loaded);
    }
    for p in lib_files {
        db.load_lib_file(p)
            .map_err(|e| format!("failed to load lib '{}': {e}", p.display()))?;
    }
    for d in lib_dirs {
        let _ = db
            .load_lib_dir(d)
            .map_err(|e| format!("failed to scan lib dir '{}': {e}", d.display()))?;
    }
    if db.stats().skipped_compressed_files > 0 {
        eprintln!(
            "note: skipped {} compressed .lib.gz file(s); decompress with `gunzip -k` to include them.",
            db.stats().skipped_compressed_files
        );
    }
    Ok(Some(db))
}

fn load_optional_constraints(sgdc_files: &[PathBuf]) -> Result<Option<ConstraintSet>, String> {
    if sgdc_files.is_empty() {
        return Ok(None);
    }
    let mut merged = ConstraintSet::default();
    for p in sgdc_files {
        let cs = ConstraintSet::load_file(p)
            .map_err(|e| format!("failed to load constraint file '{}': {e}", p.display()))?;
        merged.merge(cs);
    }
    Ok(Some(merged))
}

fn load_optional_vcilms(
    vcilm_files: &[PathBuf],
    vcilm_dirs: &[PathBuf],
) -> Result<Vec<VcIlmArchive>, String> {
    let mut archives = Vec::new();
    for p in vcilm_files {
        archives.push(VcIlmArchive::load_from_path(p)?);
    }
    for d in vcilm_dirs {
        archives.extend(VcIlmArchive::load_dir(d)?);
    }
    Ok(archives)
}

type FullEvalResult = (
    Vec<EvaluatedFinding>,
    WaiverAuditReport,
    Vec<RootCauseCluster>,
    BTreeMap<usize, String>,
    usize,
    WaiverFile,
);

fn evaluate_db_findings(
    db: &mut VeriCoreDb,
    policy: &PolicyConfig,
    waivers: &WaiverFile,
) -> Result<FullEvalResult, String> {
    let engine = RuleEngine::new(policy.clone());
    let modules: Vec<String> = db.dag().modules.iter().cloned().collect();
    let mut findings: Vec<RuleFinding> = Vec::new();
    let mut irs_map = BTreeMap::new();
    let mut sources_map: BTreeMap<String, String> = BTreeMap::new();

    for module_name in &modules {
        let ir = db
            .ensure_ir(module_name)
            .map_err(|e| format!("failed to elaborate '{module_name}': {e}"))?
            .cloned();
        if let Some(ir) = ir {
            let src = db
                .file_content(Path::new(&ir.source_file))
                .map(ToString::to_string)
                .or_else(|| fs::read_to_string(&ir.source_file).ok());
            if let Some(s) = &src {
                sources_map.insert(ir.source_file.clone(), s.clone());
            }

            irs_map.insert(module_name.clone(), ir);
        }
    }

    let mut by_file = BTreeMap::new();
    for ir in irs_map.values() {
        by_file
            .entry(&ir.source_file)
            .or_insert_with(Vec::new)
            .push(ir);
    }
    for (file, group) in by_file {
        findings.extend(
            engine
                .evaluate_file_modules(&group, sources_map.get(file).map(String::as_str))
                .into_values()
                .flatten(),
        );
    }

    // Archive waiver promotion also needs the resolved hierarchy.
    let graph = if policy.has_design_rules() || !db.vcilm_archives().is_empty() {
        let (graph_irs, graph_ilms) = db.specialized_graph_inputs(&irs_map, 256);
        let graph_opts = GraphBuildOptions {
            max_logic_depth: policy.max_logic_depth,
            feedthrough_depths: db.vcilm_feedthrough_depths(),
            ..GraphBuildOptions::default()
        };
        let graph = DesignGraph::build(
            &graph_irs,
            &graph_ilms,
            db.lib_db(),
            db.constraints(),
            &sources_map,
            db.top_modules(),
            &graph_opts,
        );
        findings.extend(engine.evaluate_design_l3(&graph, &sources_map));

        graph
    } else {
        DesignGraph::default()
    };

    findings.extend(
        db.skipped_sources()
            .iter()
            .filter_map(|d| policy.frontend_finding(RuleFinding::skipped_source(d))),
    );
    engine.append_frontend_errors(
        &mut findings,
        db.raw_diagnostics(),
        db.skipped_sources(),
        db.constraints(),
    );

    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
    // Deduplicate exact identical findings (e.g. UnknownModule downgraded both by Slang & Graph).
    let mut dedup_seen = HashSet::new();
    findings.retain(|f| {
        dedup_seen.insert((
            f.span.file.clone(),
            f.span.start_line,
            f.span.start_col,
            f.rule_id.clone(),
            f.signal.clone(),
            f.message.clone(),
        ))
    });

    // Automatically promote block-level waivers embedded inside loaded `.vcilm` archives to every
    // instance path where each abstracted module is instantiated in the top-level design.
    let mut effective_waivers = waivers.clone();
    let mut promoted_vcilm_waivers = 0usize;
    for (mod_name, archive) in db.vcilm_archives() {
        if archive.waivers.is_empty() {
            continue;
        }
        let inst_paths = VeriCoreDb::collect_instance_paths(mod_name, &irs_map, &graph.top_modules);
        promoted_vcilm_waivers += effective_waivers.promote_vcilm_waivers(archive, &inst_paths);
    }

    let (clusters, cluster_map) = cluster_findings(&graph, &findings);
    let (evaluated, audit) = apply_waivers(&effective_waivers, &findings);
    Ok((
        evaluated,
        audit,
        clusters,
        cluster_map,
        promoted_vcilm_waivers,
        effective_waivers,
    ))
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

fn write_text_file(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    fs::write(path, text).map_err(|e| format!("failed to write '{}': {e}", path.display()))
}

#[allow(clippy::too_many_arguments)]
fn render_ci_summary_markdown(
    report: &ColdBuildReport,
    errors: usize,
    warnings: usize,
    infos: usize,
    waived: usize,
    lib_stats: Option<&LibDbStats>,
    cs_sum: Option<&ConstraintSummary>,
    clusters: &[RootCauseCluster],
    evaluated: &[EvaluatedFinding],
) -> String {
    let mut md = String::new();
    md.push_str("# CI-VeriCore RTL Lint Summary\n\n");
    md.push_str("| Metric | Value |\n| :--- | ---: |\n");
    md.push_str(&format!(
        "| Elaborated Modules | {} |\n",
        report.total_modules
    ));
    md.push_str(&format!(
        "| Cache Hits / Misses | {} / {} |\n",
        report.cache_hits, report.cache_misses
    ));
    if report.abstracted_modules > 0 {
        md.push_str(&format!(
            "| Abstracted `.vcilm` Modules | {} |\n",
            report.abstracted_modules
        ));
    }
    if report.vhdl_entities > 0 {
        md.push_str(&format!("| VHDL Entities | {} |\n", report.vhdl_entities));
    }
    md.push_str(&format!(
        "| Build Elapsed | {:.2} ms |\n",
        report.elapsed_ms
    ));
    md.push_str(&format!("| Active Errors | {errors} |\n"));
    md.push_str(&format!("| Active Warnings | {warnings} |\n"));
    md.push_str(&format!("| Active Info/Hint | {infos} |\n"));
    md.push_str(&format!("| Waived Findings | {waived} |\n"));
    md.push_str(&format!(
        "| Root-Cause Clusters (Graph-RCA) | {} |\n",
        clusters.len()
    ));
    if let Some(ls) = lib_stats {
        md.push_str(&format!(
            "| Liberty Cells (ICG / FF / Macro) | {} ({} / {} / {}) |\n",
            ls.cells, ls.clock_gates, ls.sequential_ffs, ls.macros
        ));
    }
    if let Some(cs) = cs_sum {
        md.push_str(&format!(
            "| SGDC Constraints (Clk / Rst / Case / BBox) | {} / {} / {} / {} |\n",
            cs.clocks, cs.resets, cs.case_analyses, cs.blackboxes
        ));
    }
    md.push('\n');

    let mut by_rule: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for ef in evaluated {
        let entry = by_rule.entry(ef.finding.rule_id.as_str()).or_insert((0, 0));
        if ef.waived_by.is_some() {
            entry.1 += 1;
        } else {
            entry.0 += 1;
        }
    }
    if !by_rule.is_empty() {
        md.push_str("## Findings by Rule\n\n");
        md.push_str("| Rule ID | Active | Waived |\n| :--- | ---: | ---: |\n");
        let mut rows: Vec<(&str, usize, usize)> =
            by_rule.into_iter().map(|(k, (a, w))| (k, a, w)).collect();
        rows.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(y.0)));
        for (rid, a, w) in rows {
            md.push_str(&format!("| `{rid}` | {a} | {w} |\n"));
        }
        md.push('\n');
    }

    if !clusters.is_empty() {
        md.push_str("## Graph-RCA Root-Cause Clusters\n\n");
        md.push_str("| Cluster | Root Rule | Root Hierarchy | Derived Findings |\n");
        md.push_str("| :--- | :--- | :--- | ---: |\n");
        for c in clusters.iter().take(30) {
            md.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} |\n",
                c.cluster_id,
                c.root_rule_id,
                c.root_hier_path,
                c.derived_finding_indices.len()
            ));
        }
        md.push('\n');
    }

    md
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

    let mut policy = load_policy(&root_dir, opts.config_path.as_deref(), opts.allow_blackbox)?;
    opts.lint.apply(&mut policy)?;
    if policy.profile == LintProfile::LintFunctionalRtl {
        return Err("LINT_FUNCTIONAL_RTL requires the formal command with --module".into());
    }
    let waivers = match &opts.waiver_path {
        Some(p) => WaiverFile::load_optional(p)
            .map_err(|e| format!("failed to load waivers '{}': {e}", p.display()))?,
        None => WaiverFile::default(),
    };
    let lib_db = load_optional_libdb(&opts.lib_files, &opts.lib_dirs, &opts.libdb_files)?;
    let constraints = load_optional_constraints(&opts.sgdc_files)?;
    let vcilm_archives = load_optional_vcilms(&opts.vcilm_files, &opts.vcilm_dirs)?;

    let mut top_modules = opts.top_modules;
    for top in parsed.top_modules {
        if !top_modules.contains(&top) {
            top_modules.push(top);
        }
    }

    let lib_stats = lib_db.as_ref().map(LibDb::stats);
    let constraint_summary = constraints.as_ref().map(|c| ConstraintSummary {
        clocks: c.clocks.len(),
        resets: c.resets.len(),
        case_analyses: c.case_analyses.len(),
        blackboxes: c.blackboxes.len(),
        ignored_commands: c.ignored_commands,
    });

    let cfg = DbConfig {
        root_dir: root_dir.clone(),
        cache_dir,
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
        lib_db,
        constraints,
        top_modules,
        jobs: opts.jobs,
        vhdl_files: parsed.vhdl_files,
        vhdl_config: VhdlConfig {
            explicit_worker: opts.vhdl_worker_bin,
            explicit_ghdl: opts.ghdl_bin,
            workspace_root: Some(root_dir),
            ..VhdlConfig::default()
        },
        vcilm_archives,
    };

    let (mut db, report) =
        VeriCoreDb::build_cold(cfg).map_err(|e| format!("build_cold failed: {e}"))?;
    let vhdl_backend = db.vhdl_result().backend_used.clone();
    let (evaluated, audit, clusters, cluster_map, promoted_vcilm_waivers, effective_waivers) =
        evaluate_db_findings(&mut db, &policy, &waivers)?;

    if let Some(promo_path) = &opts.promoted_waivers_out {
        effective_waivers.save_to_path(promo_path).map_err(|e| {
            format!(
                "failed to write promoted waivers '{}': {e}",
                promo_path.display()
            )
        })?;
    }

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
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
            DiagSeverity::Info | DiagSeverity::Hint => {
                info_count += 1;
            }
        }
    }

    if let Some(sarif_path) = &opts.sarif_out {
        let sarif = export_sarif_with_clusters(&evaluated, &cluster_map);
        write_json_pretty(sarif_path, &sarif)?;
    }

    if let Some(md_path) = &opts.summary_md {
        let md = render_ci_summary_markdown(
            &report,
            error_count,
            warning_count,
            info_count,
            audit.waived_findings,
            lib_stats.as_ref(),
            constraint_summary.as_ref(),
            &clusters,
            &evaluated,
        );
        write_text_file(md_path, &md)?;
    }

    if let Some(json_path) = &opts.json_out {
        let summary = CiJsonReport {
            total_modules: report.total_modules,
            cache_hits: report.cache_hits,
            cache_misses: report.cache_misses,
            abstracted_modules: report.abstracted_modules,
            vhdl_entities: report.vhdl_entities,
            vhdl_backend,
            promoted_vcilm_waivers,
            elapsed_ms: report.elapsed_ms,
            active_errors: error_count,
            active_warnings: warning_count,
            active_infos: info_count,
            waived_findings: audit.waived_findings,
            lib_stats,
            constraint_summary,
            clusters,
            audit: audit.clone(),
            findings: evaluated,
        };
        write_json_pretty(json_path, &summary)?;
    }

    println!(
        "{}: modules={} abstracted={} vhdl={} cache_hits={} cache_misses={} errors={} warnings={} waived={} elapsed_ms={:.3}",
        opts.subcommand,
        report.total_modules,
        report.abstracted_modules,
        report.vhdl_entities,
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
        filelist: opts.filelist.clone(),
        lib_files: opts.lib_files,
        lib_dirs: opts.lib_dirs,
        libdb_files: opts.libdb_files,
        sgdc_files: opts.sgdc_files,
        vcilm_files: opts.vcilm_files,
        vcilm_dirs: opts.vcilm_dirs,
        top_modules: opts.top_modules,
        jobs: opts.jobs,
        allow_blackbox: opts.allow_blackbox,
        policy_path: opts.config_path,
        waiver_path: opts.waiver_path,
        formatter: FormatterConfig {
            explicit_bin: opts.formatter_bin,
            ..FormatterConfig::default()
        },
        formal: FormalConfig {
            explicit_yosys: opts.yosys_bin,
            explicit_solver: opts.formal_solver_bin,
            max_depth: opts.formal_max_depth,
            timeout_sec: opts.formal_timeout_sec,
            max_mem_mb: opts.formal_max_mem_mb,
            artifact_dir: opts.formal_vcd_dir,
            ..FormalConfig::default()
        },
        vhdl: VhdlConfig {
            explicit_worker: opts.vhdl_worker_bin,
            explicit_ghdl: opts.ghdl_bin,
            ..VhdlConfig::default()
        },
        ..ServerConfig::default()
    };

    let has_filelist = opts.filelist.is_some();
    if let Some(filelist_path) = opts.filelist {
        let root_dir = filelist_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        cfg.root_dir = Some(root_dir.clone());
        cfg.formatter.workspace_root = Some(root_dir.clone());
        cfg.formal.workspace_root = Some(root_dir.clone());
        cfg.vhdl.workspace_root = Some(root_dir);
    }

    let handle = ServerHandle::spawn(cfg).map_err(|e| format!("failed to spawn server: {e}"))?;
    if has_filelist {
        handle.build_index()?;
    }
    match opts.transport {
        DaemonTransport::Stdio => serve_stream(std::io::stdin(), std::io::stdout().lock(), handle)
            .map_err(|e| format!("stdio transport error: {e}")),
        DaemonTransport::Tcp(addr) => {
            eprintln!("vericore-daemon listening on tcp://{addr}");
            serve_tcp(&addr, handle).map_err(|e| format!("tcp transport error: {e}"))
        }
        #[cfg(unix)]
        DaemonTransport::Unix(path) => {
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

    let policy = load_policy(&root_dir, opts.config_path.as_deref(), opts.allow_blackbox)?;
    let waivers = WaiverFile::load_from_path(&opts.waiver_path).map_err(|e| {
        format!(
            "failed to load waivers '{}': {e}",
            opts.waiver_path.display()
        )
    })?;
    let lib_db = load_optional_libdb(&opts.lib_files, &opts.lib_dirs, &opts.libdb_files)?;
    let constraints = load_optional_constraints(&opts.sgdc_files)?;
    let mut top_modules = opts.top_modules;
    for top in parsed.top_modules {
        if !top_modules.contains(&top) {
            top_modules.push(top);
        }
    }

    let cfg = DbConfig {
        root_dir,
        cache_dir,
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
        lib_db,
        constraints,
        top_modules,
        jobs: opts.jobs,
        vhdl_files: parsed.vhdl_files,
        ..DbConfig::default()
    };

    let (mut db, _report) =
        VeriCoreDb::build_cold(cfg).map_err(|e| format!("build_cold failed: {e}"))?;
    let (_evaluated, audit, _clusters, _cmap, _promoted, _eff) =
        evaluate_db_findings(&mut db, &policy, &waivers)?;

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

fn run_libdb_compile(opts: LibdbCompileOptions) -> Result<(), String> {
    let t0 = Instant::now();
    let db = load_optional_libdb(&opts.lib_files, &opts.lib_dirs, &[])?.unwrap_or_else(LibDb::new);
    if opts.binary {
        db.save_binary_libdb(&opts.out_path)
    } else {
        db.save_libdb(&opts.out_path)
    }
    .map_err(|e| format!("failed to save '{}': {e}", opts.out_path.display()))?;
    let stats = db.stats();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "libdb-compile: libraries={} cells={} icgs={} seq_ffs={} macros={} dont_use={} elapsed_ms={:.3} out={}",
        stats.libraries,
        stats.cells,
        stats.clock_gates,
        stats.sequential_ffs,
        stats.macros,
        stats.dont_use_cells,
        elapsed_ms,
        opts.out_path.display()
    );
    Ok(())
}

fn run_ilm_export_cmd(opts: IlmExportOptions) -> Result<(), String> {
    let t0 = Instant::now();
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
    let policy = load_policy(&root_dir, opts.config_path.as_deref(), true)?;
    let lib_db = load_optional_libdb(&opts.lib_files, &opts.lib_dirs, &opts.libdb_files)?;
    let constraints = load_optional_constraints(&opts.sgdc_files)?;
    let vcilm_archives = load_optional_vcilms(&opts.vcilm_files, &opts.vcilm_dirs)?;
    let waivers = match &opts.waiver_path {
        Some(p) => WaiverFile::load_from_path(p)
            .map_err(|e| format!("failed to load waivers '{}': {e}", p.display()))?,
        None => WaiverFile::default(),
    };

    let (mut db, _cold) = VeriCoreDb::build_cold(DbConfig {
        root_dir: root_dir.clone(),
        cache_dir,
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
        lib_db,
        constraints,
        top_modules: vec![opts.module.clone()],
        jobs: opts.jobs,
        vhdl_files: parsed.vhdl_files,
        vhdl_config: VhdlConfig {
            explicit_worker: opts.vhdl_worker_bin,
            explicit_ghdl: opts.ghdl_bin,
            workspace_root: Some(root_dir),
            ..VhdlConfig::default()
        },
        vcilm_archives,
    })
    .map_err(|e| format!("ilm-export build failed: {e}"))?;

    let modules: Vec<String> = db.dag().modules.iter().cloned().collect();
    let mut irs_map = BTreeMap::new();
    let mut sources_map: BTreeMap<String, String> = BTreeMap::new();
    for m in &modules {
        if let Some(ir) = db
            .ensure_ir(m)
            .map_err(|e| format!("failed to elaborate '{m}': {e}"))?
            .cloned()
        {
            if let Some(src) = db
                .file_content(Path::new(&ir.source_file))
                .map(ToString::to_string)
                .or_else(|| fs::read_to_string(&ir.source_file).ok())
            {
                sources_map.insert(ir.source_file.clone(), src);
            }
            irs_map.insert(m.clone(), ir);
        }
    }

    let stub = db.module_stub(&opts.module).ok_or_else(|| {
        format!(
            "module '{}' not found in '{}'",
            opts.module,
            opts.filelist.display()
        )
    })?;
    let (graph_irs, graph_ilms) = db.specialized_graph_inputs(&irs_map, 256);
    let graph_opts = GraphBuildOptions {
        max_logic_depth: policy.max_logic_depth,
        feedthrough_depths: db.vcilm_feedthrough_depths(),
        ..GraphBuildOptions::default()
    };
    let embedded_waivers: Vec<VcIlmWaiver> = waivers
        .waivers
        .iter()
        .map(WaiverEntry::to_vcilm_waiver)
        .collect();

    let archive = compose_hierarchical_vcilm(
        &opts.module,
        &graph_irs,
        &graph_ilms,
        stub,
        db.lib_db(),
        db.constraints(),
        &sources_map,
        &graph_opts,
        embedded_waivers,
    )?;

    archive.save_to_path(&opts.out_path)?;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if let Some(json_path) = &opts.json_out {
        let payload = serde_json::json!({
            "module_name": archive.module_name,
            "out_path": opts.out_path.to_string_lossy(),
            "ports": archive.ilm.ports.len(),
            "feedthroughs": archive.ilm.feedthroughs.len(),
            "clock_reset_roles": archive.ilm.clock_reset_roles.len(),
            "const_outputs": archive.ilm.const_outputs.len(),
            "embedded_waivers": archive.waivers.len(),
            "abstracted_module_count": archive.metadata.abstracted_module_count,
            "abstracted_modules": archive.metadata.abstracted_modules,
            "max_internal_comb_depth": archive.metadata.max_internal_comb_depth,
            "interface_hash": archive.ilm.interface_hash,
            "summary_hash": archive.ilm.summary_hash,
            "elapsed_ms": elapsed_ms,
        });
        write_json_pretty(json_path, &payload)?;
    }

    println!(
        "ilm-export: module={} abstracted_modules={} ports={} feedthroughs={} clk_rst={} const_outs={} waivers={} max_depth={} elapsed_ms={:.3} out={}",
        archive.module_name,
        archive.metadata.abstracted_module_count,
        archive.ilm.ports.len(),
        archive.ilm.feedthroughs.len(),
        archive.ilm.clock_reset_roles.len(),
        archive.ilm.const_outputs.len(),
        archive.waivers.len(),
        archive.metadata.max_internal_comb_depth,
        elapsed_ms,
        opts.out_path.display()
    );
    Ok(())
}

fn run_rule_list(
    fmt: RuleListFormat,
    path: Option<&Path>,
    lint: LintOptions,
) -> Result<(), String> {
    let mut policy = load_policy(Path::new("."), path, false)?;
    lint.apply(&mut policy)?;
    match fmt {
        RuleListFormat::Toml => print!("{}", policy.template().map_err(|e| e.to_string())?),
        RuleListFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&policy.rule_list()).map_err(|e| e.to_string())?
        ),
        RuleListFormat::Text => {
            println!(
                "{:<30} {:<4} {:<8} {:<9} {:<24} SUMMARY",
                "RULE_ID", "TIER", "ENABLED", "SEVERITY", "REF_TAGS"
            );
            for r in ALL_RULES {
                println!(
                    "{:<30} {:<4} {:<8} {:<9} {:<24} {}",
                    r.id,
                    format!("{:?}", r.tier),
                    policy.is_rule_enabled(r),
                    format!("{:?}", policy.effective_severity(r)),
                    r.ref_tags.join(","),
                    r.summary
                );
            }
        }
        RuleListFormat::Markdown => {
            println!(
                "| Rule ID | Tier | Enabled | Severity | Quick Fix | Reference Tags | Description |"
            );
            println!("| :--- | :---: | :---: | :---: | :---: | :--- | :--- |");
            for r in ALL_RULES {
                println!(
                    "| `{}` | {:?} | {} | {:?} | {} | {} | {} |",
                    r.id,
                    r.tier,
                    policy.is_rule_enabled(r),
                    policy.effective_severity(r),
                    if r.has_quick_fix { "Yes" } else { "No" },
                    r.ref_tags.join(", "),
                    r.summary
                );
            }
        }
    }
    Ok(())
}

fn run_baseline_diff_cmd(opts: BaselineDiffOptions) -> Result<(), String> {
    let report = run_baseline_diff(&opts.vericore_path, &opts.baseline_path, opts.line_window)?;
    if let Some(json_path) = &opts.json_out {
        write_json_pretty(json_path, &report)?;
    }
    if let Some(md_path) = &opts.markdown_out {
        let md = render_diff_markdown(&report);
        write_text_file(md_path, &md)?;
    }
    println!(
        "baseline-diff: vc_active={} base_total={} base_mapped={} base_unmapped={} matched={} vc_only={} base_only={} precision={:.1}% recall={:.1}%",
        report.vericore_active_findings,
        report.baseline_total_findings,
        report.baseline_mapped_findings,
        report.baseline_unmapped_findings,
        report.matched_count,
        report.vericore_only_count,
        report.baseline_only_mapped_count,
        report.precision_on_mapped * 100.0,
        report.recall_on_mapped * 100.0
    );
    Ok(())
}

fn run_formal_cmd(opts: FormalOptions) -> Result<(), String> {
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
    let mut policy = load_policy(&root_dir, opts.config_path.as_deref(), false)?;
    if opts
        .lint
        .profile
        .is_some_and(|p| p != LintProfile::LintFunctionalRtl)
    {
        return Err("formal requires LINT_FUNCTIONAL_RTL, use check for static profiles".into());
    }
    opts.lint.apply(&mut policy)?;
    let lib_db = load_optional_libdb(&opts.lib_files, &opts.lib_dirs, &opts.libdb_files)?;
    let constraints = load_optional_constraints(&opts.sgdc_files)?;

    let (mut db, _cold) = VeriCoreDb::build_cold(DbConfig {
        root_dir: root_dir.clone(),
        cache_dir: cache_dir.clone(),
        source_files: parsed.source_files,
        include_dirs: parsed.include_dirs.clone(),
        defines: parsed.defines.clone(),
        lib_db: lib_db.clone(),
        constraints: constraints.clone(),
        top_modules: vec![opts.module.clone()],
        jobs: opts.jobs,
        vhdl_files: parsed.vhdl_files,
        ..DbConfig::default()
    })
    .map_err(|e| format!("failed to build workspace DB for formal: {e}"))?;

    let Some(mod_path) = db.dag().module_to_file.get(&opts.module).cloned() else {
        return Err(format!(
            "module '{}' not found in '{}'",
            opts.module,
            opts.filelist.display()
        ));
    };
    let source_text = db
        .file_content(&mod_path)
        .map(ToString::to_string)
        .or_else(|| fs::read_to_string(&mod_path).ok())
        .ok_or_else(|| format!("unable to read source file '{}'", mod_path.display()))?;
    let module_ir = db.ensure_ir(&opts.module).ok().flatten().cloned();
    let child_stubs = db.child_module_stubs(&opts.module);

    let mut package_sources = Vec::new();
    for (pkg_name, pkg_path) in db.package_files() {
        if let Some(txt) = db
            .file_content(pkg_path)
            .map(ToString::to_string)
            .or_else(|| fs::read_to_string(pkg_path).ok())
        {
            package_sources.push((pkg_name.clone(), txt));
        }
    }

    let mut static_candidates = Vec::new();
    if opts.refute_comb_loops {
        let mut sources: BTreeMap<String, String> = BTreeMap::new();
        for p in db.file_paths() {
            if let Some(txt) = db.file_content(&p) {
                sources.insert(p.to_string_lossy().into_owned(), txt.to_string());
            }
        }
        let mut irs_map = BTreeMap::new();
        let all_mods = db.dag().modules.clone();
        for m in &all_mods {
            if let Ok(Some(ir)) = db.ensure_ir(m) {
                irs_map.insert(m.clone(), ir.clone());
            }
        }
        let top_vec = vec![opts.module.clone()];
        let (spec_irs, spec_ilms) = db.specialized_graph_inputs(&irs_map, 256);
        let graph = DesignGraph::build(
            &spec_irs,
            &spec_ilms,
            lib_db.as_ref(),
            constraints.as_ref(),
            &sources,
            &top_vec,
            &GraphBuildOptions::default(),
        );
        let engine = RuleEngine::new(PolicyConfig::default());
        let mod_prefix = format!("{}.", opts.module);
        let mod_file_str = mod_path.to_string_lossy();
        for f in engine.evaluate_design_l3(&graph, &sources) {
            if f.rule_id == "VC-L3-COMB-LOOP"
                && (f.hier_path.as_str() == opts.module
                    || f.hier_path.as_str().starts_with(&mod_prefix)
                    || f.span.file == mod_file_str)
            {
                static_candidates.push(StaticFindingCandidate {
                    rule_id: f.rule_id,
                    hier_path: f.hier_path.as_str().to_string(),
                    signal: f.signal,
                    span: f.span,
                    detail: f.message,
                });
            }
        }
    }

    let formal_cfg = FormalConfig {
        include_dirs: parsed.include_dirs,
        defines: parsed.defines,
        policy,
        explicit_yosys: opts.yosys_bin,
        explicit_solver: opts.solver_bin,
        workspace_root: Some(root_dir),
        artifact_dir: Some(opts.vcd_dir.unwrap_or_else(|| cache_dir.join("formal_vcd"))),
        max_depth: opts.max_depth,
        timeout_sec: opts.timeout_sec,
        max_mem_mb: opts.max_mem_mb,
        ..FormalConfig::default()
    };

    let engine = FormalEngine::new(formal_cfg);
    let report = engine.run_module_formal(&FormalModuleRequest {
        module_name: opts.module.clone(),
        source_file: mod_path.to_string_lossy().into_owned(),
        source_text,
        module_ir,
        child_stubs,
        package_sources,
        constraints,
        static_candidates_to_refute: static_candidates,
    });

    if let Some(json_path) = &opts.json_out {
        write_json_pretty(json_path, &report)?;
    }
    if let Some(sarif_path) = &opts.sarif_out {
        let evaluated: Vec<EvaluatedFinding> = report
            .findings
            .iter()
            .cloned()
            .map(|finding| EvaluatedFinding {
                finding,
                waived_by: None,
            })
            .collect();
        let sarif = export_sarif_with_clusters(&evaluated, &BTreeMap::new());
        write_json_pretty(sarif_path, &sarif)?;
    }

    println!(
        "formal: module={} status={:?} props={} findings={} fsms={} refutations={} vcds={} elapsed_ms={:.1}",
        report.module_name,
        report.status,
        report.synthesized_properties.len(),
        report.findings.len(),
        report.fsms.len(),
        report.refutations.len(),
        report.vcd_artifacts.len(),
        report.elapsed_ms
    );
    for note in &report.notes {
        eprintln!("note: {note}");
    }

    if report.status == vericore_formal::FormalRunStatus::Error {
        return Err(format!("formal worker failed for module '{}'", opts.module));
    }
    if opts.fail_on_finding && !report.findings.is_empty() {
        return Err(format!(
            "formal check found {} functional violation(s) in module '{}'",
            report.findings.len(),
            report.module_name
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
        Command::LibdbCompile(opts) => run_libdb_compile(opts),
        Command::RuleList(fmt, path, lint) => run_rule_list(fmt, path.as_deref(), lint),
        Command::BaselineDiff(opts) => run_baseline_diff_cmd(opts),
        Command::Formal(opts) => run_formal_cmd(opts),
        Command::IlmExport(opts) => run_ilm_export_cmd(opts),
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
    fn parse_m1_and_m2_subcommands() {
        let check = parse_args([
            "vericore-cli".to_string(),
            "ci-run".to_string(),
            "--filelist".to_string(),
            "chip.f".to_string(),
            "--lib-dir".to_string(),
            "libs/".to_string(),
            "--sgdc".to_string(),
            "chip.sgdc".to_string(),
            "--jobs".to_string(),
            "8".to_string(),
            "--allow-blackbox".to_string(),
            "--sarif-out".to_string(),
            "/tmp/out.sarif".to_string(),
            "--summary-md".to_string(),
            "/tmp/sum.md".to_string(),
            "--fail-on-warning".to_string(),
        ])
        .expect("parse ci-run");
        assert!(matches!(
            check,
            Command::Check(CheckOptions {
                subcommand: "ci-run",
                jobs: 8,
                allow_blackbox: true,
                fail_on_warning: true,
                ..
            })
        ));

        let lib_cmd = parse_args([
            "vericore-cli".to_string(),
            "libdb-compile".to_string(),
            "--lib-dir".to_string(),
            "/opt/tech".to_string(),
            "--out".to_string(),
            "/tmp/tech.libdb".to_string(),
        ])
        .expect("parse libdb-compile");
        assert!(matches!(lib_cmd, Command::LibdbCompile(_)));

        let diff_cmd = parse_args([
            "vericore-cli".to_string(),
            "baseline-diff".to_string(),
            "--vericore-json".to_string(),
            "vc.json".to_string(),
            "--baseline".to_string(),
            "base.rpt".to_string(),
            "--line-window".to_string(),
            "5".to_string(),
        ])
        .expect("parse baseline-diff");
        assert!(matches!(
            diff_cmd,
            Command::BaselineDiff(BaselineDiffOptions { line_window: 5, .. })
        ));

        let rules_cmd = parse_args([
            "vericore-cli".to_string(),
            "rule-list".to_string(),
            "--format".to_string(),
            "markdown".to_string(),
        ])
        .expect("parse rule-list");
        assert_eq!(
            rules_cmd,
            Command::RuleList(RuleListFormat::Markdown, None, LintOptions::default())
        );

        let formal_cmd = parse_args([
            "vericore-cli".to_string(),
            "formal".to_string(),
            "--filelist".to_string(),
            "chip.f".to_string(),
            "--module".to_string(),
            "alu".to_string(),
            "--max-depth".to_string(),
            "20".to_string(),
            "--timeout".to_string(),
            "45".to_string(),
            "--max-mem-mb".to_string(),
            "2048".to_string(),
            "--refute-comb-loops".to_string(),
            "--fail-on-finding".to_string(),
        ])
        .expect("parse formal");
        assert!(matches!(
            formal_cmd,
            Command::Formal(FormalOptions {
                max_depth: 20,
                timeout_sec: 45,
                max_mem_mb: 2048,
                refute_comb_loops: true,
                fail_on_finding: true,
                ..
            })
        ));

        let ilm_cmd = parse_args([
            "vericore-cli".to_string(),
            "ilm-export".to_string(),
            "--filelist".to_string(),
            "sub.f".to_string(),
            "--module".to_string(),
            "subsys_top".to_string(),
            "--out".to_string(),
            "/tmp/subsys_top.vcilm".to_string(),
            "--waivers".to_string(),
            "sub.vcw.toml".to_string(),
        ])
        .expect("parse ilm-export");
        assert!(matches!(
            ilm_cmd,
            Command::IlmExport(IlmExportOptions {
                ref module,
                waiver_path: Some(_),
                ..
            }) if module == "subsys_top"
        ));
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
            lint: LintOptions::default(),
            subcommand: "check",
            filelist: f,
            cache_dir: Some(c),
            config_path: None,
            waiver_path: None,
            lib_files: Vec::new(),
            lib_dirs: Vec::new(),
            libdb_files: Vec::new(),
            sgdc_files: Vec::new(),
            vcilm_files: Vec::new(),
            vcilm_dirs: Vec::new(),
            promoted_waivers_out: None,
            vhdl_worker_bin: None,
            ghdl_bin: None,
            top_modules: Vec::new(),
            jobs: 1,
            allow_blackbox: false,
            sarif_out: None,
            json_out: None,
            summary_md: None,
            fail_on_warning: false,
        };

        assert!(run_check(mk_opts(broken_f.clone(), cache_dir.clone())).is_err());
        assert!(run_check(mk_opts(broken_f, cache_dir)).is_err());

        let bad_sv = base.join("bad.sv");
        fs::write(&bad_sv, "module ??? ;;; (((\n").unwrap();
        let bad_f = base.join("bad.f");
        fs::write(&bad_f, "bad.sv\n").unwrap();
        assert!(run_check(mk_opts(bad_f, base.join("bad_cache"))).is_err());

        let bench_f = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/bench-100mod/filelist.f");
        assert!(run_check(mk_opts(bench_f, base.join("bench_cache"))).is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}
