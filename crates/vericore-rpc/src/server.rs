//! Unified LSP 3.17 + `vericore/*` JSON-RPC 2.0 request/notification dispatcher.

use crate::sarif::export_sarif_with_clusters;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use vericore_db::{DbConfig, EditTier, VeriCoreDb, parse_filelist};
use vericore_formal::{
    FormalConfig, FormalJobManager, FormalModuleRequest, StaticFindingCandidate,
    discover_formal_toolchain,
};
use vericore_graph::{DesignGraph, GraphBuildOptions, compose_hierarchical_vcilm};
use vericore_ir::{DiagSeverity, SourceSpan, SymbolKind, VcIlmArchive, VcIlmWaiver};
use vericore_libdb::LibDb;
use vericore_lsp::{
    CompletionKind, FormatOutcome, FormatterConfig, SymbolIndex, ToolchainSource, ToolchainStatus,
    code_actions_for_range, complete_at, discover_formatter, document_symbols, find_references,
    format_document, goto_definition, hover_at, inlay_hints, normalize_file_key, rename_symbol,
    workspace_symbols,
};
use vericore_rca::{
    ConeDirection, ConeRequest, RootCauseCluster, cluster_findings, extract_cone_of_influence,
};
use vericore_rules::{PolicyConfig, RuleEngine, RuleFinding, TextEdit, discover_config};
use vericore_sgdc::ConstraintSet;
use vericore_vhdl::{VhdlConfig, VhdlToolSource, discover_vhdl_toolchain};
use vericore_waiver::{
    EvaluatedFinding, WaiverAuditReport, WaiverEntry, WaiverFile, apply_waivers,
};

/// Initial workspace & optional external tool configuration for [`VeriCoreServer`].
#[derive(Clone, Debug, Default)]
pub struct ServerConfig {
    pub root_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub filelist: Option<PathBuf>,
    pub source_files: Vec<PathBuf>,
    pub vhdl_files: Vec<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub lib_files: Vec<PathBuf>,
    pub lib_dirs: Vec<PathBuf>,
    pub libdb_files: Vec<PathBuf>,
    pub sgdc_files: Vec<PathBuf>,
    pub vcilm_files: Vec<PathBuf>,
    pub vcilm_dirs: Vec<PathBuf>,
    pub top_modules: Vec<String>,
    pub jobs: usize,
    pub allow_blackbox: bool,
    pub policy_path: Option<PathBuf>,
    pub waiver_path: Option<PathBuf>,
    pub formatter: FormatterConfig,
    pub formal: FormalConfig,
    pub formal_on_save: bool,
    pub vhdl: VhdlConfig,
}

/// Stateful single-project LSP 3.17 + `vericore/*` server sharing one hot [`VeriCoreDb`].
pub struct VeriCoreServer {
    config: ServerConfig,
    policy: PolicyConfig,
    waivers: WaiverFile,
    lib_db: Option<LibDb>,
    constraints: Option<ConstraintSet>,
    vcilm_archives: Vec<VcIlmArchive>,
    db: Option<VeriCoreDb>,
    index: SymbolIndex,
    design_graph: DesignGraph,
    module_findings: BTreeMap<String, Vec<RuleFinding>>,
    l3_findings: Vec<RuleFinding>,
    clusters: Vec<RootCauseCluster>,
    finding_clusters: BTreeMap<usize, String>,
    open_buffers: BTreeMap<PathBuf, String>,
    evaluated_findings: Vec<EvaluatedFinding>,
    finding_file_keys: Vec<String>,
    last_audit: WaiverAuditReport,
    formal_jobs: FormalJobManager,
    revision: u64,
    shutdown_requested: bool,
}

impl Default for VeriCoreServer {
    fn default() -> Self {
        Self::new(ServerConfig::default())
    }
}

impl VeriCoreServer {
    /// Creates a new [`VeriCoreServer`] with optional pre-loaded config.
    #[must_use]
    pub fn new(config: ServerConfig) -> Self {
        let mut policy = config
            .policy_path
            .as_deref()
            .and_then(|p| PolicyConfig::load_from_path(p).ok())
            .or_else(|| {
                config
                    .root_dir
                    .as_deref()
                    .and_then(|r| discover_config(r).ok().flatten().map(|(_, c)| c))
            })
            .unwrap_or_default();
        if config.allow_blackbox {
            policy.allow_unresolved_blackbox = true;
        }

        let waivers = config
            .waiver_path
            .as_deref()
            .and_then(|p| WaiverFile::load_optional(p).ok())
            .unwrap_or_default();

        Self {
            config,
            policy,
            waivers,
            lib_db: None,
            constraints: None,
            vcilm_archives: Vec::new(),
            db: None,
            index: SymbolIndex::default(),
            design_graph: DesignGraph::default(),
            module_findings: BTreeMap::new(),
            l3_findings: Vec::new(),
            clusters: Vec::new(),
            finding_clusters: BTreeMap::new(),
            open_buffers: BTreeMap::new(),
            evaluated_findings: Vec::new(),
            finding_file_keys: Vec::new(),
            last_audit: WaiverAuditReport {
                total_findings: 0,
                waived_findings: 0,
                active_findings: 0,
                usages: Vec::new(),
                stale_waivers: Vec::new(),
            },
            formal_jobs: FormalJobManager::default(),
            revision: 0,
            shutdown_requested: false,
        }
    }

    /// Processes a single JSON-RPC 2.0 request or notification and returns `(outgoing_messages, should_exit)`.
    pub fn handle_message(&mut self, msg: Value) -> (Vec<Value>, bool) {
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            if let Some(req_id) = id {
                return (
                    vec![rpc_error(req_id, -32600, "missing 'method' field")],
                    false,
                );
            }
            return (Vec::new(), false);
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            // ---------------- Standard LSP 3.17 Lifecycle ----------------
            "initialize" => {
                if let Some(root_uri) = params.get("rootUri").and_then(Value::as_str)
                    && self.config.root_dir.is_none()
                    && let Some(p) = uri_to_path(root_uri)
                {
                    self.config.root_dir = Some(p.clone());
                    self.config.formatter.workspace_root = Some(p.clone());
                    self.config.formal.workspace_root = Some(p.clone());
                    self.config.vhdl.workspace_root = Some(p);
                }
                let result = json!({
                    "capabilities": {
                        "textDocumentSync": 1,
                        "definitionProvider": true,
                        "declarationProvider": true,
                        "referencesProvider": true,
                        "renameProvider": true,
                        "hoverProvider": true,
                        "documentSymbolProvider": true,
                        "workspaceSymbolProvider": true,
                        "inlayHintProvider": true,
                        "codeActionProvider": true,
                        "documentFormattingProvider": true,
                        "completionProvider": {
                            "triggerCharacters": [".", ":"],
                            "resolveProvider": false
                        },
                        "experimental": {
                            "vericoreExtensions": [
                                "vericore/workspace/configure",
                                "vericore/workspace/buildIndex",
                                "vericore/workspace/reloadConstraints",
                                "vericore/workspace/compileLibdb",
                                "vericore/workspace/toolchainStatus",
                                "vericore/hierarchy/getTree",
                                "vericore/hierarchy/getIlmSummary",
                                "vericore/hierarchy/resolveSymbol",
                                "vericore/analysis/getDiagnostics",
                                "vericore/analysis/getRootCauseClusters",
                                "vericore/analysis/getConeOfInfluence",
                                "vericore/analysis/runFormal",
                                "vericore/analysis/exportSarif",
                                "vericore/waiver/list",
                                "vericore/waiver/add",
                                "vericore/waiver/remove",
                                "vericore/waiver/audit",
                                "vericore/waiver/promote"
                            ]
                        }
                    },
                    "serverInfo": {
                        "name": "CI-VeriCore",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                });
                (reply_opt(id, Ok(result)), false)
            }
            "initialized" => (Vec::new(), false),
            "shutdown" => {
                self.shutdown_requested = true;
                (reply_opt(id, Ok(Value::Null)), false)
            }
            "exit" => (Vec::new(), true),

            // ---------------- Standard LSP 3.17 Text Sync ----------------
            "textDocument/didOpen" => {
                let notifs = self.on_did_open(&params);
                (notifs, false)
            }
            "textDocument/didChange" => {
                let notifs = self.on_did_change(&params);
                (notifs, false)
            }
            "textDocument/didSave" => {
                let notifs = self.on_did_save(&params);
                (notifs, false)
            }
            "textDocument/didClose" => {
                self.on_did_close(&params);
                (Vec::new(), false)
            }

            // ---------------- Standard LSP 3.17 Navigation & Editing ----------------
            "textDocument/definition" | "textDocument/declaration" => {
                (reply_opt(id, self.on_definition(&params)), false)
            }
            "textDocument/references" => (reply_opt(id, self.on_references(&params)), false),
            "textDocument/rename" => (reply_opt(id, self.on_rename(&params)), false),
            "textDocument/hover" => (reply_opt(id, self.on_hover(&params)), false),
            "textDocument/completion" => (reply_opt(id, self.on_completion(&params)), false),
            "textDocument/codeAction" => (reply_opt(id, self.on_code_action(&params)), false),
            "textDocument/documentSymbol" => {
                (reply_opt(id, self.on_document_symbol(&params)), false)
            }
            "workspace/symbol" => (reply_opt(id, self.on_workspace_symbol(&params)), false),
            "textDocument/inlayHint" => (reply_opt(id, self.on_inlay_hint(&params)), false),
            "textDocument/formatting" => (reply_opt(id, self.on_formatting(&params)), false),

            // ---------------- CI-VeriCore EDA Extensions ----------------
            "vericore/workspace/configure" => (reply_opt(id, self.on_configure(&params)), false),
            "vericore/workspace/buildIndex" => {
                let (res, notifs) = self.on_build_index();
                let mut out = reply_opt(id, res);
                out.extend(notifs);
                (out, false)
            }
            "vericore/workspace/reloadConstraints" => {
                let (res, notifs) = self.on_reload_constraints(&params);
                let mut out = reply_opt(id, res);
                out.extend(notifs);
                (out, false)
            }
            "vericore/workspace/compileLibdb" => {
                (reply_opt(id, self.on_compile_libdb(&params)), false)
            }
            "vericore/workspace/exportIlm" => (reply_opt(id, self.on_export_ilm(&params)), false),
            "vericore/workspace/toolchainStatus" => {
                (reply_opt(id, Ok(self.toolchain_status_json())), false)
            }
            "vericore/hierarchy/getTree" => (reply_opt(id, self.on_get_tree(&params)), false),
            "vericore/hierarchy/getIlmSummary" => {
                (reply_opt(id, self.on_get_ilm_summary(&params)), false)
            }
            "vericore/hierarchy/resolveSymbol" => {
                (reply_opt(id, self.on_resolve_symbol(&params)), false)
            }
            "vericore/analysis/getDiagnostics" => {
                (reply_opt(id, self.on_get_diagnostics(&params)), false)
            }
            "vericore/analysis/getRootCauseClusters" => (
                reply_opt(
                    id,
                    Ok(json!({
                        "total": self.clusters.len(),
                        "clusters": self.clusters,
                    })),
                ),
                false,
            ),
            "vericore/analysis/getConeOfInfluence" => {
                (reply_opt(id, self.on_get_cone_of_influence(&params)), false)
            }
            "vericore/analysis/runFormal" => (reply_opt(id, self.on_run_formal(&params)), false),
            "vericore/analysis/exportSarif" => {
                (reply_opt(id, self.on_export_sarif(&params)), false)
            }
            "vericore/waiver/list" => (reply_opt(id, Ok(self.on_waiver_list())), false),
            "vericore/waiver/add" => (reply_opt(id, self.on_waiver_add(&params)), false),
            "vericore/waiver/remove" => (reply_opt(id, self.on_waiver_remove(&params)), false),
            "vericore/waiver/audit" => (
                reply_opt(
                    id,
                    Ok(serde_json::to_value(&self.last_audit).unwrap_or(Value::Null)),
                ),
                false,
            ),
            "vericore/waiver/promote" => (reply_opt(id, self.on_waiver_promote(&params)), false),

            _ => {
                if let Some(req_id) = id {
                    (
                        vec![rpc_error(
                            req_id,
                            -32601,
                            &format!("method not found: {method}"),
                        )],
                        false,
                    )
                } else {
                    (Vec::new(), false)
                }
            }
        }
    }

    /// Triggers a full cold/warm index build from the current [`ServerConfig`].
    pub fn build_index(&mut self) -> Result<Value, String> {
        if let Some(fl_path) = self.config.filelist.clone() {
            let parsed = parse_filelist(&fl_path)?;
            if self.config.root_dir.is_none() {
                let r = fl_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                self.config.root_dir = Some(r.clone());
                self.config.formatter.workspace_root = Some(r);
            }
            self.config.source_files = parsed.source_files;
            self.config.vhdl_files = parsed.vhdl_files;
            self.config.include_dirs = parsed.include_dirs;
            self.config.defines = parsed.defines;
            for top in parsed.top_modules {
                if !self.config.top_modules.contains(&top) {
                    self.config.top_modules.push(top);
                }
            }
        }

        self.load_libs_and_constraints()?;

        let root_dir = self
            .config
            .root_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("."));
        let cache_dir = self
            .config
            .cache_dir
            .clone()
            .unwrap_or_else(|| root_dir.join(".vericore/cache"));

        let db_cfg = DbConfig {
            root_dir,
            cache_dir,
            source_files: self.config.source_files.clone(),
            include_dirs: self.config.include_dirs.clone(),
            defines: self.config.defines.clone(),
            lib_db: self.lib_db.clone(),
            constraints: self.constraints.clone(),
            top_modules: self.config.top_modules.clone(),
            jobs: self.config.jobs,
            vhdl_files: self.config.vhdl_files.clone(),
            vhdl_config: self.config.vhdl.clone(),
            vcilm_archives: self.vcilm_archives.clone(),
        };

        let (mut db, report) = VeriCoreDb::build_cold(db_cfg).map_err(|e| e.to_string())?;
        let vhdl_backend = db.vhdl_result().backend_used.clone();
        let index =
            SymbolIndex::build_from_db(&mut db, &self.open_buffers).map_err(|e| e.to_string())?;
        self.db = Some(db);
        self.index = index;
        self.revision += 1;
        self.recompute_all_findings();

        Ok(json!({
            "total_modules": report.total_modules,
            "cache_hits": report.cache_hits,
            "cache_misses": report.cache_misses,
            "abstracted_modules": report.abstracted_modules,
            "vhdl_entities": report.vhdl_entities,
            "vhdl_backend": vhdl_backend,
            "elapsed_ms": report.elapsed_ms,
            "total_findings": self.last_audit.total_findings,
            "active_findings": self.last_audit.active_findings,
            "waived_findings": self.last_audit.waived_findings,
            "clusters": self.clusters.len(),
            "lib_cells": self.lib_db.as_ref().map_or(0, |l| l.cells.len()),
            "revision": self.revision,
        }))
    }

    fn load_libs_and_constraints(&mut self) -> Result<(), String> {
        let has_lib_sources = !self.config.libdb_files.is_empty()
            || !self.config.lib_files.is_empty()
            || !self.config.lib_dirs.is_empty();
        if has_lib_sources {
            let mut merged = self.lib_db.clone().unwrap_or_default();
            for p in &self.config.libdb_files {
                let loaded = LibDb::load_libdb(p).map_err(|e| e.to_string())?;
                merged.merge_db(loaded);
            }
            for p in &self.config.lib_files {
                merged.load_lib_file(p).map_err(|e| e.to_string())?;
            }
            for d in &self.config.lib_dirs {
                let _ = merged.load_lib_dir(d).map_err(|e| e.to_string())?;
            }
            self.lib_db = Some(merged);
        }

        if !self.config.sgdc_files.is_empty() {
            let mut merged = ConstraintSet::default();
            for p in &self.config.sgdc_files {
                let cs = ConstraintSet::load_file(p).map_err(|e| e.to_string())?;
                merged.merge(cs);
            }
            self.constraints = Some(merged);
        }

        if !self.config.vcilm_files.is_empty() || !self.config.vcilm_dirs.is_empty() {
            let mut loaded = Vec::new();
            for p in &self.config.vcilm_files {
                loaded.push(VcIlmArchive::load_from_path(p)?);
            }
            for d in &self.config.vcilm_dirs {
                loaded.extend(VcIlmArchive::load_dir(d)?);
            }
            self.vcilm_archives = loaded;
        }

        if self.config.allow_blackbox {
            self.policy.allow_unresolved_blackbox = true;
        }
        Ok(())
    }

    fn on_configure(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        if let Some(root) = params.get("root_dir").and_then(Value::as_str) {
            let p = PathBuf::from(root);
            self.config.root_dir = Some(p.clone());
            self.config.formatter.workspace_root = Some(p.clone());
            self.config.formal.workspace_root = Some(p.clone());
            self.config.vhdl.workspace_root = Some(p);
        }
        if let Some(cache) = params.get("cache_dir").and_then(Value::as_str) {
            self.config.cache_dir = Some(PathBuf::from(cache));
        }
        if let Some(fl) = params.get("filelist").and_then(Value::as_str) {
            self.config.filelist = Some(PathBuf::from(fl));
        }
        if let Some(files) = params.get("source_files").and_then(Value::as_array) {
            self.config.source_files = files
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(incs) = params.get("include_dirs").and_then(Value::as_array) {
            self.config.include_dirs = incs
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(defs) = params.get("defines").and_then(Value::as_array) {
            self.config.defines = defs
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect();
        }
        if let Some(arr) = params.get("lib_files").and_then(Value::as_array) {
            self.config.lib_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("lib_dirs").and_then(Value::as_array) {
            self.config.lib_dirs = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("libdb_files").and_then(Value::as_array) {
            self.config.libdb_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("sgdc_files").and_then(Value::as_array) {
            self.config.sgdc_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("top_modules").and_then(Value::as_array) {
            self.config.top_modules = arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect();
        }
        if let Some(jobs) = params.get("jobs").and_then(Value::as_u64) {
            self.config.jobs = jobs as usize;
        }
        if let Some(ab) = params.get("allow_blackbox").and_then(Value::as_bool) {
            self.config.allow_blackbox = ab;
            self.policy.allow_unresolved_blackbox = ab;
        }
        if let Some(cfg_path) = params.get("policy_path").and_then(Value::as_str) {
            let p = PathBuf::from(cfg_path);
            self.policy = PolicyConfig::load_from_path(&p).map_err(|e| (-32602, e.to_string()))?;
            if self.config.allow_blackbox {
                self.policy.allow_unresolved_blackbox = true;
            }
            self.config.policy_path = Some(p);
        }
        if let Some(w_path) = params.get("waiver_path").and_then(Value::as_str) {
            let p = PathBuf::from(w_path);
            self.waivers = WaiverFile::load_optional(&p).map_err(|e| (-32602, e.to_string()))?;
            self.config.waiver_path = Some(p);
        }
        if let Some(fmt_bin) = params.get("formatter_bin").and_then(Value::as_str) {
            self.config.formatter.explicit_bin = Some(PathBuf::from(fmt_bin));
        }
        if let Some(yosys_bin) = params.get("yosys_bin").and_then(Value::as_str) {
            self.config.formal.explicit_yosys = Some(PathBuf::from(yosys_bin));
        }
        if let Some(solver_bin) = params.get("formal_solver_bin").and_then(Value::as_str) {
            self.config.formal.explicit_solver = Some(PathBuf::from(solver_bin));
        }
        if let Some(depth) = params.get("formal_max_depth").and_then(Value::as_u64) {
            self.config.formal.max_depth = depth as u32;
        }
        if let Some(timeout) = params.get("formal_timeout_sec").and_then(Value::as_u64) {
            self.config.formal.timeout_sec = timeout;
        }
        if let Some(mem_mb) = params.get("formal_max_mem_mb").and_then(Value::as_u64) {
            self.config.formal.max_mem_mb = mem_mb;
        }
        if let Some(art_dir) = params.get("formal_artifact_dir").and_then(Value::as_str) {
            self.config.formal.artifact_dir = Some(PathBuf::from(art_dir));
        }
        if let Some(on_save) = params.get("formal_on_save").and_then(Value::as_bool) {
            self.config.formal_on_save = on_save;
        }
        if let Some(arr) = params.get("vcilm_files").and_then(Value::as_array) {
            self.config.vcilm_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("vcilm_dirs").and_then(Value::as_array) {
            self.config.vcilm_dirs = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("vhdl_files").and_then(Value::as_array) {
            self.config.vhdl_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(worker) = params.get("vhdl_worker_bin").and_then(Value::as_str) {
            self.config.vhdl.explicit_worker = Some(PathBuf::from(worker));
        }
        if let Some(ghdl) = params.get("ghdl_bin").and_then(Value::as_str) {
            self.config.vhdl.explicit_ghdl = Some(PathBuf::from(ghdl));
        }
        if let Some(std_str) = params.get("vhdl_std").and_then(Value::as_str) {
            self.config.vhdl.vhdl_std = std_str.to_string();
        }
        if let Some(timeout) = params.get("vhdl_timeout_sec").and_then(Value::as_u64) {
            self.config.vhdl.timeout_sec = timeout;
        }

        Ok(json!({ "ok": true }))
    }

    fn on_export_ilm(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        let mod_name = params
            .get("module")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'module'".to_string()))?;
        let include_waivers = params
            .get("include_waivers")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let Some(db) = self.db.as_mut() else {
            return Err((-32000, "workspace index not built yet".to_string()));
        };
        let stub = db
            .module_stub(mod_name)
            .ok_or_else(|| (-32001, format!("unknown module '{mod_name}'")))?;

        let mut sources_by_file: BTreeMap<String, String> = BTreeMap::new();
        for ir in self.index.irs.values() {
            let key = normalize_file_key(Path::new(&ir.source_file));
            if let Some(src) = self.index.file_texts.get(&key) {
                sources_by_file.insert(ir.source_file.clone(), src.clone());
            }
        }
        let graph_opts = GraphBuildOptions {
            max_logic_depth: self.policy.max_logic_depth,
            feedthrough_depths: db.vcilm_feedthrough_depths(),
            ..GraphBuildOptions::default()
        };
        let (graph_irs, graph_ilms) = db.specialized_graph_inputs(&self.index.irs, 256);
        let embedded_waivers: Vec<VcIlmWaiver> = if include_waivers {
            self.waivers
                .waivers
                .iter()
                .map(WaiverEntry::to_vcilm_waiver)
                .collect()
        } else {
            Vec::new()
        };

        let archive = compose_hierarchical_vcilm(
            mod_name,
            &graph_irs,
            &graph_ilms,
            stub,
            self.lib_db.as_ref(),
            self.constraints.as_ref(),
            &sources_by_file,
            &graph_opts,
            embedded_waivers,
        )
        .map_err(|e| (-32000, e))?;

        let out_path = params.get("output_path").and_then(Value::as_str);
        if let Some(p) = out_path {
            archive
                .save_to_path(Path::new(p))
                .map_err(|e| (-32000, e))?;
        }

        Ok(json!({
            "ok": true,
            "module_name": archive.module_name,
            "output_path": out_path,
            "ports": archive.ilm.ports.len(),
            "feedthroughs": archive.ilm.feedthroughs.len(),
            "clock_reset_roles": archive.ilm.clock_reset_roles.len(),
            "const_outputs": archive.ilm.const_outputs.len(),
            "embedded_waivers": archive.waivers.len(),
            "abstracted_module_count": archive.metadata.abstracted_module_count,
            "max_internal_comb_depth": archive.metadata.max_internal_comb_depth,
            "interface_hash": archive.ilm.interface_hash,
            "summary_hash": archive.ilm.summary_hash,
        }))
    }

    fn on_compile_libdb(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        let mut db = LibDb::new();
        if let Some(files) = params.get("lib_files").and_then(Value::as_array) {
            for f in files.iter().filter_map(Value::as_str) {
                db.load_lib_file(Path::new(f))
                    .map_err(|e| (-32000, e.to_string()))?;
            }
        }
        if let Some(dirs) = params.get("lib_dirs").and_then(Value::as_array) {
            for d in dirs.iter().filter_map(Value::as_str) {
                let _ = db
                    .load_lib_dir(Path::new(d))
                    .map_err(|e| (-32000, e.to_string()))?;
            }
        }
        if let Some(out) = params.get("output_path").and_then(Value::as_str) {
            db.save_libdb(Path::new(out))
                .map_err(|e| (-32000, e.to_string()))?;
        }
        let stats = db.stats();
        self.lib_db = Some(db);
        Ok(json!({
            "ok": true,
            "stats": stats,
        }))
    }

    fn on_build_index(&mut self) -> (Result<Value, (i32, String)>, Vec<Value>) {
        match self.build_index() {
            Ok(summary) => {
                let notifs = self.build_all_publish_notifications(1);
                (Ok(summary), notifs)
            }
            Err(err) => (Err((-32000, err)), Vec::new()),
        }
    }

    fn on_reload_constraints(
        &mut self,
        params: &Value,
    ) -> (Result<Value, (i32, String)>, Vec<Value>) {
        if let Some(p) = params.get("policy_path").and_then(Value::as_str) {
            self.config.policy_path = Some(PathBuf::from(p));
        }
        if let Some(p) = params.get("waiver_path").and_then(Value::as_str) {
            self.config.waiver_path = Some(PathBuf::from(p));
        }
        if let Some(arr) = params.get("sgdc_files").and_then(Value::as_array) {
            self.config.sgdc_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if !self.config.sgdc_files.is_empty() {
            let mut merged = ConstraintSet::default();
            for p in &self.config.sgdc_files {
                match ConstraintSet::load_file(p) {
                    Ok(cs) => merged.merge(cs),
                    Err(e) => return (Err((-32602, e.to_string())), Vec::new()),
                }
            }
            self.constraints = Some(merged);
        }

        if let Some(p) = &self.config.policy_path {
            match PolicyConfig::load_from_path(p) {
                Ok(cfg) => self.policy = cfg,
                Err(e) => return (Err((-32602, e.to_string())), Vec::new()),
            }
        }
        if let Some(p) = &self.config.waiver_path {
            match WaiverFile::load_optional(p) {
                Ok(w) => self.waivers = w,
                Err(e) => return (Err((-32602, e.to_string())), Vec::new()),
            }
        }

        self.revision += 1;
        self.recompute_all_findings();
        let notifs = self.build_all_publish_notifications(1);
        (
            Ok(json!({
                "ok": true,
                "active_findings": self.last_audit.active_findings,
                "waived_findings": self.last_audit.waived_findings,
                "stale_waivers": self.last_audit.stale_waivers.len(),
            })),
            notifs,
        )
    }

    fn on_did_open(&mut self, params: &Value) -> Vec<Value> {
        let Some(td) = params.get("textDocument") else {
            return Vec::new();
        };
        let Some(uri) = td.get("uri").and_then(Value::as_str) else {
            return Vec::new();
        };
        let Some(text) = td.get("text").and_then(Value::as_str) else {
            return Vec::new();
        };
        let Some(path) = uri_to_path(uri) else {
            return Vec::new();
        };

        self.open_buffers.insert(path.clone(), text.to_string());
        self.apply_incremental_buffer(&path, text, false)
    }

    fn on_did_change(&mut self, params: &Value) -> Vec<Value> {
        let Some(uri) = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };
        let Some(path) = uri_to_path(uri) else {
            return Vec::new();
        };
        let Some(changes) = params.get("contentChanges").and_then(Value::as_array) else {
            return Vec::new();
        };
        let Some(last_text) = changes
            .last()
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };

        self.open_buffers
            .insert(path.clone(), last_text.to_string());
        self.apply_incremental_buffer(&path, last_text, false)
    }

    fn on_did_save(&mut self, params: &Value) -> Vec<Value> {
        let Some(uri) = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };
        let Some(path) = uri_to_path(uri) else {
            return Vec::new();
        };
        let text = params
            .get("text")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| self.open_buffers.get(&path).cloned())
            .or_else(|| fs::read_to_string(&path).ok());
        if let Some(src) = text {
            self.open_buffers.insert(path.clone(), src.clone());
            let notifs = self.apply_incremental_buffer(&path, &src, true);
            if self.config.formal_on_save {
                self.trigger_background_formal_for_file(&path);
            }
            return notifs;
        }
        Vec::new()
    }

    fn on_did_close(&mut self, params: &Value) {
        if let Some(uri) = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
            && let Some(path) = uri_to_path(uri)
        {
            self.open_buffers.remove(&path);
        }
    }

    fn apply_incremental_buffer(
        &mut self,
        path: &Path,
        text: &str,
        refresh_l3_graph: bool,
    ) -> Vec<Value> {
        self.revision += 1;
        let file_key = normalize_file_key(path);
        self.index
            .file_texts
            .insert(file_key.clone(), text.to_string());

        let mut tier: u8 = 0;
        let mut dirty_files: Vec<PathBuf> = vec![path.to_path_buf()];

        if let Some(db) = self.db.as_mut()
            && let Some(canon) = db.resolve_path(path)
        {
            self.open_buffers.insert(canon.clone(), text.to_string());
            if let Ok(edit_report) = db.apply_file_edit(&canon, text) {
                tier = match edit_report.tier {
                    EditTier::NoOp | EditTier::Tier1BodyOnly => 1,
                    EditTier::Tier2InterfaceChange => 2,
                };
                for m in &edit_report.reelaborated_modules {
                    if let Some(fp) = db.dag().module_to_file.get(m)
                        && !dirty_files.contains(fp)
                    {
                        dirty_files.push(fp.clone());
                    }
                }

                let needs_full_l3 =
                    refresh_l3_graph || edit_report.tier == EditTier::Tier2InterfaceChange;

                if edit_report.tier == EditTier::Tier2InterfaceChange {
                    if let Ok(new_idx) = SymbolIndex::build_from_db(db, &self.open_buffers) {
                        self.index = new_idx;
                    }
                } else if !edit_report.reelaborated_modules.is_empty() {
                    let _ = self.index.update_modules_from_db(
                        db,
                        &canon,
                        text,
                        &edit_report.reelaborated_modules,
                    );
                }

                if needs_full_l3 {
                    self.recompute_all_findings();
                } else if !edit_report.reelaborated_modules.is_empty() {
                    self.recompute_dirty_module_findings(&edit_report.reelaborated_modules);
                }

                return dirty_files
                    .iter()
                    .map(|fp| self.build_publish_notification_for_file(fp, tier))
                    .collect();
            }
        }

        // Fallback: Tier 0 single-file L1 evaluation for unregistered files.
        let engine = RuleEngine::new(self.policy.clone());
        let l1 = engine.evaluate_file_tier0(&file_key, text);
        let (evals, _) = apply_waivers(&self.waivers, &l1);
        let diags: Vec<Value> = evals
            .iter()
            .filter(|e| e.waived_by.is_none())
            .map(|e| evaluated_to_lsp_diag(e, tier, self.revision, None))
            .collect();
        vec![json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": path_to_uri(path),
                "diagnostics": diags,
            }
        })]
    }

    fn recompute_dirty_module_findings(&mut self, dirty_modules: &[String]) {
        let engine = RuleEngine::new(self.policy.clone());
        for mod_name in dirty_modules {
            if let Some(ir) = self.index.irs.get(mod_name) {
                let key = normalize_file_key(Path::new(&ir.source_file));
                let src = self.index.file_texts.get(&key).map(String::as_str);
                let findings = engine.evaluate_module(ir, src);
                self.module_findings.insert(mod_name.clone(), findings);
            } else {
                self.module_findings.remove(mod_name);
            }
        }
        self.refresh_evaluated_findings(false);
    }

    fn refresh_evaluated_findings(&mut self, recompute_clusters: bool) {
        let mut all_findings: Vec<RuleFinding> = Vec::new();
        if let Some(db) = &self.db {
            all_findings.extend(db.skipped_sources().iter().map(RuleFinding::skipped_source));
        }
        for list in self.module_findings.values() {
            all_findings.extend(list.iter().cloned());
        }
        all_findings.extend(self.l3_findings.iter().cloned());

        all_findings.sort_by(|a, b| {
            a.span
                .file
                .cmp(&b.span.file)
                .then_with(|| a.span.start_line.cmp(&b.span.start_line))
                .then_with(|| a.span.start_col.cmp(&b.span.start_col))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        if recompute_clusters {
            let (clusters, cluster_map) = cluster_findings(&self.design_graph, &all_findings);
            self.clusters = clusters;
            self.finding_clusters = cluster_map;
        } else {
            self.finding_clusters.clear();
        }

        let effective_waivers = self.effective_waivers_with_vcilm();
        let (evals, audit) = apply_waivers(&effective_waivers, &all_findings);
        let mut key_cache: HashMap<String, String> = HashMap::new();
        self.finding_file_keys = evals
            .iter()
            .map(|e| {
                let raw = &e.finding.span.file;
                if let Some(cached) = key_cache.get(raw) {
                    cached.clone()
                } else {
                    let norm = normalize_file_key(Path::new(raw));
                    key_cache.insert(raw.clone(), norm.clone());
                    norm
                }
            })
            .collect();
        self.evaluated_findings = evals;
        self.last_audit = audit;
    }

    fn effective_waivers_with_vcilm(&self) -> WaiverFile {
        let Some(db) = self.db.as_ref() else {
            return self.waivers.clone();
        };
        if db.vcilm_archives().is_empty() {
            return self.waivers.clone();
        }
        let mut combined = self.waivers.clone();
        for (mod_name, archive) in db.vcilm_archives() {
            if archive.waivers.is_empty() {
                continue;
            }
            let inst_paths = VeriCoreDb::collect_instance_paths(
                mod_name,
                &self.index.irs,
                &self.design_graph.top_modules,
            );
            combined.promote_vcilm_waivers(archive, &inst_paths);
        }
        combined
    }

    fn recompute_all_findings(&mut self) {
        let engine = RuleEngine::new(self.policy.clone());
        let mut sources_by_file: BTreeMap<String, String> = BTreeMap::new();
        self.module_findings.clear();

        for (mod_name, ir) in &self.index.irs {
            let key = normalize_file_key(Path::new(&ir.source_file));
            let findings = if let Some(src) = self.index.file_texts.get(&key) {
                sources_by_file.insert(ir.source_file.clone(), src.clone());
                engine.evaluate_module(ir, Some(src.as_str()))
            } else {
                engine.evaluate_module(ir, None)
            };
            self.module_findings.insert(mod_name.clone(), findings);
        }

        let ft_depths = self
            .db
            .as_ref()
            .map(VeriCoreDb::vcilm_feedthrough_depths)
            .unwrap_or_default();
        let graph_opts = GraphBuildOptions {
            max_logic_depth: self.policy.max_logic_depth,
            feedthrough_depths: ft_depths,
            ..GraphBuildOptions::default()
        };
        let graph = if let Some(db) = self.db.as_mut() {
            let (graph_irs, graph_ilms) = db.specialized_graph_inputs(&self.index.irs, 256);
            DesignGraph::build(
                &graph_irs,
                &graph_ilms,
                self.lib_db.as_ref(),
                self.constraints.as_ref(),
                &sources_by_file,
                &self.config.top_modules,
                &graph_opts,
            )
        } else {
            DesignGraph::build(
                &self.index.irs,
                &self.index.ilms,
                self.lib_db.as_ref(),
                self.constraints.as_ref(),
                &sources_by_file,
                &self.config.top_modules,
                &graph_opts,
            )
        };
        self.l3_findings = engine.evaluate_design_l3(&graph, &sources_by_file);
        self.design_graph = graph;
        self.refresh_evaluated_findings(true);
    }

    fn build_all_publish_notifications(&self, tier: u8) -> Vec<Value> {
        let mut files: Vec<PathBuf> = self
            .db
            .as_ref()
            .map(VeriCoreDb::file_paths)
            .unwrap_or_default();
        if let Some(db) = &self.db {
            files.extend(
                db.skipped_sources()
                    .iter()
                    .map(|d| PathBuf::from(&d.span.file)),
            );
        }
        files.sort();

        // Bucket active diagnostics by canonical file key once in O(N) instead of O(files * N)
        // `realpath()` syscalls.
        let mut by_file: HashMap<&str, Vec<Value>> = HashMap::new();
        for (idx, e) in self.evaluated_findings.iter().enumerate() {
            if e.waived_by.is_some() {
                continue;
            }
            if let Some(fk) = self.finding_file_keys.get(idx) {
                let cid = self.finding_clusters.get(&idx).map(String::as_str);
                by_file
                    .entry(fk.as_str())
                    .or_default()
                    .push(evaluated_to_lsp_diag(e, tier, self.revision, cid));
            }
        }

        files
            .iter()
            .map(|fp| {
                let target_key = normalize_file_key(fp);
                let diags = by_file.remove(target_key.as_str()).unwrap_or_default();
                json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {
                        "uri": path_to_uri(fp),
                        "diagnostics": diags,
                    }
                })
            })
            .collect()
    }

    fn build_publish_notification_for_file(&self, path: &Path, tier: u8) -> Value {
        let target_key = normalize_file_key(path);
        let diags: Vec<Value> = self
            .evaluated_findings
            .iter()
            .enumerate()
            .filter(|(idx, e)| {
                e.waived_by.is_none()
                    && self
                        .finding_file_keys
                        .get(*idx)
                        .is_some_and(|fk| fk == &target_key)
            })
            .map(|(idx, e)| {
                let cid = self.finding_clusters.get(&idx).map(String::as_str);
                evaluated_to_lsp_diag(e, tier, self.revision, cid)
            })
            .collect();

        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": path_to_uri(path),
                "diagnostics": diags,
            }
        })
    }

    fn get_doc_path_and_text(&self, params: &Value) -> Result<(PathBuf, String), (i32, String)> {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing textDocument.uri".to_string()))?;
        let path = uri_to_path(uri).ok_or_else(|| (-32602, format!("unsupported URI: {uri}")))?;
        let key = normalize_file_key(&path);
        let text = self
            .open_buffers
            .get(&path)
            .cloned()
            .or_else(|| self.index.file_texts.get(&key).cloned())
            .or_else(|| fs::read_to_string(&path).ok())
            .ok_or_else(|| (-32001, format!("file not loaded: {}", path.display())))?;
        Ok((path, text))
    }

    fn extract_pos(params: &Value) -> Result<(u32, u32), (i32, String)> {
        let pos = params
            .get("position")
            .ok_or_else(|| (-32602, "missing position".to_string()))?;
        let line0 = pos
            .get("line")
            .and_then(Value::as_u64)
            .ok_or_else(|| (-32602, "missing position.line".to_string()))?;
        let char0 = pos
            .get("character")
            .and_then(Value::as_u64)
            .ok_or_else(|| (-32602, "missing position.character".to_string()))?;
        Ok(((line0 + 1) as u32, (char0 + 1) as u32))
    }

    fn on_definition(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, text) = self.get_doc_path_and_text(params)?;
        let (line, col) = Self::extract_pos(params)?;
        let locs = goto_definition(&self.index, &path, &text, line, col);
        let json_locs: Vec<Value> = locs
            .into_iter()
            .map(|l| {
                json!({
                    "uri": path_to_uri(Path::new(&l.span.file)),
                    "range": span_to_lsp_range(&l.span),
                })
            })
            .collect();
        Ok(Value::Array(json_locs))
    }

    fn on_references(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, text) = self.get_doc_path_and_text(params)?;
        let (line, col) = Self::extract_pos(params)?;
        let include_decl = params
            .get("context")
            .and_then(|c| c.get("includeDeclaration"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let locs = find_references(&self.index, &path, &text, line, col, include_decl);
        let json_locs: Vec<Value> = locs
            .into_iter()
            .map(|l| {
                json!({
                    "uri": path_to_uri(Path::new(&l.span.file)),
                    "range": span_to_lsp_range(&l.span),
                })
            })
            .collect();
        Ok(Value::Array(json_locs))
    }

    fn on_rename(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, text) = self.get_doc_path_and_text(params)?;
        let (line, col) = Self::extract_pos(params)?;
        let new_name = params
            .get("newName")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing newName".to_string()))?;
        let ws_edit = rename_symbol(&self.index, &path, &text, line, col, new_name)
            .map_err(|e| (-32602, e))?;
        Ok(workspace_edit_to_lsp(&ws_edit))
    }

    fn on_hover(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, text) = self.get_doc_path_and_text(params)?;
        let (line, col) = Self::extract_pos(params)?;
        let Some(info) = hover_at(&self.index, &path, &text, line, col) else {
            return Ok(Value::Null);
        };
        let mut out = json!({
            "contents": {
                "kind": "markdown",
                "value": info.markdown,
            }
        });
        if let Some(sp) = info.span {
            out["range"] = span_to_lsp_range(&sp);
        }
        Ok(out)
    }

    fn on_completion(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, text) = self.get_doc_path_and_text(params)?;
        let (line, col) = Self::extract_pos(params)?;
        let items = complete_at(&self.index, &path, &text, line, col);
        let json_items: Vec<Value> = items
            .into_iter()
            .map(|it| {
                let lsp_kind = match it.kind {
                    CompletionKind::Port => 5,        // Field
                    CompletionKind::Signal => 6,      // Variable
                    CompletionKind::Parameter => 21,  // Constant
                    CompletionKind::Module => 9,      // Module
                    CompletionKind::PackageItem => 7, // Class/Type
                    CompletionKind::Keyword => 14,    // Keyword
                };
                json!({
                    "label": it.label,
                    "kind": lsp_kind,
                    "detail": it.detail,
                    "insertText": it.insert_text,
                })
            })
            .collect();
        Ok(json!({
            "isIncomplete": false,
            "items": json_items,
        }))
    }

    fn on_code_action(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, _text) = self.get_doc_path_and_text(params)?;
        let range = params
            .get("range")
            .ok_or_else(|| (-32602, "missing range".to_string()))?;
        let start_line = range
            .get("start")
            .and_then(|s| s.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32
            + 1;
        let end_line = range
            .get("end")
            .and_then(|e| e.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(start_line.saturating_sub(1) as u64) as u32
            + 1;

        let active: Vec<RuleFinding> = self
            .evaluated_findings
            .iter()
            .filter(|e| e.waived_by.is_none())
            .map(|e| e.finding.clone())
            .collect();
        let actions = code_actions_for_range(&active, &path, start_line, end_line);
        let out: Vec<Value> = actions
            .into_iter()
            .map(|a| {
                let mut obj = json!({
                    "title": a.title,
                    "kind": a.kind,
                    "data": {
                        "rule_id": a.rule_id,
                        "waiver_snippet": a.waiver_snippet,
                    }
                });
                if let Some(edit) = a.edit {
                    obj["edit"] = workspace_edit_to_lsp(&edit);
                }
                obj
            })
            .collect();
        Ok(Value::Array(out))
    }

    fn on_document_symbol(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, _text) = self.get_doc_path_and_text(params)?;
        let syms = document_symbols(&self.index, &path);
        let out: Vec<Value> = syms
            .into_iter()
            .map(|s| {
                let r = span_to_lsp_range(&s.span);
                json!({
                    "name": s.name,
                    "detail": s.detail,
                    "kind": lsp_symbol_kind(s.kind),
                    "range": r,
                    "selectionRange": r,
                })
            })
            .collect();
        Ok(Value::Array(out))
    }

    fn on_workspace_symbol(&self, params: &Value) -> Result<Value, (i32, String)> {
        let query = params.get("query").and_then(Value::as_str).unwrap_or("");
        let syms = workspace_symbols(&self.index, query);
        let out: Vec<Value> = syms
            .into_iter()
            .map(|s| {
                json!({
                    "name": s.name,
                    "containerName": s.container,
                    "kind": lsp_symbol_kind(s.kind),
                    "location": {
                        "uri": path_to_uri(Path::new(&s.span.file)),
                        "range": span_to_lsp_range(&s.span),
                    }
                })
            })
            .collect();
        Ok(Value::Array(out))
    }

    fn on_inlay_hint(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, _text) = self.get_doc_path_and_text(params)?;
        let range = params.get("range");
        let start_line = range
            .and_then(|r| r.get("start"))
            .and_then(|s| s.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32
            + 1;
        let end_line = range
            .and_then(|r| r.get("end"))
            .and_then(|e| e.get("line"))
            .and_then(Value::as_u64)
            .unwrap_or(u64::from(u32::MAX - 1)) as u32
            + 1;

        let hints = inlay_hints(&self.index, &path, start_line, end_line);
        let out: Vec<Value> = hints
            .into_iter()
            .map(|h| {
                json!({
                    "position": {
                        "line": h.line.saturating_sub(1),
                        "character": h.col.saturating_sub(1),
                    },
                    "label": h.label,
                    "kind": 1,
                    "paddingLeft": true,
                })
            })
            .collect();
        Ok(Value::Array(out))
    }

    fn on_formatting(&self, params: &Value) -> Result<Value, (i32, String)> {
        let (path, text) = self.get_doc_path_and_text(params)?;
        match format_document(&path.to_string_lossy(), &text, &self.config.formatter) {
            FormatOutcome::Formatted(edits) => {
                let lsp_edits: Vec<Value> = edits.iter().map(text_edit_to_lsp).collect();
                Ok(Value::Array(lsp_edits))
            }
            // Optional formatter missing or degraded -> graceful empty edits (never fatal error).
            FormatOutcome::Unavailable(_) | FormatOutcome::Degraded(_) => {
                Ok(Value::Array(Vec::new()))
            }
        }
    }

    fn toolchain_status_json(&self) -> Value {
        let fmt_status = discover_formatter(&self.config.formatter);
        let formal_report = discover_formal_toolchain(&self.config.formal);
        let vhdl_report = discover_vhdl_toolchain(&self.config.vhdl);
        let map_vhdl_src = |s: VhdlToolSource| match s {
            VhdlToolSource::Explicit => ToolchainSource::Explicit,
            VhdlToolSource::Bundled => ToolchainSource::Bundled,
            VhdlToolSource::LocalCheckout => ToolchainSource::LocalCheckout,
            VhdlToolSource::Path => ToolchainSource::Path,
            VhdlToolSource::Env => ToolchainSource::Env,
            VhdlToolSource::Missing => ToolchainSource::Missing,
        };
        let vhdl_status = if let Some(p) = &vhdl_report.vhdl_worker.path {
            ToolchainStatus {
                tool: "vhdl_worker".to_string(),
                available: true,
                source: map_vhdl_src(vhdl_report.vhdl_worker.source),
                resolved_path: Some(p.clone()),
                note: "External isolated JSON VHDL worker active (plus built-in VHDL-2008 parser)."
                    .to_string(),
            }
        } else if let Some(p) = &vhdl_report.ghdl.path {
            ToolchainStatus {
                tool: "vhdl_worker".to_string(),
                available: true,
                source: map_vhdl_src(vhdl_report.ghdl.source),
                resolved_path: Some(p.clone()),
                note: "Built-in VHDL-2008 interface parser + isolated ghdl subprocess active."
                    .to_string(),
            }
        } else {
            ToolchainStatus {
                tool: "vhdl_worker".to_string(),
                available: false,
                source: ToolchainSource::Missing,
                resolved_path: None,
                note: "Built-in pure-Rust VHDL-2008 interface parser active; optional external ghdl/vhdl-worker not installed."
                    .to_string(),
            }
        };
        json!({
            "tools": [fmt_status, formal_report.worker_summary, vhdl_status],
            "formal_detail": formal_report,
            "vhdl_detail": vhdl_report,
        })
    }

    fn on_get_tree(&self, params: &Value) -> Result<Value, (i32, String)> {
        let Some(db) = &self.db else {
            return Ok(json!({ "modules": [] }));
        };
        let root_filter = params.get("module").and_then(Value::as_str);
        let mut nodes = Vec::new();
        for mod_name in &db.dag().modules {
            if let Some(filter) = root_filter
                && mod_name != filter
            {
                continue;
            }
            let children: Vec<String> = db
                .dag()
                .children
                .get(mod_name)
                .map(|c| c.iter().cloned().collect())
                .unwrap_or_default();
            let active_count = self
                .evaluated_findings
                .iter()
                .filter(|e| {
                    e.waived_by.is_none()
                        && (e.finding.hier_path.as_str() == mod_name
                            || e.finding
                                .hier_path
                                .as_str()
                                .starts_with(&format!("{mod_name}.")))
                })
                .count();
            nodes.push(json!({
                "module": mod_name,
                "file": db.dag().module_to_file.get(mod_name).map(|p| p.to_string_lossy().into_owned()),
                "children": children,
                "active_findings": active_count,
            }));
        }
        Ok(json!({ "modules": nodes }))
    }

    fn on_get_ilm_summary(&self, params: &Value) -> Result<Value, (i32, String)> {
        let mod_name = params
            .get("module")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'module'".to_string()))?;
        let Some(ilm) = self.index.ilms.get(mod_name) else {
            return Err((-32001, format!("unknown module '{mod_name}'")));
        };
        serde_json::to_value(ilm).map_err(|e| (-32000, e.to_string()))
    }

    fn on_resolve_symbol(&self, params: &Value) -> Result<Value, (i32, String)> {
        let hier = params
            .get("hier_path")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'hier_path'".to_string()))?;
        let (mod_hier, net) = hier.rsplit_once('.').unwrap_or((hier, ""));
        let span = self
            .design_graph
            .node_spans
            .get(&(mod_hier.to_string(), net.to_string()))
            .cloned();
        let drivers = self.design_graph.edges_to(mod_hier, net);
        let loads = self.design_graph.edges_from(mod_hier, net);
        Ok(json!({
            "hier_path": hier,
            "span": span,
            "drivers": drivers,
            "loads": loads,
        }))
    }

    fn on_get_cone_of_influence(&self, params: &Value) -> Result<Value, (i32, String)> {
        let hier_path = params
            .get("hier_path")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'hier_path'".to_string()))?
            .to_string();
        let direction = match params
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or("both")
            .to_ascii_lowercase()
            .as_str()
        {
            "fanin" => ConeDirection::Fanin,
            "fanout" => ConeDirection::Fanout,
            "loop" => ConeDirection::Loop,
            _ => ConeDirection::Both,
        };
        let max_depth = params.get("max_depth").and_then(Value::as_u64).unwrap_or(4) as usize;
        let max_nodes = params
            .get("max_nodes")
            .and_then(Value::as_u64)
            .unwrap_or(80) as usize;
        let cone = extract_cone_of_influence(
            &self.design_graph,
            &ConeRequest {
                hier_path,
                direction,
                max_depth,
                max_nodes,
            },
        );
        serde_json::to_value(cone).map_err(|e| (-32000, e.to_string()))
    }

    fn build_formal_request_for_module(
        &mut self,
        mod_name: &str,
        refute_comb_loops: bool,
    ) -> Result<FormalModuleRequest, (i32, String)> {
        let Some(db) = self.db.as_mut() else {
            return Err((-32000, "workspace index not built yet".to_string()));
        };
        let Some(mod_path) = db.dag().module_to_file.get(mod_name).cloned() else {
            return Err((-32001, format!("unknown module '{mod_name}'")));
        };
        let source_text = self
            .open_buffers
            .get(&mod_path)
            .cloned()
            .or_else(|| db.file_content(&mod_path).map(ToString::to_string))
            .or_else(|| fs::read_to_string(&mod_path).ok())
            .ok_or_else(|| {
                (
                    -32000,
                    format!("unable to read source for module '{mod_name}'"),
                )
            })?;
        let module_ir = db.ensure_ir(mod_name).ok().flatten().cloned();
        let child_stubs = db.child_module_stubs(mod_name);
        let mut package_sources = Vec::new();
        for (pkg_name, pkg_path) in db.package_files() {
            if let Some(txt) = self
                .open_buffers
                .get(pkg_path)
                .cloned()
                .or_else(|| db.file_content(pkg_path).map(ToString::to_string))
                .or_else(|| fs::read_to_string(pkg_path).ok())
            {
                package_sources.push((pkg_name.clone(), txt));
            }
        }

        let mut static_candidates_to_refute = Vec::new();
        if refute_comb_loops {
            let prefix = format!("{mod_name}.");
            for ef in &self.evaluated_findings {
                if ef.finding.rule_id == "VC-L3-COMB-LOOP"
                    && (ef.finding.hier_path.as_str() == mod_name
                        || ef.finding.hier_path.as_str().starts_with(&prefix)
                        || ef.finding.span.file == mod_path.to_string_lossy())
                {
                    static_candidates_to_refute.push(StaticFindingCandidate {
                        rule_id: ef.finding.rule_id.clone(),
                        hier_path: ef.finding.hier_path.as_str().to_string(),
                        signal: ef.finding.signal.clone(),
                        span: ef.finding.span.clone(),
                        detail: ef.finding.message.clone(),
                    });
                }
            }
        }

        Ok(FormalModuleRequest {
            module_name: mod_name.to_string(),
            source_file: mod_path.to_string_lossy().into_owned(),
            source_text,
            module_ir,
            child_stubs,
            package_sources,
            constraints: self.constraints.clone(),
            static_candidates_to_refute,
        })
    }

    fn trigger_background_formal_for_file(&mut self, path: &Path) {
        let modules: Vec<String> = if let Some(db) = &self.db {
            let target = db.resolve_path(path).unwrap_or_else(|| path.to_path_buf());
            db.dag()
                .module_to_file
                .iter()
                .filter(|(_, p)| **p == target)
                .map(|(m, _)| m.clone())
                .collect()
        } else {
            Vec::new()
        };
        for m in modules {
            if let Ok(req) = self.build_formal_request_for_module(&m, false) {
                let _ = self.formal_jobs.submit(self.config.formal.clone(), req);
            }
        }
    }

    fn on_run_formal(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        // Mode 1: Query an existing background formal job by `job_id`.
        if let Some(job_id) = params.get("job_id").and_then(Value::as_str) {
            let Some(snap) = self.formal_jobs.get(job_id) else {
                return Err((-32001, format!("unknown formal job_id '{job_id}'")));
            };
            return serde_json::to_value(snap).map_err(|e| (-32000, e.to_string()));
        }

        // Mode 2: List all tracked background formal jobs.
        if params
            .get("list_jobs")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let jobs = self.formal_jobs.list();
            return Ok(json!({
                "total": jobs.len(),
                "jobs": jobs,
            }));
        }

        // Mode 3: Dispatch (async by default, or sync with `wait: true`) a module formal run.
        let mod_name = params
            .get("module")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'module' or 'job_id'".to_string()))?;

        let wait = params.get("wait").and_then(Value::as_bool).unwrap_or(false);
        let refute_comb_loops = params
            .get("refute_comb_loops")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let mut cfg = self.config.formal.clone();
        if let Some(depth) = params.get("max_depth").and_then(Value::as_u64) {
            cfg.max_depth = depth as u32;
        }
        if let Some(timeout) = params.get("timeout_sec").and_then(Value::as_u64) {
            cfg.timeout_sec = timeout;
        }
        if let Some(mem) = params.get("max_mem_mb").and_then(Value::as_u64) {
            cfg.max_mem_mb = mem;
        }
        if let Some(dir) = params.get("artifact_dir").and_then(Value::as_str) {
            cfg.artifact_dir = Some(PathBuf::from(dir));
        }
        if cfg.artifact_dir.is_none()
            && let Some(cache) = &self.config.cache_dir
        {
            cfg.artifact_dir = Some(cache.join("formal_vcd"));
        }

        let req = self.build_formal_request_for_module(mod_name, refute_comb_loops)?;
        let snap = if wait {
            self.formal_jobs.run_sync(cfg, req)
        } else {
            self.formal_jobs.submit(cfg, req)
        };
        serde_json::to_value(snap).map_err(|e| (-32000, e.to_string()))
    }

    fn on_get_diagnostics(&self, params: &Value) -> Result<Value, (i32, String)> {
        let include_waived = params
            .get("include_waived")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let rule_filter = params.get("rule_id").and_then(Value::as_str);
        let hier_prefix = params.get("hier_prefix").and_then(Value::as_str);
        let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
        let limit = params.get("limit").and_then(Value::as_u64).unwrap_or(500) as usize;

        let filtered: Vec<&EvaluatedFinding> = self
            .evaluated_findings
            .iter()
            .filter(|e| include_waived || e.waived_by.is_none())
            .filter(|e| rule_filter.is_none_or(|r| e.finding.rule_id == r))
            .filter(|e| hier_prefix.is_none_or(|p| e.finding.hier_path.as_str().starts_with(p)))
            .collect();

        let total = filtered.len();
        let page: Vec<&EvaluatedFinding> = filtered.into_iter().skip(offset).take(limit).collect();

        Ok(json!({
            "total": total,
            "offset": offset,
            "limit": limit,
            "revision": self.revision,
            "items": page,
        }))
    }

    fn on_export_sarif(&self, params: &Value) -> Result<Value, (i32, String)> {
        let sarif = export_sarif_with_clusters(&self.evaluated_findings, &self.finding_clusters);
        if let Some(out_path) = params.get("output_path").and_then(Value::as_str) {
            let p = Path::new(out_path);
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| (-32000, e.to_string()))?;
            }
            let rendered =
                serde_json::to_string_pretty(&sarif).map_err(|e| (-32000, e.to_string()))?;
            fs::write(p, rendered).map_err(|e| (-32000, e.to_string()))?;
            return Ok(json!({
                "ok": true,
                "output_path": out_path,
                "results": self.evaluated_findings.len(),
            }));
        }
        Ok(sarif)
    }

    fn on_waiver_list(&self) -> Value {
        json!({
            "waivers": self.waivers.waivers,
            "usages": self.last_audit.usages,
        })
    }

    fn on_waiver_add(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        let entry: WaiverEntry =
            serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?;
        self.waivers
            .add_waiver(entry)
            .map_err(|e| (-32602, e.to_string()))?;
        if let Some(p) = &self.config.waiver_path {
            self.waivers
                .save_to_path(p)
                .map_err(|e| (-32000, e.to_string()))?;
        }
        self.revision += 1;
        self.refresh_evaluated_findings(true);
        Ok(json!({
            "ok": true,
            "active_findings": self.last_audit.active_findings,
            "waived_findings": self.last_audit.waived_findings,
        }))
    }

    fn on_waiver_remove(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        let id = params
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'id'".to_string()))?;
        let removed = self.waivers.remove_waiver(id);
        if removed && let Some(p) = &self.config.waiver_path {
            self.waivers
                .save_to_path(p)
                .map_err(|e| (-32000, e.to_string()))?;
        }
        self.revision += 1;
        self.refresh_evaluated_findings(true);
        Ok(json!({
            "removed": removed,
            "active_findings": self.last_audit.active_findings,
        }))
    }

    fn on_waiver_promote(&self, params: &Value) -> Result<Value, (i32, String)> {
        let prefix = params
            .get("prefix")
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing 'prefix'".to_string()))?;
        let promoted = self.waivers.promote(prefix);
        if let Some(out_path) = params.get("output_path").and_then(Value::as_str) {
            promoted
                .save_to_path(Path::new(out_path))
                .map_err(|e| (-32000, e.to_string()))?;
        }
        serde_json::to_value(promoted).map_err(|e| (-32000, e.to_string()))
    }
}

/// Converts a filesystem path to a `file://` URI string.
#[must_use]
pub fn path_to_uri(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    format!("file://{}", abs.to_string_lossy())
}

/// Converts a `file://` URI (or raw path) into a [`PathBuf`].
#[must_use]
pub fn uri_to_path(uri: &str) -> Option<PathBuf> {
    if let Some(rest) = uri.strip_prefix("file://") {
        Some(PathBuf::from(rest))
    } else if !uri.contains("://") {
        Some(PathBuf::from(uri))
    } else {
        None
    }
}

fn span_to_lsp_range(span: &SourceSpan) -> Value {
    json!({
        "start": {
            "line": span.start_line.saturating_sub(1),
            "character": span.start_col.saturating_sub(1),
        },
        "end": {
            "line": span.end_line.saturating_sub(1),
            "character": span.end_col,
        }
    })
}

fn text_edit_to_lsp(edit: &TextEdit) -> Value {
    json!({
        "range": span_to_lsp_range(&edit.span),
        "newText": edit.replacement,
    })
}

fn workspace_edit_to_lsp(edit: &vericore_lsp::WorkspaceEdit) -> Value {
    let mut changes = serde_json::Map::new();
    for (file, edits) in &edit.changes {
        let uri = path_to_uri(Path::new(file));
        let arr: Vec<Value> = edits.iter().map(text_edit_to_lsp).collect();
        changes.insert(uri, Value::Array(arr));
    }
    json!({ "changes": changes })
}

fn evaluated_to_lsp_diag(
    ef: &EvaluatedFinding,
    tier: u8,
    revision: u64,
    cluster_id: Option<&str>,
) -> Value {
    let f = &ef.finding;
    let sev = match f.severity {
        DiagSeverity::Error => 1,
        DiagSeverity::Warning => 2,
        DiagSeverity::Info => 3,
        DiagSeverity::Hint => 4,
    };
    json!({
        "range": span_to_lsp_range(&f.span),
        "severity": sev,
        "code": f.rule_id,
        "source": "vericore",
        "message": f.message,
        "data": {
            "tier": tier,
            "revision": revision,
            "hier_path": f.hier_path.as_str(),
            "signal": f.signal,
            "ast_fingerprint": f.ast_fingerprint,
            "waived_by": ef.waived_by,
            "cluster_id": cluster_id,
        }
    })
}

fn lsp_symbol_kind(kind: SymbolKind) -> u32 {
    match kind {
        SymbolKind::Module | SymbolKind::Package => 2, // Module
        SymbolKind::Port => 8,                         // Field
        SymbolKind::Net | SymbolKind::Variable => 13,  // Variable
        SymbolKind::Parameter | SymbolKind::Localparam => 14, // Constant
        SymbolKind::Instance => 19,                    // Object
        SymbolKind::TypeDef => 5,                      // Class/Type
        SymbolKind::Function | SymbolKind::Task => 12, // Function
        SymbolKind::Unknown => 13,
    }
}

fn reply_opt(id: Option<Value>, res: Result<Value, (i32, String)>) -> Vec<Value> {
    let Some(req_id) = id else {
        return Vec::new();
    };
    match res {
        Ok(result) => vec![json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result,
        })],
        Err((code, msg)) => vec![rpc_error(req_id, code, &msg)],
    }
}

fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}
