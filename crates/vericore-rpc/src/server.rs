//! Unified LSP 3.17 + `vericore/*` JSON-RPC 2.0 request/notification dispatcher.

use crate::sarif::export_sarif;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use vericore_db::{DbConfig, EditTier, VeriCoreDb};
use vericore_ir::{DiagSeverity, SourceSpan, SymbolKind};
use vericore_lsp::{
    CompletionKind, FormatOutcome, FormatterConfig, SymbolIndex, ToolchainSource, ToolchainStatus,
    code_actions_for_range, complete_at, discover_formatter, document_symbols, find_references,
    format_document, goto_definition, hover_at, inlay_hints, normalize_file_key, rename_symbol,
    workspace_symbols,
};
use vericore_rules::{PolicyConfig, RuleEngine, RuleFinding, TextEdit, discover_config};
use vericore_waiver::{
    EvaluatedFinding, WaiverAuditReport, WaiverEntry, WaiverFile, apply_waivers,
};

/// Initial workspace & optional external tool configuration for [`VeriCoreServer`].
#[derive(Clone, Debug, Default)]
pub struct ServerConfig {
    pub root_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub source_files: Vec<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub policy_path: Option<PathBuf>,
    pub waiver_path: Option<PathBuf>,
    pub formatter: FormatterConfig,
}

/// Stateful single-project LSP 3.17 + `vericore/*` server sharing one hot [`VeriCoreDb`].
pub struct VeriCoreServer {
    config: ServerConfig,
    policy: PolicyConfig,
    waivers: WaiverFile,
    db: Option<VeriCoreDb>,
    index: SymbolIndex,
    open_buffers: BTreeMap<PathBuf, String>,
    evaluated_findings: Vec<EvaluatedFinding>,
    last_audit: WaiverAuditReport,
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
        let policy = config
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

        let waivers = config
            .waiver_path
            .as_deref()
            .and_then(|p| WaiverFile::load_optional(p).ok())
            .unwrap_or_default();

        Self {
            config,
            policy,
            waivers,
            db: None,
            index: SymbolIndex::default(),
            open_buffers: BTreeMap::new(),
            evaluated_findings: Vec::new(),
            last_audit: WaiverAuditReport {
                total_findings: 0,
                waived_findings: 0,
                active_findings: 0,
                usages: Vec::new(),
                stale_waivers: Vec::new(),
            },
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
                    self.config.formatter.workspace_root = Some(p);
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
                                "vericore/workspace/toolchainStatus",
                                "vericore/hierarchy/getTree",
                                "vericore/hierarchy/getIlmSummary",
                                "vericore/analysis/getDiagnostics",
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
            "vericore/workspace/toolchainStatus" => {
                (reply_opt(id, Ok(self.toolchain_status_json())), false)
            }
            "vericore/hierarchy/getTree" => (reply_opt(id, self.on_get_tree(&params)), false),
            "vericore/hierarchy/getIlmSummary" => {
                (reply_opt(id, self.on_get_ilm_summary(&params)), false)
            }
            "vericore/analysis/getDiagnostics" => {
                (reply_opt(id, self.on_get_diagnostics(&params)), false)
            }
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
            ..DbConfig::default()
        };

        let (mut db, report) = VeriCoreDb::build_cold(db_cfg).map_err(|e| e.to_string())?;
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
            "elapsed_ms": report.elapsed_ms,
            "total_findings": self.last_audit.total_findings,
            "active_findings": self.last_audit.active_findings,
            "waived_findings": self.last_audit.waived_findings,
            "revision": self.revision,
        }))
    }

    fn on_configure(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        if let Some(root) = params.get("root_dir").and_then(Value::as_str) {
            let p = PathBuf::from(root);
            self.config.root_dir = Some(p.clone());
            self.config.formatter.workspace_root = Some(p);
        }
        if let Some(cache) = params.get("cache_dir").and_then(Value::as_str) {
            self.config.cache_dir = Some(PathBuf::from(cache));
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
        if let Some(cfg_path) = params.get("policy_path").and_then(Value::as_str) {
            let p = PathBuf::from(cfg_path);
            self.policy = PolicyConfig::load_from_path(&p).map_err(|e| (-32602, e.to_string()))?;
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

        Ok(json!({ "ok": true }))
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
        self.apply_incremental_buffer(&path, text)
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
        self.apply_incremental_buffer(&path, last_text)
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
            return self.apply_incremental_buffer(&path, &src);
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

    fn apply_incremental_buffer(&mut self, path: &Path, text: &str) -> Vec<Value> {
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
                if let Ok(new_idx) = SymbolIndex::build_from_db(db, &self.open_buffers) {
                    self.index = new_idx;
                }
                self.recompute_all_findings();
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
            .map(|e| evaluated_to_lsp_diag(e, tier, self.revision))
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

    fn recompute_all_findings(&mut self) {
        let engine = RuleEngine::new(self.policy.clone());
        let mut all_findings: Vec<RuleFinding> = Vec::new();

        for (mod_name, ir) in &self.index.irs {
            let key = normalize_file_key(Path::new(&ir.source_file));
            let src = self.index.file_texts.get(&key).map(String::as_str);
            let mod_findings = engine.evaluate_module(ir, src);
            let _ = mod_name;
            all_findings.extend(mod_findings);
        }

        all_findings.sort_by(|a, b| {
            a.span
                .file
                .cmp(&b.span.file)
                .then_with(|| a.span.start_line.cmp(&b.span.start_line))
                .then_with(|| a.span.start_col.cmp(&b.span.start_col))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let (evals, audit) = apply_waivers(&self.waivers, &all_findings);
        self.evaluated_findings = evals;
        self.last_audit = audit;
    }

    fn build_all_publish_notifications(&self, tier: u8) -> Vec<Value> {
        let mut files: Vec<PathBuf> = self
            .db
            .as_ref()
            .map(VeriCoreDb::file_paths)
            .unwrap_or_default();
        files.sort();
        files
            .iter()
            .map(|fp| self.build_publish_notification_for_file(fp, tier))
            .collect()
    }

    fn build_publish_notification_for_file(&self, path: &Path, tier: u8) -> Value {
        let target_key = normalize_file_key(path);
        let diags: Vec<Value> = self
            .evaluated_findings
            .iter()
            .filter(|e| {
                e.waived_by.is_none()
                    && normalize_file_key(Path::new(&e.finding.span.file)) == target_key
            })
            .map(|e| evaluated_to_lsp_diag(e, tier, self.revision))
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
        let formal_status = ToolchainStatus {
            tool: "formal_worker".to_string(),
            available: false,
            source: ToolchainSource::Missing,
            resolved_path: None,
            note: "Optional Tier-3 formal worker not configured (planned in M3).".to_string(),
        };
        let vhdl_status = ToolchainStatus {
            tool: "vhdl_worker".to_string(),
            available: false,
            source: ToolchainSource::Missing,
            resolved_path: None,
            note: "Optional VHDL subprocess worker not configured (planned in M4).".to_string(),
        };
        json!({
            "tools": [fmt_status, formal_status, vhdl_status],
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
        let sarif = export_sarif(&self.evaluated_findings);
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
        self.recompute_all_findings();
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
        self.recompute_all_findings();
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

fn evaluated_to_lsp_diag(ef: &EvaluatedFinding, tier: u8, revision: u64) -> Value {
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
