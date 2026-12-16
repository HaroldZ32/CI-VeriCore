//! Unified LSP 3.17 + `vericore/*` JSON-RPC 2.0 request/notification dispatcher.

use crate::analysis::{Delta, GraphInputs, Inputs, ResultSet, Worker};
use crate::diagnostics::{Publication, diagnostic, publication, range};
use crate::framing::Outgoing;
use crate::sarif::export_sarif_with_clusters;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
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
    EvaluatedFinding, WaiverAuditReport, WaiverEntry, WaiverFile, apply_waivers_owned,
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

impl ServerConfig {
    pub(crate) fn load_policy(&self) -> Result<PolicyConfig, String> {
        let mut policy = if let Some(path) = &self.policy_path {
            PolicyConfig::load_from_path(path).map_err(|e| e.to_string())?
        } else if let Some(root) = self
            .root_dir
            .as_deref()
            .or_else(|| self.filelist.as_deref().and_then(Path::parent))
        {
            let root = if root.as_os_str().is_empty() {
                Path::new(".")
            } else {
                root
            };
            discover_config(root)
                .map_err(|e| e.to_string())?
                .map(|(_, p)| p)
                .unwrap_or_default()
        } else {
            PolicyConfig::default()
        };
        policy.allow_unresolved_blackbox |= self.allow_blackbox;
        Ok(policy)
    }

    fn update_policy_path(&mut self, params: &Value) -> Result<(), (i32, String)> {
        if let Some(path) = params.get("policy_path") {
            self.policy_path = match path {
                Value::Null => None,
                Value::String(path) => Some(PathBuf::from(path)),
                _ => return Err((-32602, "policy_path must be a path or null".into())),
            };
        }
        Ok(())
    }
}

// Resolve complete diagnostic pages after attaching document versions.
// Synchronous clients need a Value, streams can encode borrowed records once.
enum Response {
    Json(Value),
    File {
        path: PathBuf,
        tier: u8,
        version: Option<i64>,
    },
}

impl Response {
    fn file(path: &Path, tier: u8) -> Self {
        Self::File {
            path: path.to_owned(),
            tier,
            version: None,
        }
    }

    fn path(&self) -> Option<PathBuf> {
        match self {
            Self::File { path, .. } => Some(path.clone()),
            Self::Json(v) => v
                .pointer("/params/uri")
                .and_then(Value::as_str)
                .and_then(uri_to_path),
        }
    }

    fn set_version(&mut self, v: i64) {
        match self {
            Self::File { version, .. } => *version = Some(v),
            Self::Json(value) => value["params"]["version"] = json!(v),
        }
    }
}

enum PreparedUnit {
    Full {
        edit: Box<vericore_db::PreparedEdit>,
        findings: Option<BTreeMap<String, Vec<RuleFinding>>>,
    },
    Leaf(Arc<vericore_db::LeafEdit>),
}

struct PendingEdit {
    stream: u64,
    path: PathBuf,
    preview: Option<vericore_db::ModulePreview>,
    early: mpsc::Receiver<Vec<vericore_ir::Diagnostic>>,
    cancel: Arc<AtomicBool>,
    result: mpsc::Receiver<Option<PreparedUnit>>,
    saved: bool,
    indexed: bool,
}

impl Drop for PendingEdit {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

/// Stateful single-project LSP 3.17 + `vericore/*` server sharing one hot [`VeriCoreDb`].
pub struct VeriCoreServer {
    pub(crate) jobs: crate::jobs::Jobs,
    config: ServerConfig,
    policy: PolicyConfig,
    waivers: WaiverFile,
    lib_db: Option<LibDb>,
    constraints: Option<ConstraintSet>,
    vcilm_archives: Vec<VcIlmArchive>,
    db: Option<VeriCoreDb>,
    index: SymbolIndex,
    design_graph: Arc<DesignGraph>,
    topology: Option<vericore_graph::DeferredTopology>,
    module_findings: BTreeMap<String, Vec<RuleFinding>>,
    l3_findings: Arc<Vec<RuleFinding>>,
    l3_by_file: HashMap<String, Vec<usize>>,
    clusters: Vec<RootCauseCluster>,
    finding_clusters: BTreeMap<usize, String>,
    open_buffers: BTreeMap<PathBuf, String>,
    versions: HashMap<PathBuf, i64>,
    evaluated_findings: Vec<EvaluatedFinding>,
    active_by_module: HashMap<String, usize>,
    // Without waivers the active page is already a slice of evaluated_findings.
    active_indices: Option<Vec<usize>>,
    active_by_file: HashMap<String, Vec<usize>>,
    waiver_cache: vericore_waiver::engine::WaiverCache,
    last_audit: WaiverAuditReport,
    pending_workspace_edit: EditTier,
    stream: Option<u64>,
    worker: Option<Worker>,
    scheduled: Option<(u64, u64)>,
    completed_push: Option<(u64, u64, Vec<Outgoing>)>,
    dirty_graph: BTreeSet<String>,
    specialization_deps: BTreeSet<String>,
    overlay_keys: BTreeSet<String>,
    graph_shifts: Vec<crate::analysis::Shift>,
    deliver: BTreeSet<PathBuf>,
    findings_dirty: bool,
    preview_path: Option<PathBuf>,
    preparing: Option<PendingEdit>,
    unit_lock: Arc<std::sync::Mutex<vericore_rules::sv_scan::TokenCache>>,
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
        let policy = config.load_policy().unwrap_or_default();
        Self::with_policy(config, policy, crate::jobs::Jobs::default())
    }

    pub(crate) fn with_policy(
        config: ServerConfig,
        policy: PolicyConfig,
        jobs: crate::jobs::Jobs,
    ) -> Self {
        let waivers = config
            .waiver_path
            .as_deref()
            .and_then(|p| WaiverFile::load_optional(p).ok())
            .unwrap_or_default();

        Self {
            jobs,
            config,
            policy,
            waivers,
            lib_db: None,
            constraints: None,
            vcilm_archives: Vec::new(),
            db: None,
            index: SymbolIndex::default(),
            design_graph: Arc::default(),
            topology: None,
            module_findings: BTreeMap::new(),
            l3_findings: Arc::default(),
            l3_by_file: HashMap::new(),
            clusters: Vec::new(),
            finding_clusters: BTreeMap::new(),
            open_buffers: BTreeMap::new(),
            versions: HashMap::new(),
            evaluated_findings: Vec::new(),
            active_by_module: HashMap::new(),
            active_indices: None,
            active_by_file: HashMap::new(),
            pending_workspace_edit: EditTier::NoOp,
            stream: None,
            worker: None,
            scheduled: None,
            completed_push: None,
            dirty_graph: BTreeSet::new(),
            specialization_deps: BTreeSet::new(),
            overlay_keys: BTreeSet::new(),
            graph_shifts: Vec::new(),
            deliver: BTreeSet::new(),
            findings_dirty: false,
            preview_path: None,
            preparing: None,
            unit_lock: Arc::default(),
            waiver_cache: Default::default(),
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

    fn install_policy(&mut self, policy: PolicyConfig) {
        self.jobs.set_wait(policy.analysis.rpc_wait_ms);
        self.policy = policy;
    }

    /// Processes a single JSON-RPC 2.0 request or notification and returns `(outgoing_messages, should_exit)`.
    pub fn handle_message(&mut self, msg: Value) -> (Vec<Value>, bool) {
        self.handle_cancellable(msg, &AtomicBool::new(false))
    }

    fn start_preparing(
        &mut self,
        stream: u64,
        path: PathBuf,
        text: &str,
        preview: Option<vericore_db::ModulePreview>,
        needs_syntax: bool,
    ) {
        let Some(db) = &mut self.db else { return };
        let (syntax, early) = mpsc::channel();
        let (tx, result) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let target = match &preview {
            Some(p) => &p.ir.module_name,
            None => match db.large_single_module(&path, text) {
                Some(name) => name,
                None => return,
            },
        };
        let Some(compile) = db.prepare_editor_unit(
            &path,
            text.to_owned(),
            target,
            needs_syntax.then_some(syntax),
        ) else {
            return;
        };
        let undo = db.take_editor_undo(&path, text);
        let retired = db.retire_editor_history();
        let lock = self.unit_lock.clone();
        let token = cancel.clone();
        let source = self.constraints.is_none().then(|| text.to_owned());
        let policy = self.policy.clone();
        if std::thread::Builder::new()
            .name("vericore-unit".into())
            .spawn(move || {
                // Bound memory while a superseded Slang call runs to completion.
                let Ok(mut tokens) = lock.lock() else { return };
                if token.load(Ordering::Acquire) {
                    return;
                }
                let Some(edit) = undo.or_else(|| compile(&token)) else {
                    return;
                };
                if token.load(Ordering::Acquire) {
                    return;
                }
                let findings = source.as_deref().and_then(|src| {
                    let modules = edit.complete_modules()?;
                    Some(RuleEngine::new(policy).evaluate_cached_sv(&modules, src, &mut tokens))
                });
                let _ = tx.send(Some(PreparedUnit::Full {
                    edit: Box::new(edit),
                    findings,
                }));
                // Keep reclamation off the index owner. The unit lock also
                // bounds the lifetime of discarded IR during typing bursts.
                drop(retired);
            })
            .is_err()
        {
            return;
        }
        let key = normalize_file_key(&path);
        // Defer sibling relocation with the rest of the transient index.
        // A superseding edit can then discard the preview without rolling back.
        self.index.file_texts.insert(key, text.to_owned());
        self.preparing = Some(PendingEdit {
            stream,
            path,
            preview,
            early,
            cancel,
            result,
            saved: false,
            indexed: false,
        });
    }

    fn index_pending_preview(&mut self) {
        if let Some(job) = &mut self.preparing
            && !job.indexed
            && let Some(preview) = &job.preview
        {
            if preview.line_delta != 0 {
                self.index
                    .relocate_file(&normalize_file_key(&job.path), preview.shift());
            }
            self.index.replace_module(&preview.ir);
            job.indexed = true;
        }
    }

    fn abandon_preparation(&mut self) {
        let Some(pending) = self.preparing.take() else {
            return;
        };
        let Some(db) = &self.db else { return };
        let key = normalize_file_key(&pending.path);
        if let Some(text) = db.file_content(&pending.path) {
            self.index.file_texts.insert(key.clone(), text.to_owned());
        }
        if !pending.indexed {
            return;
        }
        let Some(preview) = &pending.preview else {
            return;
        };
        let mut shift = preview.shift();
        if shift.delta != 0 {
            // Only siblings move back. The edited declaration is replaced below.
            shift.after = preview.previous.end_line.saturating_add_signed(shift.delta);
            shift.delta = -shift.delta;
            self.index.relocate_file(&key, shift);
        }
        if let Some(ir) = db.get_ir(&preview.ir.module_name) {
            self.index.replace_module(ir);
        }
    }

    fn finish_preparation(&mut self, wait: bool) -> Vec<Response> {
        let Some(job) = self.preparing.as_ref() else {
            return Vec::new();
        };
        if !wait && let Ok(errors) = job.early.try_recv() {
            let mut notice = self.syntax_notice(&job.path, None, &errors);
            self.tag_version(&mut notice);
            return vec![notice];
        }
        let ready = if wait {
            job.result.recv().ok().flatten()
        } else {
            match job.result.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => return Vec::new(),
                Err(mpsc::TryRecvError::Disconnected) => None,
            }
        };
        let path = job.path.clone();
        let stream = job.stream;
        let saved = job.saved;
        let Some(buf) = self
            .preview_path
            .take()
            .and_then(|path| self.open_buffers.get(&path).cloned())
        else {
            self.abandon_preparation();
            return Vec::new();
        };
        if ready.is_some() {
            if let Some(preview) = &job.preview {
                self.dirty_graph.insert(preview.ir.module_name.clone());
                if preview.line_delta != 0 && self.worker.is_some() {
                    self.graph_shifts.push(preview.shift().into());
                }
            } else if let Some(names) = self.index.file_modules.get(&normalize_file_key(&path)) {
                // Identical IR can still have new text-derived edge weights.
                self.dirty_graph.extend(names.iter().cloned());
            }
            self.index_pending_preview();
            self.preparing = None;
        } else {
            self.abandon_preparation();
        }
        let mut out =
            self.apply_cancellable_buffer(&path, &buf, saved, &AtomicBool::new(false), ready);
        if saved && self.config.formal_on_save {
            self.trigger_background_formal_for_file(&path);
        }
        for n in &mut out {
            self.tag_version(n);
        }
        if self.pending_workspace_edit != EditTier::NoOp
            && self.scheduled != Some((stream, self.revision))
        {
            self.schedule_design(stream);
        }
        out
    }

    fn tag_version(&self, n: &mut Response) {
        if let Some(v) = n.path().and_then(|p| self.versions.get(&p)) {
            n.set_version(*v);
        }
    }

    // Stream sessions can deliver a second publishDiagnostics notification
    // without waiting for another client request. The in-process API remains
    // synchronous, including its save and workspace snapshot guarantees.
    pub(crate) fn stream_event(
        &mut self,
        stream: u64,
        msg: Option<Value>,
        cancelled: &AtomicBool,
    ) -> (Vec<Outgoing>, bool, bool) {
        self.stream = Some(stream);
        let mut out = Vec::new();
        let mut exit = false;
        // A second connection may have requested a snapshot while the
        // original editor was waiting for the idle diagnostic push.
        if self
            .completed_push
            .as_ref()
            .is_some_and(|(owner, _, _)| *owner == stream)
            && let Some((_, revision, push)) = self.completed_push.take()
            && revision == self.revision
            && !msg.as_ref().is_some_and(|m| {
                matches!(
                    m["method"].as_str(),
                    Some(
                        "textDocument/didChange" | "textDocument/didClose" | "textDocument/didOpen"
                    )
                )
            })
        {
            out.extend(push);
        }
        if let Some(msg) = msg {
            let method = msg["method"].as_str().unwrap_or("");
            let editing = matches!(
                method,
                "textDocument/didOpen"
                    | "textDocument/didChange"
                    | "textDocument/didClose"
                    | "textDocument/didSave"
            );
            let reset = matches!(
                method,
                "vericore/workspace/configure"
                    | "vericore/workspace/buildIndex"
                    | "vericore/analysis/runLint"
                    | "vericore/workspace/reloadConstraints"
            ) || (matches!(method, "shutdown" | "exit")
                && self.scheduled.is_none_or(|(owner, _)| owner == stream)
                && self.preparing.as_ref().is_none_or(|p| p.stream == stream));
            if reset {
                self.abandon_preparation();
                if method != "vericore/workspace/reloadConstraints" {
                    self.preview_path = None;
                }
                self.reset_worker();
            }
            // Range-based navigation needs the current index, but never has
            // to wait for the subsequent workspace graph analysis.
            if !reset
                && let Some(job) = &self.preparing
                && job.stream == stream
                && (requires_snapshot(method)
                    || (job.preview.is_none() && returns_indexed_ranges(method))
                    || (editing
                        && msg
                            .pointer("/params/textDocument/uri")
                            .and_then(Value::as_str)
                            .and_then(uri_to_path)
                            != self.preview_path))
            {
                out.extend(
                    self.finish_preparation(true)
                        .into_iter()
                        .map(|r| self.stream_response(r)),
                );
            }
            if requires_snapshot(method) && self.scheduled.is_some_and(|(owner, _)| owner == stream)
            {
                out.extend(self.poll_design(true));
            }
            let before = self.revision;
            let closing = method == "textDocument/didClose";
            let (mut responses, done) = self.dispatch(msg, cancelled);
            if editing || reset {
                for n in &mut responses {
                    self.tag_version(n);
                }
            }
            exit = done;
            if editing && self.revision != before && self.db.is_some() {
                for notification in responses.iter().filter(|_| !closing) {
                    if let Some(path) = notification.path() {
                        self.deliver.insert(path);
                    }
                }
                if self.preview_path.is_none()
                    && self.pending_workspace_edit != EditTier::NoOp
                    && self.scheduled != Some((stream, self.revision))
                {
                    self.schedule_design(stream);
                } else if self.preview_path.is_none() && self.scheduled.is_none() {
                    self.deliver.clear();
                }
            }
            out.extend(responses.into_iter().map(|r| self.stream_response(r)));
        } else if self.preparing.as_ref().is_some_and(|p| p.stream == stream) {
            out.extend(
                self.finish_preparation(false)
                    .into_iter()
                    .map(|r| self.stream_response(r)),
            );
        } else if self.scheduled.is_some_and(|(owner, _)| owner == stream) {
            out.extend(self.poll_design(false));
        }
        self.stream = None;
        (
            out,
            exit,
            self.scheduled.is_some_and(|(owner, _)| owner == stream)
                || self.preparing.as_ref().is_some_and(|p| p.stream == stream),
        )
    }

    fn reset_worker(&mut self) {
        self.worker = None;
        self.scheduled = None;
        self.completed_push = None;
        self.dirty_graph.clear();
        self.specialization_deps.clear();
        self.overlay_keys.clear();
        self.graph_shifts.clear();
        self.deliver.clear();
    }

    // Track both ends of overrides. A new override can also appear in a
    // previously unrelated module, so check the incoming instances as well.
    fn specialized_inputs(&mut self) -> Option<GraphInputs> {
        let overlay = self.specialized_overlay()?;
        let mut irs = self.index.irs.clone();
        let mut ilms = self.index.ilms.clone();
        for (key, ir) in overlay {
            ilms.insert(key.clone(), ir.ilm.clone());
            irs.insert(key, ir);
        }
        Some((irs, ilms))
    }

    fn specialized_overlay(&mut self) -> Option<BTreeMap<String, vericore_ir::ModuleIr>> {
        self.overlay_keys.clear();
        self.specialization_deps.clear();
        for (name, ir) in &self.index.irs {
            for child in &ir.instances {
                if !child.param_overrides.is_empty() {
                    self.specialization_deps.insert(name.clone());
                    self.specialization_deps.insert(child.module_name.clone());
                }
            }
        }
        if self.specialization_deps.is_empty() {
            return None;
        }
        let inputs = self
            .db
            .as_mut()?
            .specialization_overlay(&self.index.irs, 256);
        // Generated instances can introduce dependencies absent from the
        // default parameter values, including nested specializations.
        for (key, ir) in &inputs {
            self.overlay_keys.insert(key.clone());
            if !self.index.irs.contains_key(key) {
                self.specialization_deps.insert(ir.module_name.clone());
                self.specialization_deps
                    .extend(ir.instances.iter().map(|c| c.module_name.clone()));
            }
        }
        Some(inputs)
    }

    fn schedule_design(&mut self, stream: u64) {
        let starting = self.worker.is_none();
        if starting {
            let (sources, options) = self.graph_sources();
            let specialized = self.specialized_inputs();
            self.start_worker(sources, options, Default::default(), specialized, None);
        }
        let replace = !starting
            && self.dirty_graph.iter().any(|name| {
                self.specialization_deps.contains(name)
                    || self.index.irs.get(name).is_some_and(|ir| {
                        ir.instances.iter().any(|c| !c.param_overrides.is_empty())
                    })
            });
        let mut delta = Delta::default();
        if replace {
            let previous = std::mem::take(&mut self.overlay_keys);
            delta.modules = self.specialized_overlay().unwrap_or_default();
            for key in previous.difference(&self.overlay_keys) {
                if let Some(base) = self.index.irs.get(key) {
                    delta.modules.insert(key.clone(), base.clone());
                } else {
                    delta.removed.insert(key.clone());
                }
            }
        }
        if starting {
            self.graph_shifts.clear();
        } else {
            delta.shifts = std::mem::take(&mut self.graph_shifts);
        }
        for name in std::mem::take(&mut self.dirty_graph) {
            if let Some(ir) = self.index.irs.get(&name) {
                if !delta.sources.contains_key(&ir.source_file) {
                    let key = normalize_file_key(Path::new(&ir.source_file));
                    if let Some(src) = self.index.file_texts.get(&key) {
                        delta.sources.insert(ir.source_file.clone(), src.clone());
                    }
                }
                if !starting {
                    delta
                        .modules
                        .entry(name)
                        .or_insert_with(|| crate::analysis::graph_input(ir));
                }
            }
        }
        let Some(worker) = &self.worker else {
            self.recompute_design();
            return;
        };
        worker.submit(self.revision, delta);
        self.scheduled = Some((stream, self.revision));
    }

    fn poll_design(&mut self, wait: bool) -> Vec<Outgoing> {
        let Some((_, generation)) = self.scheduled else {
            return vec![];
        };
        if generation != self.revision {
            self.scheduled = None;
            return vec![];
        }
        let result = self.worker.as_ref().unwrap().take(generation, wait);
        let mut targets = BTreeSet::new();
        match result {
            Ok(None) => return vec![],
            Ok(Some(result)) if Arc::ptr_eq(&self.l3_findings, &result.findings) => {
                // The graph worker proved unchanged L3 findings, including
                // source fingerprints. Never keep materialized obsolete edges.
                self.scheduled = None;
                self.topology = Some(result.topology);
                self.design_graph = result.graph;
                self.refresh_evaluated_findings();
            }
            Ok(Some(result)) => {
                self.scheduled = None;
                let previous = std::mem::take(&mut self.l3_findings);
                let indices = std::mem::take(&mut self.l3_by_file);
                self.topology = Some(result.topology);
                self.install_design(result.graph, result.findings);
                // Only republish unrelated open files if their L3 diagnostics
                // changed (including the last issue disappearing).
                for path in self.open_buffers.keys() {
                    let key = normalize_file_key(path);
                    let before = indices
                        .get(&key)
                        .into_iter()
                        .flatten()
                        .map(|&i| &previous[i]);
                    let after = self
                        .l3_by_file
                        .get(&key)
                        .into_iter()
                        .flatten()
                        .map(|&i| &self.l3_findings[i]);
                    if !before.eq(after) {
                        targets.insert(path.clone());
                    }
                }
            }
            Err(()) => {
                self.scheduled = None;
                self.worker = None;
                targets.extend(self.open_buffers.keys().cloned());
                targets.append(&mut self.deliver);
                self.recompute_design();
            }
        }
        targets.append(&mut self.deliver);
        // An editor alias and the database path can both be open. They
        // publish to the same URI, so prefer the versioned editor path.
        if targets.len() > 1 {
            let mut documents = BTreeMap::new();
            for path in targets {
                let key = normalize_file_key(&path);
                if self.versions.contains_key(&path) {
                    documents.insert(key, path);
                } else {
                    documents.entry(key).or_insert(path);
                }
            }
            targets = documents.into_values().collect();
        }
        targets
            .into_iter()
            .map(|path| {
                let notification =
                    self.file_publication(&path, 1, self.versions.get(&path).copied());
                Outgoing::Notification(serde_json::to_vec(&notification))
            })
            .collect()
    }

    fn start_worker(
        &mut self,
        sources: BTreeMap<String, String>,
        options: GraphBuildOptions,
        cache: vericore_graph::IncrementalGraph,
        specialized: Option<GraphInputs>,
        initial: Option<ResultSet>,
    ) {
        let (irs, ilms) = specialized.unwrap_or_else(|| {
            let irs = self
                .index
                .irs
                .iter()
                .map(|(name, ir)| (name.clone(), crate::analysis::graph_input(ir)))
                .collect();
            (irs, self.index.ilms.clone())
        });
        self.worker = Worker::start(Inputs {
            cache,
            initial,
            irs,
            ilms,
            sources,
            policy: self.policy.clone(),
            library: self.lib_db.clone(),
            constraints: self.constraints.clone(),
            tops: self.config.top_modules.clone(),
            options,
        })
        .ok();
    }

    fn stream_response(&self, response: Response) -> Outgoing {
        match response {
            Response::Json(value) => Outgoing::Json(value),
            Response::File {
                path,
                tier,
                version,
            } => Outgoing::Notification(serde_json::to_vec(
                &self.file_publication(&path, tier, version),
            )),
        }
    }

    pub(crate) fn handle_cancellable(
        &mut self,
        msg: Value,
        cancelled: &AtomicBool,
    ) -> (Vec<Value>, bool) {
        let (responses, done) = self.dispatch(msg, cancelled);
        let values = responses
            .into_iter()
            .map(|response| match response {
                Response::Json(value) => value,
                Response::File {
                    path,
                    tier,
                    version,
                } => json!(self.file_publication(&path, tier, version)),
            })
            .collect();
        (values, done)
    }

    fn dispatch(&mut self, msg: Value, cancelled: &AtomicBool) -> (Vec<Response>, bool) {
        if cancelled.load(Ordering::Acquire) {
            return (Vec::new(), false);
        }
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            if let Some(req_id) = id {
                return (
                    vec![Response::Json(rpc_error(
                        req_id,
                        -32600,
                        "missing 'method' field",
                    ))],
                    false,
                );
            }
            return (Vec::new(), false);
        };
        let params = msg.get("params").unwrap_or(&Value::Null);
        let mut normalized;
        let params = if method == "textDocument/didChange" {
            let Some(path) = params
                .pointer("/textDocument/uri")
                .and_then(Value::as_str)
                .and_then(uri_to_path)
            else {
                return (vec![], false);
            };
            let Some(changes) = params["contentChanges"]
                .as_array()
                .filter(|a| !a.is_empty())
            else {
                return (vec![], false);
            };
            let version = params
                .pointer("/textDocument/version")
                .and_then(Value::as_i64);
            if version
                .zip(self.versions.get(&path))
                .is_some_and(|(new, old)| new < *old)
            {
                return (vec![], false);
            }
            let ranged = !changes.last().is_some_and(|c| c["range"].is_null());
            if ranged {
                let Some(text) = crate::text_sync::apply(
                    self.open_buffers.get(&path).map(String::as_str),
                    changes,
                ) else {
                    return (vec![], false);
                };
                normalized = params.clone();
                normalized["contentChanges"] = json!([{"text":text}]);
            } else if !changes.last().is_some_and(|c| c["text"].is_string()) {
                return (vec![], false);
            } else {
                normalized = Value::Null;
            }
            if let Some(v) = version {
                self.versions.insert(path, v);
            }
            if ranged { &normalized } else { params }
        } else {
            params
        };

        // A syntax-only preview has current text but no updated symbol spans.
        // Other streams and direct requests must also wait for those spans.
        // Hover derives its range from the current token and can stay responsive.
        let navigation = matches!(
            method,
            "textDocument/hover"
                | "shutdown"
                | "exit"
                | "textDocument/completion"
                | "textDocument/formatting"
                | "$/cancelRequest"
        ) || (returns_indexed_ranges(method)
            && self
                .preparing
                .as_ref()
                .is_none_or(|job| job.preview.is_some()));
        if method == "textDocument/hover"
            && let Some(job) = &self.preparing
            && !job.indexed
            && let Some(preview) = &job.preview
            && let Ok((path, text)) = self.get_doc_path_and_text(params)
            && normalize_file_key(&path) == normalize_file_key(&job.path)
            && let Ok((line, col)) = Self::extract_pos(params)
            && let Some(info) =
                vericore_lsp::navigation::preview_hover(&self.index, &preview.ir, &text, line, col)
        {
            return (
                reply_opt(id, Ok(info.map_or(Value::Null, Self::hover_value))),
                false,
            );
        }
        if navigation {
            self.index_pending_preview();
        }
        if self.preparing.is_some() && !navigation {
            let uri_path = params
                .pointer("/textDocument/uri")
                .and_then(Value::as_str)
                .and_then(uri_to_path);
            let same = uri_path == self.preview_path;
            let current = uri_path.as_ref().and_then(|p| self.open_buffers.get(p));
            // Saving the in-flight version neither cancels nor repeats compilation.
            if same
                && method == "textDocument/didSave"
                && params["text"]
                    .as_str()
                    .is_none_or(|s| Some(s) == current.map(String::as_str))
            {
                if let Some(job) = &mut self.preparing {
                    job.saved = true;
                }
                return (vec![], false);
            }
            if same
                && matches!(
                    method,
                    "textDocument/didChange" | "textDocument/didClose" | "textDocument/didSave"
                )
            {
                self.abandon_preparation();
            } else {
                self.finish_preparation(true);
            }
        }

        // An uncommitted preview is local to this file. Materialize the latest
        // buffer before any operation that reads that index, or switching files.
        if let Some(path) = &self.preview_path
            && !(navigation && self.preparing.is_some())
        {
            let same_buffer = params
                .pointer("/textDocument/uri")
                .and_then(Value::as_str)
                .and_then(uri_to_path)
                .as_ref()
                == Some(path);
            if same_buffer
                && matches!(
                    method,
                    "textDocument/didChange" | "textDocument/didSave" | "textDocument/didClose"
                )
            {
                self.preview_path = None;
            } else if let Some(path) = self.preview_path.take()
                && let Some(text) = self.open_buffers.get(&path).cloned()
            {
                self.apply_incremental_buffer(&path, &text, false);
            }
        }

        // Edits publish the affected files immediately. Only materialize the global
        // snapshot when it is needed, so consecutive keystrokes share one refresh.
        if requires_snapshot(method) {
            self.flush_workspace_edit();
        }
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
                match self.config.load_policy() {
                    Ok(policy) => self.install_policy(policy),
                    Err(e) => return (reply_opt(id, Err((-32602, e))), false),
                }
                let result = json!({
                    "capabilities": {
                        "textDocumentSync": {"openClose":true,"change":2,"save":{"includeText":false}},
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
                                "vericore/workspace/getPolicy",
                                "vericore/workspace/analysisStatus",
                                "vericore/analysis/runLint",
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
                let notifs = self.on_did_open(params);
                (notifs, false)
            }
            "textDocument/didChange" => {
                let notifs = self.on_did_change(params, cancelled);
                (notifs, false)
            }
            "textDocument/didSave" => {
                let notifs = self.on_did_save(params);
                (notifs, false)
            }
            "textDocument/didClose" => {
                let changed = self.on_did_close(params);
                let clear = params.pointer("/textDocument/uri").and_then(Value::as_str)
                    .map(|uri| json!({"jsonrpc":"2.0","method":"textDocument/publishDiagnostics","params":{"uri":uri,"diagnostics":[]}}));
                (
                    clear
                        .into_iter()
                        .map(Response::Json)
                        .chain(changed)
                        .collect(),
                    false,
                )
            }

            // ---------------- Standard LSP 3.17 Navigation & Editing ----------------
            "textDocument/definition" | "textDocument/declaration" => {
                (reply_opt(id, self.on_definition(params)), false)
            }
            "textDocument/references" => (reply_opt(id, self.on_references(params)), false),
            "textDocument/rename" => (reply_opt(id, self.on_rename(params)), false),
            "textDocument/hover" => (reply_opt(id, self.on_hover(params)), false),
            "textDocument/completion" => (reply_opt(id, self.on_completion(params)), false),
            "textDocument/codeAction" => (reply_opt(id, self.on_code_action(params)), false),
            "textDocument/documentSymbol" => {
                (reply_opt(id, self.on_document_symbol(params)), false)
            }
            "workspace/symbol" => (reply_opt(id, self.on_workspace_symbol(params)), false),
            "textDocument/inlayHint" => (reply_opt(id, self.on_inlay_hint(params)), false),
            "textDocument/formatting" => (reply_opt(id, self.on_formatting(params)), false),

            // ---------------- CI-VeriCore EDA Extensions ----------------
            "vericore/workspace/configure" => (reply_opt(id, self.on_configure(params)), false),
            crate::jobs::STATUS => (reply_opt(id, Ok(self.jobs.status())), false),
            "vericore/workspace/getPolicy" => (
                reply_opt(
                    id,
                    Ok(json!({"policy":self.policy, "rules":self.policy.rule_list()})),
                ),
                false,
            ),
            "vericore/workspace/buildIndex" | "vericore/analysis/runLint" => {
                let (res, notifs) = self.on_build_index(method == "vericore/analysis/runLint");
                let mut out = reply_opt(id, res);
                out.extend(notifs);
                (out, false)
            }
            "vericore/workspace/reloadConstraints" => {
                let (res, notifs) = self.on_reload_constraints(params);
                let mut out = reply_opt(id, res);
                out.extend(notifs);
                (out, false)
            }
            "vericore/workspace/compileLibdb" => {
                (reply_opt(id, self.on_compile_libdb(params)), false)
            }
            "vericore/workspace/exportIlm" => (reply_opt(id, self.on_export_ilm(params)), false),
            "vericore/workspace/toolchainStatus" => {
                (reply_opt(id, Ok(self.toolchain_status_json())), false)
            }
            "vericore/hierarchy/getTree" => (reply_opt(id, self.on_get_tree(params)), false),
            "vericore/hierarchy/getIlmSummary" => {
                (reply_opt(id, self.on_get_ilm_summary(params)), false)
            }
            "vericore/hierarchy/resolveSymbol" => {
                (reply_opt(id, self.on_resolve_symbol(params)), false)
            }
            "vericore/analysis/getDiagnostics" => {
                (reply_opt(id, self.on_get_diagnostics(params)), false)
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
                (reply_opt(id, self.on_get_cone_of_influence(params)), false)
            }
            "vericore/analysis/runFormal" => (reply_opt(id, self.on_run_formal(params)), false),
            "vericore/analysis/exportSarif" => (reply_opt(id, self.on_export_sarif(params)), false),
            "vericore/waiver/list" => (reply_opt(id, Ok(self.on_waiver_list())), false),
            "vericore/waiver/add" => (reply_opt(id, self.on_waiver_add(params)), false),
            "vericore/waiver/remove" => (reply_opt(id, self.on_waiver_remove(params)), false),
            "vericore/waiver/audit" => (
                reply_opt(
                    id,
                    Ok(serde_json::to_value(&self.last_audit).unwrap_or(Value::Null)),
                ),
                false,
            ),
            "vericore/waiver/promote" => (reply_opt(id, self.on_waiver_promote(params)), false),

            _ => {
                if let Some(req_id) = id {
                    (
                        vec![Response::Json(rpc_error(
                            req_id,
                            -32601,
                            &format!("method not found: {method}"),
                        ))],
                        false,
                    )
                } else {
                    (Vec::new(), false)
                }
            }
        }
    }

    /// Prepare the persistent graph before the first edit of a filelist-backed
    /// stdio, TCP or Unix session, including when no initialize RPC was needed.
    pub fn build_stream_index(&mut self) -> Result<Value, String> {
        let previous = self.stream.replace(0);
        let result = self.build_index();
        self.stream = previous;
        result
    }

    /// Triggers a full cold/warm index build from the current [`ServerConfig`].
    pub fn build_index(&mut self) -> Result<Value, String> {
        self.build_workspace(false)
    }

    fn build_workspace(&mut self, static_lint: bool) -> Result<Value, String> {
        self.jobs.stage("inputs");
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

        let policy = self.config.load_policy()?;
        if static_lint && policy.profile == vericore_rules::LintProfile::LintFunctionalRtl {
            return Err(
                "LINT_FUNCTIONAL_RTL requires vericore/analysis/runFormal with a module".into(),
            );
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

        self.jobs.stage("index");
        let (mut db, report) = VeriCoreDb::build_cold(db_cfg).map_err(|e| e.to_string())?;
        self.jobs.stage("symbols");
        let vhdl_backend = db.vhdl_result().backend_used.clone();
        // didOpen can precede buildIndex. Keep parser diagnostics in sync with
        // the editor text used by SymbolIndex, including unsaved changes.
        for (path, text) in &self.open_buffers {
            if db.included_header(path).is_some() {
                db.update_header(path, Some(text))
                    .map_err(|e| e.to_string())?;
            }
            if let Some(canon) = db.resolve_path(path) {
                db.apply_buffer_edit(&canon, text)
                    .map_err(|e| e.to_string())?;
            }
        }
        let index =
            SymbolIndex::build_from_db(&mut db, &self.open_buffers).map_err(|e| e.to_string())?;
        self.preview_path = None;
        self.install_policy(policy);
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

        Ok(())
    }

    fn on_configure(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        let mut config = self.config.clone();
        if let Some(root) = params.get("root_dir").and_then(Value::as_str) {
            let p = PathBuf::from(root);
            config.root_dir = Some(p.clone());
            config.formatter.workspace_root = Some(p.clone());
            config.formal.workspace_root = Some(p.clone());
            config.vhdl.workspace_root = Some(p);
        }
        if let Some(cache) = params.get("cache_dir").and_then(Value::as_str) {
            config.cache_dir = Some(PathBuf::from(cache));
        }
        if let Some(fl) = params.get("filelist").and_then(Value::as_str) {
            config.filelist = Some(PathBuf::from(fl));
        }
        if let Some(files) = params.get("source_files").and_then(Value::as_array) {
            config.source_files = files
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(incs) = params.get("include_dirs").and_then(Value::as_array) {
            config.include_dirs = incs
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(defs) = params.get("defines").and_then(Value::as_array) {
            config.defines = defs
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect();
        }
        if let Some(arr) = params.get("lib_files").and_then(Value::as_array) {
            config.lib_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("lib_dirs").and_then(Value::as_array) {
            config.lib_dirs = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("libdb_files").and_then(Value::as_array) {
            config.libdb_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("sgdc_files").and_then(Value::as_array) {
            config.sgdc_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("top_modules").and_then(Value::as_array) {
            config.top_modules = arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect();
        }
        if let Some(jobs) = params.get("jobs").and_then(Value::as_u64) {
            config.jobs = jobs as usize;
        }
        if let Some(ab) = params.get("allow_blackbox").and_then(Value::as_bool) {
            config.allow_blackbox = ab;
        }
        config.update_policy_path(params)?;
        let policy = config.load_policy().map_err(|e| (-32602, e))?;
        if let Some(w_path) = params.get("waiver_path").and_then(Value::as_str) {
            let p = PathBuf::from(w_path);
            self.waivers = WaiverFile::load_optional(&p).map_err(|e| (-32602, e.to_string()))?;
            config.waiver_path = Some(p);
        }
        if let Some(fmt_bin) = params.get("formatter_bin").and_then(Value::as_str) {
            config.formatter.explicit_bin = Some(PathBuf::from(fmt_bin));
        }
        if let Some(yosys_bin) = params.get("yosys_bin").and_then(Value::as_str) {
            config.formal.explicit_yosys = Some(PathBuf::from(yosys_bin));
        }
        if let Some(solver_bin) = params.get("formal_solver_bin").and_then(Value::as_str) {
            config.formal.explicit_solver = Some(PathBuf::from(solver_bin));
        }
        if let Some(depth) = params.get("formal_max_depth").and_then(Value::as_u64) {
            config.formal.max_depth = depth as u32;
        }
        if let Some(timeout) = params.get("formal_timeout_sec").and_then(Value::as_u64) {
            config.formal.timeout_sec = timeout;
        }
        if let Some(mem_mb) = params.get("formal_max_mem_mb").and_then(Value::as_u64) {
            config.formal.max_mem_mb = mem_mb;
        }
        if let Some(art_dir) = params.get("formal_artifact_dir").and_then(Value::as_str) {
            config.formal.artifact_dir = Some(PathBuf::from(art_dir));
        }
        if let Some(on_save) = params.get("formal_on_save").and_then(Value::as_bool) {
            config.formal_on_save = on_save;
        }
        if let Some(arr) = params.get("vcilm_files").and_then(Value::as_array) {
            config.vcilm_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("vcilm_dirs").and_then(Value::as_array) {
            config.vcilm_dirs = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(arr) = params.get("vhdl_files").and_then(Value::as_array) {
            config.vhdl_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        if let Some(worker) = params.get("vhdl_worker_bin").and_then(Value::as_str) {
            config.vhdl.explicit_worker = Some(PathBuf::from(worker));
        }
        if let Some(ghdl) = params.get("ghdl_bin").and_then(Value::as_str) {
            config.vhdl.explicit_ghdl = Some(PathBuf::from(ghdl));
        }
        if let Some(std_str) = params.get("vhdl_std").and_then(Value::as_str) {
            config.vhdl.vhdl_std = std_str.to_string();
        }
        if let Some(timeout) = params.get("vhdl_timeout_sec").and_then(Value::as_u64) {
            config.vhdl.timeout_sec = timeout;
        }

        self.config = config;
        self.install_policy(policy);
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

    fn on_build_index(
        &mut self,
        static_lint: bool,
    ) -> (Result<Value, (i32, String)>, Vec<Response>) {
        match self.build_workspace(static_lint) {
            Ok(summary) => {
                let notifs = self.build_all_publish_notifications(1);
                (Ok(summary), notifs)
            }
            Err(err) => (Err((-32000, err)), Vec::new()),
        }
    }

    // Validate the complete replacement before publishing any of it.
    fn reload_inputs(&mut self, params: &Value) -> Result<(), (i32, String)> {
        let mut config = self.config.clone();
        config.update_policy_path(params)?;
        let policy = config.load_policy().map_err(|e| (-32602, e))?;
        if let Some(path) = params.get("waiver_path").and_then(Value::as_str) {
            config.waiver_path = Some(PathBuf::from(path));
        }
        let waivers = config
            .waiver_path
            .as_deref()
            .map(WaiverFile::load_optional)
            .transpose()
            .map_err(|e| (-32602, e.to_string()))?;
        if let Some(arr) = params.get("sgdc_files").and_then(Value::as_array) {
            config.sgdc_files = arr
                .iter()
                .filter_map(Value::as_str)
                .map(PathBuf::from)
                .collect();
        }
        let mut constraints = ConstraintSet::default();
        for path in &config.sgdc_files {
            constraints.merge(ConstraintSet::load_file(path).map_err(|e| (-32602, e.to_string()))?);
        }
        self.constraints = (!config.sgdc_files.is_empty()).then_some(constraints);
        self.install_policy(policy);
        self.config = config;
        if let Some(w) = waivers {
            self.waivers = w;
        }
        Ok(())
    }

    fn on_reload_constraints(
        &mut self,
        params: &Value,
    ) -> (Result<Value, (i32, String)>, Vec<Response>) {
        self.jobs.stage("inputs");
        if let Err(error) = self.reload_inputs(params) {
            return (Err(error), Vec::new());
        }
        self.revision += 1;
        self.recompute_all_findings();
        let notifs = self.build_all_publish_notifications(1);
        (
            Ok(json!({
                "ok": true,
                "revision": self.revision,
                "active_findings": self.last_audit.active_findings,
                "waived_findings": self.last_audit.waived_findings,
                "stale_waivers": self.last_audit.stale_waivers.len(),
            })),
            notifs,
        )
    }

    fn on_did_open(&mut self, params: &Value) -> Vec<Response> {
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

        self.versions.remove(&path);
        if let Some(version) = td["version"].as_i64() {
            self.versions.insert(path.clone(), version);
        }
        self.open_buffers.insert(path.clone(), text.to_string());
        let mut notices = self.apply_incremental_buffer(&path, text, false);
        if let Some(version) = self.versions.get(&path)
            && let Some(first) = notices.first_mut()
        {
            first.set_version(*version);
        }
        notices
    }

    fn on_did_change(&mut self, params: &Value, cancelled: &AtomicBool) -> Vec<Response> {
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
        if let Some(stream) = self.stream
            && let Some(db) = &mut self.db
            && db.vcilm_archives().is_empty()
            && let Some(canon) = db.resolve_path(&path)
            && db.large_single_module(&canon, last_text).is_some()
        {
            let leaf = if self.constraints.is_none() && self.config.vhdl_files.is_empty() {
                db.prepare_leaf_edit(&canon, last_text)
            } else {
                None
            };
            if let Some(edit) = leaf {
                if cancelled.load(Ordering::Acquire) {
                    return Vec::new();
                }
                // Binding is already complete. A sparse token view cannot
                // replace all diagnostics for the document. Commit the edit
                // now and publish once the matching design snapshot is ready.
                self.dirty_graph.insert(edit.module().to_owned());
                return self.apply_cancellable_buffer(
                    &path,
                    last_text,
                    false,
                    cancelled,
                    Some(PreparedUnit::Leaf(Arc::new(edit))),
                );
            }
            let prefix = db.preview_window(&canon, last_text);
            if cancelled.load(Ordering::Acquire) {
                return Vec::new();
            }
            self.start_preparing(stream, canon.clone(), last_text, None, prefix.is_none());
            if self.preparing.is_some() {
                self.revision += 1;
                if let Some(worker) = &self.worker {
                    worker.supersede(self.revision);
                }
                self.preview_path = Some(path);
                return prefix
                    .map(|(src, errors)| vec![self.syntax_notice(&canon, Some(&src), &errors)])
                    .unwrap_or_default();
            }
        }
        let mut notifications = if let Some(db) = &self.db
            && db.vcilm_archives().is_empty()
            && let Some(canon) = db.resolve_path(&path)
            && let Some(preview) = db.preview_module_edit_cancellable(&canon, last_text, cancelled)
        {
            if cancelled.load(Ordering::Acquire) {
                return Vec::new();
            }
            let owner = db
                .dag()
                .file_to_modules
                .get(&canon)
                .and_then(|names| names.iter().min())
                .unwrap_or(&preview.ir.module_name);
            let mut local = RuleEngine::new(self.policy.clone()).evaluate_sv_fragment(
                &preview.ir,
                &preview.source,
                owner,
            );
            local.retain(|f| f.span.start_line >= preview.previous.start_line);
            if cancelled.load(Ordering::Acquire) {
                return Vec::new();
            }
            self.revision += 1;
            if let Some(worker) = &self.worker
                && self.scheduled.is_some()
            {
                worker.supersede(self.revision);
            }
            if self.commit_preview(&canon, last_text, &preview, &local) {
                vec![self.publish_edited_file(&canon, 1, None)]
            } else {
                self.preview_path = Some(path.clone());
                let notice = self.publish_edited_file(&canon, 1, Some((&preview, local)));
                if let Some(stream) = self.stream {
                    self.start_preparing(stream, canon, last_text, Some(preview), false);
                    if self.preparing.is_none() {
                        // A worker could not be started. Still complete the edit
                        // without requiring the client to request a snapshot.
                        self.preview_path = None;
                        return self
                            .apply_cancellable_buffer(&path, last_text, false, cancelled, None);
                    }
                }
                vec![notice]
            }
        } else {
            if cancelled.load(Ordering::Acquire) {
                return Vec::new();
            }
            self.apply_cancellable_buffer(&path, last_text, false, cancelled, None)
        };
        if let Some(version) = params
            .pointer("/textDocument/version")
            .and_then(Value::as_i64)
            && let Some(first) = notifications.first_mut()
        {
            first.set_version(version);
        }
        notifications
    }

    fn syntax_notice(
        &self,
        path: &Path,
        source: Option<&str>,
        errors: &[vericore_ir::Diagnostic],
    ) -> Response {
        let engine = RuleEngine::new(self.policy.clone());
        let mut findings = source
            .map(|src| engine.evaluate_file_tier0(&path.to_string_lossy(), src))
            .unwrap_or_default();
        engine.append_frontend_errors(&mut findings, errors.iter(), &[], self.constraints.as_ref());
        let (evals, _) = apply_waivers_owned(&self.waivers, findings);
        let diagnostics = evals
            .iter()
            .filter(|e| e.waived_by.is_none())
            .map(|e| diagnostic(e, 0, self.revision, None))
            .collect();
        Response::Json(json!(publication(path_to_uri(path), None, diagnostics)))
    }

    fn commit_preview(
        &mut self,
        path: &Path,
        text: &str,
        preview: &vericore_db::ModulePreview,
        local: &[RuleFinding],
    ) -> bool {
        let Some(db) = &mut self.db else { return false };
        if !db.commit_module_preview(path, text, preview) {
            return false;
        }
        let key = normalize_file_key(path);
        let name = &preview.ir.module_name;
        self.dirty_graph.insert(name.clone());
        if preview.line_delta != 0 && self.worker.is_some() {
            self.graph_shifts.push(preview.shift().into());
        }
        let shift = preview.shift();
        if shift.delta != 0 {
            self.index.relocate_file(&key, shift);
        }
        let unchanged = self.index.irs.get(name) == Some(&preview.ir);
        let positions_only = unchanged && preview.trivia_after.is_some();
        if positions_only {
            if let Some(topology) = self.topology.take() {
                topology.materialize(Arc::make_mut(&mut self.design_graph));
            }
            Arc::make_mut(&mut self.design_graph).relocate(shift);
            for &i in self.l3_by_file.get(&key).into_iter().flatten() {
                let f = &mut Arc::make_mut(&mut self.l3_findings)[i];
                relocate_finding(f, shift);
            }
            self.findings_dirty = true;
        }
        let range = preview.previous.start_line..=preview.previous.end_line;
        let graph_valid = positions_only
            || unchanged
                && self.constraints.is_none()
                && self.pending_workspace_edit == EditTier::NoOp
                && !db
                    .dag()
                    .parents
                    .get(name)
                    .into_iter()
                    .flatten()
                    .filter_map(|parent| self.index.irs.get(parent))
                    .any(|ir| {
                        ir.instances
                            .iter()
                            .any(|c| c.module_name == *name && !c.param_overrides.is_empty())
                    })
                && self.index.file_texts.get(&key).is_some_and(|old| {
                    DesignGraph::unchanged_assignment_inputs(old, text, |line| {
                        self.l3_by_file
                            .get(&key)
                            .into_iter()
                            .flatten()
                            .any(|&i| self.l3_findings[i].span.start_line == line)
                    })
                });
        if unchanged {
            self.index.file_texts.insert(key.clone(), text.to_owned());
        } else {
            let _ = self
                .index
                .update_modules_from_db(db, path, text, std::slice::from_ref(name));
        }
        let in_module = |f: &RuleFinding| {
            range.contains(&f.span.start_line)
                && (f.span.file == preview.previous.file
                    || f.span.file == preview.ir.source_file
                    || normalize_file_key(Path::new(&f.span.file)) == key)
        };
        if let Some(modules) = db.dag().file_to_modules.get(path) {
            let previous = modules
                .iter()
                .filter_map(|m| self.module_findings.get(m))
                .flatten()
                .filter(|f| in_module(f));
            if shift.delta != 0 || !previous.eq(local) {
                for module in modules {
                    if let Some(list) = self.module_findings.get_mut(module) {
                        list.retain(|f| !in_module(f));
                        if shift.delta != 0 {
                            for f in list {
                                relocate_finding(f, shift);
                            }
                        }
                    }
                }
                self.module_findings
                    .entry(name.clone())
                    .or_default()
                    .extend_from_slice(local);
                self.findings_dirty = true;
            }
        }
        if !graph_valid && self.pending_workspace_edit == EditTier::NoOp {
            self.pending_workspace_edit = EditTier::Tier1BodyOnly;
        }
        true
    }

    fn on_did_save(&mut self, params: &Value) -> Vec<Response> {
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
            let notifs = if self.scheduled.is_some()
                && let Some(db) = self.db.as_mut()
                && db.file_content(&path) == Some(src.as_str())
                && db.apply_file_edit(&path, &src).is_ok()
            {
                // The editor has already submitted this exact revision.
                Vec::new()
            } else {
                self.apply_incremental_buffer(&path, &src, true)
            };
            if self.config.formal_on_save {
                self.trigger_background_formal_for_file(&path);
            }
            return notifs;
        }
        Vec::new()
    }

    fn on_did_close(&mut self, params: &Value) -> Vec<Response> {
        if let Some(uri) = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
            && let Some(path) = uri_to_path(uri)
        {
            self.versions.remove(&path);
            self.deliver.remove(&path);
            self.open_buffers.remove(&path);
            if self
                .db
                .as_ref()
                .is_some_and(|db| db.included_header(&path).is_some())
            {
                self.revision += 1;
                let notices = self.refresh_header(&path, None).unwrap_or_default();
                return notices;
            }
            if let Some(canon) = self.db.as_ref().and_then(|db| db.resolve_path(&path)) {
                let key = normalize_file_key(&canon);
                if let Ok(disk) = fs::read_to_string(&canon)
                    && self.index.file_texts.get(&key) != Some(&disk)
                {
                    self.apply_incremental_buffer(&canon, &disk, false);
                }
                self.open_buffers.remove(&canon);
                self.deliver.remove(&canon);
            }
        }
        Vec::new()
    }

    // Header edits can add or remove entire declarations. Rebuild the
    // navigation and lint snapshot only after every consumer has been updated.
    fn refresh_header(&mut self, path: &Path, text: Option<&str>) -> Option<Vec<Response>> {
        let db = self.db.as_mut()?;
        let header = db.included_header(path)?;
        let refresh = (|| {
            let files = db.update_header(&header, text)?;
            if db.resolve_path(&header).is_some() {
                if let Some(src) = text {
                    db.apply_buffer_edit(&header, src)?;
                } else if let Ok(src) = fs::read_to_string(&header) {
                    db.apply_buffer_edit(&header, &src)?;
                }
            }
            self.index = SymbolIndex::build_from_db(db, &self.open_buffers)?;
            Ok::<_, vericore_db::DbError>(files)
        })();
        let files = match refresh {
            Ok(files) => files,
            Err(err) => {
                return Some(vec![Response::Json(
                    json!({"jsonrpc":"2.0","method":"window/logMessage",
                "params":{"type":1,"message":err.to_string()}}),
                )]);
            }
        };
        self.recompute_all_findings();
        let mut targets = BTreeSet::from_iter(files);
        targets.extend(self.open_buffers.keys().cloned());
        targets.remove(path);
        Some(
            text.map(|_| path.to_owned())
                .into_iter()
                .chain(targets)
                .map(|p| Response::file(&p, 2))
                .collect(),
        )
    }

    fn apply_incremental_buffer(
        &mut self,
        path: &Path,
        text: &str,
        refresh_l3_graph: bool,
    ) -> Vec<Response> {
        self.apply_cancellable_buffer(path, text, refresh_l3_graph, &AtomicBool::new(false), None)
    }

    fn apply_cancellable_buffer(
        &mut self,
        path: &Path,
        text: &str,
        refresh_l3_graph: bool,
        cancelled: &AtomicBool,
        prepared: Option<PreparedUnit>,
    ) -> Vec<Response> {
        self.revision += 1;
        let file_key = normalize_file_key(path);

        if let Some(notices) = self.refresh_header(path, Some(text)) {
            return notices;
        }
        let mut tier: u8 = 0;
        let mut dirty_files: Vec<PathBuf> = vec![path.to_path_buf()];

        if let Some(db) = self.db.as_mut()
            && let Some(canon) = db.resolve_path(path)
        {
            self.open_buffers.insert(canon.clone(), text.to_string());
            let old_modules = db.dag().file_to_modules.get(&canon).cloned();
            let provisional = prepared.is_some();
            let mut prepared_findings = None;
            let mut leaf = None;
            let result = match prepared {
                Some(PreparedUnit::Full { edit, findings }) => {
                    prepared_findings = findings;
                    db.accept_editor_edit(&canon, text, *edit, refresh_l3_graph)
                }
                pending => {
                    let accepted = if let Some(PreparedUnit::Leaf(edit)) = pending {
                        match db.accept_leaf_edit(&canon, text, &edit, refresh_l3_graph) {
                            Ok(Some(report)) => {
                                leaf = Some(edit);
                                Some(Ok(report))
                            }
                            Ok(None) => None,
                            Err(e) => Some(Err(e)),
                        }
                    } else {
                        None
                    };
                    accepted.unwrap_or_else(|| {
                        if refresh_l3_graph {
                            db.apply_file_edit(&canon, text)
                        } else {
                            db.apply_buffer_edit_cancellable(&canon, text, cancelled)
                        }
                    })
                }
            };
            if let Ok(edit_report) = result {
                if edit_report.tier == EditTier::NoOp && cancelled.load(Ordering::Acquire) {
                    return Vec::new();
                }
                self.index
                    .file_texts
                    .insert(file_key.clone(), text.to_owned());
                tier = match edit_report.tier {
                    EditTier::NoOp | EditTier::Tier1BodyOnly => 1,
                    EditTier::Tier2InterfaceChange => 2,
                };
                for m in &edit_report.reelaborated_modules {
                    if let Some(fp) = db.dag().module_to_file.get(m)
                        && fp != &canon
                        && !dirty_files.contains(fp)
                    {
                        dirty_files.push(fp.clone());
                    }
                }

                let tier2 = edit_report.tier == EditTier::Tier2InterfaceChange;
                let stable_modules = old_modules.is_some()
                    && old_modules.as_ref() == db.dag().file_to_modules.get(&canon)
                    && !db.package_files().values().any(|p| p == &canon)
                    && self.config.vhdl_files.is_empty();
                let incremental = stable_modules
                    && db.vcilm_archives().is_empty()
                    && dirty_files
                        .iter()
                        // The first path may be a symlink. Its canonical entry
                        // has already been verified by stable_modules.
                        .skip(1)
                        .all(|fp| db.dag().file_to_modules.contains_key(fp));
                // The provisional target already has fresh binding sites and
                // its siblings have already moved. A parent whose only delta
                // is a replicated frontend diagnostic needs no reindex or SCC work.
                let mut changed = edit_report.reelaborated_modules.clone();
                if provisional && incremental && leaf.is_none() {
                    changed.retain(|name| {
                        if let Some(ir) = db.get_ir(name)
                            && let Some(old) = self.index.irs.get_mut(name)
                            && db.dag().module_to_file.get(name) == Some(&canon)
                        {
                            old.diagnostics.clone_from(&ir.diagnostics);
                            return old != ir;
                        }
                        true
                    });
                }
                // A prepared, unparameterized leaf can start L3 directly
                // from the accepted IR while the owner updates navigation.
                let mut submitted = false;
                if provisional
                    && incremental
                    && !tier2
                    && let Some(stream) = self.stream
                    && let Some(worker) = &self.worker
                    && let [name] = edit_report.reelaborated_modules.as_slice()
                    && old_modules.as_ref().is_some_and(|names| names.len() == 1)
                    && self.dirty_graph.len() == 1
                    && self.dirty_graph.contains(name)
                    && self.graph_shifts.is_empty()
                    && !self.specialization_deps.contains(name)
                    && let Some(ir) = db.get_ir(name)
                    && ir.instances.is_empty()
                {
                    if !leaf
                        .as_ref()
                        .is_some_and(|edit| worker.submit_leaf(self.revision, edit))
                        && !worker.submit_undo(self.revision, ir, text)
                    {
                        let mut delta = Delta::default();
                        delta
                            .modules
                            .insert(name.clone(), crate::analysis::graph_input(ir));
                        delta
                            .sources
                            .insert(ir.source_file.clone(), text.to_owned());
                        worker.submit(self.revision, delta);
                    }
                    self.scheduled = Some((stream, self.revision));
                    self.dirty_graph.clear();
                    submitted = true;
                }
                if tier2 && !incremental {
                    if let Ok(new_idx) = SymbolIndex::build_from_db(db, &self.open_buffers) {
                        self.index = new_idx;
                    }
                } else if !changed.is_empty()
                    && !leaf
                        .as_ref()
                        .is_some_and(|edit| self.index.update_leaf(edit))
                {
                    let _ = self
                        .index
                        .update_modules_from_db(db, &canon, text, &changed);
                }
                if let Some(edit) = &leaf
                    && let Some(ir) = db.get_ir(edit.module())
                {
                    prepared_findings =
                        Some(RuleEngine::new(self.policy.clone()).evaluate_sv_rewire(
                            ir,
                            text,
                            edit.preview(),
                        ));
                }

                if tier2 && !incremental {
                    self.recompute_all_findings();
                } else {
                    if edit_report.tier != EditTier::NoOp {
                        if !submitted {
                            self.dirty_graph.extend(changed);
                        }
                        if !tier2
                            && dirty_files.len() == 1
                            && let Some(findings) = prepared_findings
                        {
                            self.module_findings.extend(findings);
                        } else {
                            self.recompute_dirty_module_findings(&edit_report.reelaborated_modules);
                        }
                        if self.pending_workspace_edit != EditTier::Tier2InterfaceChange {
                            self.pending_workspace_edit = edit_report.tier;
                        }
                    }
                    if self.pending_workspace_edit != EditTier::NoOp || self.findings_dirty {
                        // Without a worker, finish the verified edit here so
                        // its only publication cannot be lost on startup failure.
                        if incremental
                            && (leaf.is_none() || self.worker.is_some())
                            && (!refresh_l3_graph
                                || (self.stream.is_some()
                                    && self.pending_workspace_edit != EditTier::NoOp))
                        {
                            if provisional
                                && self.stream.is_some()
                                && self.pending_workspace_edit != EditTier::NoOp
                            {
                                // Publish the complete page after L3. A verified
                                // leaf has no separate syntax-only publication.
                                self.deliver.extend(dirty_files);
                                return Vec::new();
                            }
                            return dirty_files
                                .iter()
                                .map(|fp| self.publish_edited_file(fp, tier, None))
                                .collect();
                        }
                        self.flush_workspace_edit();
                    }
                }

                return dirty_files
                    .iter()
                    .map(|fp| Response::file(fp, tier))
                    .collect();
            }
        }

        self.index
            .file_texts
            .insert(file_key.clone(), text.to_owned());
        // Fallback: Tier 0 single-file L1 evaluation for unregistered files.
        let engine = RuleEngine::new(self.policy.clone());
        let mut l1 = engine.evaluate_file_tier0(&file_key, text);
        if let Ok(diags) = vericore_db::parse_buffer_diagnostics(
            path,
            text,
            &self.config.include_dirs,
            &self.config.defines,
        ) {
            l1.extend(
                diags
                    .iter()
                    .filter(|d| d.severity == DiagSeverity::Error)
                    .filter_map(|d| self.policy.frontend_finding(RuleFinding::syntax_error(d))),
            );
        }
        let (evals, _) = apply_waivers_owned(&self.waivers, l1);
        let diags = evals
            .iter()
            .filter(|e| e.waived_by.is_none())
            .map(|e| diagnostic(e, tier, self.revision, None))
            .collect();
        vec![Response::Json(json!(publication(
            path_to_uri(path),
            None,
            diags
        )))]
    }

    fn recompute_dirty_module_findings(&mut self, dirty_modules: &[String]) {
        let engine = RuleEngine::new(self.policy.clone());
        let mut files = std::collections::BTreeSet::new();
        for name in dirty_modules {
            if let Some(ir) = self.index.irs.get(name) {
                files.insert(ir.source_file.as_str());
            } else {
                self.module_findings.remove(name);
            }
        }
        for file in files {
            let key = normalize_file_key(Path::new(file));
            let src = self.index.file_texts.get(&key).map(String::as_str);
            let mut group: Vec<_> = self
                .index
                .file_modules
                .get(&key)
                .into_iter()
                .flatten()
                .filter_map(|name| self.index.irs.get(name))
                .collect();
            group.sort_by_key(|ir| &ir.module_name);
            self.module_findings
                .extend(engine.evaluate_file_modules(&group, src));
        }
    }

    fn flush_workspace_edit(&mut self) {
        if let Some((owner, _)) = self.scheduled {
            let push = self.poll_design(true);
            if !push.is_empty() {
                self.completed_push = Some((owner, self.revision, push));
            }
        }
        if self.pending_workspace_edit != EditTier::NoOp {
            self.recompute_design();
        } else if self.findings_dirty {
            self.refresh_evaluated_findings();
        }
    }

    fn publish_edited_file(
        &self,
        path: &Path,
        tier: u8,
        preview: Option<(&vericore_db::ModulePreview, Vec<RuleFinding>)>,
    ) -> Response {
        let Some(db) = &self.db else {
            return Response::file(path, tier);
        };
        let key = normalize_file_key(path);
        // One leaf diagnostic can be repeated by every ancestor in this
        // compilation unit. Reject stale lines before resolving any paths
        // and canonicalize each alternate spelling only once per notice.
        let mut aliases = HashMap::new();
        let mut matches_file = |file: &str| {
            if file == key {
                return true;
            }
            if let Some(&same) = aliases.get(file) {
                return same;
            }
            let same = normalize_file_key(Path::new(file)) == key;
            aliases.insert(file.to_owned(), same);
            same
        };
        let mut unaffected = |span: &SourceSpan| {
            preview.as_ref().is_none_or(|(p, _)| {
                span.start_line < p.previous.start_line || span.start_line > p.previous.end_line
            }) && matches_file(&span.file)
        };
        let mut findings: Vec<_> = db
            .dag()
            .file_to_modules
            .get(path)
            .into_iter()
            .flatten()
            .filter_map(|name| self.module_findings.get(name))
            .flatten()
            .filter(|f| unaffected(&f.span))
            .cloned()
            .collect();
        if self.pending_workspace_edit == EditTier::NoOp && preview.is_none() {
            findings.extend(
                self.l3_by_file
                    .get(&key)
                    .into_iter()
                    .flatten()
                    .map(|&index| self.l3_findings[index].clone()),
            );
        }
        let engine = RuleEngine::new(self.policy.clone());
        engine.append_frontend_errors(
            &mut findings,
            db.file_diagnostics(path).filter(|d| unaffected(&d.span)),
            db.skipped_sources(),
            db.constraints(),
        );
        if let Some((p, mut local)) = preview {
            // Positions after the edited declaration move even when the sibling
            // modules themselves need no analysis. Code actions flush the full index.
            if p.line_delta != 0 {
                findings.retain_mut(|f| {
                    if f.span.start_line > p.previous.end_line {
                        f.span.start_line = f.span.start_line.saturating_add_signed(p.line_delta);
                        f.span.end_line = f.span.end_line.saturating_add_signed(p.line_delta);
                    } else if f.span.start_line >= p.previous.start_line {
                        // Existing L3 positions inside the changed range are stale.
                        return false;
                    }
                    true
                });
            }
            engine.append_frontend_errors(
                &mut local,
                p.ir.diagnostics.iter(),
                db.skipped_sources(),
                db.constraints(),
            );
            findings.extend(local.into_iter().filter(|f| matches_file(&f.span.file)));
        }
        findings.sort_by_key(|f| (f.span.start_line, f.span.start_col));
        let evaluated = if self.waivers.waivers.is_empty() {
            findings
                .into_iter()
                .map(|finding| EvaluatedFinding {
                    finding,
                    waived_by: None,
                })
                .collect()
        } else {
            apply_waivers_owned(&self.waivers, findings).0
        };
        let diagnostics = evaluated
            .iter()
            .filter(|e| e.waived_by.is_none())
            .map(|e| diagnostic(e, tier, self.revision, None))
            .collect();
        Response::Json(json!(publication(path_to_uri(path), None, diagnostics)))
    }

    fn materialize_topology(&mut self) {
        if let Some(topology) = self.topology.take() {
            topology.materialize(Arc::make_mut(&mut self.design_graph));
        }
    }

    fn refresh_evaluated_findings(&mut self) {
        // Order borrowed records, not full findings with quick fixes and
        // hierarchy strings. Avoid rebuilding unchanged diagnostic pages.
        let mut ordered: Vec<_> = self
            .module_findings
            .values()
            .flatten()
            .chain(self.l3_findings.iter())
            .collect();
        let mut extra = Vec::new();
        if let Some(db) = &self.db {
            extra.extend(
                db.skipped_sources()
                    .iter()
                    .filter_map(|d| self.policy.frontend_finding(RuleFinding::skipped_source(d))),
            );
            let missing = RuleEngine::new(self.policy.clone()).missing_frontend_errors(
                ordered.iter().copied().chain(extra.iter()),
                db.raw_diagnostics(),
                db.skipped_sources(),
                db.constraints(),
            );
            extra.extend(missing);
            ordered.extend(&extra);
        }
        ordered.sort_by(|a, b| finding_order(a, b));
        let effective_waivers = self.effective_waivers_with_vcilm();
        if self.pending_workspace_edit == EditTier::Tier1BodyOnly
            && effective_waivers.waivers.is_empty()
            && self.last_audit.usages.is_empty()
            && self.last_audit.stale_waivers.is_empty()
            && self.clusters.is_empty()
            && !ordered
                .iter()
                .any(|f| vericore_rca::is_root_cause_rule(&f.rule_id))
        {
            // No root-cause or waiver metadata depends on the surrounding
            // findings. Keep both sides of the edited interval in place.
            let reindex = update_active_findings(&mut self.evaluated_findings, &ordered);
            self.last_audit.total_findings = ordered.len();
            self.last_audit.active_findings = ordered.len();
            if reindex {
                self.rebuild_finding_indexes();
            }
            self.findings_dirty = false;
            self.pending_workspace_edit = EditTier::NoOp;
            return;
        }
        let all_findings: Vec<_> = ordered.into_iter().cloned().collect();

        if vericore_rca::needs_topology(&all_findings) {
            self.materialize_topology();
        }
        (self.clusters, self.finding_clusters) =
            cluster_findings(&self.design_graph, &all_findings);

        let (evals, audit) = self.waiver_cache.evaluate_sorted(
            &effective_waivers,
            all_findings,
            &self.evaluated_findings,
        );
        self.evaluated_findings = evals;
        self.last_audit = audit;
        self.findings_dirty = false;
        self.pending_workspace_edit = EditTier::NoOp;
        self.rebuild_finding_indexes();
    }

    // Refresh the tree, paging and file indexes together after edits and waiver changes.
    fn rebuild_finding_indexes(&mut self) {
        self.active_indices = (self.last_audit.waived_findings > 0)
            .then(|| Vec::with_capacity(self.last_audit.active_findings));
        self.active_by_module.clear();
        self.active_by_file.clear();
        // The snapshot is sorted by raw source filename. Normalize once per
        // group and retain only active indices, in the global display order.
        let mut offset = 0;
        for group in self
            .evaluated_findings
            .chunk_by(|a, b| a.finding.span.file == b.finding.span.file)
        {
            let key = normalize_file_key(Path::new(&group[0].finding.span.file));
            self.active_by_file.entry(key).or_default().extend(
                group
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.waived_by.is_none())
                    .map(|(i, _)| offset + i),
            );
            offset += group.len();
        }
        if let Some(db) = &self.db {
            self.active_by_module
                .extend(db.dag().modules.iter().map(|name| (name.clone(), 0)));
        }
        for (idx, entry) in self.evaluated_findings.iter().enumerate() {
            if entry.waived_by.is_some() {
                continue;
            }
            if let Some(indices) = &mut self.active_indices {
                indices.push(idx);
            }
            // Preserve exact and dot-delimited prefix matches, including dotted names.
            let path = entry.finding.hier_path.as_str();
            for prefix in path
                .match_indices('.')
                .map(|(i, _)| &path[..i])
                .chain([path])
            {
                if let Some(count) = self.active_by_module.get_mut(prefix) {
                    *count += 1;
                }
            }
        }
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
        self.jobs.stage("modules");
        self.module_findings.clear();
        let modules: Vec<_> = self.index.irs.keys().cloned().collect();
        self.recompute_dirty_module_findings(&modules);
        self.jobs.stage("design");
        self.recompute_design();
        self.jobs.stage("diagnostics");
    }

    fn graph_sources(&self) -> (BTreeMap<String, String>, GraphBuildOptions) {
        let mut sources_by_file = BTreeMap::new();
        for ir in self.index.irs.values() {
            if !sources_by_file.contains_key(&ir.source_file) {
                let key = normalize_file_key(Path::new(&ir.source_file));
                if let Some(src) = self.index.file_texts.get(&key) {
                    sources_by_file.insert(ir.source_file.clone(), src.clone());
                }
            }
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
        (sources_by_file, graph_opts)
    }

    fn recompute_design(&mut self) {
        self.reset_worker();
        let engine = RuleEngine::new(self.policy.clone());
        let (sources_by_file, graph_opts) = self.graph_sources();
        let specialized = self.specialized_inputs();
        let (irs, ilms) = specialized
            .as_ref()
            .map(|(i, l)| (i, l))
            .unwrap_or((&self.index.irs, &self.index.ilms));
        let mut cache = vericore_graph::IncrementalGraph::default();
        let graph = if self.stream.is_some() {
            let (graph, topology) = cache
                .update_deferred(
                    irs,
                    ilms,
                    self.lib_db.as_ref(),
                    self.constraints.as_ref(),
                    &sources_by_file,
                    &self.config.top_modules,
                    &graph_opts,
                    &BTreeSet::new(),
                    || false,
                )
                .expect("initial analysis is never cancelled");
            self.topology = Some(topology);
            graph
        } else {
            self.topology = None;
            DesignGraph::build(
                irs,
                ilms,
                self.lib_db.as_ref(),
                self.constraints.as_ref(),
                &sources_by_file,
                &self.config.top_modules,
                &graph_opts,
            )
        };
        let graph = Arc::new(graph);
        let findings = Arc::new(engine.evaluate_design_l3(&graph, &sources_by_file));
        if let Some(topology) = &self.topology {
            let initial = ResultSet {
                graph: graph.clone(),
                topology: topology.clone(),
                findings: findings.clone(),
            };
            self.start_worker(
                sources_by_file,
                graph_opts,
                cache,
                specialized,
                Some(initial),
            );
        }
        self.install_design(graph, findings);
    }

    fn install_design(&mut self, graph: Arc<DesignGraph>, findings: Arc<Vec<RuleFinding>>) {
        self.l3_findings = findings;
        self.l3_by_file.clear();
        let mut paths = HashMap::new();
        for (index, finding) in self.l3_findings.iter().enumerate() {
            let path = paths
                .entry(&finding.span.file)
                .or_insert_with(|| normalize_file_key(Path::new(&finding.span.file)));
            self.l3_by_file.entry(path.clone()).or_default().push(index);
        }
        self.design_graph = graph;
        self.refresh_evaluated_findings();
    }

    fn build_all_publish_notifications(&self, tier: u8) -> Vec<Response> {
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

        files.iter().map(|fp| Response::file(fp, tier)).collect()
    }

    fn file_findings(&self, path: &Path) -> impl Iterator<Item = (usize, &EvaluatedFinding)> {
        self.active_by_file
            .get(&normalize_file_key(path))
            .into_iter()
            .flatten()
            .map(|&index| (index, &self.evaluated_findings[index]))
    }

    fn file_publication(&self, path: &Path, tier: u8, version: Option<i64>) -> Publication<'_> {
        let diags = self
            .file_findings(path)
            .map(|(idx, e)| {
                let cid = self.finding_clusters.get(&idx).map(String::as_str);
                diagnostic(e, tier, self.revision, cid)
            })
            .collect();
        publication(path_to_uri(path), version, diags)
    }

    fn get_doc_path_and_text(
        &self,
        params: &Value,
    ) -> Result<(PathBuf, Cow<'_, str>), (i32, String)> {
        let uri = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
            .ok_or_else(|| (-32602, "missing textDocument.uri".to_string()))?;
        let path = uri_to_path(uri).ok_or_else(|| (-32602, format!("unsupported URI: {uri}")))?;
        let text = self
            .open_buffers
            .get(&path)
            .or_else(|| self.index.file_texts.get(&normalize_file_key(&path)))
            .map(|text| Cow::Borrowed(text.as_str()))
            .or_else(|| fs::read_to_string(&path).ok().map(Cow::Owned))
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
        Ok(Self::hover_value(info))
    }

    fn hover_value(info: vericore_lsp::HoverInfo) -> Value {
        let mut out = json!({
            "contents": {
                "kind": "markdown",
                "value": info.markdown,
            }
        });
        if let Some(sp) = info.span {
            out["range"] = span_to_lsp_range(&sp);
        }
        out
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

        let active: Vec<_> = self
            .file_findings(&path)
            .map(|(_, e)| &e.finding)
            .filter(|f| f.span.end_line >= start_line && f.span.start_line <= end_line)
            .cloned()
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
        let dag = db.dag();
        let no_children = Default::default();
        let node = |mod_name: &String| {
            json!({
                "module": mod_name,
                "file": dag.module_to_file.get(mod_name).map(|p| p.to_string_lossy()),
                "children": dag.children.get(mod_name).unwrap_or(&no_children),
                "active_findings": self.active_by_module.get(mod_name).copied().unwrap_or(0),
            })
        };
        let nodes = match params.get("module").and_then(Value::as_str) {
            Some(name) => dag.modules.get(name).into_iter().map(node).collect(),
            None => dag.modules.iter().map(node).collect(),
        };
        let mut result = json!({});
        result["modules"] = Value::Array(nodes);
        Ok(result)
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

    fn on_resolve_symbol(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        self.materialize_topology();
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

    fn on_get_cone_of_influence(&mut self, params: &Value) -> Result<Value, (i32, String)> {
        self.materialize_topology();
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

    fn formal_config(&self) -> FormalConfig {
        FormalConfig {
            policy: self.policy.clone(),
            include_dirs: self.config.include_dirs.clone(),
            defines: self.config.defines.clone(),
            ..self.config.formal.clone()
        }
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
                let cfg = self.formal_config();
                let _ = self.formal_jobs.submit(cfg, req);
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

        let mut cfg = self.formal_config();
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

        let indices = self.active_indices.as_deref().filter(|_| !include_waived);
        let len = indices.map_or(self.evaluated_findings.len(), |ids| ids.len());
        let at = |i: usize| &self.evaluated_findings[indices.map_or(i, |ids| ids[i])];
        let (total, page) = if rule_filter.is_none() && hier_prefix.is_none() {
            // Deep pages (including the full RCA export) cost only the requested page.
            (len, (offset..len).take(limit).map(at).collect::<Vec<_>>())
        } else {
            let mut total = 0;
            let mut page = Vec::new();
            for entry in (0..len).map(at) {
                if rule_filter.is_some_and(|r| entry.finding.rule_id != r)
                    || hier_prefix.is_some_and(|p| !entry.finding.hier_path.as_str().starts_with(p))
                {
                    continue;
                }
                if total >= offset && page.len() < limit {
                    page.push(entry);
                }
                total += 1;
            }
            (total, page)
        };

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
        self.refresh_evaluated_findings();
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
        self.refresh_evaluated_findings();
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
    json!(range(span))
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

fn finding_order(a: &RuleFinding, b: &RuleFinding) -> std::cmp::Ordering {
    a.span
        .file
        .cmp(&b.span.file)
        .then_with(|| a.span.start_line.cmp(&b.span.start_line))
        .then_with(|| a.span.start_col.cmp(&b.span.start_col))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
}

// Returns whether the offsets or keys used by the file and module indexes
// have changed. Both snapshots consist exclusively of active findings.
fn update_active_findings(old: &mut Vec<EvaluatedFinding>, new: &[&RuleFinding]) -> bool {
    let prefix = old
        .iter()
        .zip(new)
        .take_while(|&(a, &b)| &a.finding == b)
        .count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|&(a, &b)| &a.finding == b)
        .count();
    let range = prefix..old.len() - suffix;
    let updated = &new[prefix..new.len() - suffix];
    let reindex = range.len() != updated.len()
        || old[range.clone()]
            .iter()
            .zip(updated)
            .any(|(a, b)| a.finding.span.file != b.span.file || a.finding.hier_path != b.hier_path);
    old.splice(
        range,
        updated.iter().map(|&f| EvaluatedFinding {
            finding: f.clone(),
            waived_by: None,
        }),
    );
    reindex
}

fn relocate_finding(f: &mut RuleFinding, shift: vericore_ir::span::LineShift<'_>) {
    shift.apply(&mut f.span);
    if let Some(fix) = &mut f.quick_fix {
        for edit in &mut fix.edits {
            shift.apply(&mut edit.span);
        }
    }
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

fn reply_opt(id: Option<Value>, res: Result<Value, (i32, String)>) -> Vec<Response> {
    let Some(req_id) = id else {
        return Vec::new();
    };
    match res {
        Ok(result) => {
            let mut response = json!({ "jsonrpc": "2.0", "id": req_id });
            response["result"] = result;
            vec![Response::Json(response)]
        }
        Err((code, msg)) => vec![Response::Json(rpc_error(req_id, code, &msg))],
    }
}

fn returns_indexed_ranges(method: &str) -> bool {
    matches!(
        method,
        "textDocument/definition"
            | "textDocument/declaration"
            | "textDocument/references"
            | "textDocument/rename"
            | "textDocument/inlayHint"
            | "textDocument/documentSymbol"
            | "workspace/symbol"
    )
}

pub(super) fn requires_snapshot(method: &str) -> bool {
    (method.starts_with("vericore/analysis/") && method != "vericore/analysis/runLint")
        || method.starts_with("vericore/hierarchy/")
        || method.starts_with("vericore/waiver/")
        || matches!(
            method,
            "textDocument/codeAction" | "vericore/workspace/exportIlm"
        )
}

pub(super) fn rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_leaf_undo_redo_and_new_edits_match_cold_indexes_and_graphs() {
        let dir = std::env::temp_dir().join(format!("vericore_leaf_undo_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("unit.sv");
        let uri = path_to_uri(&path);
        let src = format!(
            "module unit(input logic a,b,output logic y);\nwire x = a & b;\nassign y = x;\n// {}\nendmodule\n",
            "-".repeat(64 * 1024)
        );
        fs::write(&path, &src).unwrap();
        let cfg = ServerConfig {
            root_dir: Some(dir.clone()),
            source_files: vec![path.clone()],
            cache_dir: Some(dir.join("live")),
            ..Default::default()
        };
        let mut live = VeriCoreServer::new(cfg.clone());
        live.build_stream_index().unwrap();
        let cancel = AtomicBool::new(false);
        let cycle = src.replace("a & b", "y ^ b");
        let pasted = src.replace("wire x = a & b;", "wire z = b;\nwire x = a | z;");
        let new_edit = src.replace("a & b", "b");
        for (i, text) in [&cycle, &pasted, &cycle, &pasted, &cycle, &new_edit, &src]
            .into_iter()
            .enumerate()
        {
            fs::write(&path, text).unwrap();
            let change = json!({"method":"textDocument/didChange","params":{
                "textDocument":{"uri":uri,"version":i+1},"contentChanges":[{"text":text}]
            }});
            live.stream_event(1, Some(change), &cancel);
            let mut cold = VeriCoreServer::new(ServerConfig {
                cache_dir: Some(dir.join(format!("cold{i}"))),
                ..cfg.clone()
            });
            cold.build_index().unwrap();
            for query in [
                json!({"id":1,"method":"vericore/analysis/getDiagnostics","params":{}}),
                json!({"id":2,"method":"vericore/analysis/getConeOfInfluence","params":{"hier_path":"unit.x"}}),
                json!({"id":3,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":uri}}}),
            ] {
                let (messages, _, _) = live.stream_event(1, Some(query.clone()), &cancel);
                let reply = messages
                    .iter()
                    .filter_map(Outgoing::json)
                    .find(|m| m["id"] == query["id"])
                    .unwrap();
                assert!(reply.get("error").is_none(), "{reply}");
                let mut expected = cold.handle_message(query).0.remove(0);
                // Revision numbers are local to each server instance.
                if expected["result"].get("revision").is_some() {
                    assert_eq!(expected["result"]["revision"], cold.revision);
                    expected["result"]["revision"] = json!(live.revision);
                }
                assert_eq!(reply, &expected, "edit {i}");
            }
            assert_eq!(live.index.irs, cold.index.irs, "edit {i}");
            assert_eq!(live.index.file_refs, cold.index.file_refs, "edit {i}");
            assert_eq!(live.index.symbols, cold.index.symbols, "edit {i}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    fn publications(batch: Vec<Outgoing>, uri: &str) -> Vec<Value> {
        let mut frames = Vec::new();
        for msg in batch {
            msg.write(&mut frames).unwrap();
        }
        let mut stream = frames.as_slice();
        let mut packets = Vec::new();
        while let Some(packet) = crate::read_frame(&mut stream).unwrap() {
            if packet["params"]["uri"] == uri {
                packets.push(packet);
            }
        }
        packets
    }

    #[cfg(unix)]
    #[test]
    fn saving_a_pending_leaf_through_a_symlink_keeps_its_revision() {
        let root = std::env::temp_dir().join(format!(
            "vericore_alias_save_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("leaf.sv");
        let alias = root.join("alias.sv");
        let source = format!(
            "module leaf(input logic a, b, output logic y);\nwire x = a;\nwire z = x ^ b;\nassign y = z;\n{}\nendmodule\n",
            " ".repeat(64 * 1024)
        );
        fs::write(&path, &source).unwrap();
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        let mut live = VeriCoreServer::new(ServerConfig {
            root_dir: Some(root.clone()),
            source_files: vec![path.clone()],
            cache_dir: Some(root.join("cache")),
            ..Default::default()
        });
        live.build_stream_index().unwrap();
        let cancel = AtomicBool::new(false);
        // path_to_uri would canonicalize the symlink before it reaches the server.
        let uri = format!("file://{}", alias.display());
        let text = source.replace("z = x ^ b", "z = z ^ a");
        let change = json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":uri,"version":3},"contentChanges":[{"text":text}]
        }});
        let (early, _, pending) = live.stream_event(1, Some(change), &cancel);
        assert!(pending && early.is_empty() && live.scheduled.is_some());
        let revision = live.revision;
        let save = json!({"method":"textDocument/didSave","params":{
            "textDocument":{"uri":uri},"text":text
        }});
        let (saved, _, pending) = live.stream_event(1, Some(save), &cancel);
        assert!(pending && saved.is_empty());
        assert_eq!(live.revision, revision);
        let batch = live.poll_design(true);
        let frames = publications(batch, &path_to_uri(&path));
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0]["params"]["version"], 3);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn combinational_leaf_keeps_unedited_warnings_until_the_complete_publication() {
        let root = std::env::temp_dir().join(format!("vericore_comb_leaf_{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("leaf.sv");
        let parent = root.join("top.sv");
        let uri = path_to_uri(&path);
        let source = format!(
            "module leaf(input logic a, b, spare, output logic y);\nwire x = a ^ b;  \nwire z = a ^ b;\nwire downstream = x ^ z;\nassign y = downstream;\n{}\nendmodule\n",
            " ".repeat(64 * 1024)
        );
        fs::write(&path, &source).unwrap();
        fs::write(&parent, "module top(input logic a,b,output logic y);\nwire ext = a & b;\nleaf u(.a(ext), .b(b), .spare(b), .y(y));\nendmodule\n").unwrap();
        let policy = root.join("policy.toml");
        fs::write(&policy, "max_logic_depth = 2\n").unwrap();
        let cfg = ServerConfig {
            policy_path: Some(policy),
            root_dir: Some(root.clone()),
            source_files: vec![path.clone(), parent],
            cache_dir: Some(root.join("live")),
            ..Default::default()
        };
        let mut live = VeriCoreServer::new(cfg.clone());
        live.build_stream_index().unwrap();
        let cancel = AtomicBool::new(false);
        let original = live.l3_findings.clone();
        // The parent contributes one level to a. The first edit preserves
        // every depth, the second adds a level and the third introduces a loop.
        for (i, rhs) in ["~a", "x ^ b", "z & a", "a ^ b"].into_iter().enumerate() {
            let text = source.replace("z = a ^ b", &format!("z = {rhs}"));
            fs::write(&path, &text).unwrap();
            let change = json!({"method":"textDocument/didChange","params":{
                "textDocument":{"uri":uri,"version":i+1},"contentChanges":[{"text":text}]
            }});
            let (early, _, pending) = live.stream_event(1, Some(change), &cancel);
            assert!(
                pending && early.is_empty(),
                "incomplete publication for {rhs}"
            );
            let request = json!({"id":1,"method":"vericore/analysis/getDiagnostics","params":{}});
            let (batch, _, pending) = live.stream_event(1, Some(request), &cancel);
            assert!(!pending);
            if i == 0 {
                assert!(Arc::ptr_eq(&original, &live.l3_findings));
            } else if i == 1 {
                assert!(!Arc::ptr_eq(&original, &live.l3_findings));
            }
            let mut cold = VeriCoreServer::new(ServerConfig {
                cache_dir: Some(root.join(format!("cold{i}"))),
                ..cfg.clone()
            });
            cold.build_index().unwrap();
            cold.revision = live.revision;
            let expected = json!(cold.file_publication(&path, 1, Some(i as i64 + 1)));
            if i == 0 {
                for code in ["VC-L2-UNUSED-PORT", "VC-L1-LINE-STYLE", "VC-L3-LOGIC-DEPTH"] {
                    assert!(
                        expected["params"]["diagnostics"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|d| d["code"] == code),
                        "missing {code}"
                    );
                }
            }
            assert_eq!(publications(batch, &uri), [expected]);
            assert_eq!(live.index.ilms, cold.index.ilms);
            assert_eq!(live.evaluated_findings, cold.evaluated_findings);
            live.materialize_topology();
            assert_eq!(live.design_graph.edges, cold.design_graph.edges);
            assert_eq!(live.design_graph.issues, cold.design_graph.issues);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verified_leaf_updates_publish_the_same_snapshot_as_a_fresh_server() {
        let root =
            std::env::temp_dir().join(format!("vericore_leaf_publish_{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("leaf.sv");
        let other = root.join("other.sv");
        let uri = path_to_uri(&path);
        let source = format!(
            "module leaf(input logic clk, a, b, output logic y);\nwire x = a;\nwire n = x ^ b;\nalways_ff @(posedge clk) y <= n;\n{}\nendmodule\n",
            " ".repeat(64 * 1024)
        );
        let second = "module other(input logic a, output logic y); assign y = a; endmodule\n";
        fs::write(&path, &source).unwrap();
        fs::write(&other, second).unwrap();
        let cfg = ServerConfig {
            root_dir: Some(root.clone()),
            source_files: vec![path.clone(), other.clone()],
            cache_dir: Some(root.join("live")),
            ..Default::default()
        };
        let mut live = VeriCoreServer::new(cfg.clone());
        live.build_stream_index().unwrap();
        let cancel = AtomicBool::new(false);
        let change = |path: &Path, version: usize, text: &str| {
            json!({"method":"textDocument/didChange","params":{
                "textDocument":{"uri":path_to_uri(path),"version":version},"contentChanges":[{"text":text}]
            }})
        };
        let first = source.replace("x ^ b", "a | b");
        let paste = source
            .replace("wire x", "wire extra = a ^ b;\nwire x")
            .replace("x ^ b", "x");
        let cycle = source.replace("x ^ b", "n ^ a");
        let clock = source.replace("x ^ b", "clk & b");
        for (i, text) in [
            &first, &paste, &first, &paste, &clock, &cycle, &source, &clock, &first,
        ]
        .into_iter()
        .enumerate()
        {
            // Supersede an earlier revision and interleave a second file while
            // the first snapshot is outstanding. No old version may escape.
            let version = 2 * i + 2;
            if i == 1 || i == 5 {
                let abandoned = source.replace("x ^ b", "x | a");
                live.stream_event(1, Some(change(&path, version - 1, &abandoned)), &cancel);
            }
            fs::write(&path, text).unwrap();
            let (preview, _, _) = live.stream_event(1, Some(change(&path, version, text)), &cancel);
            assert!(preview.is_empty(), "sparse preview published at {version}");
            let save =
                json!({"method":"textDocument/didSave","params":{"textDocument":{"uri":uri}}});
            live.stream_event(1, Some(save), &cancel);
            if i == 4 {
                let replacement = second.replace("y = a", "y = y");
                fs::write(&other, &replacement).unwrap();
                live.stream_event(1, Some(change(&other, 1, &replacement)), &cancel);
            }
            let request = json!({"id":10,"method":"vericore/analysis/getDiagnostics","params":{}});
            let (batch, _, pending) = live.stream_event(1, Some(request), &cancel);
            assert!(!pending);
            let mut cold = VeriCoreServer::new(ServerConfig {
                cache_dir: Some(root.join(format!("cold{i}"))),
                ..cfg.clone()
            });
            cold.build_index().unwrap();
            assert_eq!(live.index.irs, cold.index.irs);
            assert_eq!(live.index.symbols, cold.index.symbols);
            assert_eq!(live.index.file_symbols, cold.index.file_symbols);
            assert_eq!(live.index.file_refs, cold.index.file_refs);
            assert_eq!(live.module_findings, cold.module_findings);
            assert_eq!(live.evaluated_findings, cold.evaluated_findings);
            live.materialize_topology();
            assert_eq!(live.design_graph.edges, cold.design_graph.edges);
            assert_eq!(live.design_graph.issues, cold.design_graph.issues);
            assert_eq!(live.design_graph.node_spans, cold.design_graph.node_spans);

            let packets = publications(batch, &uri);
            cold.revision = live.revision;
            let expected = json!(cold.file_publication(&path, 1, Some(version as i64)));
            assert_eq!(packets, [expected], "revision {i}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn multi_module_undo_preserves_ancestor_diagnostics_and_sibling_positions() {
        let root = std::env::temp_dir().join(format!("vericore_siblings_{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("chain.sv");
        let uri = path_to_uri(&path);
        // The leaf sorts between its ancestors in the file-wide indexes.
        let source = format!(
            "`define SIGNAL a\nmodule middle(input logic clk,a,b, output logic y);\n\
            wire x = `SIGNAL;\nwire n = x ^ b;\nalways_ff @(posedge clk) y <= n;\nendmodule\n\
            module upper(input logic clk,a,b, output logic y);\n\
            middle u(.clk(clk),.a(a),.b(b),.y(y));\nendmodule\n\
            module above(input logic clk,a,b, output logic y);\n\
            upper u(.clk(clk),.a(a),.b(b),.y(y));\n// {}\nendmodule\n",
            "-".repeat(64 * 1024)
        );
        fs::write(&path, &source).unwrap();
        let cfg = ServerConfig {
            root_dir: Some(root.clone()),
            source_files: vec![path.clone()],
            cache_dir: Some(root.join("live")),
            ..Default::default()
        };
        let mut live = VeriCoreServer::new(cfg.clone());
        live.build_stream_index().unwrap();
        let initial = live.l3_findings.clone();
        let cancel = AtomicBool::new(false);
        let pasted = source.replace("wire n", "wire extra = a & b;\nwire n");
        let cycle = source.replace("x ^ b", "n ^ x");
        let changed = pasted.replace("a & b", "clk & b");
        for (i, text) in [&pasted, &source, &pasted, &changed, &cycle, &source, &cycle]
            .into_iter()
            .enumerate()
        {
            fs::write(&path, text).unwrap();
            let edit = json!({"method":"textDocument/didChange","params":{
                "textDocument":{"uri":uri, "version":i+1},"contentChanges":[{"text":text}]
            }});
            live.stream_event(1, Some(edit), &cancel);
            let req = json!({"id":1,"method":"vericore/analysis/getDiagnostics","params":{}});
            let (_, _, pending) = live.stream_event(1, Some(req), &cancel);
            assert!(!pending);
            if i == 1 {
                assert!(Arc::ptr_eq(&initial, &live.l3_findings));
            }
            let mut cold = VeriCoreServer::new(ServerConfig {
                cache_dir: Some(root.join(format!("cold{i}"))),
                ..cfg.clone()
            });
            cold.build_index().unwrap();
            assert_eq!(live.index.irs, cold.index.irs, "edit {i}");
            assert_eq!(live.index.file_symbols, cold.index.file_symbols, "edit {i}");
            assert_eq!(live.index.file_refs, cold.index.file_refs, "edit {i}");
            assert_eq!(
                live.index.port_bindings, cold.index.port_bindings,
                "edit {i}"
            );
            assert_eq!(live.evaluated_findings, cold.evaluated_findings, "edit {i}");
            assert_eq!(live.active_by_module, cold.active_by_module);
            assert_eq!(live.active_by_file, cold.active_by_file);
            assert_eq!(live.last_audit, cold.last_audit);
            live.materialize_topology();
            assert_eq!(live.design_graph.edges, cold.design_graph.edges, "edit {i}");
            assert_eq!(
                live.design_graph.issues, cold.design_graph.issues,
                "edit {i}"
            );
            assert_eq!(live.design_graph.node_spans, cold.design_graph.node_spans);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pending_large_module_rename_uses_current_buffer_positions() {
        let dir =
            std::env::temp_dir().join(format!("vericore_pending_rename_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("unit.sv");
        let uri = path_to_uri(&path);
        let source = format!(
            "module unit(input logic a, output logic y);\nwire x = a;\nassign y = x;\n{}\nendmodule\n",
            " ".repeat(64 * 1024)
        );
        fs::write(&path, &source).unwrap();
        let mut server = VeriCoreServer::new(ServerConfig {
            root_dir: Some(dir.clone()),
            source_files: vec![path],
            cache_dir: Some(dir.join("cache")),
            ..Default::default()
        });
        server.build_stream_index().unwrap();
        let cancel = AtomicBool::new(false);
        let edited = source.replace("wire x", "wire spare;\nwire x");
        let change = json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":uri,"version":1},"contentChanges":[{"text":edited}]
        }});
        server.stream_event(1, Some(change), &cancel);
        // Dispatch directly without an idle poll, even if the worker is already done.
        assert!(
            server
                .preparing
                .as_ref()
                .is_some_and(|job| job.preview.is_none())
        );
        let rename = json!({"id":1,"method":"textDocument/rename","params":{
            "textDocument":{"uri":uri},"position":{"line":2,"character":5},"newName":"renamed"
        }});
        let (out, _, _) = server.stream_event(1, Some(rename), &cancel);
        let reply = out
            .iter()
            .filter_map(Outgoing::json)
            .find(|msg| msg["id"] == 1)
            .unwrap();
        let edits = reply["result"]["changes"][&uri].as_array().unwrap();
        assert_eq!(edits.len(), 2);
        for (edit, (line, col)) in edits.iter().zip([(2, 5), (3, 11)]) {
            assert_eq!(
                edit["range"],
                json!({
                    "start":{"line":line,"character":col},
                    "end":{"line":line,"character":col+1}
                })
            );
            assert_eq!(edit["newText"], "renamed");
        }
        // A second client shares the index. Move the declaration again,
        // leaving the line count unchanged, and look it up from that client.
        let change = json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":uri,"version":2},
            "contentChanges":[{"text":edited.replace("wire x", "    wire x")}]
        }});
        server.stream_event(1, Some(change), &cancel);
        let params = json!({"textDocument":{"uri":uri},"position":{"line":3,"character":11}});
        let hover = json!({"id":2,"method":"textDocument/hover","params":params});
        let (out, _, _) = server.stream_event(1, Some(hover), &cancel);
        assert!(out[0].json().unwrap()["result"]["contents"].is_object());
        assert!(server.preparing.is_some());
        let definition = json!({"id":3,"method":"textDocument/definition","params":params});
        let (out, _, _) = server.stream_event(2, Some(definition), &cancel);
        assert_eq!(
            out[0].json().unwrap()["result"][0]["range"]["start"],
            json!({"line":2,"character":9})
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
