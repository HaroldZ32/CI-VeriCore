//! Incremental Module DAG, industrial filelist parser, Liberty/SGDC integration, and on-disk
//! Lint-ILM cache database for CI-VeriCore.

#![forbid(unsafe_code)]

mod cache;
mod dag;
mod leaf;
pub use leaf::LeafEdit;
mod preview;
pub use preview::{ModulePreview, PreparedEdit};
pub mod filelist;

pub use cache::CachedIlmRecord;
pub use dag::ModuleDag;
pub use filelist::{
    ParsedFilelist, SourceLanguage, classify_source_language, expand_env_vars, parse_filelist,
};
pub use vericore_slang_bridge::BridgeMetrics;
pub use vericore_vhdl::{VhdlAnalysisResult, VhdlConfig};

use cache::{ilm_cache_path, try_load_valid_ilm, write_ilm_record_atomic};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;
use thiserror::Error;
use vericore_ir::{
    DiagSeverity, Diagnostic, LINT_ILM_SCHEMA_VERSION, LintIlm, ModuleIr, ModuleStub, SourceSpan,
    VcIlmArchive, fnv1a_64,
};
use vericore_libdb::LibDb;
use vericore_sgdc::ConstraintSet;
use vericore_slang_bridge::{
    BridgeError, ChildStubInput, FileParseSummary, SandboxElabRequest, SlangSession,
};
use vericore_vhdl::{
    analyze_vhdl_files_with_stubs, augment_vhdl_with_ghdl, resolve_vhdl_tool_paths,
};

/// Parse an editor buffer outside the workspace without mutating the live Slang session.
pub fn parse_buffer_diagnostics(
    path: &Path,
    text: &str,
    include_dirs: &[PathBuf],
    defines: &[String],
) -> Result<Vec<Diagnostic>, DbError> {
    if !matches!(
        classify_source_language(path),
        SourceLanguage::Verilog | SourceLanguage::SystemVerilog
    ) {
        return Ok(Vec::new());
    }
    let dirs: Vec<_> = include_dirs.iter().filter_map(|p| p.to_str()).collect();
    let defs: Vec<_> = defines.iter().map(String::as_str).collect();
    Ok(SlangSession::new()?
        .upsert_file(&path.to_string_lossy(), text, &dirs, &defs)?
        .diagnostics)
}

const MISSING_PKG_SENTINEL: &[u8] = b"__vericore_missing_pkg__";
const PARALLEL_FILE_THRESHOLD: usize = 16;

fn default_jobs_one() -> usize {
    1
}

/// Configuration for building and querying a [`VeriCoreDb`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DbConfig {
    pub root_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub source_files: Vec<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    /// Optional Liberty cell library database providing pin-accurate stubs and ILMs for
    /// standard cells, ICGs, IO pads, and SRAM macros.
    #[serde(default)]
    pub lib_db: Option<LibDb>,
    /// Optional SGDC / SDC constraint set (`clock`, `reset`, `set_case_analysis`, `blackbox`).
    #[serde(default)]
    pub constraints: Option<ConstraintSet>,
    /// Optional explicit top module names.
    #[serde(default)]
    pub top_modules: Vec<String>,
    /// Worker thread count for cold-build parsing & elaboration (`1` = single-threaded, `0` = auto).
    #[serde(default = "default_jobs_one")]
    pub jobs: usize,
    /// Optional VHDL source files (`.vhd` / `.vhdl`) routed to the isolated VHDL extractor.
    /// Any `.vhd`/`.vhdl` files placed in `source_files` are also transparently routed here.
    #[serde(default)]
    pub vhdl_files: Vec<PathBuf>,
    /// Configuration for optional isolated VHDL workers (`ghdl` / JSON worker).
    #[serde(default)]
    pub vhdl_config: VhdlConfig,
    /// Optional pre-exported `.vcilm` formal interface abstraction archives loaded at integration
    /// time without re-elaborating the abstracted subsystems.
    #[serde(default)]
    pub vcilm_archives: Vec<VcIlmArchive>,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            root_dir: PathBuf::from("."),
            cache_dir: PathBuf::from(".vericore/cache"),
            source_files: Vec::new(),
            include_dirs: Vec::new(),
            defines: Vec::new(),
            lib_db: None,
            constraints: None,
            top_modules: Vec::new(),
            jobs: 1,
            vhdl_files: Vec::new(),
            vhdl_config: VhdlConfig::default(),
            vcilm_archives: Vec::new(),
        }
    }
}

/// Classification of an incremental file edit.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EditTier {
    NoOp,
    Tier1BodyOnly,
    Tier2InterfaceChange,
}

/// Summary report produced by [`VeriCoreDb::build_cold`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ColdBuildReport {
    pub total_modules: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    #[serde(default)]
    pub abstracted_modules: usize,
    #[serde(default)]
    pub vhdl_entities: usize,
    pub elapsed_ms: f64,
}

/// Summary report produced by [`VeriCoreDb::apply_file_edit`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EditReport {
    pub tier: EditTier,
    pub reelaborated_modules: Vec<String>,
    pub dirty_cone_modules: Vec<String>,
    pub elapsed_ms: f64,
}

/// Errors returned by [`VeriCoreDb`] operations.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("unknown file not registered in database: {0}")]
    UnknownFile(PathBuf),
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Slang bridge error: {0}")]
    Bridge(#[from] BridgeError),
}

#[derive(Clone, Debug)]
struct StoredStub {
    module_name: String,
    stub_text: String,
    stub_text_hash: u64,
    stub: ModuleStub,
}

#[derive(Clone, Debug)]
struct FileRecord {
    path_str: String,
    content_hash: u64,
    summary: FileParseSummary,
}

struct ParallelElabTask {
    module_name: String,
    target_file: PathBuf,
    target_path_str: String,
    package_files: Vec<(PathBuf, String)>,
    child_stubs: Vec<(String, String, u64)>,
}

/// Incremental RTL database maintaining a [`ModuleDag`], Slang `SyntaxTree` + stub session,
/// optional Liberty/SGDC models, and on-disk `Lint-ILM` cache.
pub struct VeriCoreDb {
    config: DbConfig,
    include_dir_strs: Vec<String>,
    session: SlangSession,
    main_session_files: HashSet<PathBuf>,
    unsaved_files: HashSet<PathBuf>,
    file_contents: BTreeMap<PathBuf, String>,
    leaf_layout: Option<leaf::LeafLayout>,
    previous_unit: Option<(String, PreparedEdit)>,
    dag: ModuleDag,
    topo_rank: HashMap<String, usize>,
    file_records: BTreeMap<PathBuf, FileRecord>,
    header_buffers: BTreeMap<PathBuf, String>,
    consumers: BTreeMap<PathBuf, BTreeSet<PathBuf>>,
    skipped_sources: Vec<Diagnostic>,
    path_aliases: HashMap<PathBuf, PathBuf>,
    package_to_file: BTreeMap<String, PathBuf>,
    package_users: BTreeMap<String, BTreeSet<String>>,
    module_stubs: BTreeMap<String, StoredStub>,
    ilms: BTreeMap<String, LintIlm>,
    irs: BTreeMap<String, ModuleIr>,
    specialized_irs: BTreeMap<(String, u64), ModuleIr>,
    cached_diagnostics: HashMap<String, Vec<Diagnostic>>,
    vcilm_archives: BTreeMap<String, VcIlmArchive>,
    vhdl_files: Vec<PathBuf>,
    vhdl_file_hashes: HashMap<PathBuf, u64>,
    vhdl_entities: BTreeSet<String>,
    vhdl_result: VhdlAnalysisResult,
}

impl FileRecord {
    // The text hash alone still identifies editor revisions. Persistent ILMs
    // also depend on the precise preprocessor environment and header buffers.
    fn cache_hash(&self) -> u64 {
        self.content_hash ^ self.summary.preprocessor_hash.rotate_left(17)
    }
}

impl VeriCoreDb {
    /// Parses all configured source files, injects optional Liberty cell stubs/ILMs, constructs
    /// the [`ModuleDag`], and validates/populates the on-disk `Lint-ILM` cache in bottom-up
    /// topological order (using multi-core scoped worker threads when `jobs != 1` and there are
    /// at least 16 files).
    pub fn build_cold(config: DbConfig) -> Result<(Self, ColdBuildReport), DbError> {
        let start = Instant::now();
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let root_dir = resolve_base_dir(&cwd, &config.root_dir);

        let include_dir_strs: Vec<String> = config
            .include_dirs
            .iter()
            .map(|dir| {
                let resolved = resolve_against_root(&cwd, &root_dir, dir);
                resolved.to_string_lossy().into_owned()
            })
            .collect();

        let eff_jobs = if config.jobs == 0 {
            thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1)
        } else {
            config.jobs
        };

        let mut db = Self {
            config,
            include_dir_strs: include_dir_strs.clone(),
            session: SlangSession::new()?,
            main_session_files: HashSet::new(),
            unsaved_files: HashSet::new(),
            file_contents: BTreeMap::new(),
            leaf_layout: None,
            previous_unit: None,
            dag: ModuleDag::default(),
            topo_rank: HashMap::new(),
            file_records: BTreeMap::new(),
            header_buffers: BTreeMap::new(),
            consumers: BTreeMap::new(),
            skipped_sources: Vec::new(),
            path_aliases: HashMap::new(),
            package_to_file: BTreeMap::new(),
            package_users: BTreeMap::new(),
            module_stubs: BTreeMap::new(),
            ilms: BTreeMap::new(),
            irs: BTreeMap::new(),
            specialized_irs: BTreeMap::new(),
            cached_diagnostics: HashMap::new(),
            vcilm_archives: BTreeMap::new(),
            vhdl_files: Vec::new(),
            vhdl_file_hashes: HashMap::new(),
            vhdl_entities: BTreeSet::new(),
            vhdl_result: VhdlAnalysisResult::default(),
        };

        let defines = db.config.defines.clone();
        let inc_refs: Vec<&str> = include_dir_strs.iter().map(String::as_str).collect();
        let def_refs: Vec<&str> = defines.iter().map(String::as_str).collect();

        // Partition & deduplicate Verilog/SystemVerilog vs VHDL source file paths while recording
        // all lookup aliases. `.vhd`/`.vhdl` files are NEVER sent to Slang.
        let mut unique_files: Vec<PathBuf> = Vec::new();
        let mut unique_vhdl_files: Vec<PathBuf> = Vec::new();
        let mut seen_canon: HashSet<PathBuf> = HashSet::new();
        let mut seen_vhdl_canon: HashSet<PathBuf> = HashSet::new();

        for orig_path in db.config.source_files.clone() {
            let canonical = resolve_against_root(&cwd, &root_dir, &orig_path);
            db.path_aliases.insert(orig_path, canonical.clone());
            db.path_aliases.insert(canonical.clone(), canonical.clone());
            if let Ok(rel) = canonical.strip_prefix(&root_dir) {
                db.path_aliases.insert(rel.to_path_buf(), canonical.clone());
            }
            if classify_source_language(&canonical) == SourceLanguage::Vhdl {
                if seen_vhdl_canon.insert(canonical.clone()) {
                    unique_vhdl_files.push(canonical);
                }
            } else if seen_canon.insert(canonical.clone()) {
                unique_files.push(canonical);
            }
        }
        for orig_path in db.config.vhdl_files.clone() {
            let canonical = resolve_against_root(&cwd, &root_dir, &orig_path);
            db.path_aliases.insert(orig_path, canonical.clone());
            db.path_aliases.insert(canonical.clone(), canonical.clone());
            if let Ok(rel) = canonical.strip_prefix(&root_dir) {
                db.path_aliases.insert(rel.to_path_buf(), canonical.clone());
            }
            if seen_vhdl_canon.insert(canonical.clone()) {
                unique_vhdl_files.push(canonical);
            }
        }

        let use_parallel = eff_jobs > 1 && unique_files.len() >= PARALLEL_FILE_THRESHOLD;

        if use_parallel {
            for source in parallel_parse_files(&unique_files, &inc_refs, &def_refs, eff_jobs)? {
                db.register_source(source, false);
            }
        } else {
            for canonical in unique_files {
                let source = parse_source(&mut db.session, canonical, &inc_refs, &def_refs)?;
                db.register_source(source, true);
            }
        }

        // Inject pre-exported `.vcilm` formal interface abstractions (taking precedence over RTL
        // elaboration of the abstracted subsystem boundaries).
        db.inject_vcilm_archives();

        // Inject Liberty cell stubs & LintIlms BEFORE VHDL analysis so VHDL architectures
        // instantiating `.lib` cells or SV modules resolve exact port directions & widths.
        db.inject_liberty_cells();

        // Extract VHDL entities (built-in pure-Rust full-IR parser) and register their full
        // `ModuleIr`, `LintIlm`, and SV `ModuleStub`s immediately so Slang has every cross-language
        // stub. If optional `ghdl` is configured (and no custom JSON worker overrides entities),
        // defer `ghdl -a` to run IN PARALLEL with Slang Verilog/SV elaboration below!
        let deferred_ghdl = db.inject_vhdl_entities(&unique_vhdl_files, true)?;
        db.rebuild_dag();

        let waves = db.dag.bottom_up_waves();
        db.topo_rank = waves
            .iter()
            .flatten()
            .enumerate()
            .map(|(i, name)| (name.clone(), i))
            .collect();
        let mut cache_hits = 0usize;
        let mut cache_misses = 0usize;

        let ghdl_outcome = thread::scope(|scope| -> Result<_, DbError> {
            let ghdl_handle = deferred_ghdl.map(|(inputs, entities, pkg_files, cfg)| {
                scope.spawn(move || augment_vhdl_with_ghdl(&inputs, &entities, &pkg_files, &cfg))
            });

            if !use_parallel {
                for wave in &waves {
                    for module_name in wave {
                        if db.is_explicit_blackbox_module(module_name)
                            || db.is_abstracted_vcilm_module(module_name)
                            || db.is_vhdl_module(module_name)
                        {
                            continue;
                        }
                        let Some(file_path) = db.dag.module_to_file.get(module_name).cloned()
                        else {
                            continue;
                        };
                        if db.try_hit_cache(module_name, &file_path) {
                            cache_hits += 1;
                            continue;
                        }

                        cache_misses += 1;
                        let ir = db.elaborate_module_internal(module_name)?;
                        let ilm = ir.ilm.clone();
                        db.persist_ilm_record(module_name, &file_path, &ilm, &ir.diagnostics)?;
                        db.cached_diagnostics.remove(module_name);
                        db.ilms.insert(module_name.clone(), ilm);
                        db.irs.insert(module_name.clone(), ir);
                    }
                }
            } else {
                let (hits, misses) = db.elaborate_waves_parallel(&waves, eff_jobs)?;
                cache_hits = hits;
                cache_misses = misses;
            }

            Ok(ghdl_handle.and_then(|h| h.join().ok()))
        })?;

        if let Some((ghdl_diags, backend_used, degraded_reason)) = ghdl_outcome {
            db.vhdl_result.diagnostics.extend(ghdl_diags);
            db.vhdl_result.backend_used = backend_used;
            db.vhdl_result.degraded_reason = degraded_reason;
        }

        let report = ColdBuildReport {
            total_modules: db.dag.modules.len(),
            cache_hits,
            cache_misses,
            abstracted_modules: db.vcilm_archives.len(),
            vhdl_entities: db.vhdl_entities.len(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        };
        Ok((db, report))
    }

    fn register_source(&mut self, source: ParsedSource, in_main_session: bool) {
        match source {
            ParsedSource::Skipped(warning) => self.skipped_sources.push(warning),
            ParsedSource::Parsed(path, content, summary) => {
                let summary = *summary;
                if in_main_session {
                    self.main_session_files.insert(path.clone());
                }
                self.file_contents.insert(path.clone(), content);
                self.update_stubs_from_summary(&summary);
                self.file_records.insert(
                    path,
                    FileRecord {
                        path_str: summary.path.clone(),
                        content_hash: summary.content_hash,
                        summary,
                    },
                );
            }
        }
    }

    /// One coverage warning per opaque Verilog source, in deduplicated filelist order.
    #[must_use]
    pub fn skipped_sources(&self) -> &[Diagnostic] {
        &self.skipped_sources
    }

    fn inject_vcilm_archives(&mut self) {
        let archives = self.config.vcilm_archives.clone();
        for archive in archives {
            let name = archive.module_name.clone();
            let stub_text = archive.stub.to_sv_stub();
            let stub_text_hash = fnv1a_64(stub_text.as_bytes());
            self.module_stubs.insert(
                name.clone(),
                StoredStub {
                    module_name: name.clone(),
                    stub_text,
                    stub_text_hash,
                    stub: archive.stub.clone(),
                },
            );
            self.ilms.insert(name.clone(), archive.ilm.clone());
            self.vcilm_archives.insert(name, archive);
        }
    }

    fn effective_vhdl_config(&self, run_external: bool) -> VhdlConfig {
        let mut cfg = self.config.vhdl_config.clone();
        if cfg.cache_dir.is_none() {
            cfg.cache_dir = Some(self.config.cache_dir.clone());
        }
        if !run_external {
            cfg.enable_external_worker = false;
        }
        cfg
    }

    #[allow(clippy::type_complexity)]
    fn inject_vhdl_entities(
        &mut self,
        vhdl_paths: &[PathBuf],
        defer_ghdl: bool,
    ) -> Result<
        Option<(
            Vec<(PathBuf, String)>,
            Vec<vericore_vhdl::ExtractedVhdlEntity>,
            BTreeMap<String, String>,
            VhdlConfig,
        )>,
        DbError,
    > {
        if vhdl_paths.is_empty() {
            return Ok(None);
        }
        self.vhdl_files = vhdl_paths.to_vec();
        for p in vhdl_paths {
            let content = fs::read_to_string(p).map_err(|source| DbError::Io {
                path: p.clone(),
                source,
            })?;
            let h = fnv1a_64(content.as_bytes());
            self.vhdl_file_hashes.insert(p.clone(), h);
            self.file_contents.insert(p.clone(), content);
        }

        let full_cfg = self.effective_vhdl_config(true);
        let (worker_bin, ghdl_bin) = if full_cfg.enable_external_worker {
            resolve_vhdl_tool_paths(&full_cfg)
        } else {
            (None, None)
        };

        // When `ghdl` is the active external backend (no entity-overriding JSON worker), run pure
        // Rust extraction now and hand `ghdl -a` back to `build_cold` to overlap with Slang!
        if defer_ghdl && worker_bin.is_none() && ghdl_bin.is_some() {
            self.refresh_vhdl_entities_inner(false);
            let inputs: Vec<(PathBuf, String)> = self
                .vhdl_files
                .iter()
                .filter_map(|p| self.file_contents.get(p).map(|c| (p.clone(), c.clone())))
                .collect();
            return Ok(Some((
                inputs,
                self.vhdl_result.entities.clone(),
                self.vhdl_result.package_files.clone(),
                full_cfg,
            )));
        }

        self.refresh_vhdl_entities_inner(true);
        Ok(None)
    }

    /// Re-extracts all registered VHDL files against the latest in-memory file contents and
    /// external SV/Liberty/VCILM stubs, updating `module_stubs`, `ilms`, `irs`, and `vhdl_entities`.
    fn refresh_vhdl_entities_inner(&mut self, run_external: bool) {
        if self.vhdl_files.is_empty() {
            return;
        }
        let inputs: Vec<(PathBuf, String)> = self
            .vhdl_files
            .iter()
            .filter_map(|p| self.file_contents.get(p).map(|c| (p.clone(), c.clone())))
            .collect();

        // Collect all non-VHDL stubs (SV modules, Liberty cells, `.vcilm` abstracts) for cross-language
        // port resolution when a VHDL architecture instantiates a Verilog/SV or Liberty module.
        let external_stubs: Vec<ModuleStub> = self
            .module_stubs
            .values()
            .filter(|s| !self.vhdl_entities.contains(&s.module_name))
            .map(|s| s.stub.clone())
            .collect();

        // Remove stale VHDL IR/ILM/stub records before re-populating.
        for old_ent in std::mem::take(&mut self.vhdl_entities) {
            if !self.vcilm_archives.contains_key(&old_ent) {
                self.irs.remove(&old_ent);
                self.ilms.remove(&old_ent);
                self.module_stubs.remove(&old_ent);
            }
        }

        let cfg = self.effective_vhdl_config(run_external);
        let result = analyze_vhdl_files_with_stubs(&inputs, &external_stubs, &cfg);
        for ent in &result.entities {
            if self.vcilm_archives.contains_key(&ent.entity_name)
                || self.is_explicit_blackbox_module(&ent.entity_name)
            {
                continue;
            }
            if !self.module_stubs.contains_key(&ent.entity_name) {
                let stub_text = ent.stub.to_sv_stub();
                let stub_text_hash = fnv1a_64(stub_text.as_bytes());
                self.module_stubs.insert(
                    ent.entity_name.clone(),
                    StoredStub {
                        module_name: ent.entity_name.clone(),
                        stub_text,
                        stub_text_hash,
                        stub: ent.stub.clone(),
                    },
                );
            }
            self.ilms.insert(ent.entity_name.clone(), ent.ilm.clone());
            let mut ir = ent.ir.clone();
            self.filter_blackbox_diagnostics(&mut ir);
            self.irs.insert(ent.entity_name.clone(), ir);
            self.vhdl_entities.insert(ent.entity_name.clone());
        }
        self.vhdl_result = result;
    }

    fn is_vhdl_module(&self, module_name: &str) -> bool {
        self.vhdl_entities.contains(module_name)
    }

    fn reapply_vhdl_stubs(&mut self) {
        let entities = self.vhdl_result.entities.clone();
        for ent in entities {
            if self.vcilm_archives.contains_key(&ent.entity_name) {
                continue;
            }
            if !self.module_stubs.contains_key(&ent.entity_name) {
                let stub_text = ent.stub.to_sv_stub();
                let stub_text_hash = fnv1a_64(stub_text.as_bytes());
                self.module_stubs.insert(
                    ent.entity_name.clone(),
                    StoredStub {
                        module_name: ent.entity_name.clone(),
                        stub_text,
                        stub_text_hash,
                        stub: ent.stub,
                    },
                );
            }
            self.ilms.entry(ent.entity_name.clone()).or_insert(ent.ilm);
            self.irs.entry(ent.entity_name).or_insert(ent.ir);
        }
    }

    fn inject_liberty_cells(&mut self) {
        let Some(lib_db) = &self.config.lib_db else {
            return;
        };
        for (cell_name, cell) in &lib_db.cells {
            if !self.module_stubs.contains_key(cell_name) {
                let stub = cell.to_module_stub();
                let stub_text = stub.to_sv_stub();
                let stub_text_hash = fnv1a_64(stub_text.as_bytes());
                self.module_stubs.insert(
                    cell_name.clone(),
                    StoredStub {
                        module_name: cell_name.clone(),
                        stub_text,
                        stub_text_hash,
                        stub,
                    },
                );
            }
            if !self.ilms.contains_key(cell_name) {
                self.ilms.insert(cell_name.clone(), cell.to_lint_ilm());
            }
        }
    }

    fn is_abstracted_vcilm_module(&self, module_name: &str) -> bool {
        self.vcilm_archives.contains_key(module_name)
    }

    fn is_explicit_blackbox_module(&self, module_name: &str) -> bool {
        self.config
            .constraints
            .as_ref()
            .is_some_and(|c| c.is_blackbox(module_name))
    }

    fn filter_blackbox_diagnostics(&self, ir: &mut ModuleIr) {
        let Some(constraints) = &self.config.constraints else {
            return;
        };
        if constraints.blackboxes.is_empty() {
            return;
        }
        ir.diagnostics.retain(|d| {
            if d.code != "UnknownModule" {
                return true;
            }
            !constraints
                .blackboxes
                .iter()
                .any(|bbox| d.message.contains(&format!("'{bbox}'")))
        });
    }

    fn try_hit_cache(&mut self, module_name: &str, file_path: &Path) -> bool {
        let source_hash = self
            .file_records
            .get(file_path)
            .map(FileRecord::cache_hash)
            .unwrap_or(0);
        let expected_pkgs = self.compute_package_hashes_for_file(file_path);
        let (expected_children, all_children_ready) =
            self.compute_child_interface_hashes(module_name);

        if all_children_ready
            && let Some(cached_record) = try_load_valid_ilm(
                &self.config.cache_dir,
                module_name,
                0,
                source_hash,
                &expected_pkgs,
                &expected_children,
            )
        {
            self.ilms.insert(module_name.to_string(), cached_record.ilm);
            self.cached_diagnostics
                .insert(module_name.to_string(), cached_record.diagnostics);
            return true;
        }
        false
    }

    fn elaborate_waves_parallel(
        &mut self,
        waves: &[Vec<String>],
        eff_jobs: usize,
    ) -> Result<(usize, usize), DbError> {
        let mut cache_hits = 0usize;
        let mut cache_misses = 0usize;

        let num_workers = eff_jobs.max(1);
        let inc_refs: Vec<String> = self.include_dir_strs.clone();
        let defines: Vec<String> = self.config.defines.clone();

        // Temporarily move `file_contents` out so worker threads can borrow it read-only across
        // all waves with zero cloning while the main thread updates `self.ilms` and `self.irs`.
        let file_contents = std::mem::take(&mut self.file_contents);
        let file_contents_ref = &file_contents;
        let mut wave_error: Option<DbError> = None;

        thread::scope(|scope| {
            let (res_tx, res_rx) = mpsc::channel::<Result<(String, PathBuf, ModuleIr), DbError>>();
            let mut worker_txs: Vec<mpsc::Sender<ParallelElabTask>> =
                Vec::with_capacity(num_workers);

            for _ in 0..num_workers {
                let (job_tx, job_rx) = mpsc::channel::<ParallelElabTask>();
                let rtx = res_tx.clone();
                let incs = &inc_refs;
                let defs = &defines;
                worker_txs.push(job_tx);

                scope.spawn(move || {
                    let mut session = match SlangSession::new() {
                        Ok(s) => s,
                        Err(e) => {
                            while let Ok(task) = job_rx.recv() {
                                let _ = rtx.send(Err(DbError::Bridge(BridgeError::FfiError(
                                    format!("worker init failed for {}: {e}", task.module_name),
                                ))));
                            }
                            return;
                        }
                    };
                    let mut loaded: HashSet<PathBuf> = HashSet::new();
                    let inc_slices: Vec<&str> = incs.iter().map(String::as_str).collect();
                    let def_slices: Vec<&str> = defs.iter().map(String::as_str).collect();

                    while let Ok(task) = job_rx.recv() {
                        let res = (|| -> Result<(String, PathBuf, ModuleIr), DbError> {
                            // Ensure target file and needed package files are loaded in this worker's SlangSession.
                            if !loaded.contains(&task.target_file) {
                                let content =
                                    file_contents_ref.get(&task.target_file).ok_or_else(|| {
                                        DbError::UnknownFile(task.target_file.clone())
                                    })?;
                                let _ = session.upsert_file(
                                    &task.target_path_str,
                                    content,
                                    &inc_slices,
                                    &def_slices,
                                )?;
                                loaded.insert(task.target_file.clone());
                            }
                            let mut pkg_strs: Vec<&str> =
                                Vec::with_capacity(task.package_files.len());
                            for (pkg_path, pkg_str) in &task.package_files {
                                if !loaded.contains(pkg_path) {
                                    let content = file_contents_ref
                                        .get(pkg_path)
                                        .ok_or_else(|| DbError::UnknownFile(pkg_path.clone()))?;
                                    let _ = session.upsert_file(
                                        pkg_str,
                                        content,
                                        &inc_slices,
                                        &def_slices,
                                    )?;
                                    loaded.insert(pkg_path.clone());
                                }
                                pkg_strs.push(pkg_str.as_str());
                            }

                            let stub_inputs: Vec<ChildStubInput<'_>> = task
                                .child_stubs
                                .iter()
                                .map(|(m, txt, h)| ChildStubInput {
                                    module_name: m.as_str(),
                                    stub_text: txt.as_str(),
                                    stub_text_hash: *h,
                                })
                                .collect();

                            let ir = session.elaborate_module_sandbox(SandboxElabRequest {
                                target_module: &task.module_name,
                                target_file: &task.target_path_str,
                                package_files: &pkg_strs,
                                child_stubs: &stub_inputs,
                                param_overrides: &[],
                            })?;
                            Ok((task.module_name, task.target_file, ir))
                        })();
                        let _ = rtx.send(res);
                    }
                });
            }
            drop(res_tx);

            for wave in waves {
                let mut miss_tasks: Vec<ParallelElabTask> = Vec::new();
                for module_name in wave {
                    if self.is_explicit_blackbox_module(module_name)
                        || self.is_abstracted_vcilm_module(module_name)
                        || self.is_vhdl_module(module_name)
                    {
                        continue;
                    }
                    let Some(file_path) = self.dag.module_to_file.get(module_name).cloned() else {
                        continue;
                    };
                    if self.try_hit_cache(module_name, &file_path) {
                        cache_hits += 1;
                        continue;
                    }
                    cache_misses += 1;
                    match self.prepare_parallel_elab_task(module_name, &file_path) {
                        Ok(task) => miss_tasks.push(task),
                        Err(e) => {
                            wave_error = Some(e);
                            break;
                        }
                    }
                }
                if wave_error.is_some() {
                    break;
                }

                let pending = miss_tasks.len();
                for (idx, task) in miss_tasks.into_iter().enumerate() {
                    let _ = worker_txs[idx % num_workers].send(task);
                }

                let mut wave_results: Vec<(String, PathBuf, ModuleIr)> =
                    Vec::with_capacity(pending);
                for _ in 0..pending {
                    match res_rx.recv() {
                        Ok(Ok(item)) => wave_results.push(item),
                        Ok(Err(e)) => {
                            if wave_error.is_none() {
                                wave_error = Some(e);
                            }
                        }
                        Err(_) => {
                            if wave_error.is_none() {
                                wave_error = Some(DbError::Bridge(BridgeError::FfiError(
                                    "parallel elaboration worker terminated unexpectedly"
                                        .to_string(),
                                )));
                            }
                        }
                    }
                }
                if wave_error.is_some() {
                    break;
                }

                // Sort results deterministically by module name before persisting & inserting.
                wave_results.sort_by(|a, b| a.0.cmp(&b.0));
                for (module_name, file_path, mut ir) in wave_results {
                    self.filter_blackbox_diagnostics(&mut ir);
                    let ilm = ir.ilm.clone();
                    if let Err(e) =
                        self.persist_ilm_record(&module_name, &file_path, &ilm, &ir.diagnostics)
                    {
                        wave_error = Some(e);
                        break;
                    }
                    self.cached_diagnostics.remove(&module_name);
                    self.ilms.insert(module_name.clone(), ilm);
                    self.irs.insert(module_name, ir);
                }
                if wave_error.is_some() {
                    break;
                }
            }

            // Dropping worker_txs signals every worker thread to exit cleanly before scope joins.
            drop(worker_txs);
        });

        self.file_contents = file_contents;

        if let Some(err) = wave_error {
            return Err(err);
        }
        Ok((cache_hits, cache_misses))
    }

    fn prepare_parallel_elab_task(
        &self,
        module_name: &str,
        target_file: &Path,
    ) -> Result<ParallelElabTask, DbError> {
        let target_rec = self
            .file_records
            .get(target_file)
            .ok_or_else(|| DbError::UnknownFile(target_file.to_path_buf()))?;

        let (needed_pkg_files, excluded_modules) =
            self.collect_elab_packages_and_exclusions(target_file, target_rec);

        let package_files: Vec<(PathBuf, String)> = needed_pkg_files
            .iter()
            .filter_map(|p| {
                self.file_records
                    .get(p)
                    .map(|r| (p.clone(), r.path_str.clone()))
            })
            .collect();

        let mut child_stubs: Vec<(String, String, u64)> = Vec::new();
        let mut seen_stubs: HashSet<&str> = HashSet::new();
        for inst_mod in &target_rec.summary.instantiated_modules {
            let name = inst_mod.as_str();
            if excluded_modules.contains(name) || !seen_stubs.insert(name) {
                continue;
            }
            if let Some(stub) = self.module_stubs.get(name) {
                child_stubs.push((
                    stub.module_name.clone(),
                    stub.stub_text.clone(),
                    stub.stub_text_hash,
                ));
            }
        }

        Ok(ParallelElabTask {
            module_name: module_name.to_string(),
            target_file: target_file.to_path_buf(),
            target_path_str: target_rec.path_str.clone(),
            package_files,
            child_stubs,
        })
    }

    /// Incrementally applies an in-memory content edit to a registered source file.
    pub fn apply_file_edit(
        &mut self,
        path: &Path,
        new_content: &str,
    ) -> Result<EditReport, DbError> {
        let report = self.apply_edit(path, new_content, true, None, None)?;
        if let Some(canon) = self.resolve_registered_path(path)
            && self.unsaved_files.contains(&canon)
        {
            // A prior buffer edit already populated the IR. Persist it on save
            // without re-elaboration, including siblings sharing the file hash.
            if report.tier == EditTier::NoOp
                && let Some(record) = self.file_records.get(&canon)
            {
                for name in &record.summary.declared_modules {
                    if let Some(ir) = self.irs.get(name) {
                        self.persist_ilm_record(name, &canon, &ir.ilm, &ir.diagnostics)?;
                    }
                }
            }
            self.unsaved_files.remove(&canon);
        }
        Ok(report)
    }

    /// Keep transient editor revisions out of the on-disk cache.
    pub fn apply_buffer_edit(&mut self, path: &Path, text: &str) -> Result<EditReport, DbError> {
        self.apply_edit(path, text, false, None, None)
    }

    /// Superseded parses may be discarded until the DAG update begins. Once
    /// mutation starts, finish it so the next edit has a consistent baseline.
    pub fn apply_buffer_edit_cancellable(
        &mut self,
        path: &Path,
        text: &str,
        cancelled: &AtomicBool,
    ) -> Result<EditReport, DbError> {
        self.apply_edit(path, text, false, Some(cancelled), None)
    }

    /// Resolve headers Slang actually read, including nested includes outside
    /// the filelist. Do not treat arbitrary unregistered editor files as inputs.
    pub fn included_header(&self, path: &Path) -> Option<PathBuf> {
        if self.consumers.is_empty() && self.header_buffers.is_empty() {
            return None;
        }
        let path = canonical_or_lexical(path);
        (self.header_buffers.contains_key(&path) || self.consumers.contains_key(&path))
            .then_some(path)
    }

    /// A SourceManager owns immutable buffers. Replace the session when an
    /// included file changes and lazily reload only its consumers and imports.
    pub fn update_header(
        &mut self,
        path: &Path,
        text: Option<&str>,
    ) -> Result<Vec<PathBuf>, DbError> {
        let path = self
            .included_header(path)
            .ok_or_else(|| DbError::UnknownFile(path.into()))?;
        let mut buffers = self.header_buffers.clone();
        if let Some(text) = text {
            buffers.insert(path.clone(), text.to_owned());
        } else {
            buffers.remove(&path);
        }
        let mut session = SlangSession::new()?;
        for (name, contents) in &buffers {
            session.seed_header(&name.to_string_lossy(), contents)?;
        }
        self.session = session;
        self.main_session_files.clear();
        self.header_buffers = buffers;
        let mut files = BTreeSet::new();
        let targets = self.consumers.get(&path).cloned().unwrap_or_default();
        for file in targets {
            let src = self.file_contents[&file].clone();
            let report = self.apply_edit_inner(&file, &src, false, None, None, true)?;
            files.insert(file);
            for name in report.reelaborated_modules {
                if let Some(parent) = self.dag.module_to_file.get(&name) {
                    files.insert(parent.clone());
                }
            }
        }
        Ok(files.into_iter().collect())
    }

    fn apply_edit(
        &mut self,
        path: &Path,
        new_content: &str,
        persist: bool,
        cancelled: Option<&AtomicBool>,
        prepared: Option<PreparedEdit>,
    ) -> Result<EditReport, DbError> {
        self.apply_edit_inner(path, new_content, persist, cancelled, prepared, false)
    }

    fn apply_edit_inner(
        &mut self,
        path: &Path,
        new_content: &str,
        persist: bool,
        cancelled: Option<&AtomicBool>,
        prepared: Option<PreparedEdit>,
        header_changed: bool,
    ) -> Result<EditReport, DbError> {
        let start = Instant::now();
        let canonical = self
            .resolve_registered_path(path)
            .ok_or_else(|| DbError::UnknownFile(path.to_path_buf()))?;

        // Handle incremental edits to registered VHDL (`.vhd`/`.vhdl`) source files without
        // ever passing VHDL source text to Slang.
        if self.vhdl_file_hashes.contains_key(&canonical) {
            return self.apply_vhdl_file_edit(&canonical, new_content, start, persist);
        }

        // A registered Verilog file can lack a parse record when its initial contents
        // were opaque. Keep its warning until the editor supplies parseable text.
        let old_record = self.file_records.get(&canonical);
        let was_skipped = old_record.is_none();
        let unchanged = match old_record {
            Some(record) => fnv1a_64(new_content.as_bytes()) == record.content_hash,
            None => looks_binary(new_content.as_bytes()) || is_protected_file(new_content),
        };
        let obsolete = || cancelled.is_some_and(|flag| flag.load(Ordering::Acquire));
        let no_op = || EditReport {
            tier: EditTier::NoOp,
            reelaborated_modules: Vec::new(),
            dirty_cone_modules: Vec::new(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        };
        if (unchanged && !header_changed) || obsolete() {
            return Ok(no_op());
        }

        let inc_refs: Vec<&str> = self.include_dir_strs.iter().map(String::as_str).collect();
        let def_refs: Vec<&str> = self.config.defines.iter().map(String::as_str).collect();
        let path_str = canonical.to_string_lossy();
        let prepared = prepared.filter(|ready| {
            old_record.is_some_and(|old| old.content_hash == ready.baseline)
                && ready.summary.path == path_str
                && ready.summary.content_hash == fnv1a_64(new_content.as_bytes())
        });
        let detached = prepared.is_some();
        let mut staged = BTreeMap::new();
        let new_summary = if let Some(ready) = prepared {
            staged = ready.modules;
            for ir in staged.values_mut() {
                self.filter_blackbox_diagnostics(ir);
            }
            ready.summary
        } else {
            self.session
                .upsert_file(&path_str, new_content, &inc_refs, &def_refs)?
        };
        if obsolete() {
            self.main_session_files.remove(&canonical);
            return Ok(no_op());
        }
        let (old_declared_modules, old_declared_packages) = old_record
            .map(|record| {
                (
                    record.summary.declared_modules.clone(),
                    record.summary.declared_packages.clone(),
                )
            })
            .unwrap_or_default();
        let new_declared_modules = new_summary.declared_modules.clone();
        let new_declared_packages = new_summary.declared_packages.clone();

        let dependencies_changed = old_record.is_none_or(|old| {
            old.summary.declared_modules != new_summary.declared_modules
                || old.summary.declared_packages != new_summary.declared_packages
                || old.summary.instantiated_modules != new_summary.instantiated_modules
                || old.summary.module_children != new_summary.module_children
                || old.summary.referenced_packages != new_summary.referenced_packages
                || old.summary.includes != new_summary.includes
                || old.summary.module_packages != new_summary.module_packages
                || old.summary.unit_packages != new_summary.unit_packages
        });
        // A shared preprocessor change can require several elaborations even
        // though all headers and dependencies are intact. Stage those results
        // against the new syntax tree and allow cancellation between modules.
        // The committed DAG, file contents and IR remain untouched until then.
        if cancelled.is_some()
            && !dependencies_changed
            && new_declared_packages.is_empty()
            && new_declared_modules.len() > 1
            && old_record.is_some_and(|r| r.summary.module_stubs == new_summary.module_stubs)
            && new_declared_modules
                .iter()
                .all(|m| self.dag.module_to_file.get(m) == Some(&canonical))
        {
            self.main_session_files.insert(canonical.clone());
            for name in &new_declared_modules {
                let result = self.elaborate_module_internal(name);
                if result.is_err() || obsolete() {
                    self.main_session_files.remove(&canonical);
                    result?;
                    return Ok(no_op());
                }
                staged.insert(name.clone(), result?);
            }
        }

        if !persist {
            self.unsaved_files.insert(canonical.clone());
        }
        if was_skipped {
            self.skipped_sources
                .retain(|diag| diag.span.file != path_str);
        }
        if detached {
            self.main_session_files.remove(&canonical);
        } else {
            self.main_session_files.insert(canonical.clone());
        }
        if persist {
            self.unsaved_files.remove(&canonical);
        }
        let previous_text = self
            .file_contents
            .insert(canonical.clone(), new_content.to_owned());
        // Keep one displaced editor unit for undo. Move its IR, never clone
        // it. Sessions are tied to this DB configuration. External packages,
        // includes, stubs and partial ancestor results must not enter the cache.
        self.leaf_layout = None;
        self.previous_unit = None;
        let mut undo = None;
        if detached
            && !dependencies_changed
            && staged.len() == new_declared_modules.len()
            && let Some(text) = previous_text
            && (64 * 1024..=2 * 1024 * 1024).contains(&text.len())
            && new_summary.declared_packages.is_empty()
            && new_summary.referenced_packages.is_empty()
            && new_summary.includes.is_empty()
            && new_summary
                .instantiated_modules
                .iter()
                .all(|child| staged.contains_key(child))
            && let Some(old) = self.file_records.get(&canonical)
        {
            let mut rows = 0;
            if new_declared_modules.iter().all(|name| {
                self.dag.module_to_file.get(name) == Some(&canonical)
                    && staged.contains_key(name)
                    && self.irs.get(name).is_some_and(|ir| {
                        rows += ir.symbols.len()
                            + ir.references.len()
                            + ir.loads.len()
                            + ir.drivers.len()
                            + ir.instances.len();
                        rows <= 250_000
                            && ir
                                .instances
                                .iter()
                                .all(|c| staged.contains_key(&c.module_name))
                    })
            }) {
                undo = Some((
                    text,
                    PreparedEdit {
                        baseline: new_summary.content_hash,
                        summary: old.summary.clone(),
                        modules: BTreeMap::new(),
                    },
                ));
            }
        }

        // Capture old parents of modules previously declared in this file before DAG reconciliation.
        let mut old_parents_of_removed: BTreeSet<String> = BTreeSet::new();
        for old_mod in &old_declared_modules {
            if !new_declared_modules.contains(old_mod)
                && let Some(parents) = self.dag.parents.get(old_mod)
            {
                old_parents_of_removed.extend(parents.iter().cloned());
            }
        }

        // Remove stale stubs for modules that disappeared from this file.
        for old_mod in &old_declared_modules {
            self.specialized_irs.retain(|(m, _), _| m != old_mod);
            if !new_declared_modules.contains(old_mod) {
                self.module_stubs.remove(old_mod);
                self.ilms.remove(old_mod);
                self.irs.remove(old_mod);
                self.cached_diagnostics.remove(old_mod);
            }
        }

        // Rebase untouched siblings without repeating semantic analysis.
        if detached && let Some(old) = self.file_records.get(&canonical) {
            for (stub, span) in new_summary
                .module_stubs
                .iter()
                .zip(&new_summary.module_spans)
            {
                let name = &stub.module_name;
                if staged.contains_key(name) {
                    continue;
                }
                let Some(previous) = old
                    .summary
                    .module_stubs
                    .iter()
                    .position(|m| &m.module_name == name)
                    .and_then(|i| old.summary.module_spans.get(i))
                else {
                    continue;
                };
                let Some(ir) = self.irs.get_mut(name) else {
                    continue;
                };
                let delta = span.start_line as i32 - previous.start_line as i32;
                if delta != 0 {
                    ir.relocate(vericore_ir::span::LineShift {
                        file: &span.file,
                        canonical: &path_str,
                        after: previous.start_line - 1,
                        delta,
                    });
                    self.ilms.insert(name.clone(), ir.ilm.clone());
                }
            }
        }
        self.update_stubs_from_summary(&new_summary);
        self.inject_vcilm_archives();
        self.reapply_vhdl_stubs();
        self.inject_liberty_cells();
        self.file_records.insert(
            canonical.clone(),
            FileRecord {
                path_str: path_str.into_owned(),
                content_hash: new_summary.content_hash,
                summary: new_summary,
            },
        );
        if dependencies_changed {
            self.rebuild_dag();
        }

        // Package edits conservatively propagate as Tier2InterfaceChange across package dependents.
        if !old_declared_packages.is_empty() || !new_declared_packages.is_empty() {
            self.specialized_irs.clear();
            let mut seed_pkgs: BTreeSet<String> = BTreeSet::new();
            seed_pkgs.extend(old_declared_packages);
            seed_pkgs.extend(new_declared_packages);

            let mut seed_dirty = self.collect_transitive_package_dependents(&seed_pkgs);
            seed_dirty.extend(new_declared_modules);
            seed_dirty.extend(old_parents_of_removed);

            let reelaborated = self.reelaborate_dirty_cone(seed_dirty, persist)?;
            return Ok(EditReport {
                tier: EditTier::Tier2InterfaceChange,
                dirty_cone_modules: reelaborated.clone(),
                reelaborated_modules: reelaborated,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        // Even a replacement with no declarations must refresh file-level findings.
        let declared_changed = was_skipped || old_declared_modules != new_declared_modules;
        if new_declared_modules.is_empty() {
            let reelaborated = if old_parents_of_removed.is_empty() {
                Vec::new()
            } else {
                self.reelaborate_dirty_cone(old_parents_of_removed, persist)?
            };
            let tier = if declared_changed {
                EditTier::Tier2InterfaceChange
            } else {
                EditTier::Tier1BodyOnly
            };
            return Ok(EditReport {
                tier,
                dirty_cone_modules: reelaborated.clone(),
                reelaborated_modules: reelaborated,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let mut reelaborated = Vec::with_capacity(new_declared_modules.len());
        let mut tier2_triggers: BTreeSet<String> = old_parents_of_removed;
        let mut any_hash_changed = declared_changed;

        for mod_name in &new_declared_modules {
            let prev_ilm = self.ilms.get(mod_name).cloned();
            let ir = match staged.remove(mod_name) {
                Some(ir) => ir,
                None if detached && self.irs.contains_key(mod_name) => {
                    let ir = &self.irs[mod_name];
                    if persist {
                        self.persist_ilm_record(mod_name, &canonical, &ir.ilm, &ir.diagnostics)?;
                    }
                    continue;
                }
                None => self.elaborate_module_internal(mod_name)?,
            };
            let new_ilm = ir.ilm.clone();

            let changed = match &prev_ilm {
                Some(prev) => {
                    prev.interface_hash != new_ilm.interface_hash
                        || prev.summary_hash != new_ilm.summary_hash
                }
                None => true,
            };

            if changed {
                any_hash_changed = true;
                if let Some(parents) = self.dag.parents.get(mod_name) {
                    tier2_triggers.extend(parents.iter().cloned());
                }
            }

            if persist {
                self.persist_ilm_record(mod_name, &canonical, &new_ilm, &ir.diagnostics)?;
            }
            self.cached_diagnostics.remove(mod_name);
            self.ilms.insert(mod_name.clone(), new_ilm);
            let old = self.irs.insert(mod_name.clone(), ir);
            if let (Some((_, edit)), Some(previous)) = (&mut undo, old) {
                edit.modules.insert(mod_name.clone(), previous);
            }
            reelaborated.push(mod_name.clone());
        }

        if !any_hash_changed {
            self.previous_unit = undo;
            return Ok(EditReport {
                tier: EditTier::Tier1BodyOnly,
                dirty_cone_modules: reelaborated.clone(),
                reelaborated_modules: reelaborated,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        if !tier2_triggers.is_empty() {
            let parent_reelab = self.reelaborate_dirty_cone(tier2_triggers, persist)?;
            reelaborated.extend(parent_reelab);
        }

        Ok(EditReport {
            tier: EditTier::Tier2InterfaceChange,
            dirty_cone_modules: reelaborated.clone(),
            reelaborated_modules: reelaborated,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        })
    }

    /// Returns the current [`ModuleDag`].
    #[must_use]
    pub fn dag(&self) -> &ModuleDag {
        &self.dag
    }

    /// Returns the optional loaded Liberty [`LibDb`].
    #[must_use]
    pub fn lib_db(&self) -> Option<&LibDb> {
        self.config.lib_db.as_ref()
    }

    /// Returns the optional loaded SGDC/SDC [`ConstraintSet`].
    #[must_use]
    pub fn constraints(&self) -> Option<&ConstraintSet> {
        self.config.constraints.as_ref()
    }

    /// Returns configured explicit top module names.
    #[must_use]
    pub fn top_modules(&self) -> &[String] {
        &self.config.top_modules
    }

    /// Returns cached source text for a registered file path, if loaded.
    #[must_use]
    pub fn file_content(&self, path: &Path) -> Option<&str> {
        self.resolve_registered_path(path)
            .and_then(|c| self.file_contents.get(&c))
            .map(String::as_str)
    }

    /// Returns the cached or elaborated [`LintIlm`] for `module`.
    #[must_use]
    pub fn get_ilm(&self, module: &str) -> Option<&LintIlm> {
        self.ilms.get(module)
    }

    /// Returns the full in-memory [`ModuleIr`] for `module` if elaborated during this session.
    #[must_use]
    pub fn get_ir(&self, module: &str) -> Option<&ModuleIr> {
        self.irs.get(module)
    }

    /// Returns the full [`ModuleIr`] for `module`, lazily elaborating it on demand if it was
    /// restored from on-disk `Lint-ILM` cache during warm restart.
    pub fn ensure_ir(&mut self, module: &str) -> Result<Option<&ModuleIr>, DbError> {
        if !self.dag.modules.contains(module)
            || self.is_explicit_blackbox_module(module)
            || self.is_abstracted_vcilm_module(module)
        {
            return Ok(None);
        }
        if !self.irs.contains_key(module) {
            if self.is_vhdl_module(module) {
                return Ok(None);
            }
            let ir = self.elaborate_module_internal(module)?;
            self.ilms.insert(module.to_string(), ir.ilm.clone());
            self.irs.insert(module.to_string(), ir);
        }
        Ok(self.irs.get(module))
    }

    /// Returns all loaded `.vcilm` formal interface abstraction archives keyed by module name.
    #[must_use]
    pub fn vcilm_archives(&self) -> &BTreeMap<String, VcIlmArchive> {
        &self.vcilm_archives
    }

    /// Returns per-feedthrough combinational logic depth weights collected from all loaded
    /// `.vcilm` archives, ready to pass to `vericore_graph::GraphBuildOptions::feedthrough_depths`.
    #[must_use]
    pub fn vcilm_feedthrough_depths(&self) -> BTreeMap<(String, String, String), u8> {
        let mut out = BTreeMap::new();
        for archive in self.vcilm_archives.values() {
            for d in &archive.feedthrough_depths {
                let weight = d.max_comb_depth.clamp(1, 127) as u8;
                out.insert(
                    (
                        archive.module_name.clone(),
                        d.in_port.clone(),
                        d.out_port.clone(),
                    ),
                    weight,
                );
            }
        }
        out
    }

    /// Returns the optional VHDL extraction result produced during `build_cold`.
    #[must_use]
    pub fn vhdl_result(&self) -> &VhdlAnalysisResult {
        &self.vhdl_result
    }

    /// Returns the stored [`ModuleStub`] descriptor for `module`, if available.
    #[must_use]
    pub fn module_stub(&self, module: &str) -> Option<ModuleStub> {
        self.module_stubs.get(module).map(|s| s.stub.clone())
    }

    /// Finds every hierarchical instance path (e.g., `top.u_sub0`, `top.u_sub1`) where
    /// `target_module` is instantiated across `irs` starting from `top_modules`.
    #[must_use]
    pub fn collect_instance_paths(
        target_module: &str,
        irs: &BTreeMap<String, ModuleIr>,
        top_modules: &[String],
    ) -> Vec<String> {
        let roots: Vec<String> = if top_modules.is_empty() {
            let mut instantiated: BTreeSet<&str> = BTreeSet::new();
            for ir in irs.values() {
                for c in &ir.instances {
                    if c.module_name != ir.module_name {
                        instantiated.insert(c.module_name.as_str());
                    }
                }
            }
            let r: Vec<String> = irs
                .keys()
                .filter(|m| !instantiated.contains(m.as_str()))
                .cloned()
                .collect();
            if r.is_empty() {
                irs.keys().cloned().collect()
            } else {
                r
            }
        } else {
            top_modules
                .iter()
                .filter(|m| irs.contains_key(*m))
                .cloned()
                .collect()
        };

        let mut found = BTreeSet::new();
        for root in roots {
            let mut stack = HashSet::new();
            collect_instance_paths_rec(&root, &root, target_module, irs, &mut stack, &mut found);
        }
        found.into_iter().collect()
    }

    /// Returns all cached or elaborated [`LintIlm`] summaries indexed by module name (including
    /// technology cells injected from `.libdb`).
    #[must_use]
    pub fn all_ilms(&self) -> &BTreeMap<String, LintIlm> {
        &self.ilms
    }

    /// Returns all in-memory [`ModuleIr`] payloads elaborated in this session.
    #[must_use]
    pub fn all_irs(&self) -> &BTreeMap<String, ModuleIr> {
        &self.irs
    }

    /// Returns all registered package-name to file-path mappings.
    #[must_use]
    pub fn package_files(&self) -> &BTreeMap<String, PathBuf> {
        &self.package_to_file
    }

    /// Returns empty-body [`vericore_ir::ModuleStub`] descriptors for direct children of `module`
    /// (for populating process-isolated Tier-3 formal sandboxes).
    #[must_use]
    pub fn child_module_stubs(&self, module: &str) -> Vec<vericore_ir::ModuleStub> {
        let Some(children) = self.dag.children.get(module) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for child_name in children {
            if child_name == module {
                continue;
            }
            if let Some(stored) = self.module_stubs.get(child_name) {
                out.push(vericore_ir::ModuleStub {
                    module_name: stored.module_name.clone(),
                    parameters: Vec::new(),
                    ports: Vec::new(),
                    raw_header_sv: Some(stored.stub_text.clone()),
                });
            }
        }
        out
    }

    /// Returns canonical paths of loaded sources, excluding opaque files with no source text.
    #[must_use]
    pub fn file_paths(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self.file_records.keys().cloned().collect();
        for vp in &self.vhdl_files {
            if !self.file_records.contains_key(vp) {
                out.push(vp.clone());
            }
        }
        out
    }

    /// Resolves `path` against registered file aliases/canonical paths.
    #[must_use]
    pub fn resolve_path(&self, path: &Path) -> Option<PathBuf> {
        self.resolve_registered_path(path)
    }

    /// Returns cumulative bridge cache and sandbox elaboration counters.
    #[must_use]
    pub fn bridge_metrics(&self) -> BridgeMetrics {
        self.session.metrics()
    }

    /// Borrow the diagnostics for a canonical SV file without scanning unrelated modules.
    pub fn file_diagnostics(&self, path: &Path) -> impl Iterator<Item = &Diagnostic> {
        self.file_records.get(path).into_iter().flat_map(|record| {
            let modules = record
                .summary
                .declared_modules
                .iter()
                .filter_map(|name| self.irs.get(name))
                .flat_map(|ir| &ir.diagnostics);
            record.summary.diagnostics.iter().chain(modules)
        })
    }

    /// Borrow parser and elaboration diagnostics without copying warnings or deduplicating.
    /// A diagnostic can occur in both a file summary and one or more elaborated modules.
    pub fn raw_diagnostics(&self) -> impl Iterator<Item = &Diagnostic> {
        let parsed = self
            .file_records
            .values()
            .flat_map(|rec| &rec.summary.diagnostics);
        let elaborated = self
            .dag
            .modules
            .iter()
            .filter_map(|name| {
                self.irs
                    .get(name)
                    .map(|ir| &ir.diagnostics)
                    .or_else(|| self.cached_diagnostics.get(name))
            })
            .flatten();
        self.skipped_sources
            .iter()
            .chain(parsed)
            .chain(elaborated)
            .chain(&self.vhdl_result.diagnostics)
    }

    /// Collects all file-level and module-level diagnostics, including cached diagnostics
    /// and files with no recoverable module, in deterministic order.
    #[must_use]
    pub fn collect_diagnostics(&self) -> Vec<Diagnostic> {
        let mut seen = HashSet::new();
        self.raw_diagnostics()
            .filter(|d| {
                seen.insert((
                    &d.span.file,
                    d.span.start_line,
                    d.span.start_col,
                    &d.code,
                    &d.message,
                ))
            })
            .cloned()
            .collect()
    }

    fn ensure_file_in_main_session(&mut self, canonical: &Path) -> Result<(), DbError> {
        if self.main_session_files.contains(canonical) {
            return Ok(());
        }
        let rec = self
            .file_records
            .get(canonical)
            .ok_or_else(|| DbError::UnknownFile(canonical.to_path_buf()))?;
        let path_str = rec.path_str.clone();
        let content = self
            .file_contents
            .get(canonical)
            .cloned()
            .ok_or_else(|| DbError::UnknownFile(canonical.to_path_buf()))?;
        let inc_refs: Vec<&str> = self.include_dir_strs.iter().map(String::as_str).collect();
        let def_refs: Vec<&str> = self.config.defines.iter().map(String::as_str).collect();
        let _ = self
            .session
            .upsert_file(&path_str, &content, &inc_refs, &def_refs)?;
        self.main_session_files.insert(canonical.to_path_buf());
        Ok(())
    }

    fn resolve_registered_path(&self, path: &Path) -> Option<PathBuf> {
        // Aliases include every configured source and its canonical path, even if
        // the source was skipped before a parse record could be created.
        if let Some(canon) = self.path_aliases.get(path) {
            return Some(canon.clone());
        }

        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let root_dir = resolve_base_dir(&cwd, &self.config.root_dir);
        let candidate = resolve_against_root(&cwd, &root_dir, path);
        if let Some(canon) = self.path_aliases.get(&candidate) {
            return Some(canon.clone());
        }

        let cwd_cand = canonical_or_lexical(&absolutize_with_base(&cwd, path));
        if let Some(canon) = self.path_aliases.get(&cwd_cand) {
            return Some(canon.clone());
        }

        let root_cand = canonical_or_lexical(&absolutize_with_base(&root_dir, path));
        self.path_aliases.get(&root_cand).cloned()
    }

    fn apply_vhdl_file_edit(
        &mut self,
        canonical: &Path,
        new_content: &str,
        start: Instant,
        persist: bool,
    ) -> Result<EditReport, DbError> {
        let new_hash = fnv1a_64(new_content.as_bytes());
        if self.vhdl_file_hashes.get(canonical).copied() == Some(new_hash) {
            return Ok(EditReport {
                tier: EditTier::NoOp,
                reelaborated_modules: Vec::new(),
                dirty_cone_modules: Vec::new(),
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let old_mods: Vec<String> = self
            .dag
            .file_to_modules
            .get(canonical)
            .cloned()
            .unwrap_or_default();

        // Snapshot ALL VHDL entities (not only those declared directly in `canonical`) so edits to
        // package-only VHDL files detect every downstream entity whose interface, port widths,
        // internal widths, symbols, or diagnostics changed!
        let prev_vhdl_entities = self.vhdl_entities.clone();
        let prev_all_ilms: HashMap<String, LintIlm> = prev_vhdl_entities
            .iter()
            .filter_map(|m| self.ilms.get(m).cloned().map(|ilm| (m.clone(), ilm)))
            .collect();
        let prev_all_irs: HashMap<String, ModuleIr> = prev_vhdl_entities
            .iter()
            .filter_map(|m| self.irs.get(m).cloned().map(|ir| (m.clone(), ir)))
            .collect();
        let prev_all_parents: HashMap<String, BTreeSet<String>> = prev_vhdl_entities
            .iter()
            .map(|m| {
                (
                    m.clone(),
                    self.dag.parents.get(m).cloned().unwrap_or_default(),
                )
            })
            .collect();
        let mut pkg_names_in_file: BTreeSet<String> = self
            .package_to_file
            .iter()
            .filter(|(_, p)| p.as_path() == canonical)
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();

        self.vhdl_file_hashes
            .insert(canonical.to_path_buf(), new_hash);
        self.file_contents
            .insert(canonical.to_path_buf(), new_content.to_string());
        // Live incremental editor edits stay strictly on the sub-millisecond pure-Rust VHDL
        // engine (never re-spawning external `ghdl -a` on keystrokes!).
        self.refresh_vhdl_entities_inner(false);
        self.inject_vcilm_archives();
        self.inject_liberty_cells();
        self.rebuild_dag();

        for (k, p) in &self.package_to_file {
            if p.as_path() == canonical {
                pkg_names_in_file.insert(k.to_ascii_lowercase());
            }
        }
        let is_pkg_file = !pkg_names_in_file.is_empty();

        let new_mods: Vec<String> = self
            .dag
            .file_to_modules
            .get(canonical)
            .cloned()
            .unwrap_or_default();

        let mut any_hash_changed = old_mods != new_mods;
        let mut tier2_triggers: BTreeSet<String> = BTreeSet::new();
        let mut affected_vhdl: BTreeSet<String> = new_mods.iter().cloned().collect();

        let all_vhdl_names: BTreeSet<String> = prev_vhdl_entities
            .union(&self.vhdl_entities)
            .cloned()
            .collect();

        for m in &all_vhdl_names {
            let iface_changed = match (prev_all_ilms.get(m), self.ilms.get(m)) {
                (Some(prev), Some(curr)) => {
                    prev.interface_hash != curr.interface_hash
                        || prev.summary_hash != curr.summary_hash
                }
                _ => true,
            };
            let ir_changed = prev_all_irs.get(m) != self.irs.get(m);

            if iface_changed {
                any_hash_changed = true;
                if self.vhdl_entities.contains(m) {
                    affected_vhdl.insert(m.clone());
                }
                if let Some(ps) = prev_all_parents.get(m) {
                    tier2_triggers.extend(ps.iter().cloned());
                }
                if let Some(ps) = self.dag.parents.get(m) {
                    tier2_triggers.extend(ps.iter().cloned());
                }
            } else if ir_changed && self.vhdl_entities.contains(m) {
                affected_vhdl.insert(m.clone());
            }
        }

        // For package-only VHDL edits, also include every VHDL consumer whose source references any
        // package defined in `canonical` so LSP symbol/hover spans stay synchronized even when
        // only package comments/line positions shifted.
        if is_pkg_file {
            for m in &self.vhdl_entities {
                if let Some(mfile) = self.dag.module_to_file.get(m)
                    && let Some(src) = self.file_contents.get(mfile)
                {
                    let lower = src.to_ascii_lowercase();
                    if pkg_names_in_file.iter().any(|pkg| lower.contains(pkg)) {
                        affected_vhdl.insert(m.clone());
                    }
                }
            }
        }

        let mut reelaborated: Vec<String> = affected_vhdl.into_iter().collect();
        if any_hash_changed && !tier2_triggers.is_empty() {
            let parent_reelab = self.reelaborate_dirty_cone(tier2_triggers, persist)?;
            for m in parent_reelab {
                if !reelaborated.contains(&m) {
                    reelaborated.push(m);
                }
            }
        }

        Ok(EditReport {
            tier: if any_hash_changed {
                EditTier::Tier2InterfaceChange
            } else {
                EditTier::Tier1BodyOnly
            },
            dirty_cone_modules: reelaborated.clone(),
            reelaborated_modules: reelaborated,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        })
    }

    fn update_stubs_from_summary(&mut self, summary: &FileParseSummary) {
        for stub in &summary.module_stubs {
            let stub_text = stub.to_sv_stub();
            let stub_text_hash = fnv1a_64(stub_text.as_bytes());
            self.module_stubs.insert(
                stub.module_name.clone(),
                StoredStub {
                    module_name: stub.module_name.clone(),
                    stub_text,
                    stub_text_hash,
                    stub: stub.clone(),
                },
            );
        }
    }

    fn rebuild_dag(&mut self) {
        let mut dag = ModuleDag::default();
        let mut pkg_to_file = BTreeMap::new();
        self.consumers.clear();
        self.package_users.clear();

        for (file_path, rec) in &self.file_records {
            for header in &rec.summary.includes {
                self.consumers
                    .entry(canonical_or_lexical(Path::new(header)))
                    .or_default()
                    .insert(file_path.clone());
            }
            for pkg in &rec.summary.declared_packages {
                pkg_to_file.insert(pkg.clone(), file_path.clone());
                for dependency in &rec.summary.referenced_packages {
                    self.package_users
                        .entry(dependency.clone())
                        .or_default()
                        .insert(pkg.clone());
                }
            }

            if !rec.summary.declared_modules.is_empty() {
                dag.file_to_modules
                    .insert(file_path.clone(), rec.summary.declared_modules.clone());
            }

            for mod_name in &rec.summary.declared_modules {
                dag.modules.insert(mod_name.clone());
                dag.module_to_file
                    .insert(mod_name.clone(), file_path.clone());
                dag.children.entry(mod_name.clone()).or_default();
                dag.parents.entry(mod_name.clone()).or_default();

                for inst_mod in rec
                    .summary
                    .module_children
                    .get(mod_name)
                    .unwrap_or(&rec.summary.instantiated_modules)
                {
                    if inst_mod == mod_name {
                        continue;
                    }
                    dag.children
                        .entry(mod_name.clone())
                        .or_default()
                        .insert(inst_mod.clone());
                    dag.parents
                        .entry(inst_mod.clone())
                        .or_default()
                        .insert(mod_name.clone());
                }

                let local = rec.summary.module_packages.get(mod_name);
                for pkg in rec
                    .summary
                    .unit_packages
                    .iter()
                    .chain(local.unwrap_or(&rec.summary.referenced_packages))
                {
                    dag.package_dependents
                        .entry(pkg.clone())
                        .or_default()
                        .insert(mod_name.clone());
                }
            }
        }

        // Register first-class VHDL entities & packages into the unified DAG.
        for (pkg_name, pkg_file_str) in &self.vhdl_result.package_files {
            let p = PathBuf::from(pkg_file_str);
            let canon = self.resolve_registered_path(&p).unwrap_or(p);
            pkg_to_file.entry(pkg_name.clone()).or_insert(canon);
        }
        for ent in &self.vhdl_result.entities {
            if !self.vhdl_entities.contains(&ent.entity_name) {
                continue;
            }
            let p = PathBuf::from(&ent.source_file);
            let file_path = self.resolve_registered_path(&p).unwrap_or(p);
            dag.file_to_modules
                .entry(file_path.clone())
                .or_default()
                .push(ent.entity_name.clone());
            dag.modules.insert(ent.entity_name.clone());
            dag.module_to_file
                .insert(ent.entity_name.clone(), file_path);
            dag.children.entry(ent.entity_name.clone()).or_default();
            dag.parents.entry(ent.entity_name.clone()).or_default();

            for child_mod in &ent.child_entities {
                if child_mod == &ent.entity_name {
                    continue;
                }
                dag.children
                    .entry(ent.entity_name.clone())
                    .or_default()
                    .insert(child_mod.clone());
                dag.parents
                    .entry(child_mod.clone())
                    .or_default()
                    .insert(ent.entity_name.clone());
            }
        }

        self.package_to_file = pkg_to_file;
        self.dag = dag;
        self.topo_rank.clear();
    }

    fn collect_transitive_package_dependents(
        &self,
        seed_packages: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut affected_pkgs: BTreeSet<String> = seed_packages.clone();
        let mut queue: Vec<String> = seed_packages.iter().cloned().collect();
        while let Some(pkg) = queue.pop() {
            for dependent in self.package_users.get(&pkg).into_iter().flatten() {
                if affected_pkgs.insert(dependent.clone()) {
                    queue.push(dependent.clone());
                }
            }
        }

        let mut dependents = BTreeSet::new();
        for pkg in &affected_pkgs {
            if let Some(mods) = self.dag.package_dependents.get(pkg) {
                dependents.extend(mods.iter().cloned());
            }
        }
        dependents
    }

    fn collect_referenced_packages_transitive(&self, seed_file: &Path) -> BTreeSet<String> {
        let mut pkgs = BTreeSet::new();
        let mut visited_files: HashSet<PathBuf> = HashSet::new();
        let mut stack: Vec<PathBuf> = vec![seed_file.to_path_buf()];

        while let Some(f) = stack.pop() {
            if !visited_files.insert(f.clone()) {
                continue;
            }
            if let Some(rec) = self.file_records.get(&f) {
                for pkg in &rec.summary.referenced_packages {
                    if pkgs.insert(pkg.clone())
                        && let Some(pkg_file) = self.package_to_file.get(pkg)
                    {
                        stack.push(pkg_file.clone());
                    }
                }
            }
        }
        pkgs
    }

    fn compute_package_hashes_for_file(&self, file_path: &Path) -> BTreeMap<String, u64> {
        let mut hashes = BTreeMap::new();
        for pkg in self.collect_referenced_packages_transitive(file_path) {
            let hash = self
                .package_to_file
                .get(&pkg)
                .and_then(|pf| self.file_records.get(pf))
                .map_or_else(|| fnv1a_64(MISSING_PKG_SENTINEL), FileRecord::cache_hash);
            hashes.insert(pkg, hash);
        }
        hashes
    }

    fn compute_child_interface_hashes(&self, module_name: &str) -> (BTreeMap<String, u64>, bool) {
        let mut hashes = BTreeMap::new();
        let mut all_ready = true;
        let parent_file = self.dag.module_to_file.get(module_name);
        if let Some(children) = self.dag.children.get(module_name) {
            for child in children {
                if child == module_name {
                    continue;
                }
                // Modules declared in the same source file are already covered by `source_content_hash`
                // and elaborated directly without stubbing; excluding them avoids artificial same-file
                // cycles that prevent 100% warm-cache hits on multi-module files.
                if parent_file.is_some() && self.dag.module_to_file.get(child) == parent_file {
                    continue;
                }
                if !self.dag.modules.contains(child) {
                    // Include Liberty cell interface hash if present so `.lib` updates invalidate cache.
                    if let Some(lib_ilm) = self.ilms.get(child) {
                        hashes.insert(child.clone(), lib_ilm.interface_hash);
                    }
                    continue;
                }
                if self.is_explicit_blackbox_module(child) {
                    continue;
                }
                if let Some(child_ilm) = self.ilms.get(child) {
                    hashes.insert(child.clone(), child_ilm.interface_hash);
                } else {
                    all_ready = false;
                }
            }
        }
        (hashes, all_ready)
    }

    fn persist_ilm_record(
        &self,
        module_name: &str,
        file_path: &Path,
        ilm: &LintIlm,
        diagnostics: &[Diagnostic],
    ) -> Result<(), DbError> {
        let source_content_hash = self
            .file_records
            .get(file_path)
            .map(FileRecord::cache_hash)
            .unwrap_or(0);
        let package_hashes = self.compute_package_hashes_for_file(file_path);
        let (child_interface_hashes, _) = self.compute_child_interface_hashes(module_name);

        let record = CachedIlmRecord {
            schema_version: LINT_ILM_SCHEMA_VERSION,
            source_content_hash,
            package_hashes,
            child_interface_hashes,
            ilm: ilm.clone(),
            diagnostics: diagnostics.to_vec(),
        };
        write_ilm_record_atomic(&self.config.cache_dir, module_name, ilm.param_hash, &record)
    }

    fn collect_elab_packages_and_exclusions<'a>(
        &'a self,
        target_file: &Path,
        target_rec: &'a FileRecord,
    ) -> (BTreeSet<PathBuf>, HashSet<&'a str>) {
        let mut needed_pkg_files: BTreeSet<PathBuf> = BTreeSet::new();
        let mut pkg_queue: Vec<String> = target_rec.summary.referenced_packages.clone();

        for inst_mod in &target_rec.summary.instantiated_modules {
            if let Some(child_file) = self.dag.module_to_file.get(inst_mod)
                && let Some(child_rec) = self.file_records.get(child_file)
            {
                pkg_queue.extend(child_rec.summary.referenced_packages.iter().cloned());
            }
        }

        let mut seen_pkgs: HashSet<String> = HashSet::new();
        while let Some(pkg) = pkg_queue.pop() {
            if !seen_pkgs.insert(pkg.clone()) {
                continue;
            }
            if let Some(pkg_file) = self.package_to_file.get(&pkg) {
                if pkg_file != target_file {
                    needed_pkg_files.insert(pkg_file.clone());
                }
                if let Some(pkg_rec) = self.file_records.get(pkg_file) {
                    pkg_queue.extend(pkg_rec.summary.referenced_packages.iter().cloned());
                }
            }
        }

        let mut excluded_modules: HashSet<&'a str> = HashSet::new();
        for m in &target_rec.summary.declared_modules {
            excluded_modules.insert(m.as_str());
        }
        for pkg_file in &needed_pkg_files {
            if let Some(pkg_rec) = self.file_records.get(pkg_file) {
                for m in &pkg_rec.summary.declared_modules {
                    excluded_modules.insert(m.as_str());
                }
            }
        }

        (needed_pkg_files, excluded_modules)
    }

    /// Elaborates (or fetches from memo cache) a parameter-specialized [`ModuleIr`] for
    /// `module_name` using `param_overrides` (`(param_name, sv_literal_value)` pairs).
    ///
    /// Returns `Ok(None)` if `module_name` is not an RTL module in this DB or if specialization
    /// fails to resolve ports cleanly (allowing callers to safely fall back to the default IR).
    pub fn elaborate_specialized(
        &mut self,
        module_name: &str,
        param_overrides: &[(String, String)],
    ) -> Result<Option<ModuleIr>, DbError> {
        if param_overrides.is_empty() {
            return self.ensure_ir(module_name).map(|o| o.cloned());
        }
        if !self.dag.module_to_file.contains_key(module_name)
            || self.is_explicit_blackbox_module(module_name)
            || self.is_abstracted_vcilm_module(module_name)
            || self.is_vhdl_module(module_name)
        {
            return Ok(None);
        }
        let param_hash = hash_param_overrides(param_overrides);
        let cache_key = (module_name.to_string(), param_hash);
        if let Some(cached) = self.specialized_irs.get(&cache_key) {
            return Ok(Some(cached.clone()));
        }

        let borrowed: Vec<(&str, &str)> = param_overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let Ok(ir) = self.elaborate_module_internal_with_params(module_name, &borrowed) else {
            return Ok(None);
        };
        let default_had_ports = self
            .ilms
            .get(module_name)
            .is_some_and(|ilm| !ilm.ports.is_empty());
        if default_had_ports && ir.ilm.ports.is_empty() {
            return Ok(None);
        }
        self.specialized_irs.insert(cache_key, ir.clone());
        Ok(Some(ir))
    }

    /// Builds parameter-specialized `(graph_irs, graph_ilms)` maps for cross-module graph analysis.
    ///
    /// For any child instance carrying `param_overrides`, elaborates (and memoizes) the unique
    /// specialized variant up to `max_specs` total specializations, rewriting that child's
    /// `module_name` inside the returned `graph_irs` copy to `<orig>$p_<hash>` so parameterized
    /// `generate if` blocks (e.g. bypass vs registered pipeline stages) match actual call sites.
    pub fn specialized_graph_inputs(
        &mut self,
        base_irs: &BTreeMap<String, ModuleIr>,
        max_specs: usize,
    ) -> (BTreeMap<String, ModuleIr>, BTreeMap<String, LintIlm>) {
        let mut graph_irs = base_irs.clone();
        let mut graph_ilms = self.ilms.clone();
        for (key, ir) in self.specialization_overlay(base_irs, max_specs) {
            graph_ilms.insert(key.clone(), ir.ilm.clone());
            graph_irs.insert(key, ir);
        }
        (graph_irs, graph_ilms)
    }

    /// Only return rewritten parents and reachable variants. Keep the same
    /// deterministic traversal and cap as a cold build, including generate.
    pub fn specialization_overlay(
        &mut self,
        base_irs: &BTreeMap<String, ModuleIr>,
        max_specs: usize,
    ) -> BTreeMap<String, ModuleIr> {
        let mut graph_irs = BTreeMap::new();
        let mut queue: VecDeque<String> = base_irs
            .iter()
            .filter(|(_, ir)| ir.instances.iter().any(|c| !c.param_overrides.is_empty()))
            .map(|(name, _)| name.clone())
            .collect();
        let mut spec_count: usize = 0;

        while let Some(mod_key) = queue.pop_front() {
            let child_specs: Vec<_> = {
                let Some(ir) = graph_irs.get(&mod_key).or_else(|| base_irs.get(&mod_key)) else {
                    continue;
                };
                ir.instances
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| {
                        !c.param_overrides.is_empty() && base_irs.contains_key(&c.module_name)
                    })
                    .map(|(idx, c)| (idx, c.module_name.clone(), c.param_overrides.clone()))
                    .collect()
            };

            let mut rewrites: Vec<(usize, String)> = Vec::new();
            for (idx, child_mod, overrides) in child_specs {
                let phash = hash_param_overrides(&overrides);
                let spec_key = format!("{child_mod}$p_{phash:016x}");
                if !graph_irs.contains_key(&spec_key) && !base_irs.contains_key(&spec_key) {
                    if spec_count >= max_specs {
                        continue;
                    }
                    if let Ok(Some(spec_ir)) = self.elaborate_specialized(&child_mod, &overrides) {
                        graph_irs.insert(spec_key.clone(), spec_ir);
                        queue.push_back(spec_key.clone());
                        spec_count += 1;
                    } else {
                        continue;
                    }
                }
                rewrites.push((idx, spec_key));
            }

            if !rewrites.is_empty() {
                let ir = graph_irs
                    .entry(mod_key.clone())
                    .or_insert_with(|| base_irs[&mod_key].clone());
                for (idx, spec_key) in rewrites {
                    if let Some(child) = ir.instances.get_mut(idx) {
                        child.module_name = spec_key;
                    }
                }
            }
        }

        graph_irs
    }

    fn elaborate_module_internal(&mut self, module_name: &str) -> Result<ModuleIr, DbError> {
        self.elaborate_module_internal_with_params(module_name, &[])
    }

    fn elaborate_module_internal_with_params(
        &mut self,
        module_name: &str,
        param_overrides: &[(&str, &str)],
    ) -> Result<ModuleIr, DbError> {
        let target_file = self
            .dag
            .module_to_file
            .get(module_name)
            .cloned()
            .ok_or_else(|| {
                DbError::Bridge(BridgeError::FfiError(format!(
                    "module '{module_name}' not mapped to any source file"
                )))
            })?;

        // Ensure target & package files are loaded in main `self.session` (needed after parallel cold build).
        self.ensure_file_in_main_session(&target_file)?;
        let needed_pkg_paths: Vec<PathBuf> = {
            let target_rec = self
                .file_records
                .get(&target_file)
                .ok_or_else(|| DbError::UnknownFile(target_file.clone()))?;
            let (pkgs, _) = self.collect_elab_packages_and_exclusions(&target_file, target_rec);
            pkgs.into_iter().collect()
        };
        for pkg_path in &needed_pkg_paths {
            self.ensure_file_in_main_session(pkg_path)?;
        }

        let target_rec = self
            .file_records
            .get(&target_file)
            .ok_or_else(|| DbError::UnknownFile(target_file.clone()))?;

        let (needed_pkg_files, excluded_modules) =
            self.collect_elab_packages_and_exclusions(&target_file, target_rec);

        let package_file_strs: Vec<&str> = needed_pkg_files
            .iter()
            .filter_map(|p| self.file_records.get(p).map(|r| r.path_str.as_str()))
            .collect();

        let mut stub_inputs: Vec<ChildStubInput<'_>> = Vec::new();
        let mut seen_stubs: HashSet<&str> = HashSet::new();
        for inst_mod in &target_rec.summary.instantiated_modules {
            let name = inst_mod.as_str();
            if excluded_modules.contains(name) || !seen_stubs.insert(name) {
                continue;
            }
            if let Some(stub) = self.module_stubs.get(name) {
                stub_inputs.push(ChildStubInput {
                    module_name: stub.module_name.as_str(),
                    stub_text: stub.stub_text.as_str(),
                    stub_text_hash: stub.stub_text_hash,
                });
            }
        }

        let mut ir = self.session.elaborate_module_sandbox(SandboxElabRequest {
            target_module: module_name,
            target_file: target_rec.path_str.as_str(),
            package_files: &package_file_strs,
            child_stubs: &stub_inputs,
            param_overrides,
        })?;
        self.filter_blackbox_diagnostics(&mut ir);
        Ok(ir)
    }

    fn reelaborate_dirty_cone(
        &mut self,
        seed_modules: BTreeSet<String>,
        persist: bool,
    ) -> Result<Vec<String>, DbError> {
        if self.topo_rank.is_empty() {
            self.topo_rank = self
                .dag
                .bottom_up_order()
                .into_iter()
                .enumerate()
                .map(|(i, name)| (name, i))
                .collect();
        }
        let mut heap: BinaryHeap<Reverse<(usize, String)>> = BinaryHeap::new();
        let mut scheduled: HashSet<String> = HashSet::new();

        for mod_name in seed_modules {
            if let Some(&rank) = self.topo_rank.get(&mod_name)
                && scheduled.insert(mod_name.clone())
            {
                heap.push(Reverse((rank, mod_name)));
            }
        }

        let mut reelaborated = Vec::new();
        let mut refreshed_vhdl = false;
        while let Some(Reverse((_, mod_name))) = heap.pop() {
            if self.is_explicit_blackbox_module(&mod_name)
                || self.is_abstracted_vcilm_module(&mod_name)
            {
                continue;
            }
            if self.is_vhdl_module(&mod_name) {
                if !refreshed_vhdl {
                    self.refresh_vhdl_entities_inner(false);
                    refreshed_vhdl = true;
                }
                reelaborated.push(mod_name);
                continue;
            }
            let Some(file_path) = self.dag.module_to_file.get(&mod_name).cloned() else {
                continue;
            };
            let prev_ilm = self.ilms.get(&mod_name).cloned();
            let ir = self.elaborate_module_internal(&mod_name)?;
            let new_ilm = ir.ilm.clone();

            let changed = match &prev_ilm {
                Some(prev) => {
                    prev.interface_hash != new_ilm.interface_hash
                        || prev.summary_hash != new_ilm.summary_hash
                }
                None => true,
            };

            if persist {
                self.persist_ilm_record(&mod_name, &file_path, &new_ilm, &ir.diagnostics)?;
            }
            self.cached_diagnostics.remove(&mod_name);
            self.specialized_irs.retain(|(m, _), _| m != &mod_name);
            self.ilms.insert(mod_name.clone(), new_ilm);
            self.irs.insert(mod_name.clone(), ir);
            reelaborated.push(mod_name.clone());

            if changed && let Some(parents) = self.dag.parents.get(&mod_name) {
                for parent in parents {
                    if let Some(&rank) = self.topo_rank.get(parent)
                        && scheduled.insert(parent.clone())
                    {
                        heap.push(Reverse((rank, parent.clone())));
                    }
                }
            }
        }

        Ok(reelaborated)
    }

    /// Returns the expected on-disk `Lint-ILM` cache file path for `module_name` (`param_hash = 0`).
    #[must_use]
    pub fn ilm_record_path(&self, module_name: &str) -> PathBuf {
        ilm_cache_path(&self.config.cache_dir, module_name, 0)
    }
}

enum ParsedSource {
    Parsed(PathBuf, String, Box<FileParseSummary>),
    Skipped(Diagnostic),
}

fn parse_source(
    session: &mut SlangSession,
    path: PathBuf,
    inc_refs: &[&str],
    def_refs: &[&str],
) -> Result<ParsedSource, DbError> {
    // Keep OS read failures fatal. Only content classification can skip a source.
    let bytes = fs::read(&path).map_err(|source| DbError::Io {
        path: path.clone(),
        source,
    })?;
    let path_str = path.to_string_lossy();
    let skip = |reason: &str| {
        Ok(ParsedSource::Skipped(Diagnostic {
            code: "VC-L1-SOURCE-SKIPPED".to_owned(),
            severity: DiagSeverity::Warning,
            message: format!(
                "Skipped Verilog source ({reason}). Its contents were not analyzed. Supply a stub or SGDC blackbox for unresolved IP."
            ),
            span: SourceSpan::synthetic(path_str.as_ref()),
            hier_path: None,
            source: "vericore-db".to_owned(),
        }))
    };
    let Ok(content) = String::from_utf8(bytes) else {
        return skip("invalid UTF-8, possibly encrypted or using another encoding");
    };
    if looks_binary(content.as_bytes()) {
        return skip("binary data, possibly encrypted");
    }
    if is_protected_file(&content) {
        return skip("protected Verilog envelope");
    }
    let summary = session.upsert_file(&path_str, &content, inc_refs, def_refs)?;
    Ok(ParsedSource::Parsed(path, content, Box::new(summary)))
}

fn looks_binary(bytes: &[u8]) -> bool {
    // Slang must not receive embedded NULs. For other ASCII controls, require both
    // a minimum count and density so a stray character won't hide a syntax error.
    if bytes.contains(&0) {
        return true;
    }
    let prefix = &bytes[..bytes.len().min(8192)];
    let controls = prefix
        .iter()
        .filter(|b| matches!(b, 1..=8 | 14..=31 | 127))
        .count();
    controls >= 4 && controls * 20 >= prefix.len()
}

// Only skip a complete standalone envelope. Leave mixed plaintext/protected RTL to Slang.
fn is_protected_file(content: &str) -> bool {
    let mut lines = content
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"));
    let Some(first) = lines.next() else {
        return false;
    };
    let end: &[&str] = if first == "`protected" {
        &["`endprotected"]
    } else if first
        .split_ascii_whitespace()
        .eq(["`pragma", "protect", "begin_protected"])
    {
        &["`pragma", "protect", "end_protected"]
    } else {
        return false;
    };
    lines.any(|line| line.split_ascii_whitespace().eq(end.iter().copied()))
        && lines.next().is_none()
}

fn collect_instance_paths_rec(
    hier: &str,
    module_name: &str,
    target_module: &str,
    irs: &BTreeMap<String, ModuleIr>,
    active_stack: &mut HashSet<String>,
    out: &mut BTreeSet<String>,
) {
    if !active_stack.insert(module_name.to_string()) {
        return;
    }
    if let Some(ir) = irs.get(module_name) {
        for child in &ir.instances {
            let clean_child = child
                .module_name
                .split("$p_")
                .next()
                .unwrap_or(&child.module_name);
            let child_hier = format!("{hier}.{}", child.instance_name);
            if clean_child == target_module {
                out.insert(child_hier.clone());
            }
            if irs.contains_key(&child.module_name) {
                collect_instance_paths_rec(
                    &child_hier,
                    &child.module_name,
                    target_module,
                    irs,
                    active_stack,
                    out,
                );
            }
        }
    }
    active_stack.remove(module_name);
}

fn hash_param_overrides(overrides: &[(String, String)]) -> u64 {
    let mut sorted: Vec<(&str, &str)> = overrides
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted.sort_unstable();
    let mut buf = Vec::new();
    for (k, v) in sorted {
        buf.extend_from_slice(k.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(v.as_bytes());
        buf.push(0);
    }
    fnv1a_64(&buf)
}

fn parallel_parse_files(
    unique_files: &[PathBuf],
    inc_refs: &[&str],
    def_refs: &[&str],
    eff_jobs: usize,
) -> Result<Vec<ParsedSource>, DbError> {
    let workers = eff_jobs.min(unique_files.len()).max(1);
    let chunk_size = unique_files.len().div_ceil(workers);

    let chunk_results: Vec<Result<Vec<ParsedSource>, DbError>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for chunk in unique_files.chunks(chunk_size) {
            handles.push(scope.spawn(move || -> Result<Vec<ParsedSource>, DbError> {
                let mut session = SlangSession::new()?;
                let mut out = Vec::with_capacity(chunk.len());
                for canonical in chunk {
                    out.push(parse_source(
                        &mut session,
                        canonical.clone(),
                        inc_refs,
                        def_refs,
                    )?);
                }
                Ok(out)
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(DbError::Bridge(BridgeError::FfiError(
                        "parallel parse worker panicked".to_string(),
                    )))
                })
            })
            .collect()
    });

    let mut merged = Vec::with_capacity(unique_files.len());
    for res in chunk_results {
        merged.extend(res?);
    }
    Ok(merged)
}

fn resolve_base_dir(cwd: &Path, dir: &Path) -> PathBuf {
    let abs = absolutize_with_base(cwd, dir);
    canonical_or_lexical(&abs)
}

fn resolve_against_root(cwd: &Path, root_dir: &Path, path: &Path) -> PathBuf {
    let candidate = if path.is_absolute() || path.exists() {
        absolutize_with_base(cwd, path)
    } else {
        root_dir.join(path)
    };
    canonical_or_lexical(&candidate)
}

fn absolutize_with_base(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_workspace(name: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "vericore_db_unit_{name}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    #[test]
    fn header_overlays_and_disk_cache_follow_active_nested_includes() {
        let root = temp_workspace("headers");
        let header = root.join("width.svh");
        let file = root.join("top.sv");
        fs::write(&header, "`define W 4\n").unwrap();
        fs::write(root.join("common.svh"), "`include \"width.svh\"\n").unwrap();
        fs::write(&file, "`ifdef USE_HEADER\n`include \"common.svh\"\n`else\n`define W 1\n`endif\nmodule top(input logic [`W-1:0] a); endmodule\n").unwrap();
        let other = root.join("other.sv");
        fs::write(&other, "module other; endmodule\n").unwrap();
        let mut cfg = DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join("cache"),
            source_files: vec![file.clone(), other],
            include_dirs: vec![root.clone()],
            defines: vec!["USE_HEADER".into()],
            ..Default::default()
        };
        let (mut db, _) = VeriCoreDb::build_cold(cfg.clone()).unwrap();
        let width = |db: &VeriCoreDb| db.get_ilm("top").unwrap().ports[0].width;
        assert_eq!(width(&db), 4);
        assert_eq!(
            db.update_header(&header, Some("`define W 8\n")).unwrap(),
            [file]
        );
        assert_eq!(width(&db), 8);
        db.update_header(&header, None).unwrap();
        assert_eq!(width(&db), 4);
        fs::write(&header, "`define W 12\n").unwrap();
        let (db, report) = VeriCoreDb::build_cold(cfg.clone()).unwrap();
        assert_eq!(report.cache_hits, 1);
        assert_eq!(width(&db), 12);
        cfg.defines.clear();
        let (db, _) = VeriCoreDb::build_cold(cfg).unwrap();
        assert_eq!(width(&db), 1);
        assert!(db.included_header(&header).is_none());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn preview_recognizes_only_declarations_inside_the_unchanged_prefix() {
        let root = temp_workspace("omitted_nets");
        let path = root.join("top.sv");
        let source = format!(
            "module top(input wire a, n6, output wire y);\nwire carried = a, n16 = a;\nwire stranded_suffix = a;\n{}\nwire x = a;\nassign y = x;\nwire later = a;\nendmodule\n",
            " ".repeat(64 * 1024)
        );
        fs::write(&path, &source).unwrap();
        let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join("cache"),
            source_files: vec![path.clone()],
            ..Default::default()
        })
        .unwrap();
        db.ensure_ir("top").unwrap();
        let preview = |name: &str| {
            db.preview_window(
                &path,
                &source.replace("wire x = a;", &format!("wire x = {name};")),
            )
        };
        let (window, errors) = preview("carried").unwrap();
        assert!(!window.contains("wire carried"));
        assert!(errors.is_empty());
        // An unrelated substring or a declaration after the window is
        // insufficient evidence. Both wait for full resolution.
        assert!(preview("stranded").is_none());
        // Slang suggests n6 for n16 in the truncated module. Only the
        // actual spelling in the unchanged declaration may resolve a name.
        let (_, errors) = preview("n16").unwrap();
        assert!(errors.is_empty());
        assert!(preview("n26").is_none());
        assert!(preview("n26 ^ missing_net").is_none());
        assert!(preview("later").is_none());
        let (_, errors) = preview("missing_net").unwrap();
        assert!(
            errors
                .iter()
                .any(|d| d.code == "UndeclaredIdentifier" && d.span.start_line == 5)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn leaf_rewires_preserve_cold_ir_and_stale_edits_are_rejected() {
        let root = temp_workspace("leaf_ir");
        let path = root.join("leaf.sv");
        let mut src = String::from(
            "module leaf(input logic clk, a, b, spare, output logic y);\nwire c = a;\nwire prod; assign prod = a & b;\n",
        );
        for i in (0..4200).rev() {
            let left = if i * 2 + 1 < 4200 {
                format!("n{}", i * 2 + 1)
            } else {
                "a".to_owned()
            };
            let right = if i * 2 + 2 < 4200 {
                format!("n{}", i * 2 + 2)
            } else {
                "b".to_owned()
            };
            src.push_str(&format!("wire n{i} = {left} ^ {right};\n"));
        }
        src.push_str("always_ff @(posedge clk) y <= n0 ^ c ^ prod;\nendmodule\n");
        fs::write(&path, &src).unwrap();
        let config = DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join("cache"),
            source_files: vec![path.clone()],
            ..Default::default()
        };
        let (mut db, _) = VeriCoreDb::build_cold(config.clone()).unwrap();
        db.ensure_ir("leaf").unwrap();
        let attempt = |db: &mut VeriCoreDb, text: &str| db.prepare_leaf_edit(&path, text);
        let stale = src.replace("n1 ^ n2", "a | b");
        let pending = attempt(&mut db, &stale).expect("initial edit");
        let pasted = src.replace(
            "wire prod;",
            "wire extra = spare ^ a;\nwire other = extra ^ c;\nwire prod;",
        );
        for text in [
            src.replace("n1 ^ n2", "a | c"),
            src.replace("n3 ^ n4", "a"),
            src.replace("n1 ^ n2", "(a | b) ^ c"),
            src.replace("n1 ^ n2", "n0 ^ c"),
            src.replace("n1 ^ n2", "spare ^ clk"),
            src.replace("n1 ^ n2", "a | b"),
            src.replace("prod = a & b", "prod = a ^ c"),
            src.replace("n1 ^ n2", "a | b").replace("n3 ^ n4", "b ^ c"),
            src.clone(),
            pasted.clone(),
            pasted.replace("n1 ^ n2", "a ^ other"),
            pasted.clone(),
            src.replace("n1 ^ n2", "a ^ c"),
            pasted.replace("n3 ^ n4", "a").replace("n1 ^ n2", "b"),
            src.clone(),
            src.replace("wire prod;", "\nwire prod;"),
            src.clone(),
        ] {
            let change = attempt(&mut db, &text).expect("eligible rewire");
            db.accept_leaf_edit(&path, &text, &change, false)
                .unwrap()
                .unwrap();
            assert!(
                db.accept_leaf_edit(&path, &stale, &pending, false)
                    .unwrap()
                    .is_none()
            );
            let mut cold = SlangSession::new().unwrap();
            let file = path.to_str().unwrap();
            let summary = cold.upsert_file(file, &text, &[], &[]).unwrap();
            let expected = cold
                .elaborate_module_sandbox(SandboxElabRequest {
                    target_module: "leaf",
                    target_file: file,
                    package_files: &[],
                    child_stubs: &[],
                    param_overrides: &[],
                })
                .unwrap();
            let live = db.get_ir("leaf").unwrap();
            assert_eq!(live.diagnostics, expected.diagnostics);
            assert!(live.drivers == expected.drivers);
            assert!(live.loads == expected.loads);
            assert!(live.references == expected.references);
            assert!(live == &expected);
            assert_eq!(db.file_records[&path].content_hash, summary.content_hash);
            assert_eq!(
                db.file_records[&path].summary.module_spans,
                summary.module_spans
            );
        }
        for text in [
            src.replace("wire c = a;\n", ""),
            src.replace("wire c = a;\n", "").replace("n3 ^ n4", "b ^ c"),
            src.replace("wire prod; assign prod = a & b;\n", "")
                .replace("n3 ^ n4", "a"),
            src.replace("wire c = a;", "wire n0 = a;\nwire c = a;"),
            src.replace("wire c = a;", "wire hidden = unknown;\nwire c = a;"),
            src.replace("n1 ^ n2", "unknown | a"),
            src.replace("n1 ^ n2", "n1 ^ |"),
            src.replace("n1 ^ n2", "a ^ b | c"),
            src.replace("n1 ^ n2", "a; wire injected = b"),
            src.replace("n1 ^ n2", "a\n | b"),
            src.replace("n3 ^ n4", "n0 & c"),
            src.replace("wire n0", "wire [1:0] n0"),
            src.replace("a & b", "`TEST"),
            src.replace("n0 ^ c ^ prod", "a ^ b"),
        ] {
            assert!(attempt(&mut db, &text).is_none());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn preview_keeps_both_edits_around_an_unchanged_block() {
        let root = temp_workspace("distant_edits");
        let path = root.join("top.sv");
        let middle = (0..4000)
            .map(|i| format!("wire net{i} = a;\n"))
            .collect::<String>();
        let source = format!(
            "module top(input wire a, b, output wire y);\nwire first = a;\n{middle}wire last = b;\nassign y = last;\nendmodule\n"
        );
        fs::write(&path, &source).unwrap();
        let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join("cache"),
            source_files: vec![path.clone()],
            ..Default::default()
        })
        .unwrap();
        db.ensure_ir("top").unwrap();
        let edited = source
            .replace("wire first = a;", "wire extra = a;\nwire first = b;")
            .replace("last = b", "last = net3999");
        let (window, errors) = db.preview_window(&path, &edited).unwrap();
        assert!(errors.is_empty());
        assert!(window.contains("wire extra = a;\nwire first = b;"));
        assert!(!window.contains("wire net3999"));
        assert_eq!(window.lines().nth(4003), Some("wire last = net3999;"));
        // A third edit in the middle cannot be elided, and neither can
        // a changed declaration needed to resolve the final assignment.
        assert!(
            db.preview_window(&path, &edited.replace("net2000 = a", "net2000 = b"))
                .is_none()
        );
        assert!(
            db.preview_window(&path, &edited.replace("net3999 = a", "gone = a"))
                .is_none()
        );
        assert!(
            db.preview_window(&path, &edited.replace("first = b", "first = net3999"))
                .is_none()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn transitive_imports_follow_package_dependency_changes() {
        let root = temp_workspace("pkg_users");
        let base = root.join("base.sv");
        let mid = root.join("mid.sv");
        let design = root.join("consumer.sv");
        fs::write(&base, "package base; parameter W=4; endpackage").unwrap();
        fs::write(&mid, "package mid; parameter W=base::W; endpackage").unwrap();
        fs::write(
            &design,
            "module consumer(input logic [mid::W-1:0] a); endmodule",
        )
        .unwrap();
        let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join("cache"),
            source_files: vec![base.clone(), mid.clone(), design],
            ..Default::default()
        })
        .unwrap();
        let edit = db
            .apply_buffer_edit(&base, "package base; parameter W=8; endpackage")
            .unwrap();
        assert_eq!(edit.reelaborated_modules, ["consumer"]);
        assert_eq!(db.get_ilm("consumer").unwrap().ports[0].width, 8);
        db.apply_buffer_edit(&mid, "package mid; parameter W=5; endpackage")
            .unwrap();
        let edit = db
            .apply_buffer_edit(&base, "package base; parameter W=9; endpackage")
            .unwrap();
        assert!(edit.reelaborated_modules.is_empty());
        assert_eq!(db.get_ilm("consumer").unwrap().ports[0].width, 5);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn package_edits_skip_independent_siblings() {
        let root = temp_workspace("pkg_scope");
        let pkg = root.join("pkg.sv");
        let file = root.join("design.sv");
        fs::write(&pkg, "package p; parameter W = 4; endpackage\n").unwrap();
        fs::write(
            &file,
            "module a(input logic [p::W-1:0] x); endmodule\nmodule b; endmodule\n",
        )
        .unwrap();
        let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
            root_dir: root.clone(),
            cache_dir: root.join("cache"),
            source_files: vec![pkg.clone(), file],
            ..Default::default()
        })
        .unwrap();
        let report = db
            .apply_buffer_edit(&pkg, "package p; parameter W = 8; endpackage\n")
            .unwrap();
        assert_eq!(report.reelaborated_modules, ["a"]);
        assert_eq!(db.get_ilm("a").unwrap().ports[0].width, 8);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn opaque_source_detection_preserves_plaintext_and_mixed_rtl() {
        assert!(looks_binary(b"\x01\x02\x03\x04abc"));
        assert!(!looks_binary(
            "// 中文注释\r\n\tmodule m; endmodule\n".as_bytes()
        ));
        assert!(!looks_binary(b"module m;\x01 endmodule"));
        assert!(is_protected_file("`protected\nopaque\n`endprotected\n"));
        let envelope = "`pragma  protect\tbegin_protected\nopaque\n`pragma protect end_protected";
        assert!(is_protected_file(envelope));
        assert!(!is_protected_file(&format!(
            "module m;\n{envelope}\nendmodule"
        )));
        assert!(!is_protected_file(&format!(
            "{envelope}\nmodule m; endmodule"
        )));
        assert!(!is_protected_file(
            "`pragma protect begin_protected\nmodule ???"
        ));
    }

    #[test]
    fn skipped_source_recovers_in_memory_and_reelaborates_parent() {
        let ws = temp_workspace("recover_ip");
        let ip = ws.join("ip.v");
        fs::write(&ip, [0xff, 0x00]).unwrap();
        fs::write(ws.join("other.v"), [0xff]).unwrap();
        fs::write(ws.join("top.sv"), "module top; ip u_ip(); endmodule\n").unwrap();
        let (mut db, _) = VeriCoreDb::build_cold(DbConfig {
            root_dir: ws.clone(),
            cache_dir: ws.join(".cache"),
            source_files: vec![ip.clone(), ws.join("other.v"), ws.join("top.sv")],
            ..DbConfig::default()
        })
        .unwrap();
        let alias = Path::new("ip.v");
        assert_eq!(db.resolve_path(alias), Some(ip.clone()));
        assert_eq!(db.file_content(alias), None);
        for opaque in ["\0binary", "`protected\nopaque\n`endprotected\n"] {
            assert_eq!(
                db.apply_file_edit(alias, opaque).unwrap().tier,
                EditTier::NoOp
            );
            assert_eq!(db.skipped_sources().len(), 2);
        }

        let stub = "module ip; endmodule\n";
        let edit = db.apply_file_edit(alias, stub).unwrap();
        assert_eq!(edit.tier, EditTier::Tier2InterfaceChange);
        assert_eq!(edit.reelaborated_modules, ["ip", "top"]);
        assert_eq!(db.file_content(&ip), Some(stub));
        assert_eq!(db.skipped_sources().len(), 1);
        assert!(db.skipped_sources()[0].span.file.ends_with("other.v"));
        assert!(
            !db.collect_diagnostics()
                .iter()
                .any(|d| d.code == "UnknownModule")
        );
        assert_eq!(db.apply_file_edit(&ip, stub).unwrap().tier, EditTier::NoOp);
        let _ = fs::remove_dir_all(ws);
    }

    #[test]
    fn dag_bottom_up_handles_cycles_without_panicking() {
        let mut dag = ModuleDag::default();
        dag.modules.insert("a".to_string());
        dag.modules.insert("b".to_string());
        dag.modules.insert("top".to_string());

        dag.children
            .insert("a".to_string(), ["b".to_string()].into());
        dag.children
            .insert("b".to_string(), ["a".to_string()].into());
        dag.children
            .insert("top".to_string(), ["a".to_string()].into());

        dag.parents
            .insert("b".to_string(), ["a".to_string()].into());
        dag.parents
            .insert("a".to_string(), ["b".to_string(), "top".to_string()].into());

        let order = dag.bottom_up_order();
        assert_eq!(order.len(), 3);
        let pos_a = order.iter().position(|m| m == "a").expect("a present");
        let pos_top = order.iter().position(|m| m == "top").expect("top present");
        assert!(pos_a < pos_top);
    }

    #[test]
    fn unknown_file_and_noop_and_dag_reconcile() {
        let ws = temp_workspace("reconcile");
        let leaf_a = ws.join("leaf_a.sv");
        let leaf_b = ws.join("leaf_b.sv");
        let top = ws.join("top.sv");

        fs::write(
            &leaf_a,
            "module leaf_a(input logic clk, input logic d, output logic q);\n  always_ff @(posedge clk) q <= d;\nendmodule\n",
        )
        .unwrap();
        fs::write(
            &leaf_b,
            "module leaf_b(input logic clk, input logic d, output logic q);\n  always_ff @(posedge clk) q <= ~d;\nendmodule\n",
        )
        .unwrap();
        let top_v1 = "module top(input logic clk, input logic d, output logic q);\n  leaf_a u_a(.clk(clk), .d(d), .q(q));\nendmodule\n";
        fs::write(&top, top_v1).unwrap();

        let cfg = DbConfig {
            root_dir: ws.clone(),
            cache_dir: ws.join(".cache"),
            source_files: vec![leaf_a.clone(), leaf_b.clone(), top.clone()],
            include_dirs: vec![],
            defines: vec![],
            ..DbConfig::default()
        };

        let (mut db, cold) = VeriCoreDb::build_cold(cfg).expect("cold build");
        assert_eq!(cold.total_modules, 3);
        assert_eq!(cold.cache_misses, 3);
        assert!(db.dag().children["top"].contains("leaf_a"));
        assert!(!db.dag().children["top"].contains("leaf_b"));

        let err = db
            .apply_file_edit(Path::new("does_not_exist.sv"), "module x; endmodule")
            .expect_err("unknown file must error");
        assert!(matches!(err, DbError::UnknownFile(_)));

        let noop = db.apply_file_edit(&top, top_v1).expect("noop edit");
        assert_eq!(noop.tier, EditTier::NoOp);
        assert!(noop.reelaborated_modules.is_empty());

        let top_v2 = "module top(input logic clk, input logic d, output logic q);\n  logic w;\n  leaf_b u_b(.clk(clk), .d(d), .q(w));\n  assign q = w;\nendmodule\n";
        let _rep = db.apply_file_edit(&top, top_v2).expect("reconcile edit");
        assert!(!db.dag().children["top"].contains("leaf_a"));
        assert!(db.dag().children["top"].contains("leaf_b"));
        assert!(db.dag().parents["leaf_b"].contains("top"));
        assert!(!db.dag().parents["leaf_a"].contains("top"));

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn collect_diagnostics_preserves_errors_across_warm_cache_and_zero_module_files() {
        use vericore_ir::DiagSeverity;

        let ws_broken = temp_workspace("cached_broken");
        let broken_sv = ws_broken.join("broken.sv");
        fs::write(
            &broken_sv,
            "module broken(\n  input logic a,\n  output logic y\n);\n  assign y = missing_signal;\nendmodule\n",
        )
        .unwrap();

        let cfg_broken = DbConfig {
            root_dir: ws_broken.clone(),
            cache_dir: ws_broken.join(".cache"),
            source_files: vec![broken_sv],
            include_dirs: vec![],
            defines: vec![],
            ..DbConfig::default()
        };

        let (db_cold, cold_rep) = VeriCoreDb::build_cold(cfg_broken.clone()).expect("cold build");
        assert_eq!(cold_rep.total_modules, 1);
        assert_eq!(cold_rep.cache_misses, 1);
        let cold_errors: Vec<_> = db_cold
            .collect_diagnostics()
            .into_iter()
            .filter(|d| d.severity == DiagSeverity::Error)
            .collect();
        assert!(!cold_errors.is_empty());

        let (db_warm, warm_rep) = VeriCoreDb::build_cold(cfg_broken).expect("warm build");
        assert_eq!(warm_rep.total_modules, 1);
        assert_eq!(warm_rep.cache_hits, 1);
        assert_eq!(warm_rep.cache_misses, 0);
        assert!(db_warm.get_ir("broken").is_none());
        let warm_errors: Vec<_> = db_warm
            .collect_diagnostics()
            .into_iter()
            .filter(|d| d.severity == DiagSeverity::Error)
            .collect();
        assert!(!warm_errors.is_empty());
        assert_eq!(cold_errors.len(), warm_errors.len());

        let _ = fs::remove_dir_all(&ws_broken);

        let ws_unparse = temp_workspace("unparseable");
        let bad_sv = ws_unparse.join("unparseable.sv");
        fs::write(&bad_sv, "module ??? ;;; (((\n").unwrap();

        let cfg_unparse = DbConfig {
            root_dir: ws_unparse.clone(),
            cache_dir: ws_unparse.join(".cache"),
            source_files: vec![bad_sv],
            include_dirs: vec![],
            defines: vec![],
            ..DbConfig::default()
        };

        let (db_unparse, unparse_rep) =
            VeriCoreDb::build_cold(cfg_unparse).expect("build_cold on unparseable RTL");
        assert_eq!(unparse_rep.total_modules, 0);
        let unparse_errors: Vec<_> = db_unparse
            .collect_diagnostics()
            .into_iter()
            .filter(|d| d.severity == DiagSeverity::Error)
            .collect();
        assert!(!unparse_errors.is_empty());

        let _ = fs::remove_dir_all(&ws_unparse);
    }

    #[test]
    fn cached_ilm_record_deserializes_without_diagnostics_field() {
        let mut ilm = LintIlm::new("legacy_mod", 0);
        ilm.compute_hashes();
        let legacy_json = serde_json::json!({
            "schema_version": LINT_ILM_SCHEMA_VERSION,
            "source_content_hash": 42u64,
            "package_hashes": {},
            "child_interface_hashes": {},
            "ilm": ilm,
        });
        let decoded: CachedIlmRecord =
            serde_json::from_value(legacy_json).expect("deserialize legacy record");
        assert!(decoded.diagnostics.is_empty());
    }
}
