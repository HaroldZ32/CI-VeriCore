//! Configuration, discovery types, and output models for optional isolated VHDL extraction.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use vericore_ir::{Diagnostic, LintIlm, ModuleIr, ModuleStub, SourceSpan};

/// Default subprocess timeout for optional external VHDL workers (`ghdl` / JSON worker).
pub const DEFAULT_VHDL_TIMEOUT_SEC: u64 = 30;

/// Resolution source of an optional external VHDL tool (matches unified tool discovery contract).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VhdlToolSource {
    Explicit,
    Bundled,
    LocalCheckout,
    Path,
    Env,
    Missing,
}

/// Resolution result for a single optional external VHDL executable (`ghdl` or custom JSON worker).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedVhdlTool {
    pub name: String,
    pub path: Option<PathBuf>,
    pub source: VhdlToolSource,
    pub version: Option<String>,
    pub hint: Option<String>,
}

/// Combined availability status reported in `vericore/workspace/toolchainStatus`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhdlToolchainStatus {
    pub builtin_interface_parser: bool,
    pub vhdl_worker: ResolvedVhdlTool,
    pub ghdl: ResolvedVhdlTool,
    /// Active mode selected for VHDL analysis: `"external_worker"`, `"ghdl_and_builtin"`, or `"builtin_only"`.
    pub active_mode: String,
}

/// Configuration for optional VHDL analysis & subprocess isolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhdlConfig {
    /// Explicit path to a custom JSON-protocol VHDL worker (e.g., an isolated `rust_hdl` helper).
    #[serde(default)]
    pub explicit_worker: Option<PathBuf>,
    /// Explicit path to an external `ghdl` binary (executed strictly out-of-process for GPL isolation).
    #[serde(default)]
    pub explicit_ghdl: Option<PathBuf>,
    /// Optional workspace root used for local-checkout discovery.
    #[serde(default)]
    pub workspace_root: Option<PathBuf>,
    /// Optional bundled tools directory (e.g., `<platform>/tools/bin`).
    #[serde(default)]
    pub bundled_dir: Option<PathBuf>,
    /// VHDL standard passed to `ghdl` (default `"08"` for IEEE 1076-2008).
    #[serde(default = "default_vhdl_std")]
    pub vhdl_std: String,
    /// Subprocess wall-clock timeout in seconds before process-tree termination.
    #[serde(default = "default_timeout_sec")]
    pub timeout_sec: u64,
    /// Optional persistent cache directory used to store incremental GHDL workdir & file-hash
    /// diagnostic caches (avoiding full re-analysis on warm runs and untouched files).
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    /// When `false`, skips external subprocesses and uses only the built-in pure-Rust parser.
    #[serde(default = "default_true")]
    pub enable_external_worker: bool,
}

fn default_vhdl_std() -> String {
    "08".to_string()
}

const fn default_timeout_sec() -> u64 {
    DEFAULT_VHDL_TIMEOUT_SEC
}

const fn default_true() -> bool {
    true
}

impl Default for VhdlConfig {
    fn default() -> Self {
        Self {
            explicit_worker: None,
            explicit_ghdl: None,
            workspace_root: None,
            bundled_dir: None,
            vhdl_std: default_vhdl_std(),
            timeout_sec: DEFAULT_VHDL_TIMEOUT_SEC,
            cache_dir: None,
            enable_external_worker: true,
        }
    }
}

fn default_empty_module_ir() -> ModuleIr {
    ModuleIr {
        module_name: String::new(),
        param_hash: 0,
        source_file: String::new(),
        span: SourceSpan::synthetic("<vhdl>"),
        ilm: LintIlm::new("", 0),
        instances: Vec::new(),
        nets: Vec::new(),
        drivers: Vec::new(),
        loads: Vec::new(),
        symbols: Vec::new(),
        references: Vec::new(),
        diagnostics: Vec::new(),
    }
}

/// Extracted interface, full [`ModuleIr`], and structural abstraction for one VHDL entity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedVhdlEntity {
    pub entity_name: String,
    pub source_file: String,
    pub ilm: LintIlm,
    pub stub: ModuleStub,
    /// Full elaborated [`ModuleIr`] (nets, instances, drivers, loads, symbols, references, and
    /// semantic/DFA diagnostics) giving VHDL first-class lint, graph, LSP, `.vcilm`, and formal
    /// parity with SystemVerilog/Verilog.
    #[serde(default = "default_empty_module_ir")]
    pub ir: ModuleIr,
    /// Component/entity names instantiated inside this entity's architecture(s).
    #[serde(default)]
    pub child_entities: Vec<String>,
}

/// Aggregate result returned by [`crate::analyze_vhdl_files`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VhdlAnalysisResult {
    pub entities: Vec<ExtractedVhdlEntity>,
    pub diagnostics: Vec<Diagnostic>,
    /// Discovered VHDL package declarations (`package_name -> source_file_path`).
    #[serde(default)]
    pub package_files: BTreeMap<String, String>,
    pub backend_used: String,
    pub degraded_reason: Option<String>,
}
