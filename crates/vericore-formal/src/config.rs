//! Configuration, request/report models, and resource bounds for Tier-3 Auto-Formal.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use vericore_ir::{ModuleIr, ModuleStub, SourceSpan};
use vericore_rules::RuleFinding;
use vericore_sgdc::ConstraintSet;

/// Default bounded model checking depth (cycles).
pub const DEFAULT_MAX_DEPTH: u32 = 16;
/// Default wall-clock timeout per formal worker invocation (seconds).
pub const DEFAULT_TIMEOUT_SEC: u64 = 30;
/// Default virtual memory limit per formal worker subprocess (MiB).
pub const DEFAULT_MAX_MEM_MB: u64 = 1024;
/// Default number of initial reset assertion cycles injected automatically.
pub const DEFAULT_AUTO_RESET_CYCLES: u32 = 2;

/// Source from which an optional external formal binary was resolved.
///
/// Mirrors `vericore_lsp::ToolchainSource` so `vericore/workspace/toolchainStatus`
/// uses a uniform schema across formatter, formal, and VHDL workers.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalToolchainSource {
    Explicit,
    Bundled,
    LocalCheckout,
    Path,
    Env,
    Missing,
}

/// Resolution status for a single optional external tool binary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalToolStatus {
    pub tool: String,
    pub available: bool,
    pub source: FormalToolchainSource,
    pub resolved_path: Option<PathBuf>,
    pub note: String,
}

/// Supported formal frontend flavors.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalFrontendKind {
    /// Yosys with `slang` SystemVerilog frontend plugin (`yosys-slang`).
    YosysSlang,
    /// Stock Yosys built-in `read_verilog -sv -formal` frontend.
    YosysBuiltin,
    /// SymbiYosys (`sby`) orchestrator.
    Sby,
}

/// Supported formal backend model checker / SMT solver engines.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalSolverKind {
    /// rIC3 hardware model checker consuming BTOR2.
    RIc3,
    /// BtorMC bounded model checker consuming BTOR2 (emits VCD directly).
    Btormc,
    /// Bitwuzla SMT/BTOR2 solver.
    Bitwuzla,
    /// Yosys `yosys-smtbmc` bounded model checker (SMT2 -> Z3/Bitwuzla + VCD).
    YosysSmtbmc,
    /// Z3 SMT2 solver.
    Z3,
    /// Generic script/wrapper following the CI-VeriCore formal worker output protocol.
    Custom,
}

/// Complete discovery report for optional formal frontend + solver binaries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalToolchainReport {
    pub frontend: FormalToolStatus,
    pub frontend_kind: Option<FormalFrontendKind>,
    pub solver: FormalToolStatus,
    pub solver_kind: Option<FormalSolverKind>,
    pub worker_summary: FormalToolStatus,
}

impl FormalToolchainReport {
    /// Returns `true` when enough optional external tools are available to run formal checks.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.worker_summary.available
    }
}

/// Fine-grained toggles for which automatic formal property classes are synthesized.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalCheckSelection {
    pub dynamic_oob: bool,
    pub div_by_zero: bool,
    pub arith_overflow: bool,
    pub case_full_parallel: bool,
    pub tristate_contention: bool,
    pub dead_branch: bool,
    pub fsm_checks: bool,
}

impl Default for FormalCheckSelection {
    fn default() -> Self {
        Self {
            dynamic_oob: true,
            div_by_zero: true,
            arith_overflow: true,
            case_full_parallel: true,
            tristate_contention: true,
            dead_branch: true,
            fsm_checks: true,
        }
    }
}

/// Configuration for optional Tier-3 process-isolated formal verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalConfig {
    /// Per-project switches and severity overrides for L4.
    #[serde(default)]
    pub policy: vericore_rules::PolicyConfig,
    /// Explicit CLI/RPC path to `yosys` (or `sby`).
    pub explicit_yosys: Option<PathBuf>,
    /// Explicit CLI/RPC path to formal solver (`rIC3`, `btormc`, `bitwuzla`, `yosys-smtbmc`, `z3`).
    pub explicit_solver: Option<PathBuf>,
    /// Workspace root directory for local-checkout tool discovery.
    pub workspace_root: Option<PathBuf>,
    /// Project include search order, resolved before entering the worker directory.
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    /// Filelist and workspace preprocessor definitions (NAME or NAME=value).
    #[serde(default)]
    pub defines: Vec<String>,
    /// Directory where generated VCD counterexamples are persisted for external waveform viewers.
    pub artifact_dir: Option<PathBuf>,
    /// Bounded model checking depth in clock cycles (default: 16).
    pub max_depth: u32,
    /// Wall-clock timeout in seconds per subprocess invocation (default: 30).
    pub timeout_sec: u64,
    /// Virtual memory limit in MiB for child processes (default: 1024; 0 = OS default).
    pub max_mem_mb: u64,
    /// Prefer `yosys-slang` plugin (`read_slang`) when detected.
    pub prefer_yosys_slang: bool,
    /// Number of initial clock cycles to hold detected reset active in synthesized harness.
    pub auto_reset_cycles: u32,
    /// Blackbox large internal memories during formal synthesis to prevent state blowup.
    pub blackbox_memories: bool,
    /// Which property classes to synthesize.
    pub checks: FormalCheckSelection,
}

impl Default for FormalConfig {
    fn default() -> Self {
        Self {
            policy: vericore_rules::PolicyConfig::default(),
            explicit_yosys: None,
            explicit_solver: None,
            workspace_root: None,
            include_dirs: Vec::new(),
            defines: Vec::new(),
            artifact_dir: None,
            max_depth: DEFAULT_MAX_DEPTH,
            timeout_sec: DEFAULT_TIMEOUT_SEC,
            max_mem_mb: DEFAULT_MAX_MEM_MB,
            prefer_yosys_slang: true,
            auto_reset_cycles: DEFAULT_AUTO_RESET_CYCLES,
            blackbox_memories: true,
            checks: FormalCheckSelection::default(),
        }
    }
}

/// Category of an automatically synthesized formal property.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalPropertyKind {
    DynamicOob,
    DivByZero,
    ArithOverflow,
    CaseFullParallel,
    TristateContention,
    DeadBranch,
    FsmUnreachableState,
    FsmDeadlockState,
    CombLoopRefutation,
}

impl FormalPropertyKind {
    /// Canonical `VC-L4-*` rule ID associated with this property kind (if it emits a violation).
    #[must_use]
    pub const fn rule_id(self) -> Option<&'static str> {
        match self {
            Self::DynamicOob => Some("VC-L4-DYNAMIC-OOB"),
            Self::DivByZero => Some("VC-L4-DIV-BY-ZERO"),
            Self::ArithOverflow => Some("VC-L4-ARITH-OVERFLOW"),
            Self::CaseFullParallel => Some("VC-L4-CASE-FULL-PARALLEL"),
            Self::TristateContention => Some("VC-L4-TRISTATE-CONTENTION"),
            Self::DeadBranch => Some("VC-L4-DEAD-BRANCH"),
            Self::FsmUnreachableState => Some("VC-L4-FSM-UNREACHABLE"),
            Self::FsmDeadlockState => Some("VC-L4-FSM-DEADLOCK"),
            Self::CombLoopRefutation => None,
        }
    }
}

/// Whether the synthesized property is a safety assertion or reachability cover check.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropertyCheckMode {
    /// Safety property (`assert`): SAT/counterexample means a bug was found.
    SafetyAssert,
    /// Reachability property (`cover`): UNSAT (uncoverable within bound) means dead/unreachable.
    ReachabilityCover,
}

/// A single formal property synthesized from RTL source and elaborated IR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedProperty {
    pub id: String,
    pub kind: FormalPropertyKind,
    pub check_mode: PropertyCheckMode,
    pub rule_id: Option<String>,
    pub expression: String,
    pub description: String,
    pub signal: Option<String>,
    pub span: SourceSpan,
}

/// Outcome verdict for a single formal property.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalVerdict {
    /// Property holds up to the configured bound (or cover property was reached).
    Proved,
    /// Counterexample found for a safety assertion, or cover property proved unreachable.
    Falsified,
    /// Solver hit wall-clock timeout or depth limit before concluding.
    UnknownTimeout,
    /// Subprocess tripped memory circuit breaker (`max_mem_mb`).
    ResourceLimit,
    /// Optional formal frontend or solver is not installed (graceful degradation).
    DegradedToolMissing,
    /// Property was not instrumented by the active frontend/language and was excluded from solver verdicts.
    Unsupported,
    /// Subprocess failed or produced unparseable output without crashing parent.
    Error,
}

/// Snapshot of a single signal value in a counterexample VCD trace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcdSignalSample {
    pub signal: String,
    pub width: u32,
    pub value: String,
    pub prev_value: Option<String>,
}

/// Structured summary extracted from a counterexample VCD/FST artifact for UI & waveform plugins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcdCounterexampleSummary {
    pub vcd_path: PathBuf,
    pub total_cycles: u32,
    pub trigger_cycle: u32,
    pub key_signals: Vec<VcdSignalSample>,
}

/// Result for a single evaluated formal property.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyResult {
    pub property: SynthesizedProperty,
    pub verdict: FormalVerdict,
    pub detail: String,
    pub counterexample: Option<VcdCounterexampleSummary>,
}

/// High-level execution status of a module formal run.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalRunStatus {
    Completed,
    DegradedToolMissing,
    TimedOut,
    ResourceLimit,
    Error,
}

/// Outcome of bounded formal refutation for a static L3 finding (e.g. suspected false `CombLoop`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefutationVerdict {
    /// Proved unsensitizable — the static L3 finding is a false positive and can be denoised.
    RefutedFalsePositive,
    /// Sensitizing assignment found — the static L3 finding is confirmed real.
    ConfirmedReal,
    /// Bounded solver or static guard check was inconclusive.
    Inconclusive,
}

/// Static L3 finding submitted for bounded formal false-positive refutation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticFindingCandidate {
    pub rule_id: String,
    pub hier_path: String,
    pub signal: Option<String>,
    pub span: SourceSpan,
    pub detail: String,
}

/// Result of attempting to refute a suspected static L3 false positive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalRefutation {
    pub target_rule_id: String,
    pub hier_path: String,
    pub signal: Option<String>,
    pub verdict: RefutationVerdict,
    pub method: String,
    pub reason: String,
    pub counterexample: Option<VcdCounterexampleSummary>,
}

/// Input payload for running module-level Tier-3 formal analysis.
#[derive(Clone, Debug)]
pub struct FormalModuleRequest {
    pub module_name: String,
    pub source_file: String,
    pub source_text: String,
    pub module_ir: Option<ModuleIr>,
    pub child_stubs: Vec<ModuleStub>,
    pub package_sources: Vec<(String, String)>,
    pub constraints: Option<ConstraintSet>,
    pub static_candidates_to_refute: Vec<StaticFindingCandidate>,
}

/// Complete report returned by [`crate::FormalEngine::run_module_formal`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FormalRunReport {
    pub module_name: String,
    pub source_file: String,
    pub status: FormalRunStatus,
    pub elapsed_ms: f64,
    pub max_depth: u32,
    pub toolchain: FormalToolchainReport,
    pub synthesized_properties: Vec<SynthesizedProperty>,
    pub results: Vec<PropertyResult>,
    pub fsms: Vec<crate::fsm::FsmDescriptor>,
    pub refutations: Vec<FormalRefutation>,
    pub findings: Vec<RuleFinding>,
    pub vcd_artifacts: Vec<VcdCounterexampleSummary>,
    pub notes: Vec<String>,
}
