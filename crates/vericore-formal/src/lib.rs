//! Tier-3 process-isolated Auto-Formal verification worker for CI-VeriCore (`lint_functional_rtl`).
//!
//! Architecture invariants:
//! - Optional external tools (`yosys`/`sby` + `rIC3`/`btormc`/`bitwuzla`/`yosys-smtbmc`/`z3`) are
//!   resolved strictly via `explicit > bundled > local checkout > PATH > env`.
//! - Missing tools degrade gracefully (`FormalRunStatus::DegradedToolMissing`) without blocking
//!   core L1-L3 lint or LSP.
//! - Subprocess timeouts, `EPIPE`, and virtual memory limits (`max_mem_mb`) are strictly isolated
//!   so worker faults never panic or destabilize `vericore-daemon`.

#![forbid(unsafe_code)]

pub mod config;
mod context;
pub mod discovery;
pub mod engine;
pub mod fsm;
pub mod refute;
pub mod runner;
pub mod synth;
pub mod vcd;

pub use config::{
    DEFAULT_AUTO_RESET_CYCLES, DEFAULT_MAX_DEPTH, DEFAULT_MAX_MEM_MB, DEFAULT_TIMEOUT_SEC,
    FormalCheckSelection, FormalConfig, FormalFrontendKind, FormalModuleRequest,
    FormalPropertyKind, FormalRefutation, FormalRunReport, FormalRunStatus, FormalSolverKind,
    FormalToolStatus, FormalToolchainReport, FormalToolchainSource, FormalVerdict,
    PropertyCheckMode, PropertyResult, RefutationVerdict, StaticFindingCandidate,
    SynthesizedProperty, VcdCounterexampleSummary, VcdSignalSample,
};
pub use discovery::{
    classify_frontend, classify_solver, discover_formal_toolchain,
    discover_formal_toolchain_with_inputs,
};
pub use engine::{FormalEngine, FormalJobLifecycle, FormalJobManager, FormalJobSnapshot};
pub use fsm::{FsmDescriptor, FsmStateInfo, FsmStyle, FsmTransition, extract_fsms};
pub use refute::{
    LoopGuardContext, analyze_comb_loop_guards, comb_loop_candidate, plan_static_refutation,
};
pub use runner::{SandboxDir, SubprocessOutcome, run_isolated_command};
pub use synth::{
    DetectedClkRst, FormalHarnessBundle, VhdlFormalInstrumentation, build_formal_harness,
    build_vhdl_formal_source, detect_clk_rst, instrument_vhdl_formal_source, synthesize_properties,
};
pub use vcd::{BtorSignal, analyze_vcd, parse_btor2_signals, write_btor2_witness_vcd};

/// Returns the crate name for workspace bootstrap verification.
#[must_use]
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
