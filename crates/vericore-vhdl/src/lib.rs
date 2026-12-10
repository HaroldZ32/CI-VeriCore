//! Optional process-isolated VHDL interface & structural abstraction engine for CI-VeriCore.
//!
//! Combines:
//! 1. A built-in pure-Rust VHDL-2008 entity/package/architecture structural extractor (zero GPL,
//!    always available, produces [`vericore_ir::LintIlm`] + SystemVerilog [`vericore_ir::ModuleStub`]
//!    for seamless mixed-language SV/Verilog ↔ VHDL integration), and
//! 2. Optional process-isolated external worker execution (`--vhdl-worker` JSON helper or `ghdl`)
//!    with strict timeout + process-tree termination and graceful degradation when absent.

#![forbid(unsafe_code)]

pub mod config;
pub mod discovery;
mod ir_builder;
pub mod parser;
pub mod worker;

pub use config::{
    DEFAULT_VHDL_TIMEOUT_SEC, ExtractedVhdlEntity, ResolvedVhdlTool, VhdlAnalysisResult,
    VhdlConfig, VhdlToolSource, VhdlToolchainStatus,
};
pub use discovery::{discover_vhdl_toolchain, resolve_vhdl_tool_paths};
pub use parser::{extract_vhdl_sources, extract_vhdl_sources_with_stubs, strip_vhdl_comments};
pub use worker::{
    analyze_vhdl_files, analyze_vhdl_files_with_stubs, augment_vhdl_with_ghdl,
    parse_ghdl_diagnostics,
};
