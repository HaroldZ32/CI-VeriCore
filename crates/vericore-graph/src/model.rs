//! Canonical data types for cross-module bit-level design topology and L3 structural issues.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use vericore_ir::SourceSpan;

/// Configuration thresholds for building a [`crate::DesignGraph`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphBuildOptions {
    /// Maximum combinational logic depth before emitting a [`LogicDepthIssue`].
    pub max_logic_depth: u32,
    /// Maximum vector width expanded bit-by-bit in the combinational loop graph.
    pub max_bit_expand: u32,
    /// Optional per-feedthrough combinational logic depth weights loaded from `.vcilm` abstracts,
    /// keyed by `(module_name, in_port, out_port)` (clamped to `1..=127`).
    #[serde(default)]
    pub feedthrough_depths: BTreeMap<(String, String, String), u8>,
}

impl Default for GraphBuildOptions {
    fn default() -> Self {
        Self {
            max_logic_depth: 32,
            max_bit_expand: 128,
            feedthrough_depths: BTreeMap::new(),
        }
    }
}

/// Classification of a directed edge in the cross-hierarchy word/slice graph.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EdgeKind {
    CombAssign,
    SeqAssign,
    PortFeedthrough,
    PortBindIn,
    PortBindOut,
    ClockDrive,
    ResetDrive,
}

/// Directed signal-level dependency edge used by L3 checks, Graph-RCA, and Cone-of-Influence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from_hier: String,
    pub from_net: String,
    pub from_msb: u32,
    pub from_lsb: u32,
    pub to_hier: String,
    pub to_net: String,
    pub to_msb: u32,
    pub to_lsb: u32,
    pub kind: EdgeKind,
    pub span: SourceSpan,
    pub label: String,
}

/// Bit-accurate intra-module or cross-module combinational feedback loop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombLoopIssue {
    pub hier_path: String,
    pub module_name: String,
    pub signal: String,
    pub cycle_nodes: Vec<String>,
    pub span: SourceSpan,
}

/// Net bit-slice driven by multiple conflicting sources across module/instance boundaries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HierMultiDrivenIssue {
    pub hier_path: String,
    pub module_name: String,
    pub net: String,
    pub drivers: Vec<String>,
    pub span: SourceSpan,
}

/// Child module or `.lib` cell input pin driven by an undriven parent net.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndrivenInTermIssue {
    pub hier_path: String,
    pub module_name: String,
    pub instance_name: String,
    pub child_module: String,
    pub port_name: String,
    pub net: String,
    pub span: SourceSpan,
}

/// Child module or `.lib` cell output pin connected to a parent net with zero loads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnloadedOutTermIssue {
    pub hier_path: String,
    pub module_name: String,
    pub instance_name: String,
    pub child_module: String,
    pub port_name: String,
    pub net: String,
    pub span: SourceSpan,
}

/// Instantiated module absent from RTL sources, `.libdb`, and explicit SGDC blackboxes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedBboxIssue {
    pub hier_path: String,
    pub module_name: String,
    pub instance_name: String,
    pub child_module: String,
    pub span: SourceSpan,
}

/// Instantiation of a Liberty cell marked `dont_use : true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DontUseCellIssue {
    pub hier_path: String,
    pub module_name: String,
    pub instance_name: String,
    pub cell_name: String,
    pub span: SourceSpan,
}

/// Combinational cone exceeding the configured logic depth budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogicDepthIssue {
    pub hier_path: String,
    pub module_name: String,
    pub net: String,
    pub depth: u32,
    pub budget: u32,
    pub span: SourceSpan,
}

/// Clock-tagged net read as a non-clock data input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClkAsDataIssue {
    pub hier_path: String,
    pub module_name: String,
    pub clock_net: String,
    pub target_net: String,
    pub span: SourceSpan,
}

/// Async-reset-tagged net read inside regular data-path combinational logic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RstAsDataIssue {
    pub hier_path: String,
    pub module_name: String,
    pub reset_net: String,
    pub target_net: String,
    pub span: SourceSpan,
}

/// Clock net gated by RTL combinational logic instead of an approved `.lib` ICG cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatedClkNonIcgIssue {
    pub hier_path: String,
    pub module_name: String,
    pub gated_net: String,
    pub span: SourceSpan,
}

/// Sequential flop output directly driving a downstream clock pin without SGDC declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RippleClkIssue {
    pub hier_path: String,
    pub module_name: String,
    pub clock_net: String,
    pub driver_hier: String,
    pub span: SourceSpan,
}

/// Async reset driven by multi-operand RTL combinational logic prone to glitches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RstCombGlitchIssue {
    pub hier_path: String,
    pub module_name: String,
    pub reset_net: String,
    pub span: SourceSpan,
}

/// Sequential register or `.lib` flop lacking any reset clause/pin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlopNoResetIssue {
    pub hier_path: String,
    pub module_name: String,
    pub target_net: String,
    pub span: SourceSpan,
}

/// Same reset net used as both active-high and active-low async reset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MixedRstPolarityIssue {
    pub hier_path: String,
    pub module_name: String,
    pub reset_net: String,
    pub span: SourceSpan,
}

/// Sequential register whose data input resolves to a constant across hierarchy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstFlopIssue {
    pub hier_path: String,
    pub module_name: String,
    pub target_net: String,
    pub const_value: String,
    pub span: SourceSpan,
}

/// Aggregated L3 structural analysis results on a [`crate::DesignGraph`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphIssues {
    pub comb_loops: Vec<CombLoopIssue>,
    pub hier_multi_driven: Vec<HierMultiDrivenIssue>,
    pub undriven_in_terms: Vec<UndrivenInTermIssue>,
    pub unloaded_out_terms: Vec<UnloadedOutTermIssue>,
    pub unresolved_bboxes: Vec<UnresolvedBboxIssue>,
    pub dont_use_cells: Vec<DontUseCellIssue>,
    pub logic_depth: Vec<LogicDepthIssue>,
    pub clk_as_data: Vec<ClkAsDataIssue>,
    pub rst_as_data: Vec<RstAsDataIssue>,
    pub gated_clk_non_icg: Vec<GatedClkNonIcgIssue>,
    pub ripple_clks: Vec<RippleClkIssue>,
    pub rst_comb_glitches: Vec<RstCombGlitchIssue>,
    pub flops_without_reset: Vec<FlopNoResetIssue>,
    pub mixed_rst_polarities: Vec<MixedRstPolarityIssue>,
    pub const_flops: Vec<ConstFlopIssue>,
}
