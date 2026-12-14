use crate::ilm::{LintIlm, LogicValueKind};
use crate::span::{HierPath, SourceSpan};
use serde::{Deserialize, Serialize};

/// Net or variable declaration within a module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetDecl {
    pub name: String,
    pub width: u32,
    pub is_signed: bool,
    pub logic_kind: LogicValueKind,
    pub span: SourceSpan,
}

/// Port connection on a child module instantiation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortConnection {
    pub port_name: String,
    pub expr_text: String,
    pub connected_signal: Option<String>,
    pub span: SourceSpan,
}

/// Child module instantiation inside a parent module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildInstance {
    pub instance_name: String,
    pub module_name: String,
    pub param_overrides: Vec<(String, String)>,
    pub connections: Vec<PortConnection>,
    pub span: SourceSpan,
}

/// Directed driver edge targeting a net/variable bit slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitDriverEdge {
    pub driver_hier: String,
    pub target_net: String,
    pub msb: u32,
    pub lsb: u32,
    pub is_sequential: bool,
    pub span: SourceSpan,
}

/// Directed load edge consuming a net/variable bit slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitLoadEdge {
    pub source_net: String,
    pub msb: u32,
    pub lsb: u32,
    pub consumer: String,
    pub span: SourceSpan,
}

/// Kind of symbol definition extracted from elaborated AST.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SymbolKind {
    Module,
    Port,
    Net,
    Variable,
    Parameter,
    Localparam,
    Instance,
    TypeDef,
    Package,
    Function,
    Task,
    Unknown,
}

/// Symbol definition record for lint and LSP index lookup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDef {
    pub id: u64,
    pub name: String,
    pub kind: SymbolKind,
    pub type_text: String,
    pub resolved_width: u32,
    pub span: SourceSpan,
}

/// Semantic context of a symbol reference.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RefContext {
    Read,
    Write,
    PortBinding,
    Instantiation,
    TypeRef,
}

/// Reference to a symbol inside a module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolRef {
    pub target_name: String,
    pub target_symbol_id: Option<u64>,
    pub context: RefContext,
    pub span: SourceSpan,
}

/// Diagnostic severity matching LSP diagnostic severities.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiagSeverity {
    Error,
    Warning,
    Info,
    Hint,
}

/// Structured lint/compiler/analysis diagnostic.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: DiagSeverity,
    pub message: String,
    pub span: SourceSpan,
    pub hier_path: Option<HierPath>,
    pub source: String,
}

/// Elaborated single-module IR payload produced by `vericore-slang-bridge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleIr {
    pub module_name: String,
    pub param_hash: u64,
    pub source_file: String,
    pub span: SourceSpan,
    pub ilm: LintIlm,
    pub instances: Vec<ChildInstance>,
    pub nets: Vec<NetDecl>,
    pub drivers: Vec<BitDriverEdge>,
    pub loads: Vec<BitLoadEdge>,
    pub symbols: Vec<SymbolDef>,
    pub references: Vec<SymbolRef>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ModuleIr {
    /// Rebase positions without changing the symbol/reference identity or topology.
    pub fn relocate(&mut self, shift: crate::span::LineShift<'_>) {
        shift.apply(&mut self.span);
        for port in &mut self.ilm.ports {
            shift.apply(&mut port.span);
        }
        for inst in &mut self.instances {
            shift.apply(&mut inst.span);
            for conn in &mut inst.connections {
                shift.apply(&mut conn.span);
            }
        }
        for net in &mut self.nets {
            shift.apply(&mut net.span);
        }
        for drv in &mut self.drivers {
            shift.apply(&mut drv.span);
        }
        for load in &mut self.loads {
            shift.apply(&mut load.span);
        }
        for sym in &mut self.symbols {
            shift.apply(&mut sym.span);
        }
        for reference in &mut self.references {
            shift.apply(&mut reference.span);
        }
        for diag in &mut self.diagnostics {
            shift.apply(&mut diag.span);
        }
    }
}
