use crate::span::SourceSpan;
use serde::{Deserialize, Serialize};

/// Current schema version for serialized [`LintIlm`] records.
pub const LINT_ILM_SCHEMA_VERSION: u32 = 1;

/// Deterministic 64-bit FNV-1a hasher (never randomized per-process SipHash).
#[derive(Clone, Debug)]
pub struct Fnv1a64 {
    state: u64,
}

impl Default for Fnv1a64 {
    fn default() -> Self {
        Self::new()
    }
}

impl Fnv1a64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Self::OFFSET_BASIS,
        }
    }

    pub fn update_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.state ^= u64::from(b);
            self.state = self.state.wrapping_mul(Self::PRIME);
        }
    }

    pub fn update_str(&mut self, s: &str) {
        self.update_u64(s.len() as u64);
        self.update_bytes(s.as_bytes());
    }

    pub fn update_u8(&mut self, v: u8) {
        self.update_bytes(&[v]);
    }

    pub fn update_bool(&mut self, v: bool) {
        self.update_u8(u8::from(v));
    }

    pub fn update_u32(&mut self, v: u32) {
        self.update_bytes(&v.to_le_bytes());
    }

    pub fn update_u64(&mut self, v: u64) {
        self.update_bytes(&v.to_le_bytes());
    }

    pub fn update_i64(&mut self, v: i64) {
        self.update_bytes(&v.to_le_bytes());
    }

    #[must_use]
    pub const fn finish(&self) -> u64 {
        self.state
    }
}

/// Computes a deterministic 64-bit FNV-1a hash of an arbitrary byte slice.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = Fnv1a64::new();
    h.update_bytes(bytes);
    h.finish()
}

/// Direction of a module/interface port.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PortDirection {
    Input,
    Output,
    Inout,
    Ref,
    Interface,
    Unknown,
}

impl PortDirection {
    const fn tag(self) -> u8 {
        match self {
            Self::Input => 0,
            Self::Output => 1,
            Self::Inout => 2,
            Self::Ref => 3,
            Self::Interface => 4,
            Self::Unknown => 5,
        }
    }
}

/// Two-state vs four-state value representation of a signal or port.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogicValueKind {
    TwoState,
    FourState,
    Unknown,
}

impl LogicValueKind {
    const fn tag(self) -> u8 {
        match self {
            Self::TwoState => 0,
            Self::FourState => 1,
            Self::Unknown => 2,
        }
    }
}

/// Interface-level summary of a single port on a module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortSummary {
    pub name: String,
    pub direction: PortDirection,
    pub width: u32,
    pub msb: i64,
    pub lsb: i64,
    pub is_signed: bool,
    pub logic_kind: LogicValueKind,
    pub type_text: String,
    pub span: SourceSpan,
}

/// Combinational feedthrough path between an input port slice and an output port slice.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitFeedthrough {
    pub in_port: String,
    pub in_msb: u32,
    pub in_lsb: u32,
    pub out_port: String,
    pub out_msb: u32,
    pub out_lsb: u32,
}

/// Inferred clock or reset role of a port.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClkRstRole {
    Clock,
    AsyncResetActiveLow,
    AsyncResetActiveHigh,
    SyncReset,
    Data,
    Unknown,
}

impl ClkRstRole {
    const fn tag(self) -> u8 {
        match self {
            Self::Clock => 0,
            Self::AsyncResetActiveLow => 1,
            Self::AsyncResetActiveHigh => 2,
            Self::SyncReset => 3,
            Self::Data => 4,
            Self::Unknown => 5,
        }
    }
}

/// Clock/reset role classification for a named port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortClkRst {
    pub port_name: String,
    pub role: ClkRstRole,
}

/// Constant-driven slice of an output port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstPortSlice {
    pub port_name: String,
    pub msb: u32,
    pub lsb: u32,
    pub const_value: String,
}

/// Incremental Interface Logic Model (`Lint-ILM`) summary for a module specialization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintIlm {
    pub schema_version: u32,
    pub module_name: String,
    pub param_hash: u64,
    pub interface_hash: u64,
    pub summary_hash: u64,
    pub ports: Vec<PortSummary>,
    pub feedthroughs: Vec<BitFeedthrough>,
    pub clock_reset_roles: Vec<PortClkRst>,
    pub const_outputs: Vec<ConstPortSlice>,
    pub internal_bbox_refs: Vec<String>,
}

impl LintIlm {
    /// Creates an empty [`LintIlm`] for `module_name` and `param_hash`, then computes its hashes.
    #[must_use]
    pub fn new(module_name: impl Into<String>, param_hash: u64) -> Self {
        let mut ilm = Self {
            schema_version: LINT_ILM_SCHEMA_VERSION,
            module_name: module_name.into(),
            param_hash,
            interface_hash: 0,
            summary_hash: 0,
            ports: Vec::new(),
            feedthroughs: Vec::new(),
            clock_reset_roles: Vec::new(),
            const_outputs: Vec::new(),
            internal_bbox_refs: Vec::new(),
        };
        ilm.compute_hashes();
        ilm
    }

    /// Recomputes deterministic `interface_hash` and `summary_hash` using FNV-1a 64-bit.
    pub fn compute_hashes(&mut self) {
        let mut iface = Fnv1a64::new();
        iface.update_u32(self.schema_version);
        iface.update_str(&self.module_name);
        iface.update_u64(self.param_hash);
        iface.update_u64(self.ports.len() as u64);
        for port in &self.ports {
            iface.update_str(&port.name);
            iface.update_u8(port.direction.tag());
            iface.update_u32(port.width);
            iface.update_i64(port.msb);
            iface.update_i64(port.lsb);
            iface.update_bool(port.is_signed);
            iface.update_u8(port.logic_kind.tag());
            iface.update_str(&port.type_text);
        }
        self.interface_hash = iface.finish();

        let mut summary = Fnv1a64::new();
        summary.update_u64(self.interface_hash);

        summary.update_u64(self.feedthroughs.len() as u64);
        for ft in &self.feedthroughs {
            summary.update_str(&ft.in_port);
            summary.update_u32(ft.in_msb);
            summary.update_u32(ft.in_lsb);
            summary.update_str(&ft.out_port);
            summary.update_u32(ft.out_msb);
            summary.update_u32(ft.out_lsb);
        }

        summary.update_u64(self.clock_reset_roles.len() as u64);
        for role in &self.clock_reset_roles {
            summary.update_str(&role.port_name);
            summary.update_u8(role.role.tag());
        }

        summary.update_u64(self.const_outputs.len() as u64);
        for c in &self.const_outputs {
            summary.update_str(&c.port_name);
            summary.update_u32(c.msb);
            summary.update_u32(c.lsb);
            summary.update_str(&c.const_value);
        }

        summary.update_u64(self.internal_bbox_refs.len() as u64);
        for bbox in &self.internal_bbox_refs {
            summary.update_str(bbox);
        }

        self.summary_hash = summary.finish();
    }
}

/// Parameter declaration extracted for a module stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamDecl {
    pub name: String,
    pub type_text: String,
    pub default_expr: String,
}

/// Empty-body SystemVerilog stub descriptor for sandbox child instantiation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleStub {
    pub module_name: String,
    pub parameters: Vec<ParamDecl>,
    pub ports: Vec<PortSummary>,
    pub raw_header_sv: Option<String>,
}

impl ModuleStub {
    /// Renders an empty-body SystemVerilog module stub.
    ///
    /// Prefers `raw_header_sv` (extracted from the Slang CST with unit/header imports) so exact
    /// parameter expressions, unpacked dimensions, package-qualified types, and non-ANSI ports are
    /// preserved verbatim. Falls back to synthesized SV only when `raw_header_sv` is `None`.
    #[must_use]
    pub fn to_sv_stub(&self) -> String {
        if let Some(raw) = &self.raw_header_sv {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                if ends_with_endmodule(trimmed) {
                    return format!("{trimmed}\n");
                }
                return format!("{trimmed}\nendmodule\n");
            }
        }

        let mut out = String::new();
        out.push_str("module ");
        out.push_str(&self.module_name);

        if !self.parameters.is_empty() {
            out.push_str(" #(\n");
            for (idx, param) in self.parameters.iter().enumerate() {
                out.push_str("    parameter ");
                if !param.type_text.trim().is_empty() {
                    out.push_str(param.type_text.trim());
                    out.push(' ');
                }
                out.push_str(&param.name);
                if !param.default_expr.trim().is_empty() {
                    out.push_str(" = ");
                    out.push_str(param.default_expr.trim());
                }
                if idx + 1 < self.parameters.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push(')');
        }

        if self.ports.is_empty() {
            out.push_str(" ();\nendmodule\n");
            return out;
        }

        out.push_str(" (\n");
        for (idx, port) in self.ports.iter().enumerate() {
            out.push_str("    ");
            if port.direction == PortDirection::Interface {
                let ty = if port.type_text.trim().is_empty() {
                    "interface"
                } else {
                    port.type_text.trim()
                };
                out.push_str(ty);
                out.push(' ');
                out.push_str(&port.name);
            } else {
                let dir = match port.direction {
                    PortDirection::Input => "input",
                    PortDirection::Output => "output",
                    PortDirection::Inout => "inout",
                    PortDirection::Ref => "ref",
                    PortDirection::Interface => "interface",
                    PortDirection::Unknown => "inout",
                };
                out.push_str(dir);
                out.push(' ');

                if !port.type_text.trim().is_empty() {
                    out.push_str(port.type_text.trim());
                    out.push(' ');
                    out.push_str(&port.name);
                } else {
                    let base = match port.logic_kind {
                        LogicValueKind::TwoState => "bit",
                        LogicValueKind::FourState | LogicValueKind::Unknown => "logic",
                    };
                    out.push_str(base);
                    if port.is_signed {
                        out.push_str(" signed");
                    }
                    if port.width > 1 || port.msb != port.lsb {
                        out.push_str(&format!(" [{}:{}]", port.msb, port.lsb));
                    }
                    out.push(' ');
                    out.push_str(&port.name);
                }
            }

            if idx + 1 < self.ports.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(");\nendmodule\n");
        out
    }
}

fn ends_with_endmodule(text: &str) -> bool {
    let Some(prefix) = text.strip_suffix("endmodule") else {
        return false;
    };
    prefix.is_empty()
        || prefix
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_whitespace() || c == ';')
}
