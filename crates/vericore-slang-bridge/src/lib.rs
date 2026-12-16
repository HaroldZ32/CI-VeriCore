//! Coarse-grained C++20 libslang FFI bridge for CI-VeriCore.

mod ffi;

use ffi::bridge as cxx_ffi;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vericore_ir::{
    BitDriverEdge, BitFeedthrough, BitLoadEdge, ChildInstance, ClkRstRole, ConstPortSlice,
    DiagSeverity, Diagnostic, HierPath, LINT_ILM_SCHEMA_VERSION, LintIlm, LogicValueKind, ModuleIr,
    ModuleStub, NetDecl, ParamDecl, PortClkRst, PortConnection, PortDirection, PortSummary,
    RefContext, SourceSpan, SymbolDef, SymbolKind, SymbolRef,
};

/// Errors returned by [`SlangSession`] operations.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("failed to initialize SlangSession over FFI")]
    InitFailed,
    #[error("Slang FFI error: {0}")]
    FfiError(String),
}

/// Summary extracted from parsing a single SystemVerilog source file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileParseSummary {
    pub path: String,
    pub content_hash: u64,
    pub cache_hit: bool,
    #[serde(default)]
    pub preprocessor_hash: u64,
    #[serde(default)]
    pub includes: Vec<String>,
    #[serde(default)]
    pub unit_packages: Vec<String>,
    #[serde(default)]
    pub module_packages: std::collections::BTreeMap<String, Vec<String>>,
    pub declared_modules: Vec<String>,
    pub declared_packages: Vec<String>,
    pub referenced_packages: Vec<String>,
    pub instantiated_modules: Vec<String>,
    pub module_stubs: Vec<ModuleStub>,
    /// Full declaration ranges in the same order as module_stubs.
    #[serde(default)]
    pub module_spans: Vec<SourceSpan>,
    #[serde(default)]
    pub module_children: std::collections::BTreeMap<String, Vec<String>>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Pre-rendered child module stub passed to [`SlangSession::elaborate_module_sandbox`].
#[derive(Clone, Debug)]
pub struct ChildStubInput<'a> {
    pub module_name: &'a str,
    pub stub_text: &'a str,
    pub stub_text_hash: u64,
}

/// Request payload for single-module stub sandbox elaboration.
#[derive(Clone, Debug)]
pub struct SandboxElabRequest<'a> {
    pub target_module: &'a str,
    pub target_file: &'a str,
    pub package_files: &'a [&'a str],
    pub child_stubs: &'a [ChildStubInput<'a>],
    pub param_overrides: &'a [(&'a str, &'a str)],
}

/// Cache and elaboration counters exposed by [`SlangSession`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMetrics {
    pub syntax_tree_cache_hits: u64,
    pub syntax_tree_cache_misses: u64,
    pub stub_cache_hits: u64,
    pub stub_cache_misses: u64,
    pub sandbox_elaborations: u64,
}

/// Single-owner session wrapping C++20 `libslang` source management, syntax tree cache, and
/// stub-based module sandbox elaboration.
pub struct SlangSession {
    inner: cxx::UniquePtr<cxx_ffi::SlangSession>,
}

impl SlangSession {
    /// Creates a new [`SlangSession`] backed by an isolated `slang::SourceManager`.
    pub fn new() -> Result<Self, BridgeError> {
        let inner = cxx_ffi::create_slang_session();
        if inner.is_null() {
            return Err(BridgeError::InitFailed);
        }
        Ok(Self { inner })
    }

    /// Parses (or reuses cached `SyntaxTree` for) `path` and returns its [`FileParseSummary`].
    pub fn upsert_file(
        &mut self,
        path: &str,
        content: &str,
        include_dirs: &[&str],
        defines: &[&str],
    ) -> Result<FileParseSummary, BridgeError> {
        let raw = self
            .inner
            .pin_mut()
            .upsert_file(path, include_dirs, content, defines);
        if !raw.ok {
            return Err(BridgeError::FfiError(raw.error_message));
        }

        Ok(FileParseSummary {
            path: raw.path,
            content_hash: raw.content_hash,
            cache_hit: raw.cache_hit,
            preprocessor_hash: raw.preprocessor_hash,
            includes: raw.includes,
            unit_packages: raw.unit_packages,
            module_packages: raw
                .module_stubs
                .iter()
                .map(|stub| (stub.module_name.clone(), stub.packages.clone()))
                .collect(),
            declared_modules: raw.declared_modules,
            declared_packages: raw.declared_packages,
            referenced_packages: raw.referenced_packages,
            instantiated_modules: raw.instantiated_modules,
            module_children: raw
                .module_stubs
                .iter()
                .map(|stub| (stub.module_name.clone(), stub.children.clone()))
                .collect(),
            module_stubs: raw.module_stubs.into_iter().map(convert_stub).collect(),
            module_spans: raw.module_spans.into_iter().map(convert_span).collect(),
            diagnostics: raw.diagnostics.into_iter().map(convert_diag).collect(),
        })
    }

    /// Install an editor header before parsing any source in a fresh session.
    pub fn seed_header(&mut self, path: &str, text: &str) -> Result<(), BridgeError> {
        self.inner
            .pin_mut()
            .seed_header(path, text)
            .map_err(|e| BridgeError::FfiError(e.to_string()))
    }

    /// Removes `path` from the `SyntaxTree` cache.
    pub fn remove_file(&mut self, path: &str) {
        let _ = self.inner.pin_mut().remove_file(path);
    }

    /// Elaborates `req.target_module` in a stubbed sandbox with `req.package_files` and
    /// `req.child_stubs`, returning [`ModuleIr`] (including Slang DFA diagnostics).
    pub fn elaborate_module_sandbox(
        &mut self,
        req: SandboxElabRequest<'_>,
    ) -> Result<ModuleIr, BridgeError> {
        let ffi_req = cxx_ffi::FfiSandboxElabRequest {
            target_module: req.target_module.to_string(),
            target_file: req.target_file.to_string(),
            package_files: req.package_files.iter().map(|s| (*s).to_string()).collect(),
            child_stubs: req
                .child_stubs
                .iter()
                .map(|stub| cxx_ffi::FfiChildStubInput {
                    module_name: stub.module_name.to_string(),
                    stub_text: stub.stub_text.to_string(),
                    stub_text_hash: stub.stub_text_hash,
                })
                .collect(),
            param_overrides: req
                .param_overrides
                .iter()
                .map(|(k, v)| cxx_ffi::FfiKeyValue {
                    key: (*k).to_string(),
                    value: (*v).to_string(),
                })
                .collect(),
        };

        let raw = self.inner.pin_mut().elaborate_module_sandbox(&ffi_req);
        if !raw.ok {
            return Err(BridgeError::FfiError(raw.error_message));
        }

        Ok(convert_module_ir(raw.module_ir))
    }

    /// Returns cumulative cache hit/miss and elaboration counters.
    #[must_use]
    pub fn metrics(&self) -> BridgeMetrics {
        let raw = self.inner.metrics();
        BridgeMetrics {
            syntax_tree_cache_hits: raw.syntax_tree_cache_hits,
            syntax_tree_cache_misses: raw.syntax_tree_cache_misses,
            stub_cache_hits: raw.stub_cache_hits,
            stub_cache_misses: raw.stub_cache_misses,
            sandbox_elaborations: raw.sandbox_elaborations,
        }
    }
}

fn convert_span(span: cxx_ffi::FfiSourceSpan) -> SourceSpan {
    SourceSpan::clamped(
        span.file,
        span.start_line.max(1),
        span.start_col.max(1),
        span.end_line.max(1),
        span.end_col.max(1),
    )
}

fn convert_port_dir(dir: cxx_ffi::FfiPortDirection) -> PortDirection {
    match dir {
        cxx_ffi::FfiPortDirection::Input => PortDirection::Input,
        cxx_ffi::FfiPortDirection::Output => PortDirection::Output,
        cxx_ffi::FfiPortDirection::Inout => PortDirection::Inout,
        cxx_ffi::FfiPortDirection::Ref => PortDirection::Ref,
        cxx_ffi::FfiPortDirection::Interface => PortDirection::Interface,
        _ => PortDirection::Unknown,
    }
}

fn convert_logic_kind(kind: cxx_ffi::FfiLogicValueKind) -> LogicValueKind {
    match kind {
        cxx_ffi::FfiLogicValueKind::TwoState => LogicValueKind::TwoState,
        cxx_ffi::FfiLogicValueKind::FourState => LogicValueKind::FourState,
        _ => LogicValueKind::Unknown,
    }
}

fn convert_clk_rst_role(role: cxx_ffi::FfiClkRstRole) -> ClkRstRole {
    match role {
        cxx_ffi::FfiClkRstRole::Clock => ClkRstRole::Clock,
        cxx_ffi::FfiClkRstRole::AsyncResetActiveLow => ClkRstRole::AsyncResetActiveLow,
        cxx_ffi::FfiClkRstRole::AsyncResetActiveHigh => ClkRstRole::AsyncResetActiveHigh,
        cxx_ffi::FfiClkRstRole::SyncReset => ClkRstRole::SyncReset,
        cxx_ffi::FfiClkRstRole::Data => ClkRstRole::Data,
        _ => ClkRstRole::Unknown,
    }
}

fn convert_symbol_kind(kind: cxx_ffi::FfiSymbolKind) -> SymbolKind {
    match kind {
        cxx_ffi::FfiSymbolKind::Module => SymbolKind::Module,
        cxx_ffi::FfiSymbolKind::Port => SymbolKind::Port,
        cxx_ffi::FfiSymbolKind::Net => SymbolKind::Net,
        cxx_ffi::FfiSymbolKind::Variable => SymbolKind::Variable,
        cxx_ffi::FfiSymbolKind::Parameter => SymbolKind::Parameter,
        cxx_ffi::FfiSymbolKind::Localparam => SymbolKind::Localparam,
        cxx_ffi::FfiSymbolKind::Instance => SymbolKind::Instance,
        cxx_ffi::FfiSymbolKind::TypeDef => SymbolKind::TypeDef,
        cxx_ffi::FfiSymbolKind::Package => SymbolKind::Package,
        cxx_ffi::FfiSymbolKind::Function => SymbolKind::Function,
        cxx_ffi::FfiSymbolKind::Task => SymbolKind::Task,
        _ => SymbolKind::Unknown,
    }
}

fn convert_ref_context(ctx: cxx_ffi::FfiRefContext) -> RefContext {
    match ctx {
        cxx_ffi::FfiRefContext::Read => RefContext::Read,
        cxx_ffi::FfiRefContext::Write => RefContext::Write,
        cxx_ffi::FfiRefContext::PortBinding => RefContext::PortBinding,
        cxx_ffi::FfiRefContext::Instantiation => RefContext::Instantiation,
        _ => RefContext::TypeRef,
    }
}

fn convert_diag_severity(sev: cxx_ffi::FfiDiagSeverity) -> DiagSeverity {
    match sev {
        cxx_ffi::FfiDiagSeverity::Error => DiagSeverity::Error,
        cxx_ffi::FfiDiagSeverity::Warning => DiagSeverity::Warning,
        cxx_ffi::FfiDiagSeverity::Info => DiagSeverity::Info,
        _ => DiagSeverity::Hint,
    }
}

fn convert_port_summary(p: cxx_ffi::FfiPortSummary) -> PortSummary {
    PortSummary {
        name: p.name,
        direction: convert_port_dir(p.direction),
        width: p.width,
        msb: p.msb,
        lsb: p.lsb,
        is_signed: p.is_signed,
        logic_kind: convert_logic_kind(p.logic_kind),
        type_text: p.type_text,
        span: convert_span(p.span),
    }
}

fn convert_stub(s: cxx_ffi::FfiModuleStub) -> ModuleStub {
    ModuleStub {
        module_name: s.module_name,
        parameters: s
            .parameters
            .into_iter()
            .map(|p| ParamDecl {
                name: p.name,
                type_text: p.type_text,
                default_expr: p.default_expr,
            })
            .collect(),
        ports: s.ports.into_iter().map(convert_port_summary).collect(),
        raw_header_sv: if s.has_raw_header_sv {
            Some(s.raw_header_sv)
        } else {
            None
        },
    }
}

fn convert_diag(d: cxx_ffi::FfiDiagnostic) -> Diagnostic {
    Diagnostic {
        code: d.code,
        severity: convert_diag_severity(d.severity),
        message: d.message,
        span: convert_span(d.span),
        hier_path: if d.has_hier_path {
            Some(HierPath::new(d.hier_path))
        } else {
            None
        },
        source: d.source,
    }
}

fn convert_module_ir(raw: cxx_ffi::FfiModuleIr) -> ModuleIr {
    let mut ilm = LintIlm {
        schema_version: LINT_ILM_SCHEMA_VERSION,
        module_name: raw.ilm.module_name,
        param_hash: raw.ilm.param_hash,
        interface_hash: raw.ilm.interface_hash,
        summary_hash: raw.ilm.summary_hash,
        ports: raw
            .ilm
            .ports
            .into_iter()
            .map(convert_port_summary)
            .collect(),
        feedthroughs: raw
            .ilm
            .feedthroughs
            .into_iter()
            .map(|f| BitFeedthrough {
                in_port: f.in_port,
                in_msb: f.in_msb,
                in_lsb: f.in_lsb,
                out_port: f.out_port,
                out_msb: f.out_msb,
                out_lsb: f.out_lsb,
            })
            .collect(),
        clock_reset_roles: raw
            .ilm
            .clock_reset_roles
            .into_iter()
            .map(|r| PortClkRst {
                port_name: r.port_name,
                role: convert_clk_rst_role(r.role),
            })
            .collect(),
        const_outputs: raw
            .ilm
            .const_outputs
            .into_iter()
            .map(|c| ConstPortSlice {
                port_name: c.port_name,
                msb: c.msb,
                lsb: c.lsb,
                const_value: c.const_value,
            })
            .collect(),
        internal_bbox_refs: raw.ilm.internal_bbox_refs,
    };
    ilm.compute_hashes();

    ModuleIr {
        module_name: raw.module_name,
        param_hash: raw.param_hash,
        source_file: raw.source_file,
        span: convert_span(raw.span),
        ilm,
        instances: raw
            .instances
            .into_iter()
            .map(|inst| ChildInstance {
                instance_name: inst.instance_name,
                module_name: inst.module_name,
                param_overrides: inst
                    .param_overrides
                    .into_iter()
                    .map(|kv| (kv.key, kv.value))
                    .collect(),
                connections: inst
                    .connections
                    .into_iter()
                    .map(|c| PortConnection {
                        port_name: c.port_name,
                        expr_text: c.expr_text,
                        connected_signal: if c.has_connected_signal {
                            Some(c.connected_signal)
                        } else {
                            None
                        },
                        span: convert_span(c.span),
                    })
                    .collect(),
                span: convert_span(inst.span),
            })
            .collect(),
        nets: raw
            .nets
            .into_iter()
            .map(|n| NetDecl {
                name: n.name,
                width: n.width,
                is_signed: n.is_signed,
                logic_kind: convert_logic_kind(n.logic_kind),
                span: convert_span(n.span),
            })
            .collect(),
        drivers: raw
            .drivers
            .into_iter()
            .map(|d| BitDriverEdge {
                driver_hier: d.driver_hier,
                target_net: d.target_net,
                msb: d.msb,
                lsb: d.lsb,
                is_sequential: d.is_sequential,
                span: convert_span(d.span),
            })
            .collect(),
        loads: raw
            .loads
            .into_iter()
            .map(|l| BitLoadEdge {
                source_net: l.source_net,
                msb: l.msb,
                lsb: l.lsb,
                consumer: l.consumer,
                span: convert_span(l.span),
            })
            .collect(),
        symbols: raw
            .symbols
            .into_iter()
            .map(|s| SymbolDef {
                id: s.id,
                name: s.name,
                kind: convert_symbol_kind(s.kind),
                type_text: s.type_text,
                resolved_width: s.resolved_width,
                span: convert_span(s.span),
            })
            .collect(),
        references: raw
            .references
            .into_iter()
            .map(|r| SymbolRef {
                target_name: r.target_name,
                target_symbol_id: if r.has_target_symbol_id {
                    Some(r.target_symbol_id)
                } else {
                    None
                },
                context: convert_ref_context(r.context),
                span: convert_span(r.span),
            })
            .collect(),
        diagnostics: raw.diagnostics.into_iter().map(convert_diag).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vericore_ir::fnv1a_64;

    #[test]
    fn syntax_tree_and_stub_caching() {
        let mut session = SlangSession::new().expect("create SlangSession");

        let leaf_sv = r#"
module leaf #(parameter int W = 8) (
    input  logic [W-1:0] d,
    output logic [W-1:0] q
);
    assign q = d;
endmodule
"#;
        let top_sv = r#"
module top (
    input  logic [7:0] a,
    output logic [7:0] y
);
    leaf #(.W(8)) u_leaf (.d(a), .q(y));
endmodule
"#;

        let s1 = session
            .upsert_file("leaf.sv", leaf_sv, &[], &[])
            .expect("first upsert leaf");
        assert!(!s1.cache_hit);
        assert_eq!(s1.declared_modules, vec!["leaf"]);

        let s2 = session
            .upsert_file("leaf.sv", leaf_sv, &[], &[])
            .expect("cached upsert leaf");
        assert!(s2.cache_hit);

        let leaf_sv_edited = r#"
module leaf #(parameter int W = 8) (
    input  logic [W-1:0] d,
    output logic [W-1:0] q
);
    assign q = ~d;
endmodule
"#;
        let s3 = session
            .upsert_file("leaf.sv", leaf_sv_edited, &[], &[])
            .expect("invalidated upsert leaf");
        assert!(!s3.cache_hit);

        session
            .upsert_file("top.sv", top_sv, &[], &[])
            .expect("upsert top");

        let stub_text = s3.module_stubs[0].to_sv_stub();
        let stub_hash = fnv1a_64(stub_text.as_bytes());
        let stub_in = ChildStubInput {
            module_name: "leaf",
            stub_text: &stub_text,
            stub_text_hash: stub_hash,
        };

        let _ir1 = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "top",
                target_file: "top.sv",
                package_files: &[],
                child_stubs: std::slice::from_ref(&stub_in),
                param_overrides: &[],
            })
            .expect("first sandbox elab");

        let _ir2 = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "top",
                target_file: "top.sv",
                package_files: &[],
                child_stubs: std::slice::from_ref(&stub_in),
                param_overrides: &[],
            })
            .expect("second sandbox elab");

        let metrics = session.metrics();
        assert_eq!(metrics.syntax_tree_cache_hits, 1);
        assert_eq!(metrics.syntax_tree_cache_misses, 3);
        assert_eq!(metrics.stub_cache_misses, 1);
        assert_eq!(metrics.stub_cache_hits, 1);
        assert_eq!(metrics.sandbox_elaborations, 2);
    }

    #[test]
    fn single_module_stub_sandbox_elaboration_with_package_and_feedthrough() {
        let mut session = SlangSession::new().expect("create SlangSession");

        let pkg_sv = r#"
package defs_pkg;
    typedef logic [7:0] byte_t;
endpackage
"#;
        let child_sv = r#"
import defs_pkg::*;
module child_blk #(parameter int SCALE = 1) (
    input  logic        clk,
    input  byte_t       din,
    output logic [7:0]  dout
);
    // Deliberate body logic that must NOT be elaborated in parent's sandbox.
    logic [7:0] internal_child_secret;
    always_ff @(posedge clk) begin
        internal_child_secret <= din + byte_t'(SCALE);
    end
    assign dout = internal_child_secret;
endmodule
"#;
        let top_sv = r#"
import defs_pkg::*;
module parent_top #(parameter int P_SCALE = 2) (
    input  logic  clk,
    input  logic  rst_n,
    input  byte_t in_bus,
    input  logic  bypass_in,
    output logic [7:0] out_bus,
    output logic       bypass_out
);
    byte_t stage_wire;
    logic [7:0] reg_out;

    assign bypass_out = bypass_in;
    assign stage_wire = in_bus;

    child_blk #(.SCALE(P_SCALE)) u_child (
        .clk(clk),
        .din(stage_wire),
        .dout(out_bus)
    );

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            reg_out <= 8'h00;
        end else begin
            reg_out <= out_bus;
        end
    end
endmodule
"#;

        session
            .upsert_file("defs_pkg.sv", pkg_sv, &[], &[])
            .expect("upsert pkg");
        let child_sum = session
            .upsert_file("child_blk.sv", child_sv, &[], &[])
            .expect("upsert child");
        let top_sum = session
            .upsert_file("parent_top.sv", top_sv, &[], &[])
            .expect("upsert top");

        assert_eq!(top_sum.declared_modules, vec!["parent_top"]);
        assert_eq!(top_sum.referenced_packages, vec!["defs_pkg"]);
        assert_eq!(top_sum.instantiated_modules, vec!["child_blk"]);

        let child_stub_sv = child_sum.module_stubs[0].to_sv_stub();
        let child_stub_hash = fnv1a_64(child_stub_sv.as_bytes());
        let stub_in = ChildStubInput {
            module_name: "child_blk",
            stub_text: &child_stub_sv,
            stub_text_hash: child_stub_hash,
        };

        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "parent_top",
                target_file: "parent_top.sv",
                package_files: &["defs_pkg.sv"],
                child_stubs: &[stub_in],
                param_overrides: &[("P_SCALE", "4")],
            })
            .expect("elaborate parent_top");

        assert_eq!(ir.module_name, "parent_top");
        assert_ne!(ir.param_hash, 0);
        assert!(
            ir.diagnostics
                .iter()
                .all(|d| d.severity != DiagSeverity::Error),
            "unexpected errors: {:?}",
            ir.diagnostics
        );

        // Ports extracted accurately
        assert_eq!(ir.ilm.ports.len(), 6);
        assert!(
            ir.ilm
                .ports
                .iter()
                .any(|p| p.name == "in_bus" && p.width == 8)
        );
        assert!(
            ir.ilm
                .ports
                .iter()
                .any(|p| p.name == "out_bus" && p.width == 8)
        );

        // Child instance captured, child internal signals NOT leaked into parent IR
        assert_eq!(ir.instances.len(), 1);
        assert_eq!(ir.instances[0].instance_name, "u_child");
        assert_eq!(ir.instances[0].module_name, "child_blk");
        assert!(
            !ir.nets.iter().any(|n| n.name == "internal_child_secret"),
            "child body should not be elaborated in parent sandbox"
        );
        assert!(
            ir.instances[0].connections.iter().any(
                |c| c.port_name == "din" && c.connected_signal.as_deref() == Some("stage_wire")
            )
        );

        // Drivers, loads, feedthroughs, clock/reset roles, symbols, refs
        assert!(
            ir.ilm
                .feedthroughs
                .iter()
                .any(|ft| ft.in_port == "bypass_in" && ft.out_port == "bypass_out"),
            "expected combinational feedthrough bypass_in -> bypass_out, got {:?}",
            ir.ilm.feedthroughs
        );
        assert!(
            ir.ilm
                .clock_reset_roles
                .iter()
                .any(|r| r.port_name == "clk" && r.role == ClkRstRole::Clock)
        );
        assert!(
            ir.ilm
                .clock_reset_roles
                .iter()
                .any(|r| r.port_name == "rst_n" && r.role == ClkRstRole::AsyncResetActiveLow)
        );
        assert!(
            ir.drivers
                .iter()
                .any(|d| d.target_net == "reg_out" && d.is_sequential)
        );
        assert!(ir.loads.iter().any(|l| l.source_net == "in_bus"));
        assert!(ir.symbols.iter().any(|s| s.name == "stage_wire"));
        assert!(!ir.references.is_empty());
    }

    #[test]
    fn extracts_slang_dfa_diagnostics() {
        let mut session = SlangSession::new().expect("create SlangSession");

        // Trigger Slang AnalysisManager DFA diagnostic: inferred latch inside always_comb.
        let latch_sv = r#"
module dfa_latch (
    input  logic sel,
    input  logic d,
    output logic q
);
    always_comb begin
        if (sel) begin
            q = d;
        end
    end
endmodule
"#;

        session
            .upsert_file("dfa_latch.sv", latch_sv, &[], &[])
            .expect("upsert dfa_latch");

        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "dfa_latch",
                target_file: "dfa_latch.sv",
                package_files: &[],
                child_stubs: &[],
                param_overrides: &[],
            })
            .expect("elaborate dfa_latch");

        assert!(
            !ir.diagnostics.is_empty(),
            "expected Slang DFA diagnostic for inferred latch in always_comb"
        );
        assert!(
            ir.diagnostics.iter().any(|d| {
                let msg = d.message.to_lowercase();
                msg.contains("latch") || msg.contains("assigned") || d.code.contains("latch")
            }),
            "expected latch diagnostic, got: {:?}",
            ir.diagnostics
        );
    }

    #[test]
    fn resilience_on_malformed_and_incomplete_systemverilog() {
        let mut session = SlangSession::new().expect("create SlangSession");

        let broken_sv = r#"
module broken_mod (
    input  logic clk,
    input  unknown_pkg::missing_t bad_in,
    output logic [7:0] out_sig
);
    logic [7:0] w1
    // missing semicolon above, missing child stub below, syntax error inside always_comb
    missing_child u_missing (.a(clk), .b(w1));

    always_comb begin
        out_sig = ;
    end
endmodule
"#;

        let parse_sum = session
            .upsert_file("broken.sv", broken_sv, &[], &[])
            .expect("upsert broken sv must not error/crash");
        assert!(!parse_sum.diagnostics.is_empty());

        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "broken_mod",
                target_file: "broken.sv",
                package_files: &[],
                child_stubs: &[],
                param_overrides: &[],
            })
            .expect("elaborate broken sv must return partial ModuleIr without panic/crash");

        assert_eq!(ir.module_name, "broken_mod");
        assert!(
            ir.diagnostics
                .iter()
                .any(|d| d.severity == DiagSeverity::Error),
            "expected error diagnostics for malformed RTL, got {:?}",
            ir.diagnostics
        );
    }

    #[test]
    fn non_ansi_stub_and_defines_invalidation_and_remove() {
        let mut session = SlangSession::new().expect("create SlangSession");

        let legacy_sv = r#"
module legacy_child(a, b);
    input  [3:0] a;
    output [3:0] b;
    assign b = ~a;
endmodule
"#;
        let parent_sv = r#"
module wrap_legacy (
    input  logic [3:0] in_v,
    output logic [3:0] out_v
);
`ifdef WIDE_MODE
    logic [7:0] extra_sig;
`else
    logic [3:0] extra_sig;
`endif
    assign extra_sig = in_v;
    legacy_child u_leg (.a(in_v), .b(out_v));
endmodule
"#;

        let leg_sum = session
            .upsert_file("legacy_child.sv", legacy_sv, &[], &[])
            .expect("upsert legacy_child");
        let stub_sv = leg_sum.module_stubs[0].to_sv_stub();
        let stub_hash = fnv1a_64(stub_text_bytes(&stub_sv));

        let p1 = session
            .upsert_file("wrap_legacy.sv", parent_sv, &[], &[])
            .expect("upsert without define");
        assert!(!p1.cache_hit);

        let p2 = session
            .upsert_file("wrap_legacy.sv", parent_sv, &[], &["WIDE_MODE"])
            .expect("upsert with define must miss cache");
        assert!(!p2.cache_hit);

        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "wrap_legacy",
                target_file: "wrap_legacy.sv",
                package_files: &[],
                child_stubs: &[ChildStubInput {
                    module_name: "legacy_child",
                    stub_text: &stub_sv,
                    stub_text_hash: stub_hash,
                }],
                param_overrides: &[],
            })
            .expect("elaborate wrap_legacy");

        assert!(
            ir.diagnostics
                .iter()
                .all(|d| d.severity != DiagSeverity::Error),
            "unexpected errors for non-ANSI stub: {:?}",
            ir.diagnostics
        );
        assert!(
            ir.nets
                .iter()
                .any(|n| n.name == "extra_sig" && n.width == 8)
        );

        session.remove_file("wrap_legacy.sv");
        let p3 = session
            .upsert_file("wrap_legacy.sv", parent_sv, &[], &["WIDE_MODE"])
            .expect("re-upsert after remove");
        assert!(!p3.cache_hit);
    }

    fn stub_text_bytes(s: &str) -> &[u8] {
        s.as_bytes()
    }

    #[test]
    fn const_outputs_excludes_conditional_and_invalid_rhs() {
        let mut session = SlangSession::new().expect("create SlangSession");

        let sv = r#"
module const_probe (
    input  logic       sel,
    input  logic       d,
    output logic       q,
    output logic       q_cond_const,
    output logic [3:0] c_out,
    output logic       bad_out,
    output logic [63:0] sys_out
);
    always_comb begin
        q = 1'b0;
        if (sel) begin
            q = d;
        end
    end

    always_comb begin
        q_cond_const = 1'b0;
        if (sel) begin
            q_cond_const = 1'b1;
        end
    end

    assign c_out = 4'hA;
    assign bad_out = unknown_fn(sel);
    assign sys_out = $time;
endmodule
"#;

        session
            .upsert_file("const_probe.sv", sv, &[], &[])
            .expect("upsert const_probe");

        let ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: "const_probe",
                target_file: "const_probe.sv",
                package_files: &[],
                child_stubs: &[],
                param_overrides: &[],
            })
            .expect("elaborate const_probe");

        assert!(
            !ir.ilm.const_outputs.iter().any(|c| c.port_name == "q"),
            "conditionally overwritten output `q` must not appear in const_outputs: {:?}",
            ir.ilm.const_outputs
        );
        assert!(
            !ir.ilm
                .const_outputs
                .iter()
                .any(|c| c.port_name == "q_cond_const"),
            "conditionally reassigned output `q_cond_const` must not appear in const_outputs: {:?}",
            ir.ilm.const_outputs
        );
        assert!(
            !ir.ilm.const_outputs.iter().any(|c| c.port_name == "bad_out"
                || c.port_name == "sys_out"
                || c.const_value.is_empty()),
            "non-constant / malformed RHS must not emit empty or invalid ConstPortSlice: {:?}",
            ir.ilm.const_outputs
        );
        assert!(
            ir.ilm
                .const_outputs
                .iter()
                .any(|c| c.port_name == "c_out" && c.msb == 3 && c.lsb == 0),
            "unconditional `assign c_out = 4'hA;` must appear in const_outputs: {:?}",
            ir.ilm.const_outputs
        );
    }
}
