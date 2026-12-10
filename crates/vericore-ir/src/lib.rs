//! Core intermediate representation and Lint-ILM contracts for CI-VeriCore.

#![forbid(unsafe_code)]

pub mod ilm;
pub mod ir;
pub mod span;
pub mod vcilm;

pub use ilm::{
    BitFeedthrough, ClkRstRole, ConstPortSlice, Fnv1a64, LINT_ILM_SCHEMA_VERSION, LintIlm,
    LogicValueKind, ModuleStub, ParamDecl, PortClkRst, PortDirection, PortSummary, fnv1a_64,
};
pub use ir::{
    BitDriverEdge, BitLoadEdge, ChildInstance, DiagSeverity, Diagnostic, ModuleIr, NetDecl,
    PortConnection, RefContext, SymbolDef, SymbolKind, SymbolRef,
};
pub use span::{HierPath, InvalidSourceSpan, SourceSpan};
pub use vcilm::{
    VCILM_MAGIC, VCILM_SCHEMA_VERSION, VcIlmArchive, VcIlmFeedthroughDepth, VcIlmMetadata,
    VcIlmWaiver,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_port(name: &str, dir: PortDirection, width: u32) -> PortSummary {
        PortSummary {
            name: name.to_string(),
            direction: dir,
            width,
            msb: if width > 0 { i64::from(width) - 1 } else { 0 },
            lsb: 0,
            is_signed: false,
            logic_kind: LogicValueKind::FourState,
            type_text: if width > 1 {
                format!("logic [{}:0]", width - 1)
            } else {
                "logic".to_string()
            },
            span: SourceSpan::synthetic("top.sv"),
        }
    }

    #[test]
    fn source_span_invariant_checked() {
        assert!(SourceSpan::new("a.sv", 1, 1, 1, 1).is_ok());
        assert!(SourceSpan::new("a.sv", 1, 5, 2, 1).is_ok());
        assert!(SourceSpan::new("a.sv", 3, 1, 2, 10).is_err());
        assert!(SourceSpan::new("a.sv", 2, 5, 2, 4).is_err());

        let clamped = SourceSpan::clamped("a.sv", 5, 8, 3, 2);
        assert!(clamped.is_valid());
        assert_eq!(clamped.start_line, 5);
        assert_eq!(clamped.end_line, 5);
        assert_eq!(clamped.end_col, 8);
    }

    #[test]
    fn hier_path_join_and_display() {
        let root = HierPath::default();
        assert_eq!(root.as_str(), "");
        let top = root.join("top");
        assert_eq!(top.as_str(), "top");
        let child = top.join("u_alu").join(".reg_a.");
        assert_eq!(child.as_str(), "top.u_alu.reg_a");
        assert_eq!(child.join("").as_str(), "top.u_alu.reg_a");
        assert_eq!(child.to_string(), "top.u_alu.reg_a");
    }

    #[test]
    fn lint_ilm_hashes_are_deterministic_and_sensitive() {
        let mut ilm_a = LintIlm::new("alu", 0);
        ilm_a
            .ports
            .push(sample_port("clk", PortDirection::Input, 1));
        ilm_a.ports.push(sample_port("y", PortDirection::Output, 8));
        ilm_a.compute_hashes();

        let mut ilm_b = ilm_a.clone();
        ilm_b.compute_hashes();
        assert_eq!(ilm_a.schema_version, LINT_ILM_SCHEMA_VERSION);
        assert_eq!(ilm_a.interface_hash, ilm_b.interface_hash);
        assert_eq!(ilm_a.summary_hash, ilm_b.summary_hash);

        // Changing body-only summary field keeps interface_hash identical, changes summary_hash.
        ilm_b.feedthroughs.push(BitFeedthrough {
            in_port: "clk".to_string(),
            in_msb: 0,
            in_lsb: 0,
            out_port: "y".to_string(),
            out_msb: 0,
            out_lsb: 0,
        });
        ilm_b.compute_hashes();
        assert_eq!(ilm_a.interface_hash, ilm_b.interface_hash);
        assert_ne!(ilm_a.summary_hash, ilm_b.summary_hash);

        // Changing port width changes both interface_hash and summary_hash.
        ilm_b.ports[1].width = 16;
        ilm_b.ports[1].msb = 15;
        ilm_b.compute_hashes();
        assert_ne!(ilm_a.interface_hash, ilm_b.interface_hash);
        assert_ne!(ilm_a.summary_hash, ilm_b.summary_hash);
    }

    #[test]
    fn lint_ilm_string_boundary_no_collision() {
        let mut ilm_a = LintIlm::new("mod", 0);
        ilm_a.ports.push(sample_port("ab", PortDirection::Input, 1));
        ilm_a.ports.push(sample_port("c", PortDirection::Output, 1));
        ilm_a.compute_hashes();

        let mut ilm_b = LintIlm::new("mod", 0);
        ilm_b.ports.push(sample_port("a", PortDirection::Input, 1));
        ilm_b
            .ports
            .push(sample_port("bc", PortDirection::Output, 1));
        ilm_b.compute_hashes();

        assert_ne!(ilm_a.interface_hash, ilm_b.interface_hash);
    }

    #[test]
    fn module_stub_prefers_raw_header_sv() {
        let raw = "import my_pkg::*;\nmodule child #(parameter int W = 8) (\n    input my_pkg::word_t din,\n    output logic [W-1:0] dout [0:3]\n);";
        let stub = ModuleStub {
            module_name: "child".to_string(),
            parameters: vec![ParamDecl {
                name: "W".to_string(),
                type_text: "int".to_string(),
                default_expr: "8".to_string(),
            }],
            ports: vec![sample_port("din", PortDirection::Input, 8)],
            raw_header_sv: Some(raw.to_string()),
        };

        let rendered = stub.to_sv_stub();
        assert!(rendered.starts_with("import my_pkg::*;"));
        assert!(rendered.contains("output logic [W-1:0] dout [0:3]"));
        assert!(rendered.ends_with("\nendmodule\n"));

        let with_end = ModuleStub {
            raw_header_sv: Some(format!("{raw}\nendmodule")),
            ..stub.clone()
        };
        assert_eq!(with_end.to_sv_stub(), format!("{raw}\nendmodule\n"));
    }

    #[test]
    fn module_stub_synthesizes_fallback_when_raw_absent() {
        let stub = ModuleStub {
            module_name: "leaf".to_string(),
            parameters: vec![ParamDecl {
                name: "WIDTH".to_string(),
                type_text: "int".to_string(),
                default_expr: "8".to_string(),
            }],
            ports: vec![
                sample_port("clk", PortDirection::Input, 1),
                PortSummary {
                    name: "data_out".to_string(),
                    direction: PortDirection::Output,
                    width: 8,
                    msb: 7,
                    lsb: 0,
                    is_signed: true,
                    logic_kind: LogicValueKind::TwoState,
                    type_text: String::new(),
                    span: SourceSpan::synthetic("leaf.sv"),
                },
            ],
            raw_header_sv: None,
        };

        let rendered = stub.to_sv_stub();
        assert!(rendered.contains("module leaf #("));
        assert!(rendered.contains("parameter int WIDTH = 8"));
        assert!(rendered.contains("input logic clk,"));
        assert!(rendered.contains("output bit signed [7:0] data_out"));
        assert!(rendered.ends_with("endmodule\n"));
    }

    #[test]
    fn module_ir_serde_roundtrip() {
        let mut ilm = LintIlm::new("top", 0);
        ilm.ports.push(sample_port("clk", PortDirection::Input, 1));
        ilm.clock_reset_roles.push(PortClkRst {
            port_name: "clk".to_string(),
            role: ClkRstRole::Clock,
        });
        ilm.const_outputs.push(ConstPortSlice {
            port_name: "tie_lo".to_string(),
            msb: 0,
            lsb: 0,
            const_value: "1'b0".to_string(),
        });
        ilm.internal_bbox_refs.push("u_child".to_string());
        ilm.compute_hashes();

        let ir = ModuleIr {
            module_name: "top".to_string(),
            param_hash: 0,
            source_file: "top.sv".to_string(),
            span: SourceSpan::new("top.sv", 1, 1, 20, 10).expect("valid span"),
            ilm,
            instances: vec![ChildInstance {
                instance_name: "u_child".to_string(),
                module_name: "child".to_string(),
                param_overrides: vec![("W".to_string(), "16".to_string())],
                connections: vec![PortConnection {
                    port_name: "clk".to_string(),
                    expr_text: "clk".to_string(),
                    connected_signal: Some("clk".to_string()),
                    span: SourceSpan::synthetic("top.sv"),
                }],
                span: SourceSpan::synthetic("top.sv"),
            }],
            nets: vec![NetDecl {
                name: "w_sig".to_string(),
                width: 8,
                is_signed: false,
                logic_kind: LogicValueKind::FourState,
                span: SourceSpan::synthetic("top.sv"),
            }],
            drivers: vec![BitDriverEdge {
                driver_hier: "top.always_ff".to_string(),
                target_net: "q".to_string(),
                msb: 7,
                lsb: 0,
                is_sequential: true,
                span: SourceSpan::synthetic("top.sv"),
            }],
            loads: vec![BitLoadEdge {
                source_net: "d".to_string(),
                msb: 7,
                lsb: 0,
                consumer: "top.always_ff".to_string(),
                span: SourceSpan::synthetic("top.sv"),
            }],
            symbols: vec![SymbolDef {
                id: 1,
                name: "top".to_string(),
                kind: SymbolKind::Module,
                type_text: "module".to_string(),
                resolved_width: 0,
                span: SourceSpan::synthetic("top.sv"),
            }],
            references: vec![SymbolRef {
                target_name: "clk".to_string(),
                target_symbol_id: Some(2),
                context: RefContext::PortBinding,
                span: SourceSpan::synthetic("top.sv"),
            }],
            diagnostics: vec![Diagnostic {
                code: "W001".to_string(),
                severity: DiagSeverity::Warning,
                message: "example warning".to_string(),
                span: SourceSpan::synthetic("top.sv"),
                hier_path: Some(HierPath::new("top")),
                source: "slang".to_string(),
            }],
        };

        let json = serde_json::to_string(&ir).expect("serialize ModuleIr");
        let decoded: ModuleIr = serde_json::from_str(&json).expect("deserialize ModuleIr");
        assert_eq!(ir, decoded);
    }

    #[test]
    fn vcilm_archive_validates_hashes_and_rejects_tampering() {
        let mut ilm = LintIlm::new("subsys", 0);
        ilm.ports.push(sample_port("a", PortDirection::Input, 4));
        ilm.ports.push(sample_port("y", PortDirection::Output, 4));
        ilm.feedthroughs.push(BitFeedthrough {
            in_port: "a".to_string(),
            in_msb: 3,
            in_lsb: 0,
            out_port: "y".to_string(),
            out_msb: 3,
            out_lsb: 0,
        });
        let stub = ModuleStub {
            module_name: "subsys".to_string(),
            parameters: Vec::new(),
            ports: ilm.ports.clone(),
            raw_header_sv: None,
        };
        let mut archive = VcIlmArchive::new(
            "subsys",
            ilm,
            stub,
            vec![VcIlmFeedthroughDepth {
                in_port: "a".to_string(),
                out_port: "y".to_string(),
                max_comb_depth: 4,
            }],
            Vec::new(),
            VcIlmMetadata {
                tool_version: "0.1.0".to_string(),
                abstracted_module_count: 2,
                abstracted_modules: vec!["leaf".to_string(), "subsys".to_string()],
                source_digest: 42,
                max_internal_comb_depth: 4,
            },
        );
        assert!(archive.validate().is_ok());

        archive.ilm.feedthroughs.clear();
        assert!(
            archive.validate().is_err(),
            "mutating ILM feedthroughs without recomputing summary_hash must fail validate()"
        );
    }
}
