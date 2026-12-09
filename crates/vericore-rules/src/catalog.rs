//! Static catalog of the 40 core L1/L2 RTL lint rules for CI-VeriCore.

use serde::{Deserialize, Serialize};
use vericore_ir::DiagSeverity;

/// Analysis tier at which a rule runs.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleTier {
    /// Single-file lexical / syntactic / style check (runs at Tier 0, <20ms).
    L1,
    /// Elaborated semantic / type / DFA / procedural check (runs at Tier 1/2).
    L2,
}

/// High-level functional category of a lint rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleCategory {
    ExpressionWidth,
    ProceduralCase,
    ConnectivityDrivers,
    SynthesisStyle,
}

/// Immutable descriptor for a built-in lint rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMetadata {
    pub id: &'static str,
    pub name: &'static str,
    pub tier: RuleTier,
    pub category: RuleCategory,
    pub default_severity: DiagSeverity,
    pub summary: &'static str,
    pub ref_tags: &'static [&'static str],
    pub has_quick_fix: bool,
}

/// All 40 built-in Milestone 1 core L1/L2 rules.
pub const ALL_RULES: &[RuleMetadata] = &[
    // --- Group A: Expression, Width & Type Safety (10 rules) ---
    RuleMetadata {
        id: "VC-L2-WIDTH-TRUNC",
        name: "width-truncate",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Implicit conversion truncates RHS expression width to narrower LHS target.",
        ref_tags: &["W164a", "WIDTHTRUNC"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-WIDTH-EXPAND",
        name: "width-expand",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Implicit conversion widens narrower RHS expression to wider LHS target.",
        ref_tags: &["W164b", "WIDTHEXPAND"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-PORT-WIDTH-TRUNC",
        name: "port-width-truncate",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Port connection implicitly truncates connected expression width.",
        ref_tags: &["W110", "W164a"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-PORT-WIDTH-EXPAND",
        name: "port-width-expand",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Port connection implicitly expands connected expression width.",
        ref_tags: &["W110", "W164b"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-SIGN-COMPARE",
        name: "signed-unsigned-mismatch",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Implicit signedness conversion or comparison between signed and unsigned operands.",
        ref_tags: &["W362", "SIGNCOMPARE"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-ARITH-OP-MISMATCH",
        name: "operator-width-mismatch",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Arithmetic, bitwise, or relational operands have mismatched widths or types.",
        ref_tags: &["W116"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-UNSIZED-CONCAT",
        name: "unsized-concat",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Unsized integer literal inside concatenation uses implicit 32-bit width.",
        ref_tags: &["W337"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-SHIFT-HAZARD",
        name: "shift-hazard",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Warning,
        summary: "Suspicious arithmetic/logical shift sign usage or out-of-range shift count.",
        ref_tags: &["W486"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-INDEX-OOB-STATIC",
        name: "index-oob-static",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Error,
        summary: "Constant bit/range/array select index is out of declared bounds.",
        ref_tags: &["W263", "ArrayIndex"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-DIV-BY-ZERO-STATIC",
        name: "div-by-zero-static",
        tier: RuleTier::L2,
        category: RuleCategory::ExpressionWidth,
        default_severity: DiagSeverity::Error,
        summary: "Constant division or modulo by zero.",
        ref_tags: &["DivByZero"],
        has_quick_fix: false,
    },
    // --- Group B: Procedural Blocks, Latches & Case Hygiene (10 rules) ---
    RuleMetadata {
        id: "VC-L2-INFER-LATCH",
        name: "inferred-latch",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Combinational block leaves variable unassigned on at least one path, inferring a latch.",
        ref_tags: &["InferLatch", "LATCH"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-INFER-COMB-IN-LATCH",
        name: "inferred-comb-in-latch",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "always_latch assigns variable on all control paths, inferring combinational logic.",
        ref_tags: &["InferComb"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-BLK-IN-SEQ",
        name: "blocking-in-sequential",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Blocking assignment ('=') used inside sequential always_ff/edge-triggered always block.",
        ref_tags: &["W416", "STARC05-2.2.3.1", "BLKSEQ"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-NBA-IN-COMB",
        name: "nonblocking-in-combinational",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Non-blocking assignment ('<=') used inside combinational always_comb/always @(*) block.",
        ref_tags: &["W416", "STARC05-2.2.3.1", "COMBDLY"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-MIXED-BLK-NBA",
        name: "mixed-blocking-nonblocking",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Signal is assigned with both blocking ('=') and non-blocking ('<=') assignments.",
        ref_tags: &["W416"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-CASE-INCOMPLETE",
        name: "case-incomplete",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Case statement does not cover all possible input or enum values.",
        ref_tags: &["W71", "CASEINCOMPLETE"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-CASE-OVERLAP",
        name: "case-overlap",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Case statement contains duplicate, overlapping, or unreachable case items.",
        ref_tags: &["W336", "CASEOVERLAP"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-CASE-NO-DEFAULT",
        name: "case-missing-default",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Case statement lacks an explicit default branch.",
        ref_tags: &["W71", "STARC05-2.8.1.3"],
        has_quick_fix: true,
    },
    RuleMetadata {
        id: "VC-L2-DANGLING-ELSE",
        name: "dangling-or-incomplete-else",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Ambiguous dangling else or unique/priority if missing final else branch.",
        ref_tags: &["STARC05-2.7.1.3"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-INCOMPLETE-FUNC-RETURN",
        name: "incomplete-function-return",
        tier: RuleTier::L2,
        category: RuleCategory::ProceduralCase,
        default_severity: DiagSeverity::Warning,
        summary: "Non-void function does not assign or return a value on all control paths.",
        ref_tags: &["W442b"],
        has_quick_fix: false,
    },
    // --- Group C: Drivers, Connectivity & Unused Symbols (10 rules) ---
    RuleMetadata {
        id: "VC-L2-MULTI-DRIVEN",
        name: "multi-driven-signal",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Error,
        summary: "Signal is driven by multiple conflicting procedural or continuous drivers.",
        ref_tags: &["W415", "W415a", "MULTIDRIVEN"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-MULTI-WRITE-EXPR",
        name: "multi-write-expression",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Variable is modified multiple times or both read and modified in the same expression.",
        ref_tags: &["W415"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-UNUSED-PORT",
        name: "unused-port",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Declared module input/inout port is never read inside the module.",
        ref_tags: &["W240", "UNUSEDSIGNAL"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-UNDRIVEN-PORT",
        name: "undriven-output-port",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Declared module output port is never driven inside the module.",
        ref_tags: &["UndrivenOutTerm", "UNDRIVEN"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-UNUSED-SIGNAL",
        name: "unused-signal",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Internal net or variable is declared but never used.",
        ref_tags: &["W120", "UNUSEDSIGNAL"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-SET-BUT-NOT-READ",
        name: "set-but-not-read",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Signal is driven/assigned but its value is never read.",
        ref_tags: &["W528", "UNUSEDSIGNAL"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-UNDRIVEN-SIGNAL",
        name: "undriven-signal",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Internal net or variable is read but never driven/assigned.",
        ref_tags: &["W123", "UNDRIVEN"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-UNCONNECTED-PORT",
        name: "unconnected-port",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Child module instantiation omits or leaves a port connection empty.",
        ref_tags: &["W287a", "W287b", "W287c", "PINMISSING"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-PORT-COERCION",
        name: "port-coercion-or-type-mismatch",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Port direction coercion or net-type/implicit port connection mismatch.",
        ref_tags: &["W287"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L2-SHADOW-DECL",
        name: "shadowed-declaration",
        tier: RuleTier::L2,
        category: RuleCategory::ConnectivityDrivers,
        default_severity: DiagSeverity::Warning,
        summary: "Inner declaration shadows a symbol with the same name in an outer scope.",
        ref_tags: &["W490", "VARHIDDEN"],
        has_quick_fix: false,
    },
    // --- Group D: Synthesizability, Language Hygiene & Style L1 (10 rules) ---
    RuleMetadata {
        id: "VC-L1-NO-CASEX",
        name: "no-casex",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Avoid 'casex' because X-wildcard matching causes pre/post-synthesis mismatches.",
        ref_tags: &["W193", "STARC05-2.8.1.5", "CASEX"],
        has_quick_fix: true,
    },
    RuleMetadata {
        id: "VC-L1-NO-DEFPARAM",
        name: "no-defparam",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Avoid deprecated 'defparam'; use parameterized module instantiation '#(...)'.",
        ref_tags: &["W213", "STARC05-1.1.4.5"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-NO-DELAY-IN-RTL",
        name: "no-delay-in-rtl",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Delay control ('#delay') in RTL is ignored by synthesis and causes sim/synth mismatch.",
        ref_tags: &["W122", "STARC05-2.1.3.1"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-NO-INITIAL-IN-RTL",
        name: "no-initial-in-rtl",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Avoid 'initial' procedural blocks in synthesizable ASIC RTL; use explicit reset.",
        ref_tags: &["W121", "STARC05-2.1.3.2"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-NO-ASSIGN-X",
        name: "no-explicit-assign-x",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Explicit 'x' value assignment can cause synthesis don't-care / simulation mismatch.",
        ref_tags: &["NoAssignX-ML"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-IMPLICIT-NET",
        name: "implicit-net",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Implicitly declared net detected; declare all signals explicitly.",
        ref_tags: &["W19", "IMPLICIT"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-NO-POSITIONAL-PORT",
        name: "no-positional-port-connection",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Use named port connections ('.port(sig)') instead of positional port connections.",
        ref_tags: &["STARC05-1.6.1.1"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-UNNAMED-GENERATE",
        name: "unnamed-generate-block",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Warning,
        summary: "Generate block should have an explicit label for deterministic hierarchy paths.",
        ref_tags: &["STARC05-2.10.3.6"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-NAMING-CONVENTION",
        name: "naming-convention",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Info,
        summary: "Module names should use snake_case and parameter/localparam names UPPER_SNAKE_CASE.",
        ref_tags: &["STARC05-1.1.1.1"],
        has_quick_fix: false,
    },
    RuleMetadata {
        id: "VC-L1-LINE-STYLE",
        name: "line-style",
        tier: RuleTier::L1,
        category: RuleCategory::SynthesisStyle,
        default_severity: DiagSeverity::Hint,
        summary: "Line exceeds configured max width, contains tab characters, or has trailing spaces.",
        ref_tags: &["STARC05-3.1.3.1"],
        has_quick_fix: true,
    },
];

/// Looks up built-in rule metadata by canonical rule ID (e.g., `"VC-L2-INFER-LATCH"`).
#[must_use]
pub fn lookup_rule(id: &str) -> Option<&'static RuleMetadata> {
    ALL_RULES.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_contains_40_unique_rules() {
        assert_eq!(ALL_RULES.len(), 40);
        let ids: HashSet<&str> = ALL_RULES.iter().map(|r| r.id).collect();
        let names: HashSet<&str> = ALL_RULES.iter().map(|r| r.name).collect();
        assert_eq!(ids.len(), 40);
        assert_eq!(names.len(), 40);
        for rule in ALL_RULES {
            assert!(lookup_rule(rule.id).is_some());
        }
    }
}
