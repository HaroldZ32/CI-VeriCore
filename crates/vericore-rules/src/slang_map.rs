//! Mapping from Slang v12.2 frontend/DFA diagnostics to canonical CI-VeriCore rules.

use crate::catalog::{RuleMetadata, lookup_rule};
use crate::config::PolicyConfig;
use crate::finding::{RuleFinding, compute_ast_fingerprint};
use vericore_ir::{Diagnostic, HierPath};

/// Maps a Slang diagnostic code string to a canonical `CI-VeriCore` rule ID.
#[must_use]
pub fn map_slang_code_to_rule_id(code: &str) -> Option<&'static str> {
    match code {
        // Group A: Expression, Width & Type Safety
        "WidthTruncate" | "ConstantConversion" => Some("VC-L2-WIDTH-TRUNC"),
        "WidthExpand" => Some("VC-L2-WIDTH-EXPAND"),
        "PortWidthTruncate" => Some("VC-L2-PORT-WIDTH-TRUNC"),
        "PortWidthExpand" => Some("VC-L2-PORT-WIDTH-EXPAND"),
        "SignCompare" | "SignConversion" => Some("VC-L2-SIGN-COMPARE"),
        "ArithOpMismatch" | "BitwiseOpMismatch" | "ComparisonMismatch" => {
            Some("VC-L2-ARITH-OP-MISMATCH")
        }
        "UnsizedInConcat" => Some("VC-L2-UNSIZED-CONCAT"),
        "UnsignedArithShift" | "SignedLogicalShift" | "ShiftCountOverflow"
        | "ShiftCountNegative" => Some("VC-L2-SHIFT-HAZARD"),
        "IndexOOB" | "RangeOOB" | "RangeWidthOOB" => Some("VC-L2-INDEX-OOB-STATIC"),
        "DivisionByZero" | "DivideByZero" => Some("VC-L2-DIV-BY-ZERO-STATIC"),

        // Group B: Procedural Blocks, Latches & Case Hygiene
        "InferredLatch" => Some("VC-L2-INFER-LATCH"),
        "InferredComb" => Some("VC-L2-INFER-COMB-IN-LATCH"),
        "CaseIncomplete" | "CaseEnum" | "CaseEnumExplicit" | "CaseNone" => {
            Some("VC-L2-CASE-INCOMPLETE")
        }
        "CaseOverlap" | "CaseDup" | "CaseUnreachable" => Some("VC-L2-CASE-OVERLAP"),
        "DanglingElse" | "MissingElseClause" => Some("VC-L2-DANGLING-ELSE"),
        "IncompleteReturn" | "MissingReturn" => Some("VC-L2-INCOMPLETE-FUNC-RETURN"),

        // Group C: Drivers, Connectivity & Unused Symbols
        "MultipleAlwaysAssigns"
        | "MultipleContAssigns"
        | "MixedVarAssigns"
        | "MultipleUWireDrivers"
        | "MultipleUDNTDrivers" => Some("VC-L2-MULTI-DRIVEN"),
        "MultiWriteExpr" | "ReadWriteExpr" => Some("VC-L2-MULTI-WRITE-EXPR"),
        "UnusedPort" => Some("VC-L2-UNUSED-PORT"),
        "UndrivenPort" => Some("VC-L2-UNDRIVEN-PORT"),
        "UnusedNet" | "UnusedVariable" | "UnusedImplicitNet" => Some("VC-L2-UNUSED-SIGNAL"),
        "UnusedButSetNet" | "UnusedButSetVariable" | "UnusedButSetPort" => {
            Some("VC-L2-SET-BUT-NOT-READ")
        }
        "UndrivenNet" | "UnassignedVariable" => Some("VC-L2-UNDRIVEN-SIGNAL"),
        "UnconnectedInputPort"
        | "UnconnectedOutputPort"
        | "UnconnectedInOutPort"
        | "UnconnectedUnnamedPort"
        | "EmptyInputConnection"
        | "EmptyOutputConnection"
        | "EmptyInOutConnection" => Some("VC-L2-UNCONNECTED-PORT"),
        "InputPortCoercion"
        | "OutputPortCoercion"
        | "ImplicitNamedPortTypeMismatch"
        | "NetInconsistent"
        | "NetRangeInconsistent" => Some("VC-L2-PORT-COERCION"),
        "ShadowValue" | "ShadowHierarchy" => Some("VC-L2-SHADOW-DECL"),

        // Group D: Synthesizability & Language Hygiene
        "ImplicitNet" | "ImplicitNetPortNoDefault" => Some("VC-L1-IMPLICIT-NET"),
        "UnnamedGenerate" => Some("VC-L1-UNNAMED-GENERATE"),

        // Group G: X-Propagation & Casez Hygiene
        "CasezWithX" => Some("VC-L2-CASEZ-WITH-X"),
        "VectorLiteralOverflow" | "SignedIntegerOverflow" | "RealLiteralOverflow" => {
            Some("VC-L2-LITERAL-OVERFLOW")
        }
        "ConsecutiveComparison" => Some("VC-L2-CHAINED-COMPARISON"),
        "BitwiseOpParentheses" => Some("VC-L2-BITWISE-PRECEDENCE"),
        "LogicalOpParentheses" => Some("VC-L2-LOGICAL-PRECEDENCE"),
        "ArithInShift" => Some("VC-L2-SHIFT-PRECEDENCE"),
        "LogicalNotParentheses" => Some("VC-L2-NOT-PRECEDENCE"),
        "BitwiseRelPrecedence" => Some("VC-L2-MASK-PRECEDENCE"),
        "EventExpressionConstant" => Some("VC-L2-CONSTANT-EVENT"),
        "CaseOutsideRange" => Some("VC-L2-CASE-OUTSIDE-RANGE"),
        "CaseTypeMismatch" => Some("VC-L2-CASE-TYPE-MISMATCH"),
        "CaseNotWildcard" => Some("VC-L2-CASE-NOT-WILDCARD"),
        "CaseRedundantDefault" => Some("VC-L2-CASE-REDUNDANT-DEFAULT"),
        "EmptyBody" => Some("VC-L2-EMPTY-BODY"),
        "LoopVarModify" => Some("VC-L2-LOOP-VAR-MODIFIED"),
        "UnusedParameter" | "UnusedTypeParameter" => Some("VC-L2-UNUSED-PARAMETER"),
        "UnusedTypedef" => Some("VC-L2-UNUSED-TYPEDEF"),
        "UnusedGenvar" => Some("VC-L2-UNUSED-GENVAR"),
        "UnusedArgument" => Some("VC-L2-UNUSED-ARGUMENT"),
        "UnusedSubroutine" => Some("VC-L2-UNUSED-SUBROUTINE"),
        "UnusedResult" => Some("VC-L2-IGNORED-RETURN"),
        "MultiBitEdge" => Some("VC-L2-MULTIBIT-EDGE"),
        "RangeSelectReversed" => Some("VC-L2-REVERSED-SELECT"),
        "ReversedValueRange" => Some("VC-L2-REVERSED-RANGE"),
        "IntBoolConv" => Some("VC-L2-VECTOR-TO-BOOL"),
        "ConditionalPrecedence" => Some("VC-L2-CONDITIONAL-PRECEDENCE"),
        "UselessCast" => Some("VC-L2-REDUNDANT-CAST"),
        "RealLiteralUnderflow" => Some("VC-L2-REAL-UNDERFLOW"),
        "NestedBlockComment" => Some("VC-L2-NESTED-COMMENT"),
        "DuplicateAttribute" => Some("VC-L2-DUPLICATE-ATTRIBUTE"),
        "InitSelf" => Some("VC-L2-SELF-INITIALIZATION"),
        "StaticInitValue" => Some("VC-L2-STATIC-INIT-VALUE"),
        "FloatIntConv" => Some("VC-L2-REAL-TO-INTEGER"),
        "IntFloatConv" => Some("VC-L2-INTEGER-TO-REAL"),
        "FloatBoolConv" => Some("VC-L2-REAL-TO-BOOL"),
        "FloatNarrow" => Some("VC-L2-REAL-NARROW"),
        "PackedArrayConv" => Some("VC-L2-PACKED-ARRAY-CONVERSION"),
        "IncDecBit" => Some("VC-L2-SINGLE-BIT-COUNTER"),
        "CaseGenerateDup" => Some("VC-L2-DUPLICATE-GENERATE-CASE"),
        "UnusedAssertionDecl" => Some("VC-L2-UNUSED-ASSERTION"),
        "PointlessVoidCast" => Some("VC-L2-REDUNDANT-VOID-CAST"),
        _ => None,
    }
}

/// Converts a raw Slang [`Diagnostic`] into a canonical [`RuleFinding`] if it maps to an enabled
/// built-in rule.
#[must_use]
pub fn map_slang_diagnostic(
    diag: &Diagnostic,
    module_name: &str,
    source_lines: &[&str],
    policy: &PolicyConfig,
) -> Option<RuleFinding> {
    if diag.code == "UnknownModule" {
        if let Some(mod_ref) = extract_quoted_identifier(&diag.message)
            && policy.blackboxes.iter().any(|b| b == &mod_ref)
        {
            return None;
        }
        if policy.allow_unresolved_blackbox {
            let meta = lookup_rule("VC-L3-UNRESOLVED-BBOX")?;
            if !policy.is_rule_enabled(meta) {
                return None;
            }
            let target = extract_quoted_identifier(&diag.message);
            let hier_path = diag.hier_path.clone().unwrap_or_else(|| {
                let base = HierPath::new(module_name);
                if let Some(t) = &target {
                    base.join(t)
                } else {
                    base
                }
            });
            let line_snippet = source_lines
                .get(diag.span.start_line.saturating_sub(1) as usize)
                .copied()
                .unwrap_or(&diag.message);
            let ast_fingerprint =
                compute_ast_fingerprint(meta.id, module_name, target.as_deref(), line_snippet);
            return Some(RuleFinding {
                rule_id: meta.id.to_string(),
                rule_name: meta.name.to_string(),
                tier: meta.tier,
                severity: policy.effective_severity(meta),
                message: diag.message.clone(),
                span: diag.span.clone(),
                hier_path,
                signal: target,
                ast_fingerprint,
                ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                quick_fix: None,
            });
        }
        return None;
    }

    let rule_id = map_slang_code_to_rule_id(&diag.code)?;
    let meta: &RuleMetadata = lookup_rule(rule_id)?;
    if !policy.is_rule_enabled(meta) {
        return None;
    }

    let signal = extract_quoted_identifier(&diag.message);
    let hier_path = diag.hier_path.clone().unwrap_or_else(|| {
        let base = HierPath::new(module_name);
        if let Some(sig) = &signal {
            base.join(sig)
        } else {
            base
        }
    });

    let line_snippet = source_lines
        .get(diag.span.start_line.saturating_sub(1) as usize)
        .copied()
        .unwrap_or(&diag.message);
    let ast_fingerprint =
        compute_ast_fingerprint(meta.id, module_name, signal.as_deref(), line_snippet);

    Some(RuleFinding {
        rule_id: meta.id.to_string(),
        rule_name: meta.name.to_string(),
        tier: meta.tier,
        severity: policy.effective_severity(meta),
        message: diag.message.clone(),
        span: diag.span.clone(),
        hier_path,
        signal,
        ast_fingerprint,
        ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
        quick_fix: None,
    })
}

/// Extracts the first single-quoted identifier (e.g. `'sig_a'`) from a Slang diagnostic message.
#[must_use]
pub fn extract_quoted_identifier(msg: &str) -> Option<String> {
    let start = msg.find('\'')?;
    let rest = &msg[start + 1..];
    let end = rest.find('\'')?;
    let candidate = &rest[..end];
    if !candidate.is_empty()
        && candidate
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$')
    {
        Some(candidate.to_string())
    } else {
        None
    }
}
