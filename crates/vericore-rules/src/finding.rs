//! Rule finding representation, deterministic AST fingerprints, and quick fixes.

use crate::catalog::RuleTier;
use serde::{Deserialize, Serialize};
use vericore_ir::{DiagSeverity, Diagnostic, Fnv1a64, HierPath, SourceSpan};

/// A single text edit targeting a source span (1-based inclusive line/col coordinates).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextEdit {
    pub span: SourceSpan,
    pub replacement: String,
}

/// Deterministic quick-fix suggestion attached to a rule finding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickFix {
    pub title: String,
    pub edits: Vec<TextEdit>,
}

/// Normalized lint rule finding with object anchor and line-independent fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFinding {
    pub rule_id: String,
    pub rule_name: String,
    pub tier: RuleTier,
    pub severity: DiagSeverity,
    pub message: String,
    pub span: SourceSpan,
    pub hier_path: HierPath,
    pub signal: Option<String>,
    pub ast_fingerprint: String,
    pub ref_tags: Vec<String>,
    pub quick_fix: Option<QuickFix>,
}

impl RuleFinding {
    /// Preserve a frontend error that has no more specific lint rule.
    #[must_use]
    pub fn syntax_error(diag: &Diagnostic) -> Self {
        let fp = compute_ast_fingerprint("VC-L1-SYNTAX-ERR", "<file>", None, &diag.message);
        Self {
            rule_id: "VC-L1-SYNTAX-ERR".to_string(),
            rule_name: "Syntax or elaboration error".to_string(),
            tier: RuleTier::L1,
            severity: DiagSeverity::Error,
            message: format!("[{}] {}", diag.code, diag.message),
            span: diag.span.clone(),
            hier_path: diag
                .hier_path
                .clone()
                .unwrap_or_else(|| HierPath::new("<file>")),
            signal: None,
            ast_fingerprint: fp,
            ref_tags: Vec::new(),
            quick_fix: None,
        }
    }

    /// Input coverage warnings are file-scoped, even when no module could be parsed.
    #[must_use]
    pub fn skipped_source(diag: &Diagnostic) -> Self {
        Self {
            rule_id: diag.code.clone(),
            rule_name: "Skipped Verilog source".to_owned(),
            tier: RuleTier::L1,
            severity: diag.severity,
            message: diag.message.clone(),
            span: diag.span.clone(),
            hier_path: HierPath::new("<file>"),
            signal: None,
            ast_fingerprint: compute_ast_fingerprint(
                &diag.code,
                &diag.span.file,
                None,
                &diag.message,
            ),
            ref_tags: Vec::new(),
            quick_fix: None,
        }
    }
}

/// Computes a deterministic 16-hex-character fingerprint that is invariant to line/column shifts
/// and whitespace/comment edits.
#[must_use]
pub fn compute_ast_fingerprint(
    rule_id: &str,
    module_name: &str,
    signal: Option<&str>,
    snippet: &str,
) -> String {
    let mut h = Fnv1a64::new();
    h.update_str(rule_id);
    h.update_str(module_name);
    h.update_str(signal.unwrap_or(""));
    let normalized = normalize_snippet(snippet);
    h.update_str(&normalized);
    format!("{:016x}", h.finish())
}

fn normalize_snippet(snippet: &str) -> String {
    // Strip single-line comments and collapse ASCII whitespace so formatting/comment shifts do
    // not churn object-anchored waiver fingerprints.
    let without_line_comment = snippet.split("//").next().unwrap_or(snippet);
    let mut out = String::with_capacity(without_line_comment.len());
    let mut prev_space = true;
    for ch in without_line_comment.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_invariant_to_whitespace_and_comments() {
        let fp1 = compute_ast_fingerprint(
            "VC-L2-WIDTH-TRUNC",
            "alu",
            Some("res"),
            "  assign res = a + b; // old comment",
        );
        let fp2 = compute_ast_fingerprint(
            "VC-L2-WIDTH-TRUNC",
            "alu",
            Some("res"),
            "assign   res   =   a + b;   // moved comment",
        );
        let fp3 = compute_ast_fingerprint(
            "VC-L2-WIDTH-TRUNC",
            "alu",
            Some("other"),
            "assign other = a + b;",
        );
        assert_eq!(fp1.len(), 16);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
    }
}
