//! Borrow the finding strings while serializing LSP diagnostics. Both the
//! in-process JSON API and the stream writer use the same field definitions.
use serde::Serialize;
use vericore_ir::{DiagSeverity, SourceSpan};
use vericore_waiver::EvaluatedFinding;

#[derive(Serialize)]
struct Position {
    line: u32,
    character: u32,
}

#[derive(Serialize)]
pub(super) struct Range {
    start: Position,
    end: Position,
}

pub(super) fn range(span: &SourceSpan) -> Range {
    Range {
        start: Position {
            line: span.start_line.saturating_sub(1),
            character: span.start_col.saturating_sub(1),
        },
        end: Position {
            line: span.end_line.saturating_sub(1),
            character: span.end_col,
        },
    }
}

#[derive(Serialize)]
struct Data<'a> {
    tier: u8,
    revision: u64,
    hier_path: &'a str,
    signal: Option<&'a str>,
    ast_fingerprint: &'a str,
    waived_by: Option<&'a str>,
    cluster_id: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct Diagnostic<'a> {
    range: Range,
    severity: u8,
    code: &'a str,
    source: &'static str,
    message: &'a str,
    data: Data<'a>,
}

pub(super) fn diagnostic<'a>(
    ef: &'a EvaluatedFinding,
    tier: u8,
    revision: u64,
    cluster_id: Option<&'a str>,
) -> Diagnostic<'a> {
    let f = &ef.finding;
    Diagnostic {
        range: range(&f.span),
        severity: match f.severity {
            DiagSeverity::Error => 1,
            DiagSeverity::Warning => 2,
            DiagSeverity::Info => 3,
            DiagSeverity::Hint => 4,
        },
        code: &f.rule_id,
        source: "vericore",
        message: &f.message,
        data: Data {
            tier,
            revision,
            hier_path: f.hier_path.as_str(),
            signal: f.signal.as_deref(),
            ast_fingerprint: &f.ast_fingerprint,
            waived_by: ef.waived_by.as_deref(),
            cluster_id,
        },
    }
}

#[derive(Serialize)]
struct Params<'a> {
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<i64>,
    diagnostics: Vec<Diagnostic<'a>>,
}

#[derive(Serialize)]
pub(super) struct Publication<'a> {
    jsonrpc: &'static str,
    method: &'static str,
    params: Params<'a>,
}

pub(super) fn publication(
    uri: String,
    version: Option<i64>,
    diagnostics: Vec<Diagnostic<'_>>,
) -> Publication<'_> {
    Publication {
        jsonrpc: "2.0",
        method: "textDocument/publishDiagnostics",
        params: Params {
            uri,
            version,
            diagnostics,
        },
    }
}
