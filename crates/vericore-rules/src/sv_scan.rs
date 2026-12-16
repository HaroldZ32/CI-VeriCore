//! Comment- and string-aware SystemVerilog lexical & procedural scanner for L1/L2 rules.

use crate::catalog::{RuleMetadata, lookup_rule};
use crate::config::PolicyConfig;
use crate::finding::{QuickFix, RuleFinding, TextEdit, compute_ast_fingerprint};
use std::collections::{BTreeMap, BTreeSet};
use vericore_ir::{HierPath, ModuleIr, SourceSpan};

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokKind {
    Ident,
    Number,
    Symbol,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Token {
    kind: TokKind,
    text: String,
    line: u32,
    col: u32,
    end_col: u32,
}

/// Keep one editor unit. Checkpoints mark (byte offset, one-based line)
/// immediately after a newline in the lexer's ordinary state. Comments,
/// strings and continued directives never create interior checkpoints.
#[derive(Default)]
pub struct TokenCache {
    source: String,
    tokens: Vec<Token>,
    checkpoints: Vec<(usize, u32)>,
}

impl TokenCache {
    pub(crate) fn tokens(&mut self, text: &str) -> &[Token] {
        if text == self.source {
            return &self.tokens;
        }
        let prefix = text
            .bytes()
            .zip(self.source.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = text.as_bytes()[prefix..]
            .iter()
            .rev()
            .zip(self.source.as_bytes()[prefix..].iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        let keep = self
            .checkpoints
            .partition_point(|&(byte, _)| byte <= prefix);
        let (start, line) = keep.checked_sub(1).map_or((0, 1), |i| self.checkpoints[i]);
        let mut resume = None;
        let mut marks = Vec::new();
        let changed = tokenize_from(&text[start..], line, |offset, next_line| {
            let byte = start + offset;
            marks.push((byte, next_line));
            // Both versions must be in normal lexical state at the same
            // location in the unchanged tail. Otherwise keep scanning.
            let remaining = text.len() - byte;
            if remaining <= suffix
                && let Ok(i) = self
                    .checkpoints
                    .binary_search_by_key(&(self.source.len() - remaining), |&(pos, _)| pos)
            {
                resume = Some((i, next_line));
                return true;
            }
            false
        });
        let first = self.tokens.partition_point(|t| t.line < line);
        let (last, end) = if let Some((i, next)) = resume {
            let (old_byte, old_line) = self.checkpoints[i];
            let new_byte = marks.last().unwrap().0;
            let last = self.tokens.partition_point(|t| t.line < old_line);
            if old_line != next {
                for t in &mut self.tokens[last..] {
                    t.line = t.line - old_line + next;
                }
            }
            if old_byte != new_byte || old_line != next {
                for (pos, number) in &mut self.checkpoints[i + 1..] {
                    *pos = *pos - old_byte + new_byte;
                    *number = *number - old_line + next;
                }
            }
            (last, i + 1)
        } else {
            (self.tokens.len(), self.checkpoints.len())
        };
        self.tokens.splice(first..last, changed);
        self.checkpoints.splice(keep..end, marks);
        self.source.clear();
        self.source.push_str(text);
        &self.tokens
    }
}

#[test]
fn token_splices_match_cold_scans() {
    let mut cache = TokenCache::default();
    for src in [
        "module x;\nwire a;\nendmodule",
        "module x;\nwire b;\nwire c;\nendmodule",
        "module x;\nendmodule",
        "module x;\n/* foo\nwire bad; */\nendmodule",
        "module x;\nstring s = \"a\\\"b\";\nendmodule",
        "module x;\n// 💡\nendmodule\n",
        "module x;\n// 💡\nendmodule",
        "",
        "wire y;\n",
        "wire y;\nwire z;",
    ] {
        assert_eq!(cache.tokens(src), tokenize_sv(src));
    }
}

#[test]
fn multiline_restarts_match_cold_scans() {
    let mut cache = TokenCache::default();
    let parts = [
        "wire a;\n",
        "/* 注释\n",
        "a = b; */\n",
        "/*\n",
        "*/\n",
        "string s = \"open\\\n",
        "tail\";\n",
        "`define FOO \\\n",
        "x+y\n",
        "// 💡\r\n",
        "// 💢\r\n",
        "wire \\escaped ;\n",
        "end",
        "",
    ];
    for a in parts {
        for b in parts {
            for c in parts {
                let text = format!("module m;\n{a}{b}{c}\nwire tail;\nendmodule");
                assert_eq!(cache.tokens(&text), tokenize_sv(&text), "{text:?}");
            }
        }
    }
}

/// Tokenizes SystemVerilog source while skipping `//` comments, `/* ... */` block comments,
/// string literals `"..."`, and compiler directive lines starting with `` ` ``.
pub(crate) fn tokenize_sv(source: &str) -> Vec<Token> {
    tokenize_from(source, 1, |_, _| false)
}

fn tokenize_from(
    source: &str,
    mut line: u32,
    mut checkpoint: impl FnMut(usize, u32) -> bool,
) -> Vec<Token> {
    let mut tokens = Vec::new();
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut col: u32 = 1;

    while i < len {
        let b = bytes[i];

        if b == b'\n' {
            i += 1;
            line += 1;
            col = 1;
            if checkpoint(i, line) {
                break;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            col += 1;
            continue;
        }

        // Line comment: // ...
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            col += 2;
            while i < len {
                if bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 1;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    i += 2;
                    col += 2;
                    break;
                } else {
                    i += 1;
                    col += 1;
                }
            }
            continue;
        }

        // String literal: "..."
        if b == b'"' {
            i += 1;
            col += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        i += 2;
                        line += 1;
                        col = 1;
                    } else {
                        i += 2;
                        col += 2;
                    }
                } else if bytes[i] == b'"' {
                    i += 1;
                    col += 1;
                    break;
                } else if bytes[i] == b'\n' {
                    i += 1;
                    line += 1;
                    col = 1;
                } else {
                    i += 1;
                    col += 1;
                }
            }
            continue;
        }

        // Skip preprocessor directives (`define, `ifdef, `timescale, etc.) to end of line.
        if b == b'`' {
            while i < len && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'\n' {
                    i += 2;
                    line += 1;
                    col = 1;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Escaped identifier \foo ...
        if b == b'\\' {
            let start = i;
            let start_col = col;
            while i < len && !bytes[i].is_ascii_whitespace() {
                i += 1;
                col += 1;
            }
            tokens.push(Token {
                kind: TokKind::Ident,
                text: source[start..i].to_string(),
                line,
                col: start_col,
                end_col: col.saturating_sub(1).max(start_col),
            });
            continue;
        }

        // System task or regular identifier ($time, foo_bar)
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            let start_col = col;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
                col += 1;
            }
            tokens.push(Token {
                kind: TokKind::Ident,
                text: source[start..i].to_string(),
                line,
                col: start_col,
                end_col: col.saturating_sub(1).max(start_col),
            });
            continue;
        }

        // Numeric literal (including sized/unsized based literals like 4'bx, 'x, 8'hFF, 10ns)
        if b.is_ascii_digit()
            || (b == b'\''
                && i + 1 < len
                && matches!(
                    bytes[i + 1],
                    b'0' | b'1'
                        | b'x'
                        | b'X'
                        | b'z'
                        | b'Z'
                        | b'b'
                        | b'B'
                        | b'h'
                        | b'H'
                        | b'o'
                        | b'O'
                        | b'd'
                        | b'D'
                        | b's'
                        | b'S'
                ))
        {
            let start = i;
            let start_col = col;
            while i < len
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'\''
                    || bytes[i] == b'?'
                    || bytes[i] == b'.')
            {
                i += 1;
                col += 1;
            }
            tokens.push(Token {
                kind: TokKind::Number,
                text: source[start..i].to_string(),
                line,
                col: start_col,
                end_col: col.saturating_sub(1).max(start_col),
            });
            continue;
        }

        // Multi-character operators / punctuation.
        let start_col = col;
        let sym_len = if b.is_ascii() {
            match_multi_char_op(&bytes[i..])
        } else {
            source[i..].chars().next().unwrap().len_utf8()
        };
        let text = source[i..i + sym_len].to_string();
        i += sym_len;
        col += sym_len as u32;
        tokens.push(Token {
            kind: TokKind::Symbol,
            text,
            line,
            col: start_col,
            end_col: col.saturating_sub(1).max(start_col),
        });
    }

    tokens
}

fn match_multi_char_op(slice: &[u8]) -> usize {
    if slice.len() >= 3 {
        match &slice[..3] {
            b"===" | b"!==" | b"==?" | b"!=?" | b"<<<" | b">>>" | b"+:=" | b"-:=" => return 3,
            _ => {}
        }
    }
    if slice.len() >= 2 {
        match &slice[..2] {
            b"<=" | b">=" | b"==" | b"!=" | b"&&" | b"||" | b"<<" | b">>" | b"::" | b".*"
            | b"##" | b"+=" | b"-=" | b"*=" | b"/=" | b"%=" | b"&=" | b"|=" | b"^=" | b"+:"
            | b"-:" | b"->" | b"++" | b"--" | b"**" => return 2,
            _ => {}
        }
    }
    1
}

/// Runs fast single-file L1 lexical/style checks (Tier 0).
#[must_use]
pub fn scan_file_l1(
    file_path: &str,
    source: &str,
    module_hint: Option<&str>,
    policy: &PolicyConfig,
) -> Vec<RuleFinding> {
    scan_tokens_l1(
        file_path,
        &source.lines().collect::<Vec<_>>(),
        module_hint,
        policy,
        &tokenize_sv(source),
    )
}

pub(crate) fn scan_tokens_l1(
    file_path: &str,
    lines: &[&str],
    module_hint: Option<&str>,
    policy: &PolicyConfig,
    tokens: &[Token],
) -> Vec<RuleFinding> {
    let mut findings = Vec::new();
    let scope = module_hint.unwrap_or("");

    // 1. VC-L1-LINE-STYLE
    if let Some(meta) = lookup_rule("VC-L1-LINE-STYLE")
        && policy.is_rule_enabled(meta)
    {
        for (idx, line) in lines.iter().enumerate() {
            let line_no = (idx + 1) as u32;
            let trimmed_cr = line.trim_end_matches('\r');

            if policy.style.forbid_tabs
                && let Some(tab_pos) = trimmed_cr.find('\t')
            {
                let col = (tab_pos + 1) as u32;
                let span = SourceSpan::clamped(file_path, line_no, col, line_no, col);
                let fix = QuickFix {
                    title: "Replace tab with 4 spaces".to_string(),
                    edits: vec![TextEdit {
                        span: span.clone(),
                        replacement: "    ".to_string(),
                    }],
                };
                findings.push(make_finding(
                    meta,
                    policy,
                    scope,
                    None,
                    "Tab character found; use spaces for indentation.".to_string(),
                    span,
                    trimmed_cr,
                    Some(fix),
                ));
            }

            if policy.style.forbid_trailing_whitespace {
                let without_ws = trimmed_cr.trim_end_matches([' ', '\t']);
                if without_ws.len() < trimmed_cr.len() {
                    let start_col = (without_ws.len() + 1) as u32;
                    let end_col = trimmed_cr.len() as u32;
                    let span = SourceSpan::clamped(file_path, line_no, start_col, line_no, end_col);
                    let fix = QuickFix {
                        title: "Remove trailing whitespace".to_string(),
                        edits: vec![TextEdit {
                            span: span.clone(),
                            replacement: String::new(),
                        }],
                    };
                    findings.push(make_finding(
                        meta,
                        policy,
                        scope,
                        None,
                        "Trailing whitespace at end of line.".to_string(),
                        span,
                        trimmed_cr,
                        Some(fix),
                    ));
                }
            }

            if policy.style.max_line_length > 0 && trimmed_cr.len() > policy.style.max_line_length {
                let char_len = trimmed_cr.chars().count();
                if char_len <= policy.style.max_line_length {
                    continue;
                }
                let start_col = (policy.style.max_line_length + 1) as u32;
                let end_col = char_len as u32;
                let span = SourceSpan::clamped(file_path, line_no, start_col, line_no, end_col);
                findings.push(make_finding(
                    meta,
                    policy,
                    scope,
                    None,
                    format!(
                        "Line length ({char_len}) exceeds configured maximum ({}).",
                        policy.style.max_line_length
                    ),
                    span,
                    trimmed_cr,
                    None,
                ));
            }
        }
    }

    let mut current_module = scope.to_string();

    for (idx, tok) in tokens.iter().enumerate() {
        if tok.kind == TokKind::Ident && tok.text == "module" {
            if let Some(next) = tokens.get(idx + 1)
                && next.kind == TokKind::Ident
            {
                current_module = next.text.clone();
            }
            continue;
        }
        if tok.kind == TokKind::Ident && tok.text == "endmodule" {
            current_module = scope.to_string();
            continue;
        }

        let line_snippet = lines
            .get(tok.line.saturating_sub(1) as usize)
            .copied()
            .unwrap_or(&tok.text);

        // 2. VC-L1-NO-CASEX
        if tok.kind == TokKind::Ident
            && tok.text == "casex"
            && let Some(meta) = lookup_rule("VC-L1-NO-CASEX")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(file_path, tok.line, tok.col, tok.line, tok.end_col);
            let fix = QuickFix {
                title: "Replace 'casex' with 'casez'".to_string(),
                edits: vec![TextEdit {
                    span: span.clone(),
                    replacement: "casez".to_string(),
                }],
            };
            findings.push(make_finding(
                meta,
                policy,
                &current_module,
                None,
                "Avoid 'casex'; use 'casez' or 'case (...) inside' instead.".to_string(),
                span,
                line_snippet,
                Some(fix),
            ));
        }

        // 3. VC-L1-NO-DEFPARAM
        if tok.kind == TokKind::Ident
            && tok.text == "defparam"
            && let Some(meta) = lookup_rule("VC-L1-NO-DEFPARAM")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(file_path, tok.line, tok.col, tok.line, tok.end_col);
            findings.push(make_finding(
                meta,
                policy,
                &current_module,
                None,
                "Avoid deprecated 'defparam'; override parameters using '#(...)' on instantiation."
                    .to_string(),
                span,
                line_snippet,
                None,
            ));
        }

        // 4. VC-L1-NO-INITIAL-IN-RTL
        if tok.kind == TokKind::Ident
            && tok.text == "initial"
            && let Some(meta) = lookup_rule("VC-L1-NO-INITIAL-IN-RTL")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(file_path, tok.line, tok.col, tok.line, tok.end_col);
            findings.push(make_finding(
                meta,
                policy,
                &current_module,
                None,
                "'initial' procedural block is not synthesizable in standard ASIC RTL.".to_string(),
                span,
                line_snippet,
                None,
            ));
        }

        // 5. VC-L1-NO-DELAY-IN-RTL (`#10`, `#1ns`, `#(10)` only when NOT parameter `#(...)`)
        if tok.kind == TokKind::Symbol
            && tok.text == "#"
            && let Some(next) = tokens.get(idx + 1)
            && next.kind == TokKind::Number
            && let Some(meta) = lookup_rule("VC-L1-NO-DELAY-IN-RTL")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(file_path, tok.line, tok.col, next.line, next.end_col);
            findings.push(make_finding(
                meta,
                policy,
                &current_module,
                None,
                format!(
                    "Delay control '#{}' in RTL is ignored by synthesis.",
                    next.text
                ),
                span,
                line_snippet,
                None,
            ));
        }

        // 6. VC-L1-NO-ASSIGN-X (explicit `'x`, `1'bx`, `4'hX`, etc. on RHS of `=` / `<=`)
        if tok.kind == TokKind::Number
            && is_explicit_x_literal(&tok.text)
            && !is_inside_case_item_label(tokens, idx)
            && let Some(meta) = lookup_rule("VC-L1-NO-ASSIGN-X")
            && policy.is_rule_enabled(meta)
        {
            let span = SourceSpan::clamped(file_path, tok.line, tok.col, tok.line, tok.end_col);
            findings.push(make_finding(
                meta,
                policy,
                &current_module,
                None,
                format!(
                    "Explicit unknown literal '{}' in RTL may cause pre/post-synthesis mismatch.",
                    tok.text
                ),
                span,
                line_snippet,
                None,
            ));
        }
    }

    findings
}

/// Runs module-scoped procedural & structural token rules (blocking/non-blocking, mixed
/// assignments, missing `default:` in `case`, positional port connections).
#[must_use]
pub(crate) fn scan_module_procedural_and_ports(
    tokens: &[Token],
    ir: &ModuleIr,
    lines: &[&str],
    policy: &PolicyConfig,
) -> Vec<RuleFinding> {
    let mut findings = Vec::new();

    // Slice the token stream belonging to `module <ir.module_name> ... endmodule`.
    let mod_tokens = slice_module_tokens(tokens, &ir.module_name);

    check_case_missing_default(&mod_tokens, ir, lines, policy, &mut findings);
    check_procedural_assignments(&mod_tokens, ir, lines, policy, &mut findings);
    check_positional_ports(&mod_tokens, ir, lines, policy, &mut findings);

    findings
}

fn slice_module_tokens<'a>(tokens: &'a [Token], module_name: &str) -> Vec<&'a Token> {
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        if tokens[i].kind == TokKind::Ident
            && tokens[i].text == "module"
            && tokens[i + 1].kind == TokKind::Ident
            && tokens[i + 1].text == module_name
        {
            let start = i;
            let mut j = i + 2;
            while j < tokens.len() {
                if tokens[j].kind == TokKind::Ident && tokens[j].text == "endmodule" {
                    return tokens[start..=j].iter().collect();
                }
                j += 1;
            }
            return tokens[start..].iter().collect();
        }
        i += 1;
    }
    tokens.iter().collect()
}

fn is_explicit_x_literal(text: &str) -> bool {
    let Some(quote_pos) = text.find('\'') else {
        return false;
    };
    let after = &text[quote_pos + 1..];
    if after.is_empty() {
        return false;
    }
    let lower = after.to_ascii_lowercase();
    if lower == "x" {
        return true;
    }
    // Sized/based literal: 'bx, 'hx, 'ox, 'dx, 'sbx, etc.
    let digits = if let Some(rest) = lower.strip_prefix('s') {
        rest
    } else {
        &lower
    };
    if let Some(val) = digits
        .strip_prefix('b')
        .or_else(|| digits.strip_prefix('h'))
        .or_else(|| digits.strip_prefix('o'))
        .or_else(|| digits.strip_prefix('d'))
    {
        return val.contains('x');
    }
    false
}

/// Returns true if the token appears to be a case item label (`4'b1x00:` or `4'b1x00, ...:`).
fn is_inside_case_item_label(tokens: &[Token], idx: usize) -> bool {
    // Look ahead on same line for `:` before `;` or `=` or `<=`.
    let line = tokens[idx].line;
    for tok in &tokens[idx + 1..] {
        if tok.line != line {
            break;
        }
        if tok.kind == TokKind::Symbol {
            match tok.text.as_str() {
                ":" => return true,
                ";" | "=" | "<=" => return false,
                _ => {}
            }
        }
    }
    // Look backward on same line: if preceded by `=` or `<=`, it's definitely an RHS assignment.
    for tok in tokens[..idx].iter().rev() {
        if tok.line != line {
            break;
        }
        if tok.kind == TokKind::Symbol && matches!(tok.text.as_str(), "=" | "<=") {
            return false;
        }
    }
    false
}

fn check_case_missing_default(
    tokens: &[&Token],
    ir: &ModuleIr,
    lines: &[&str],
    policy: &PolicyConfig,
    findings: &mut Vec<RuleFinding>,
) {
    let Some(meta) = lookup_rule("VC-L2-CASE-NO-DEFAULT") else {
        return;
    };
    if !policy.is_rule_enabled(meta) {
        return;
    }

    struct CaseFrame {
        keyword: String,
        line: u32,
        col: u32,
        end_col: u32,
        has_default: bool,
    }

    let mut stack: Vec<CaseFrame> = Vec::new();
    for tok in tokens {
        if tok.kind != TokKind::Ident {
            continue;
        }
        match tok.text.as_str() {
            "case" | "casez" | "casex" => {
                stack.push(CaseFrame {
                    keyword: tok.text.clone(),
                    line: tok.line,
                    col: tok.col,
                    end_col: tok.end_col,
                    has_default: false,
                });
            }
            "default" => {
                if let Some(top) = stack.last_mut() {
                    top.has_default = true;
                }
            }
            "endcase" => {
                if let Some(frame) = stack.pop()
                    && !frame.has_default
                {
                    let span = SourceSpan::clamped(
                        &ir.source_file,
                        frame.line,
                        frame.col,
                        frame.line,
                        frame.end_col,
                    );
                    let snippet = lines
                        .get(frame.line.saturating_sub(1) as usize)
                        .copied()
                        .unwrap_or(&frame.keyword);
                    let insert_span =
                        SourceSpan::clamped(&ir.source_file, tok.line, tok.col, tok.line, tok.col);
                    let fix = QuickFix {
                        title: "Add explicit 'default: ;' branch before 'endcase'".to_string(),
                        edits: vec![TextEdit {
                            span: insert_span,
                            replacement: "default: ;\n".to_string(),
                        }],
                    };
                    findings.push(make_finding(
                        meta,
                        policy,
                        &ir.module_name,
                        None,
                        format!(
                            "'{}' statement is missing a 'default' branch.",
                            frame.keyword
                        ),
                        span,
                        snippet,
                        Some(fix),
                    ));
                }
            }
            _ => {}
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ProcKind {
    Sequential,
    Combinational,
}

fn check_procedural_assignments(
    tokens: &[&Token],
    ir: &ModuleIr,
    lines: &[&str],
    policy: &PolicyConfig,
    findings: &mut Vec<RuleFinding>,
) {
    let blk_meta = lookup_rule("VC-L2-BLK-IN-SEQ");
    let nba_meta = lookup_rule("VC-L2-NBA-IN-COMB");
    let mixed_meta = lookup_rule("VC-L2-MIXED-BLK-NBA");

    // Track per-signal blocking & non-blocking write occurrences across all procedural blocks.
    let mut blk_targets: BTreeMap<String, (SourceSpan, String)> = BTreeMap::new();
    let mut nba_targets: BTreeMap<String, (SourceSpan, String)> = BTreeMap::new();

    let n = tokens.len();
    let mut i = 0usize;

    while i < n {
        let tok = tokens[i];
        let proc_kind = if tok.kind == TokKind::Ident {
            match tok.text.as_str() {
                "always_ff" => Some(ProcKind::Sequential),
                "always_comb" => Some(ProcKind::Combinational),
                "always" => classify_legacy_always(tokens, i),
                _ => None,
            }
        } else {
            None
        };

        let Some(kind) = proc_kind else {
            i += 1;
            continue;
        };

        // Advance past `always*` header and optional `@(...)` / `@*` event control.
        let mut j = i + 1;
        if j < n && tokens[j].kind == TokKind::Symbol && tokens[j].text == "@" {
            j += 1;
            if j < n && tokens[j].kind == TokKind::Symbol && tokens[j].text == "(" {
                j = skip_balanced(tokens, j, "(", ")");
            } else if j < n {
                j += 1; // `@*` or `@sig`
            }
        }

        // Determine the token range belonging to this procedural block body.
        let body_start = j;
        let body_end = find_statement_end(tokens, body_start);

        scan_proc_body(
            &tokens[body_start..body_end],
            kind,
            ir,
            lines,
            policy,
            blk_meta,
            nba_meta,
            &mut blk_targets,
            &mut nba_targets,
            findings,
        );

        i = body_end.max(i + 1);
    }

    // VC-L2-MIXED-BLK-NBA: same target assigned via both `=` and `<=` in procedural blocks.
    if let Some(meta) = mixed_meta
        && policy.is_rule_enabled(meta)
    {
        for (sig, (blk_span, snippet)) in &blk_targets {
            if nba_targets.contains_key(sig) {
                findings.push(make_finding(
                    meta,
                    policy,
                    &ir.module_name,
                    Some(sig),
                    format!(
                        "Signal '{sig}' is assigned with both blocking ('=') and non-blocking ('<=') assignments."
                    ),
                    blk_span.clone(),
                    snippet,
                    None,
                ));
            }
        }
    }
}

fn classify_legacy_always(tokens: &[&Token], idx: usize) -> Option<ProcKind> {
    let at = tokens.get(idx + 1)?;
    if at.kind != TokKind::Symbol || at.text != "@" {
        return None;
    }
    let next = tokens.get(idx + 2)?;
    if next.kind == TokKind::Symbol && next.text == "*" {
        return Some(ProcKind::Combinational);
    }
    if next.kind == TokKind::Symbol && next.text == "(" {
        let end = skip_balanced(tokens, idx + 2, "(", ")");
        let inner = &tokens[idx + 3..end.saturating_sub(1).max(idx + 3)];
        if inner.len() == 1 && inner[0].kind == TokKind::Symbol && inner[0].text == "*" {
            return Some(ProcKind::Combinational);
        }
        if inner
            .iter()
            .any(|t| t.kind == TokKind::Ident && matches!(t.text.as_str(), "posedge" | "negedge"))
        {
            return Some(ProcKind::Sequential);
        }
        return Some(ProcKind::Combinational);
    }
    None
}

fn skip_balanced(tokens: &[&Token], open_idx: usize, open: &str, close: &str) -> usize {
    let mut depth = 0i32;
    let mut j = open_idx;
    while j < tokens.len() {
        if tokens[j].kind == TokKind::Symbol {
            if tokens[j].text == open {
                depth += 1;
            } else if tokens[j].text == close {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
        }
        j += 1;
    }
    tokens.len()
}

fn find_statement_end(tokens: &[&Token], start: usize) -> usize {
    if start >= tokens.len() {
        return tokens.len();
    }
    if tokens[start].kind == TokKind::Ident && tokens[start].text == "begin" {
        let mut depth = 0i32;
        let mut j = start;
        while j < tokens.len() {
            if tokens[j].kind == TokKind::Ident {
                match tokens[j].text.as_str() {
                    "begin" => depth += 1,
                    "end" => {
                        depth -= 1;
                        if depth == 0 {
                            return j + 1;
                        }
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        return tokens.len();
    }
    // Single statement up to `;` (respecting `if`/`case` nesting roughly).
    let mut j = start;
    let mut case_depth = 0i32;
    while j < tokens.len() {
        if tokens[j].kind == TokKind::Ident {
            match tokens[j].text.as_str() {
                "case" | "casez" | "casex" => case_depth += 1,
                "endcase" => {
                    case_depth -= 1;
                    if case_depth == 0 {
                        return j + 1;
                    }
                }
                "endmodule" => return j,
                _ => {}
            }
        } else if case_depth == 0 && tokens[j].kind == TokKind::Symbol && tokens[j].text == ";" {
            return j + 1;
        }
        j += 1;
    }
    tokens.len()
}

#[allow(clippy::too_many_arguments)]
fn scan_proc_body(
    body: &[&Token],
    kind: ProcKind,
    ir: &ModuleIr,
    lines: &[&str],
    policy: &PolicyConfig,
    blk_meta: Option<&'static RuleMetadata>,
    nba_meta: Option<&'static RuleMetadata>,
    blk_targets: &mut BTreeMap<String, (SourceSpan, String)>,
    nba_targets: &mut BTreeMap<String, (SourceSpan, String)>,
    findings: &mut Vec<RuleFinding>,
) {
    // Collect local automatic/int/logic declarations inside this block so loop variables or
    // temporary locals (e.g., `for (int i = 0; ...)` or `logic tmp = ...;`) don't false-fire.
    let mut local_vars: BTreeSet<String> = BTreeSet::new();
    let mut paren_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    let mut at_stmt_start = true;
    let mut stmt_start_idx = 0usize;
    let mut in_local_decl = false;

    let mut idx = 0usize;
    while idx < body.len() {
        let tok = body[idx];

        // Skip `if (...)`, `for (...)`, `while (...)`, `case (...)` condition parentheses cleanly!
        if tok.kind == TokKind::Ident
            && matches!(
                tok.text.as_str(),
                "if" | "for" | "while" | "repeat" | "case" | "casez" | "casex"
            )
        {
            if let Some(next) = body.get(idx + 1)
                && next.kind == TokKind::Symbol
                && next.text == "("
            {
                let end = skip_balanced(body, idx + 1, "(", ")");
                // Record `for (int i = ...)` loop variable name as local.
                if tok.text == "for" {
                    for w in body[idx + 2..end.saturating_sub(1)].windows(2) {
                        if w[0].kind == TokKind::Ident
                            && is_local_type_keyword(&w[0].text)
                            && w[1].kind == TokKind::Ident
                        {
                            local_vars.insert(w[1].text.clone());
                        }
                    }
                }
                idx = end;
                at_stmt_start = true;
                stmt_start_idx = idx;
                in_local_decl = false;
                continue;
            }
            at_stmt_start = true;
            in_local_decl = false;
            idx += 1;
            continue;
        }

        if tok.kind == TokKind::Ident
            && matches!(
                tok.text.as_str(),
                "begin" | "end" | "else" | "default" | "endcase" | "unique" | "priority"
            )
        {
            // Skip optional block label `: label_name` after `begin`.
            if tok.text == "begin"
                && body
                    .get(idx + 1)
                    .is_some_and(|t| t.kind == TokKind::Symbol && t.text == ":")
            {
                idx += 3;
            } else {
                idx += 1;
            }
            at_stmt_start = true;
            stmt_start_idx = idx;
            in_local_decl = false;
            continue;
        }

        if at_stmt_start && tok.kind == TokKind::Ident && is_local_type_keyword(&tok.text) {
            in_local_decl = true;
            // Capture declared local variable name before `=` or `;`.
            if let Some(var_name) = find_decl_var_name(body, idx + 1) {
                local_vars.insert(var_name);
            }
        }

        if tok.kind == TokKind::Symbol {
            match tok.text.as_str() {
                "(" => paren_depth += 1,
                ")" => paren_depth = (paren_depth - 1).max(0),
                "[" => bracket_depth += 1,
                "]" => bracket_depth = (bracket_depth - 1).max(0),
                ";" => {
                    at_stmt_start = true;
                    stmt_start_idx = idx + 1;
                    in_local_decl = false;
                    idx += 1;
                    continue;
                }
                ":" if paren_depth == 0 && bracket_depth == 0 => {
                    // End of case label `2'b00: stmt`.
                    at_stmt_start = true;
                    stmt_start_idx = idx + 1;
                    in_local_decl = false;
                    idx += 1;
                    continue;
                }
                "=" | "<=" if paren_depth == 0 && bracket_depth == 0 && !in_local_decl => {
                    if let Some(lhs) = extract_lhs_target(&body[stmt_start_idx..idx]) {
                        let is_local = local_vars.contains(&lhs);
                        let is_blocking = tok.text == "=";
                        let span = SourceSpan::clamped(
                            &ir.source_file,
                            tok.line,
                            tok.col,
                            tok.line,
                            tok.end_col,
                        );
                        let snippet = lines
                            .get(tok.line.saturating_sub(1) as usize)
                            .copied()
                            .unwrap_or(&tok.text);

                        if !is_local {
                            if is_blocking {
                                blk_targets
                                    .entry(lhs.clone())
                                    .or_insert_with(|| (span.clone(), snippet.to_string()));
                            } else {
                                nba_targets
                                    .entry(lhs.clone())
                                    .or_insert_with(|| (span.clone(), snippet.to_string()));
                            }
                        }

                        if kind == ProcKind::Sequential
                            && is_blocking
                            && !is_local
                            && let Some(meta) = blk_meta
                            && policy.is_rule_enabled(meta)
                        {
                            findings.push(make_finding(
                                meta,
                                policy,
                                &ir.module_name,
                                Some(&lhs),
                                format!(
                                    "Blocking assignment ('=') to '{lhs}' inside sequential always block; use '<='."
                                ),
                                span,
                                snippet,
                                None,
                            ));
                        } else if kind == ProcKind::Combinational
                            && !is_blocking
                            && let Some(meta) = nba_meta
                            && policy.is_rule_enabled(meta)
                        {
                            findings.push(make_finding(
                                meta,
                                policy,
                                &ir.module_name,
                                Some(&lhs),
                                format!(
                                    "Non-blocking assignment ('<=') to '{lhs}' inside combinational always block; use '='."
                                ),
                                span,
                                snippet,
                                None,
                            ));
                        }
                    }
                    at_stmt_start = false;
                    idx += 1;
                    continue;
                }
                _ => {}
            }
        }

        if at_stmt_start && tok.kind != TokKind::Symbol {
            at_stmt_start = false;
        }
        idx += 1;
    }
}

fn is_local_type_keyword(word: &str) -> bool {
    matches!(
        word,
        "int"
            | "integer"
            | "logic"
            | "bit"
            | "reg"
            | "byte"
            | "shortint"
            | "longint"
            | "automatic"
            | "static"
            | "localparam"
            | "parameter"
    )
}

fn find_decl_var_name(body: &[&Token], start: usize) -> Option<String> {
    let mut j = start;
    while j < body.len() {
        let t = body[j];
        if t.kind == TokKind::Symbol && matches!(t.text.as_str(), ";" | "=" | ",") {
            if j > start && body[j - 1].kind == TokKind::Ident {
                return Some(body[j - 1].text.clone());
            }
            return None;
        }
        j += 1;
    }
    None
}

fn extract_lhs_target(lhs_tokens: &[&Token]) -> Option<String> {
    // Reject expressions like `if (x) ...` or anything containing ternary `?` or operators that
    // mean this `=`/`<=` was not a clean assignment LHS.
    if lhs_tokens.is_empty() {
        return None;
    }
    let first = lhs_tokens[0];
    if first.kind == TokKind::Ident && !is_sv_keyword(&first.text) {
        return Some(first.text.clone());
    }
    // Concatenation LHS `{a, b} = ...` -> return first identifier inside braces.
    if first.kind == TokKind::Symbol && first.text == "{" {
        for tok in lhs_tokens.iter().skip(1) {
            if tok.kind == TokKind::Ident && !is_sv_keyword(&tok.text) {
                return Some(tok.text.clone());
            }
        }
    }
    None
}

fn is_sv_keyword(word: &str) -> bool {
    matches!(
        word,
        "if" | "else"
            | "case"
            | "casez"
            | "casex"
            | "default"
            | "for"
            | "while"
            | "begin"
            | "end"
            | "return"
            | "assign"
            | "localparam"
            | "parameter"
            | "assert"
            | "assume"
            | "cover"
    )
}

fn check_positional_ports(
    tokens: &[&Token],
    ir: &ModuleIr,
    lines: &[&str],
    policy: &PolicyConfig,
    findings: &mut Vec<RuleFinding>,
) {
    let Some(meta) = lookup_rule("VC-L1-NO-POSITIONAL-PORT") else {
        return;
    };
    if !policy.is_rule_enabled(meta) || ir.instances.is_empty() {
        return;
    }

    for inst in &ir.instances {
        // Locate the instance name token near `inst.span.start_line`.
        let Some(pos) = tokens.iter().position(|t| {
            t.kind == TokKind::Ident
                && t.text == inst.instance_name
                && t.line >= inst.span.start_line.saturating_sub(1)
                && t.line <= inst.span.end_line + 1
        }) else {
            continue;
        };

        // Find opening `(` of port list right after instance name (skipping optional array range `[N-1:0]`).
        let mut lparen = pos + 1;
        while lparen < tokens.len()
            && tokens[lparen].kind == TokKind::Symbol
            && tokens[lparen].text == "["
        {
            lparen = skip_balanced(tokens, lparen, "[", "]");
        }
        if lparen >= tokens.len()
            || tokens[lparen].kind != TokKind::Symbol
            || tokens[lparen].text != "("
        {
            continue;
        }
        let rparen_after = skip_balanced(tokens, lparen, "(", ")");
        if rparen_after <= lparen + 2 {
            continue; // empty port list `()`
        }
        let inner = &tokens[lparen + 1..rparen_after - 1];
        if inner.is_empty() {
            continue;
        }

        // Check first token of each top-level comma-separated port item: named connections start
        // with `.` or `.*`.
        let mut depth = 0i32;
        let mut item_start = true;
        let mut has_positional = false;
        for t in inner {
            if item_start && depth == 0 {
                if !(t.kind == TokKind::Symbol && matches!(t.text.as_str(), "." | ".*")) {
                    has_positional = true;
                    break;
                }
                item_start = false;
            }
            if t.kind == TokKind::Symbol {
                match t.text.as_str() {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth = (depth - 1).max(0),
                    "," if depth == 0 => item_start = true,
                    _ => {}
                }
            }
        }

        if has_positional {
            let snippet = lines
                .get(inst.span.start_line.saturating_sub(1) as usize)
                .copied()
                .unwrap_or(&inst.instance_name);
            findings.push(make_finding(
                meta,
                policy,
                &ir.module_name,
                Some(&inst.instance_name),
                format!(
                    "Instance '{}' of module '{}' uses positional port connections; use named '.port(sig)' bindings.",
                    inst.instance_name, inst.module_name
                ),
                inst.span.clone(),
                snippet,
                None,
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    meta: &RuleMetadata,
    policy: &PolicyConfig,
    module_name: &str,
    signal: Option<&str>,
    message: String,
    span: SourceSpan,
    snippet: &str,
    quick_fix: Option<QuickFix>,
) -> RuleFinding {
    let base = HierPath::new(module_name);
    let hier_path = if let Some(sig) = signal {
        base.join(sig)
    } else {
        base
    };
    let ast_fingerprint = compute_ast_fingerprint(meta.id, module_name, signal, snippet);
    RuleFinding {
        rule_id: meta.id.to_string(),
        rule_name: meta.name.to_string(),
        tier: meta.tier,
        severity: policy.effective_severity(meta),
        message,
        span,
        hier_path,
        signal: signal.map(ToString::to_string),
        ast_fingerprint,
        ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
        quick_fix,
    }
}
