//! Fault-tolerant (<5ms) SystemVerilog code completion backed by cached `LintIlm` and
//! last-known-good `ModuleIr`.

use crate::index::{SymbolIndex, normalize_file_key};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use vericore_ir::{PortDirection, SymbolKind};

/// Completion item kind aligned with LSP 3.17 `CompletionItemKind`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionKind {
    Port,
    Signal,
    Parameter,
    Module,
    PackageItem,
    Keyword,
}

/// A single LSP completion candidate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionItem {
    pub label: String,
    pub kind: CompletionKind,
    pub detail: String,
    pub insert_text: String,
}

/// Lexical context inferred around the cursor even when current line syntax is incomplete/broken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CursorContext {
    /// Inside a module instantiation port list after `.` (e.g. `child_alu u0 (.a(x), .<cursor>`).
    NamedPort {
        child_module: String,
        prefix: String,
        already_connected: BTreeSet<String>,
    },
    /// After a package scope operator (e.g. `my_pkg::<cursor>`).
    PackageScope {
        package_name: String,
        prefix: String,
    },
    /// General identifier position inside a module body.
    Identifier { prefix: String },
}

const SV_KEYWORDS: &[&str] = &[
    "always_comb",
    "always_ff",
    "always_latch",
    "assign",
    "begin",
    "case",
    "casez",
    "default",
    "else",
    "end",
    "endcase",
    "endmodule",
    "for",
    "function",
    "generate",
    "genvar",
    "if",
    "input",
    "inout",
    "localparam",
    "logic",
    "module",
    "negedge",
    "output",
    "parameter",
    "posedge",
    "typedef",
    "unique",
    "wire",
];

/// Computes fault-tolerant completions at 1-based `(line, col)` in `source`.
#[must_use]
pub fn complete_at(
    index: &SymbolIndex,
    file_path: &Path,
    source: &str,
    line: u32,
    col: u32,
) -> Vec<CompletionItem> {
    let ctx = detect_cursor_context(source, line, col);
    let file_key = normalize_file_key(file_path);

    match ctx {
        CursorContext::NamedPort {
            child_module,
            prefix,
            already_connected,
        } => complete_named_ports(index, &child_module, &prefix, &already_connected),
        CursorContext::PackageScope {
            package_name,
            prefix,
        } => complete_package_scope(index, &package_name, &prefix),
        CursorContext::Identifier { prefix } => {
            complete_identifier(index, &file_key, line, &prefix)
        }
    }
}

/// Inspects raw text strictly backward from 1-based `(line, col)` without requiring valid AST.
#[must_use]
pub fn detect_cursor_context(source: &str, line: u32, col: u32) -> CursorContext {
    let offset = line_col_to_byte_offset(source, line, col);
    let before = &source[..offset];

    // Extract identifier prefix immediately preceding cursor.
    let prefix_start = before
        .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
        .map_or(0, |idx| idx + 1);
    let prefix = before[prefix_start..].to_string();
    let before_prefix = before[..prefix_start].trim_end();

    // Case 1: Package scope `pkg_name::<prefix>`
    if let Some(before_scope) = before_prefix.strip_suffix("::") {
        let trimmed = before_scope.trim_end();
        let pkg_start = trimmed
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map_or(0, |idx| idx + 1);
        let pkg = &trimmed[pkg_start..];
        if !pkg.is_empty() {
            return CursorContext::PackageScope {
                package_name: pkg.to_string(),
                prefix,
            };
        }
    }

    // Case 2: Named port binding `.port_prefix` inside `mod_name [#(...)] inst_name ( ... .<cursor>`
    if let Some(before_dot) = before_prefix.strip_suffix('.')
        && let Some((child_module, already_connected)) = find_enclosing_instantiation(before_dot)
    {
        return CursorContext::NamedPort {
            child_module,
            prefix,
            already_connected,
        };
    }

    CursorContext::Identifier { prefix }
}

fn find_enclosing_instantiation(before_dot: &str) -> Option<(String, BTreeSet<String>)> {
    // Walk backward from end of `before_dot` to find the unmatched opening `(` of the port list.
    let bytes = before_dot.as_bytes();
    let mut depth = 0i32;
    let mut open_paren_pos: Option<usize> = None;

    for i in (0..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                if depth == 0 {
                    open_paren_pos = Some(i);
                    break;
                }
                depth -= 1;
            }
            b';' if depth == 0 => return None,
            _ => {}
        }
    }

    let paren_idx = open_paren_pos?;
    let inside_ports = &before_dot[paren_idx + 1..];
    let already_connected = collect_connected_ports(inside_ports);

    // Before `(` lies `<module_name> [#(...)] <instance_name> [[range]]`.
    let header = before_dot[..paren_idx].trim_end();
    let header_no_arr = strip_trailing_bracket_group(header).trim_end();
    let (_inst_name, before_inst) = split_trailing_ident(header_no_arr)?;
    let before_inst = before_inst.trim_end();

    // Optional `#(...)` parameter override list before instance name.
    let before_params = if before_inst.ends_with(')') {
        let without_paren = strip_trailing_paren_group(before_inst).trim_end();
        without_paren
            .strip_suffix('#')
            .unwrap_or(without_paren)
            .trim_end()
    } else {
        before_inst
    };

    let (mod_name, _) = split_trailing_ident(before_params)?;
    if matches!(
        mod_name,
        "module" | "if" | "for" | "while" | "case" | "casez" | "casex" | "function" | "task"
    ) {
        return None;
    }

    Some((mod_name.to_string(), already_connected))
}

fn collect_connected_ports(inside_ports: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let bytes = inside_ports.as_bytes();
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'.' if depth == 0 => {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let start = j;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if j > start {
                    set.insert(inside_ports[start..j].to_string());
                }
                i = j;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    set
}

fn strip_trailing_bracket_group(s: &str) -> &str {
    let trimmed = s.trim_end();
    if !trimmed.ends_with(']') {
        return trimmed;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    for i in (0..bytes.len()).rev() {
        match bytes[i] {
            b']' => depth += 1,
            b'[' => {
                depth -= 1;
                if depth == 0 {
                    return &trimmed[..i];
                }
            }
            _ => {}
        }
    }
    trimmed
}

fn strip_trailing_paren_group(s: &str) -> &str {
    let trimmed = s.trim_end();
    if !trimmed.ends_with(')') {
        return trimmed;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0i32;
    for i in (0..bytes.len()).rev() {
        match bytes[i] {
            b')' => depth += 1,
            b'(' => {
                depth -= 1;
                if depth == 0 {
                    return &trimmed[..i];
                }
            }
            _ => {}
        }
    }
    trimmed
}

fn split_trailing_ident(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let start = trimmed
        .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .map_or(0, |idx| idx + 1);
    let ident = &trimmed[start..];
    if ident.is_empty()
        || !ident
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        return None;
    }
    Some((ident, &trimmed[..start]))
}

fn complete_named_ports(
    index: &SymbolIndex,
    child_module: &str,
    prefix: &str,
    already_connected: &BTreeSet<String>,
) -> Vec<CompletionItem> {
    let Some(ilm) = index.ilms.get(child_module) else {
        return Vec::new();
    };
    let prefix_lower = prefix.to_ascii_lowercase();
    let mut items = Vec::new();

    for port in &ilm.ports {
        if already_connected.contains(&port.name) {
            continue;
        }
        if !prefix_lower.is_empty() && !port.name.to_ascii_lowercase().starts_with(&prefix_lower) {
            continue;
        }
        let dir = match port.direction {
            PortDirection::Input => "input",
            PortDirection::Output => "output",
            PortDirection::Inout => "inout",
            PortDirection::Ref => "ref",
            PortDirection::Interface => "interface",
            PortDirection::Unknown => "port",
        };
        items.push(CompletionItem {
            label: port.name.clone(),
            kind: CompletionKind::Port,
            detail: format!("{dir} {} ({}-bit)", port.type_text, port.width),
            insert_text: format!("{}({})", port.name, port.name),
        });
    }
    items
}

fn complete_package_scope(
    index: &SymbolIndex,
    package_name: &str,
    prefix: &str,
) -> Vec<CompletionItem> {
    let Some(exports) = index.package_exports.get(package_name) else {
        return Vec::new();
    };
    let prefix_lower = prefix.to_ascii_lowercase();
    exports
        .iter()
        .filter(|e| {
            prefix_lower.is_empty() || e.name.to_ascii_lowercase().starts_with(&prefix_lower)
        })
        .map(|e| CompletionItem {
            label: e.name.clone(),
            kind: CompletionKind::PackageItem,
            detail: e.detail.clone(),
            insert_text: e.name.clone(),
        })
        .collect()
}

fn complete_identifier(
    index: &SymbolIndex,
    file_key: &str,
    line: u32,
    prefix: &str,
) -> Vec<CompletionItem> {
    let prefix_lower = prefix.to_ascii_lowercase();
    let mut seen = BTreeSet::new();
    let mut items = Vec::new();

    if let Some(enclosing) = index.enclosing_module(file_key, line)
        && let Some(ir) = index.irs.get(&enclosing)
    {
        for sym in &ir.symbols {
            if sym.kind == SymbolKind::Module {
                continue;
            }
            if !prefix_lower.is_empty() && !sym.name.to_ascii_lowercase().starts_with(&prefix_lower)
            {
                continue;
            }
            if !seen.insert(sym.name.clone()) {
                continue;
            }
            let kind = match sym.kind {
                SymbolKind::Port => CompletionKind::Port,
                SymbolKind::Parameter | SymbolKind::Localparam => CompletionKind::Parameter,
                _ => CompletionKind::Signal,
            };
            items.push(CompletionItem {
                label: sym.name.clone(),
                kind,
                detail: format!("{} ({}-bit)", sym.type_text, sym.resolved_width),
                insert_text: sym.name.clone(),
            });
        }
    }

    // Known modules in workspace (for instantiation completion).
    for (mod_name, ilm) in &index.ilms {
        if !prefix_lower.is_empty() && !mod_name.to_ascii_lowercase().starts_with(&prefix_lower) {
            continue;
        }
        if !seen.insert(mod_name.clone()) {
            continue;
        }
        items.push(CompletionItem {
            label: mod_name.clone(),
            kind: CompletionKind::Module,
            detail: format!("module ({} ports)", ilm.ports.len()),
            insert_text: mod_name.clone(),
        });
    }

    // SV keywords.
    for &kw in SV_KEYWORDS {
        if !prefix_lower.is_empty() && !kw.starts_with(&prefix_lower) {
            continue;
        }
        if seen.insert(kw.to_string()) {
            items.push(CompletionItem {
                label: kw.to_string(),
                kind: CompletionKind::Keyword,
                detail: "SystemVerilog keyword".to_string(),
                insert_text: kw.to_string(),
            });
        }
    }

    items
}

pub(crate) fn line_col_to_byte_offset(source: &str, line: u32, col: u32) -> usize {
    let target_line = line.max(1);
    let target_col = col.max(1);
    let mut offset = 0usize;

    for (cur_line, segment) in (1u32..).zip(source.split_inclusive('\n')) {
        if cur_line == target_line {
            for (col_idx, (rel_byte, ch)) in (1u32..).zip(segment.char_indices()) {
                if col_idx >= target_col || ch == '\n' {
                    return offset + rel_byte;
                }
            }
            return offset + segment.trim_end_matches('\n').len();
        }
        offset += segment.len();
    }

    source.len()
}
