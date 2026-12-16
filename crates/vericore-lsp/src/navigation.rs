//! LSP 3.17 navigation, synchronized cross-module rename, EDA-enhanced hover, inlay hints,
//! document/workspace symbols, and deterministic code actions.

use crate::completion::line_col_to_byte_offset;
use crate::index::{IndexedSymbol, SymbolIndex, normalize_file_key};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use vericore_ir::{ClkRstRole, LogicValueKind, PortDirection, SourceSpan, SymbolKind};
use vericore_rules::{QuickFix, RuleFinding, TextEdit};

/// Canonical LSP location payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspLocation {
    pub span: SourceSpan,
}

/// EDA-enhanced hover card content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoverInfo {
    pub markdown: String,
    pub span: Option<SourceSpan>,
}

/// Document or workspace symbol outline entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlineSymbol {
    pub name: String,
    pub container: String,
    pub kind: SymbolKind,
    pub detail: String,
    pub span: SourceSpan,
}

/// Inline hint displaying evaluated bit width and/or port direction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlayHint {
    pub line: u32,
    pub col: u32,
    pub label: String,
}

/// Workspace-wide multi-file rename edit map (`file_path` -> edits).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceEdit {
    pub changes: BTreeMap<String, Vec<TextEdit>>,
}

/// Deterministic LSP code action (Quick Fix or Waiver action).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LspCodeAction {
    pub title: String,
    pub kind: String,
    pub rule_id: String,
    pub edit: Option<WorkspaceEdit>,
    pub waiver_snippet: Option<String>,
}

/// Resolves definition location(s) at 1-based `(line, col)` in `file_path`.
#[must_use]
pub fn goto_definition(
    index: &SymbolIndex,
    file_path: &Path,
    source: &str,
    line: u32,
    col: u32,
) -> Vec<LspLocation> {
    let file_key = normalize_file_key(file_path);
    let Some((ident, ident_span, prefix_kind)) = identifier_at_cursor(source, &file_key, line, col)
    else {
        return Vec::new();
    };

    // 1. Package-qualified reference `pkg::item`.
    if let IdentPrefix::Package(pkg) = &prefix_kind {
        if let Some(exports) = index.package_exports.get(pkg) {
            return exports
                .iter()
                .filter(|e| e.name == ident)
                .map(|e| LspLocation {
                    span: e.span.clone(),
                })
                .collect();
        }
        return Vec::new();
    }

    // 2. Named port binding `.port_name(...)` -> jump directly to child module's port declaration.
    if prefix_kind == IdentPrefix::DotPort
        && let Some(site) = find_port_binding_at(index, &file_key, &ident_span, &ident)
        && let Some(sym) = index
            .symbols
            .get(&(site.child_module.clone(), site.port_name.clone()))
    {
        return vec![LspLocation {
            span: sym.def.span.clone(),
        }];
    }

    // 3. Instantiated module name -> jump to module declaration.
    if let Some(mod_span) = index.module_spans.get(&ident)
        && index.enclosing_module(&file_key, line).as_deref() != Some(ident.as_str())
    {
        return vec![LspLocation {
            span: mod_span.clone(),
        }];
    }

    // 4. Local symbol inside enclosing module.
    if let Some(enclosing) = index.enclosing_module(&file_key, line)
        && let Some(sym) = index.symbols.get(&(enclosing, ident.clone()))
    {
        return vec![LspLocation {
            span: sym.def.span.clone(),
        }];
    }

    // 5. Fallback: module declaration itself or imported package export.
    if let Some(mod_span) = index.module_spans.get(&ident) {
        return vec![LspLocation {
            span: mod_span.clone(),
        }];
    }
    for exports in index.package_exports.values() {
        for exp in exports {
            if exp.name == ident {
                return vec![LspLocation {
                    span: exp.span.clone(),
                }];
            }
        }
    }

    Vec::new()
}

/// Finds all references across the workspace to the symbol at 1-based `(line, col)`.
#[must_use]
pub fn find_references(
    index: &SymbolIndex,
    file_path: &Path,
    source: &str,
    line: u32,
    col: u32,
    include_declaration: bool,
) -> Vec<LspLocation> {
    let file_key = normalize_file_key(file_path);
    let Some((ident, ident_span, prefix_kind)) = identifier_at_cursor(source, &file_key, line, col)
    else {
        return Vec::new();
    };

    let mut spans: Vec<SourceSpan> = Vec::new();

    // Case A: Cursor is on a `.port_name` binding in a parent -> resolve target `(child_module, port)`.
    if prefix_kind == IdentPrefix::DotPort
        && let Some(site) = find_port_binding_at(index, &file_key, &ident_span, &ident)
    {
        collect_symbol_spans(
            index,
            &site.child_module,
            &site.port_name,
            include_declaration,
            &mut spans,
        );
        return dedup_locations(spans);
    }

    // Case B: Cursor is on a module name -> collect module declaration + all instantiations.
    if index.module_spans.contains_key(&ident) {
        if include_declaration && let Some(sp) = index.module_spans.get(&ident) {
            spans.push(sp.clone());
        }
        if let Some(insts) = index.module_instantiations.get(&ident) {
            spans.extend(insts.iter().cloned());
        }
        return dedup_locations(spans);
    }

    // Case C: Symbol inside enclosing module (including cross-module `.port` bindings if it is a port!).
    if let Some(enclosing) = index.enclosing_module(&file_key, line) {
        collect_symbol_spans(index, &enclosing, &ident, include_declaration, &mut spans);
    }

    dedup_locations(spans)
}

/// Performs workspace-wide rename of the symbol at 1-based `(line, col)`, synchronizing port
/// declarations, internal reads/writes, and all parent `.port(...)` instantiation bindings.
pub fn rename_symbol(
    index: &SymbolIndex,
    file_path: &Path,
    source: &str,
    line: u32,
    col: u32,
    new_name: &str,
) -> Result<WorkspaceEdit, String> {
    if !is_valid_sv_ident(new_name) {
        return Err(format!("invalid SystemVerilog identifier '{new_name}'"));
    }

    let file_key = normalize_file_key(file_path);
    let Some((old_name, ident_span, prefix_kind)) =
        identifier_at_cursor(source, &file_key, line, col)
    else {
        return Err("no renamable identifier under cursor".to_string());
    };

    let (target_mod, target_sym) = if prefix_kind == IdentPrefix::DotPort
        && let Some(site) = find_port_binding_at(index, &file_key, &ident_span, &old_name)
    {
        (site.child_module.clone(), site.port_name.clone())
    } else if let Some(enclosing) = index.enclosing_module(&file_key, line) {
        (enclosing, old_name.clone())
    } else {
        return Err("cursor is not inside a known module".to_string());
    };

    let mut raw_spans = Vec::new();
    collect_symbol_spans(index, &target_mod, &target_sym, true, &mut raw_spans);

    // Refine each span to exact identifier token range using cached file text so edits never
    // clobber surrounding punctuation or expressions.
    let mut edit = WorkspaceEdit::default();
    let mut seen: BTreeSet<(String, u32, u32, u32, u32)> = BTreeSet::new();

    // Hundreds of reads of one bus should not require hundreds of realpath
    // calls or rescans from byte zero. Split each affected file at most once.
    let mut files = std::collections::HashMap::new();
    for sp in raw_spans {
        let lines = files.entry(sp.file.clone()).or_insert_with(|| {
            let key = normalize_file_key(Path::new(&sp.file));
            index
                .file_texts
                .get(&key)
                .map(|text| text.lines().collect::<Vec<_>>())
        });
        let refined = lines
            .as_ref()
            .and_then(|lines| lines.get(sp.start_line.saturating_sub(1) as usize))
            .and_then(|line| refine_ident_span_on_line(line, &sp, &target_sym))
            .unwrap_or(sp);
        let dedup_key = (
            refined.file.clone(),
            refined.start_line,
            refined.start_col,
            refined.end_line,
            refined.end_col,
        );
        if seen.insert(dedup_key) {
            edit.changes
                .entry(refined.file.clone())
                .or_default()
                .push(TextEdit {
                    span: refined,
                    replacement: new_name.to_string(),
                });
        }
    }

    for edits in edit.changes.values_mut() {
        edits.sort_by(|a, b| {
            a.span
                .start_line
                .cmp(&b.span.start_line)
                .then_with(|| a.span.start_col.cmp(&b.span.start_col))
        });
    }

    Ok(edit)
}

/// Resolve a plain local identifier from a pending, elaborated module.
/// Named bindings, packages and other modules need the full navigation index.
pub fn preview_hover(
    index: &SymbolIndex,
    ir: &vericore_ir::ModuleIr,
    source: &str,
    line: u32,
    col: u32,
) -> Option<Option<HoverInfo>> {
    if !(ir.span.start_line..=ir.span.end_line).contains(&line) {
        return None;
    }
    let Some((name, span, prefix)) = identifier_at_cursor(source, &ir.source_file, line, col)
    else {
        return Some(None);
    };
    if prefix != IdentPrefix::None {
        return None;
    }
    let Some(def) = ir.symbols.iter().find(|s| s.name == name) else {
        return (!index.ilms.contains_key(&name)).then_some(None);
    };
    let port = ir.ilm.ports.iter().rev().find(|p| p.name == name);
    let net = ir.nets.iter().rev().find(|n| n.name == name);
    let symbol = IndexedSymbol {
        module_name: ir.module_name.clone(),
        def: def.clone(),
        port_direction: port.map(|p| p.direction),
        is_signed: port
            .map(|p| p.is_signed)
            .or_else(|| net.map(|n| n.is_signed)),
        logic_kind: port
            .map(|p| p.logic_kind)
            .or_else(|| net.map(|n| n.logic_kind)),
        clk_rst_role: ir
            .ilm
            .clock_reset_roles
            .iter()
            .rev()
            .find(|r| r.port_name == name)
            .map(|r| r.role),
        driver_count: ir.drivers.iter().filter(|d| d.target_net == name).count(),
        load_count: ir.loads.iter().filter(|l| l.source_net == name).count(),
    };
    Some(Some(HoverInfo {
        markdown: format_symbol_hover(&symbol),
        span: Some(span),
    }))
}

/// Produces EDA-enhanced hover markdown showing type, evaluated bit width, signedness,
/// 2/4-state representation, clock/reset role, and driver/load counts.
#[must_use]
pub fn hover_at(
    index: &SymbolIndex,
    file_path: &Path,
    source: &str,
    line: u32,
    col: u32,
) -> Option<HoverInfo> {
    let file_key = normalize_file_key(file_path);
    let (ident, ident_span, prefix_kind) = identifier_at_cursor(source, &file_key, line, col)?;

    if let IdentPrefix::Package(pkg) = prefix_kind {
        let exp = index
            .package_exports
            .get(&pkg)?
            .iter()
            .find(|e| e.name == ident)?;
        return Some(HoverInfo {
            markdown: format!("```systemverilog\n{}\n```\nPackage: `{pkg}`", exp.detail),
            span: Some(ident_span),
        });
    }

    if prefix_kind == IdentPrefix::DotPort
        && let Some(site) = find_port_binding_at(index, &file_key, &ident_span, &ident)
        && let Some(sym) = index
            .symbols
            .get(&(site.child_module.clone(), site.port_name.clone()))
    {
        return Some(HoverInfo {
            markdown: format_symbol_hover(sym),
            span: Some(ident_span),
        });
    }

    if let Some(enclosing) = index.enclosing_module(&file_key, line)
        && let Some(sym) = index.symbols.get(&(enclosing, ident.clone()))
    {
        return Some(HoverInfo {
            markdown: format_symbol_hover(sym),
            span: Some(ident_span),
        });
    }

    if let Some(ilm) = index.ilms.get(&ident) {
        let mut md = format!(
            "```systemverilog\nmodule {} ({} ports)\n```\n",
            ilm.module_name,
            ilm.ports.len()
        );
        if !ilm.clock_reset_roles.is_empty() {
            let roles: Vec<String> = ilm
                .clock_reset_roles
                .iter()
                .map(|r| format!("`{}` ({:?})", r.port_name, r.role))
                .collect();
            md.push_str(&format!("- Clock/Reset: {}\n", roles.join(", ")));
        }
        md.push_str(&format!(
            "- Feedthrough paths: {}, Constant outputs: {}",
            ilm.feedthroughs.len(),
            ilm.const_outputs.len()
        ));
        return Some(HoverInfo {
            markdown: md,
            span: Some(ident_span),
        });
    }

    None
}

/// Returns all document outline symbols declared in `file_path`.
#[must_use]
pub fn document_symbols(index: &SymbolIndex, file_path: &Path) -> Vec<OutlineSymbol> {
    let key = normalize_file_key(file_path);
    let mut out: Vec<OutlineSymbol> = index
        .file_symbols
        .get(&key)
        .map(|syms| {
            syms.iter()
                .map(|s| OutlineSymbol {
                    name: s.def.name.clone(),
                    container: s.module_name.clone(),
                    kind: s.def.kind,
                    detail: format!("{} ({}-bit)", s.def.type_text, s.def.resolved_width),
                    span: s.def.span.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| {
        a.span
            .start_line
            .cmp(&b.span.start_line)
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
    });
    out
}

/// Searches symbols across the entire workspace by case-insensitive substring `query`.
#[must_use]
pub fn workspace_symbols(index: &SymbolIndex, query: &str) -> Vec<OutlineSymbol> {
    let q = query.to_ascii_lowercase();
    let mut out = Vec::new();
    for sym in index.symbols.values() {
        if q.is_empty() || sym.def.name.to_ascii_lowercase().contains(&q) {
            out.push(OutlineSymbol {
                name: sym.def.name.clone(),
                container: sym.module_name.clone(),
                kind: sym.def.kind,
                detail: format!("{} ({}-bit)", sym.def.type_text, sym.def.resolved_width),
                span: sym.def.span.clone(),
            });
        }
    }
    for exports in index.package_exports.values() {
        for exp in exports {
            if q.is_empty() || exp.name.to_ascii_lowercase().contains(&q) {
                out.push(OutlineSymbol {
                    name: exp.name.clone(),
                    container: exp.package_name.clone(),
                    kind: exp.kind,
                    detail: exp.detail.clone(),
                    span: exp.span.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.container.cmp(&b.container))
    });
    out
}

/// Generates inline evaluated width & port direction inlay hints for declarations in
/// `start_line..=end_line`.
#[must_use]
pub fn inlay_hints(
    index: &SymbolIndex,
    file_path: &Path,
    start_line: u32,
    end_line: u32,
) -> Vec<InlayHint> {
    let key = normalize_file_key(file_path);
    let Some(syms) = index.file_symbols.get(&key) else {
        return Vec::new();
    };
    let mut hints = Vec::new();
    for sym in syms {
        let line = sym.def.span.start_line;
        if line < start_line || line > end_line {
            continue;
        }
        match sym.def.kind {
            SymbolKind::Port => {
                let dir = match sym.port_direction {
                    Some(PortDirection::Input) => "in",
                    Some(PortDirection::Output) => "out",
                    Some(PortDirection::Inout) => "inout",
                    _ => "port",
                };
                let width_label = if sym.def.resolved_width > 1 {
                    format!("[{}:0]", sym.def.resolved_width - 1)
                } else {
                    "1b".to_string()
                };
                hints.push(InlayHint {
                    line,
                    col: sym.def.span.end_col + 1,
                    label: format!("/* {dir} {width_label} */"),
                });
            }
            SymbolKind::Net | SymbolKind::Variable if sym.def.resolved_width > 1 => {
                hints.push(InlayHint {
                    line,
                    col: sym.def.span.end_col + 1,
                    label: format!("/* [{}:0] */", sym.def.resolved_width - 1),
                });
            }
            _ => {}
        }
    }
    hints.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.col.cmp(&b.col)));
    hints
}

/// Builds LSP code actions (deterministic Quick Fixes + "Waive Finding" snippet action) for all
/// findings overlapping `start_line..=end_line` in `file_path`.
#[must_use]
pub fn code_actions_for_range(
    findings: &[RuleFinding],
    file_path: &Path,
    start_line: u32,
    end_line: u32,
) -> Vec<LspCodeAction> {
    let target_key = normalize_file_key(file_path);
    let mut actions = Vec::new();

    for finding in findings {
        let f_key = normalize_file_key(Path::new(&finding.span.file));
        if f_key != target_key {
            continue;
        }
        if finding.span.end_line < start_line || finding.span.start_line > end_line {
            continue;
        }

        if let Some(QuickFix { title, edits }) = &finding.quick_fix {
            let mut ws = WorkspaceEdit::default();
            for e in edits {
                ws.changes
                    .entry(e.span.file.clone())
                    .or_default()
                    .push(e.clone());
            }
            actions.push(LspCodeAction {
                title: title.clone(),
                kind: "quickfix".to_string(),
                rule_id: finding.rule_id.clone(),
                edit: Some(ws),
                waiver_snippet: None,
            });
        }

        let sig_line = finding
            .signal
            .as_ref()
            .map(|s| format!("signal = \"{s}\"\n"))
            .unwrap_or_default();
        let snippet = format!(
            "[[waiver]]\nid = \"WVR-{}\"\nrule_id = \"{}\"\nhier_path = \"{}\"\n{sig_line}ast_fingerprint = \"{}\"\nauthor = \"<author>\"\nreason = \"<justification>\"\n",
            &finding.ast_fingerprint[..8],
            finding.rule_id,
            finding.hier_path.as_str(),
            finding.ast_fingerprint,
        );
        actions.push(LspCodeAction {
            title: format!(
                "Waive {} on '{}' (object-anchored)",
                finding.rule_id,
                finding.hier_path.as_str()
            ),
            kind: "quickfix.waiver".to_string(),
            rule_id: finding.rule_id.clone(),
            edit: None,
            waiver_snippet: Some(snippet),
        });
    }

    actions
}

fn format_symbol_hover(sym: &IndexedSymbol) -> String {
    let mut lines = Vec::new();
    let dir_prefix = match sym.port_direction {
        Some(PortDirection::Input) => "input ",
        Some(PortDirection::Output) => "output ",
        Some(PortDirection::Inout) => "inout ",
        Some(PortDirection::Ref) => "ref ",
        _ => "",
    };
    let lang = {
        let fl = sym.def.span.file.to_ascii_lowercase();
        if fl.ends_with(".vhd") || fl.ends_with(".vhdl") {
            "vhdl"
        } else {
            "systemverilog"
        }
    };
    lines.push(format!(
        "```{lang}\n{dir_prefix}{} {}\n```",
        sym.def.type_text, sym.def.name
    ));
    lines.push(format!(
        "- **Module**: `{}` (`{:?}`)",
        sym.module_name, sym.def.kind
    ));
    lines.push(format!(
        "- **Evaluated Width**: `{}-bit` (signed: `{}`, value: `{}`)",
        sym.def.resolved_width,
        sym.is_signed.unwrap_or(false),
        match sym.logic_kind {
            Some(LogicValueKind::TwoState) => "2-state",
            Some(LogicValueKind::FourState) => "4-state",
            _ => "unknown",
        }
    ));
    if let Some(role) = sym.clk_rst_role
        && role != ClkRstRole::Unknown
    {
        lines.push(format!("- **Clock/Reset Role**: `{role:?}`"));
    }
    lines.push(format!(
        "- **Topology**: `{}` driver(s), `{}` load(s)",
        sym.driver_count, sym.load_count
    ));
    lines.join("\n")
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum IdentPrefix {
    None,
    DotPort,
    Package(String),
}

fn identifier_at_cursor(
    source: &str,
    file_key: &str,
    line: u32,
    col: u32,
) -> Option<(String, SourceSpan, IdentPrefix)> {
    let offset = line_col_to_byte_offset(source, line, col);
    let bytes = source.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    let mut idx = offset.min(bytes.len().saturating_sub(1));
    if !is_ident_byte(bytes[idx]) {
        if idx > 0 && is_ident_byte(bytes[idx - 1]) {
            idx -= 1;
        } else {
            return None;
        }
    }

    let mut start = idx;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_ident_byte(bytes[end]) {
        end += 1;
    }
    let ident = source[start..end].to_string();

    let line_start = source[..start].rfind('\n').map_or(0, |p| p + 1);
    let start_col = (source[line_start..start].chars().count() + 1) as u32;
    let end_col = (source[line_start..end].chars().count()) as u32;
    let span = SourceSpan::clamped(file_key, line, start_col, line, end_col);

    let before = source[line_start..start].trim_end();
    let line_end = source[end..].find('\n').map_or(source.len(), |p| end + p);
    let after = source[end..line_end].trim_start();
    let is_vhdl_file = {
        let fl = file_key.to_ascii_lowercase();
        fl.ends_with(".vhd") || fl.ends_with(".vhdl")
    };
    let prefix = if let Some(before_scope) = before.strip_suffix("::") {
        let t = before_scope.trim_end();
        let pkg_s = t
            .rfind(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .map_or(0, |p| p + 1);
        let pkg = &t[pkg_s..];
        if !pkg.is_empty() {
            IdentPrefix::Package(pkg.to_string())
        } else {
            IdentPrefix::None
        }
    } else if before.ends_with('.') || (is_vhdl_file && after.starts_with("=>")) {
        IdentPrefix::DotPort
    } else {
        IdentPrefix::None
    };

    Some((ident, span, prefix))
}

fn find_port_binding_at<'a>(
    index: &'a SymbolIndex,
    file_key: &str,
    cursor_span: &SourceSpan,
    port_name: &str,
) -> Option<&'a crate::index::PortBindingSite> {
    for ((_child, pname), sites) in &index.port_bindings {
        if !pname.eq_ignore_ascii_case(port_name) {
            continue;
        }
        for site in sites {
            let s_key = normalize_file_key(Path::new(&site.port_name_span.file));
            if s_key == file_key && site.port_name_span.start_line == cursor_span.start_line {
                return Some(site);
            }
        }
    }
    None
}

fn collect_symbol_spans(
    index: &SymbolIndex,
    module_name: &str,
    symbol_name: &str,
    include_declaration: bool,
    out: &mut Vec<SourceSpan>,
) {
    if include_declaration
        && let Some(sym) = index
            .symbols
            .get(&(module_name.to_string(), symbol_name.to_string()))
    {
        out.push(sym.def.span.clone());
    }

    // All internal references in `module_name`.
    if let Some(ir) = index.irs.get(module_name) {
        for r in &ir.references {
            if r.target_name == symbol_name {
                out.push(r.span.clone());
            }
        }
    }

    // All cross-module `.port(...)` bindings if `(module_name, symbol_name)` is a port.
    if let Some(sites) = index
        .port_bindings
        .get(&(module_name.to_string(), symbol_name.to_string()))
    {
        for site in sites {
            out.push(site.port_name_span.clone());
        }
    }
}

fn refine_ident_span_on_line(
    line_str: &str,
    approx: &SourceSpan,
    ident: &str,
) -> Option<SourceSpan> {
    let hint_col = approx.start_col.saturating_sub(1) as usize;

    let mut best: Option<(usize, usize)> = None;
    let bytes = line_str.as_bytes();
    let ident_bytes = ident.as_bytes();
    if ident_bytes.is_empty() || bytes.len() < ident_bytes.len() {
        return None;
    }

    for i in 0..=bytes.len() - ident_bytes.len() {
        if &bytes[i..i + ident_bytes.len()] != ident_bytes {
            continue;
        }
        let left_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let right_ok =
            i + ident_bytes.len() == bytes.len() || !is_ident_byte(bytes[i + ident_bytes.len()]);
        if left_ok && right_ok {
            let dist = i.abs_diff(hint_col);
            if best.is_none_or(|(_, best_d)| dist < best_d) {
                best = Some((i, dist));
            }
        }
    }

    let (start_idx, _) = best?;
    let start_col = (line_str[..start_idx].chars().count() + 1) as u32;
    let end_col = start_col + (ident.chars().count() as u32).saturating_sub(1);
    Some(SourceSpan::clamped(
        &approx.file,
        approx.start_line,
        start_col,
        approx.start_line,
        end_col,
    ))
}

fn dedup_locations(spans: Vec<SourceSpan>) -> Vec<LspLocation> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for sp in spans {
        let key = (sp.file.clone(), sp.start_line, sp.start_col);
        if seen.insert(key) {
            out.push(LspLocation { span: sp });
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_valid_sv_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}
