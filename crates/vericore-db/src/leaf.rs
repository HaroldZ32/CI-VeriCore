//! Re-elaborate isolated RHS changes in a flat, scalar SystemVerilog leaf.
//! Slang still parses and binds the changed statements. No provisional tree
//! from the syntax preview is ever used for a committed result.
mod prefix;

use super::{DbError, EditReport, EditTier, SandboxElabRequest, SlangSession, VeriCoreDb};
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use vericore_ir::{
    BitDriverEdge, BitLoadEdge, Diagnostic, LogicValueKind, ModuleIr, PortDirection, RefContext,
    SourceSpan, SymbolRef, fnv1a_64,
};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Unbound,
    Input,
    Output,
    Wire,
    Assigned,
}

#[derive(Clone, Copy)]
struct Binding {
    kind: Kind,
    line: u32,
    col: u32,
    reads: usize,
    control: bool,
    // One-based indices. A port can have both a port and a net entry.
    symbols: [u32; 2],
}

// Keep at most one independently editable unit. The stamp is replaced on
// every commit, so competing preparations can never patch the same baseline.
pub(super) struct LeafLayout {
    module: String,
    stamp: Arc<()>,
    bindings: HashMap<String, Binding>,
    processes: BTreeMap<u32, String>,
    registered_outputs: bool,
}

fn ident(s: &str) -> bool {
    s.as_bytes()
        .first()
        .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

fn operators(c: char) -> bool {
    matches!(c, ' ' | '\t' | '(' | ')' | '&' | '|' | '^' | '~' | '!')
}

fn operands(rhs: &str) -> impl Iterator<Item = &str> {
    rhs.split(operators).filter(|s| !s.is_empty())
}

// One complete statement per line, optionally preceded by its own
// declaration. Nothing to the left of the RHS may change.
fn assignment(line: &str) -> Option<(&str, &str, Kind)> {
    let code = line.trim().strip_suffix(';')?;
    let (lhs, rhs) = code.split_once('=')?;
    let (first, lhs) = lhs
        .split_once(';')
        .map_or((None, lhs), |(decl, lhs)| (Some(decl), lhs));
    let mut words = lhs.split_ascii_whitespace();
    let kind = words.next()?;
    let name = words.next()?;
    if !matches!(kind, "wire" | "assign") || !ident(name) || words.next().is_some() {
        return None;
    }
    if let Some(decl) = first
        && (kind != "assign" || !decl.split_ascii_whitespace().eq(["wire", name]))
    {
        return None;
    }
    Some((
        name,
        rhs,
        if kind == "wire" {
            Kind::Wire
        } else {
            Kind::Assigned
        },
    ))
}

fn by_line<T>(list: &[T], line: u32, span: impl Fn(&T) -> &SourceSpan) -> Range<usize> {
    let start = list.partition_point(|s| span(s).start_line < line);
    let end = start + list[start..].partition_point(|s| span(s).start_line == line);
    start..end
}

fn ordered<T>(list: &[T], file: &str, span: impl Fn(&T) -> &SourceSpan) -> bool {
    let mut last = 0;
    for item in list {
        let s = span(item);
        if s.file != file || s.start_line != s.end_line || s.start_line < last {
            return false;
        }
        last = s.start_line;
    }
    true
}

impl LeafLayout {
    fn build(ir: &ModuleIr, source: &str) -> Option<Self> {
        let file = &ir.span.file;
        if !ir.instances.is_empty()
            || !ident(&ir.module_name)
            || !source.is_ascii()
            || !ordered(&ir.nets, file, |n| &n.span)
            || !ordered(&ir.drivers, file, |d| &d.span)
            || !ordered(&ir.references, file, |r| &r.span)
            || ir.diagnostics.iter().any(|d| {
                !matches!(
                    d.code.as_str(),
                    "UnusedNet" | "UnusedButSetNet" | "UnusedPort"
                )
            })
        {
            return None;
        }
        let mut bindings = HashMap::with_capacity(ir.nets.len());
        for net in &ir.nets {
            if net.width != 1
                || net.is_signed
                || net.logic_kind != LogicValueKind::FourState
                || net.name == ir.module_name
                || !ident(&net.name)
            {
                return None;
            }
            let binding = Binding {
                kind: Kind::Unbound,
                line: net.span.start_line,
                col: net.span.start_col,
                reads: 0,
                control: false,
                symbols: [0; 2],
            };
            if bindings.insert(net.name.clone(), binding).is_some() {
                return None;
            }
        }
        for port in &ir.ilm.ports {
            bindings.get_mut(&port.name)?.kind = match port.direction {
                PortDirection::Input => Kind::Input,
                PortDirection::Output => Kind::Output,
                _ => return None,
            };
        }
        for (i, symbol) in ir.symbols.iter().enumerate() {
            if symbol.span.file != *file {
                return None;
            }
            if let Some(binding) = bindings.get_mut(&symbol.name) {
                let slot = binding.symbols.iter_mut().find(|s| **s == 0)?;
                *slot = u32::try_from(i + 1).ok()?;
            }
        }
        // No scopes, directives, attributes, task calls, aliases or hidden
        // reads. A clock in a sensitivity list is not a data load in the IR.
        let (header, body) = source.split_once(';')?;
        if !header.trim_start().starts_with("module ")
            || !header.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || b.is_ascii_whitespace()
                    || matches!(b, b'_' | b',' | b'(' | b')')
            })
        {
            return None;
        }
        let mut registered_outputs = true;
        let mut processes = BTreeMap::new();
        // The semicolon can occupy its own line after the closing parenthesis.
        let header_line = header.split('\n').count() as u32;
        let mut drivers = ir.drivers.iter().enumerate();
        for (i, line) in body
            .trim_end()
            .strip_suffix("endmodule")?
            .split('\n')
            .enumerate()
        {
            let raw = line;
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if i == 0 {
                return None;
            }
            if let Some(name) = line.strip_prefix("wire ").and_then(|s| s.strip_suffix(';'))
                && ident(name.trim())
            {
                continue;
            }
            let (index, drv) = drivers.next()?;
            if drv.span.start_line != header_line + i as u32
                || drv.driver_hier.rsplit_once('@')?.1.parse::<usize>().ok()? != index + 1
                || !drv
                    .driver_hier
                    .strip_prefix(&ir.module_name)?
                    .starts_with('.')
            {
                return None;
            }
            let target = bindings.get_mut(&drv.target_net)?;
            let rhs = if drv.is_sequential {
                processes.insert(drv.span.start_line, raw.to_owned());
                if target.kind != Kind::Output {
                    return None;
                }
                let (event, stmt) = line
                    .strip_prefix("always_ff")?
                    .trim_start()
                    .strip_prefix('@')?
                    .trim_start()
                    .strip_prefix('(')?
                    .split_once(')')?;
                let mut words = event.split_ascii_whitespace();
                if !matches!(words.next()?, "posedge" | "negedge") {
                    return None;
                }
                let clock = bindings.get_mut(words.next()?)?;
                if clock.kind != Kind::Input || words.next().is_some() {
                    return None;
                }
                clock.control = true;
                let (lhs, rhs) = stmt.strip_suffix(';')?.split_once("<=")?;
                if lhs.trim() != drv.target_net {
                    return None;
                }
                rhs
            } else {
                let (name, rhs, kind) = assignment(line)?;
                if name != drv.target_net {
                    return None;
                }
                match target.kind {
                    Kind::Unbound => target.kind = kind,
                    Kind::Output => registered_outputs = false,
                    _ => return None,
                }
                rhs
            };
            if !operands(rhs).all(ident) {
                return None;
            }
        }
        if drivers.next().is_some()
            || bindings.values().any(|b| b.kind == Kind::Unbound)
            || ir
                .ilm
                .clock_reset_roles
                .iter()
                .any(|role| !bindings.get(&role.port_name).is_some_and(|b| b.control))
        {
            return None;
        }
        let mut prev = 0;
        let mut owner = ir.drivers.iter().peekable();
        for load in &ir.loads {
            let span = &load.span;
            if span.file != *file || span.start_line != span.end_line || span.start_line < prev {
                return None;
            }
            while owner.peek()?.span.start_line < span.start_line {
                owner.next();
            }
            let driver = owner.peek()?;
            if driver.span.start_line != span.start_line || load.consumer != driver.driver_hier {
                return None;
            }
            prev = span.start_line;
            bindings.get_mut(&load.source_net)?.reads += 1;
        }
        Some(Self {
            module: ir.module_name.clone(),
            stamp: Arc::new(()),
            bindings,
            processes,
            registered_outputs,
        })
    }

    // The portion of the verified body before the first process contains
    // only complete wire declarations, assignments and empty lines.
    pub(super) fn simple_gap(&self, module: &str, end: u32) -> bool {
        self.module == module
            && self
                .processes
                .first_key_value()
                .is_none_or(|(&line, _)| end <= line)
    }
}

// Coordinates in the accepted revision. Rows are installed back-to-front so
// adding or removing an operand cannot change a subsequent splice offset.
struct Row {
    index: usize,
    driver: BitDriverEdge,
    loads: Range<usize>,
    refs: Range<usize>,
    reads: Vec<BitLoadEdge>,
    sites: Vec<SymbolRef>,
}

/// A verified module-body edit. Only the owning DB can construct one.
pub struct LeafEdit {
    stamp: Arc<()>,
    module: String,
    file: String,
    before: String,
    after: String,
    preview: String,
    prefix: Option<Box<prefix::Prefix>>,
    changes: Vec<Row>,
    counts: BTreeMap<String, usize>,
    symbols: Vec<(usize, usize)>,
    internal_only: bool,
    registered_outputs: bool,
    diagnostics: Vec<Diagnostic>,
}

struct Slice {
    edit: LeafEdit,
    scope: BTreeMap<String, Binding>,
    source: String,
}

fn same_lhs(prior: &str, line: &str) -> bool {
    line.len() <= 4096
        && line.is_ascii()
        && prior
            .split_once('=')
            .zip(line.split_once('='))
            .is_some_and(|(a, b)| a.0 == b.0)
}

// Check the edit shape before constructing an index for a large module.
fn changed_rows(old: &str, new: &str) -> Option<BTreeMap<u32, String>> {
    // Only compare the lines between the two byte-identical ranges.
    let shared = super::preview::shared_prefix(old, new);
    let start = old.as_bytes()[..shared]
        .iter()
        .rposition(|&c| c == b'\n')
        .map_or(0, |i| i + 1);
    let first = 1 + old.as_bytes()[..start]
        .iter()
        .filter(|&&c| c == b'\n')
        .count() as u32;
    let tail = super::preview::shared_last_lines(&old[start..], &new[start..]);
    let old = &old[start..old.len() - tail];
    let new = &new[start..new.len() - tail];
    let mut lines = BTreeMap::new();
    let mut old_lines = old.split('\n');
    for (i, line) in new.split('\n').enumerate() {
        let prior = old_lines.next()?;
        if prior == line {
            continue;
        }
        if lines.len() >= 32 || !same_lhs(prior, line) {
            return None;
        }
        lines.insert(first + i as u32, line.to_owned());
    }
    (old_lines.next().is_none() && !lines.is_empty()).then_some(lines)
}

fn render(header: &str, lines: &BTreeMap<u32, String>) -> Option<String> {
    let mut source = header.to_owned();
    let mut pos = header.split('\n').count() as u32;
    for (&line, text) in lines {
        if line <= pos {
            return None;
        }
        source.extend(std::iter::repeat_n('\n', (line - pos) as usize));
        source.push_str(text);
        pos = line;
    }
    source.push_str("\nendmodule\n");
    // Copied header, process and assignment lines can retain CRLF, while
    // the padding above uses LF. Normalize only the temporary source.
    if source.contains('\r') {
        source = source.replace("\r\n", "\n");
    }
    Some(source)
}

impl LeafLayout {
    fn slice(
        &self,
        ir: &ModuleIr,
        old: &str,
        new: &str,
        mut lines: BTreeMap<u32, String>,
    ) -> Option<Slice> {
        let mut changes = Vec::with_capacity(lines.len());
        let mut scope = BTreeMap::new();
        for (&line_no, line) in &lines {
            let (name, rhs, _) = assignment(line)?;
            let idx = ir.drivers.partition_point(|d| d.span.start_line < line_no);
            let drv = ir.drivers.get(idx)?;
            if drv.span.start_line != line_no
                || drv.target_net != name
                || drv.is_sequential
                || !matches!(self.bindings.get(name)?.kind, Kind::Wire | Kind::Assigned)
            {
                return None;
            }
            let loads = by_line(&ir.loads, line_no, |l| &l.span);
            let refs = by_line(&ir.references, line_no, |r| &r.span);
            if refs.len() != loads.len() + 1 {
                return None;
            }
            for id in operands(rhs).chain(std::iter::once(name)).chain(
                ir.loads[loads.clone()]
                    .iter()
                    .map(|l| l.source_net.as_str()),
            ) {
                let binding = *self.bindings.get(id)?;
                if binding.line > line_no || binding.kind == Kind::Output {
                    return None;
                }
                scope.insert(id.to_owned(), binding);
            }
            changes.push(Row {
                index: idx,
                driver: drv.clone(),
                loads,
                refs,
                reads: Vec::new(),
                sites: Vec::new(),
            });
        }
        for change in &changes {
            for load in &ir.loads[change.loads.clone()] {
                let entry = scope.get_mut(&load.source_net)?;
                entry.reads = entry.reads.checked_sub(1)?;
            }
        }

        // Report lexical findings only on real source, never on synthetic
        // declarations used for binding. Keep exact lines and columns.
        let header = &old[..=old.find(';')?];
        // Keep process tokens for the procedural checks. Omitted rows
        // are plain wire declarations and identifier-only assignments.
        let mut real = self.processes.clone();
        real.extend(lines.clone());
        let preview = render(header, &real)?;

        // Unedited internal wires cannot be constant expressions. Supply their
        // original kinds and positions so Slang reports exact unused-net spans,
        // without recursively expanding their fan-in. Preserve declarations
        // of separately assigned targets but do not introduce a second driver.
        for (name, b) in &scope {
            if b.kind == Kind::Input || lines.contains_key(&b.line) {
                continue;
            }
            let indent = b.col.checked_sub(6)? as usize;
            let decl = if b.kind == Kind::Wire {
                format!("wire {name} = 1'b0;")
            } else if changes.iter().any(|r| r.driver.target_net == *name) {
                format!("wire {name};")
            } else {
                format!("wire {name}; assign {name} = 1'b0;")
            };
            lines.insert(b.line, format!("{}{decl}", " ".repeat(indent)));
        }
        // Exclude control nets and lines that could affect clock/reset
        // lookahead or a sequential assignment.
        let internal_only = scope.values().all(|b| !b.control)
            && self
                .processes
                .first_key_value()
                .is_none_or(|(&first, _)| changes.iter().all(|r| r.driver.span.start_line < first));
        let source = render(header, &lines)?;
        Some(Slice {
            source,
            scope,
            edit: LeafEdit {
                stamp: self.stamp.clone(),
                module: ir.module_name.clone(),
                file: ir.source_file.clone(),
                before: old.to_owned(),
                after: new.to_owned(),
                preview,
                prefix: None,
                changes,
                counts: BTreeMap::new(),
                symbols: Vec::new(),
                internal_only,
                registered_outputs: self.registered_outputs,
                diagnostics: ir.diagnostics.clone(),
            },
        })
    }
}

fn compile(file: &str, module: &str, source: &str) -> Option<ModuleIr> {
    let mut session = SlangSession::new().ok()?;
    let parsed = session.upsert_file(file, source, &[], &[]).ok()?;
    if !parsed.diagnostics.is_empty() {
        return None;
    }
    session
        .elaborate_module_sandbox(SandboxElabRequest {
            target_module: module,
            target_file: file,
            package_files: &[],
            child_stubs: &[],
            param_overrides: &[],
        })
        .ok()
}

impl Slice {
    fn compile(self) -> Option<LeafEdit> {
        let Self {
            mut edit,
            mut scope,
            source,
        } = self;
        let ir = compile(&edit.file, &edit.module, &source)?;
        if ir.diagnostics.iter().any(|d| {
            !matches!(
                d.code.as_str(),
                "UnusedNet" | "UnusedButSetNet" | "UnusedPort" | "UndrivenPort"
            )
        }) {
            return None;
        }
        for row in &mut edit.changes {
            let line = row.driver.span.start_line;
            let drv = ir.drivers.iter().find(|d| d.span.start_line == line)?;
            if drv.target_net != row.driver.target_net
                || drv.is_sequential
                || drv.span.file != row.driver.span.file
                || drv.span.end_line != line
            {
                return None;
            }
            row.driver.span = drv.span.clone();
            for load in ir.loads.iter().filter(|l| l.consumer == drv.driver_hier) {
                scope.get_mut(&load.source_net)?.reads += 1;
                let mut read = load.clone();
                read.consumer.clone_from(&row.driver.driver_hier);
                row.reads.push(read);
            }
            row.sites = ir
                .references
                .iter()
                .filter(|r| r.span.start_line == line)
                .cloned()
                .collect();
            if row.sites.len() != row.reads.len() + 1
                || row.sites.iter().any(|r| r.target_symbol_id.is_none())
                || !row
                    .sites
                    .iter()
                    .any(|r| r.context == RefContext::Write && r.target_name == drv.target_net)
            {
                return None;
            }
        }

        // Only the changed uses can add/remove unused warnings. Select actual
        // frontend diagnostics using the whole module's read counts. A port
        // in an unchanged event control remains used after its last data read.
        for (name, b) in scope {
            edit.counts.insert(name.clone(), b.reads);
            edit.symbols.extend(
                b.symbols
                    .into_iter()
                    .filter(|&i| i != 0)
                    .map(|i| (i as usize - 1, b.reads)),
            );
            let at_decl = |d: &Diagnostic| d.span.start_line == b.line && d.span.start_col == b.col;
            edit.diagnostics.retain(|d| !at_decl(d));
            if b.reads == 0 && !b.control {
                let diag = ir.diagnostics.iter().find(|d| {
                    at_decl(d)
                        && if b.kind == Kind::Input {
                            d.code == "UnusedPort"
                        } else {
                            matches!(d.code.as_str(), "UnusedNet" | "UnusedButSetNet")
                        }
                })?;
                edit.diagnostics.push(diag.clone());
            }
        }
        edit.diagnostics
            .sort_by_key(|d| (d.span.start_line, d.span.start_col));
        Some(edit)
    }
}

impl LeafEdit {
    /// Header, processes and edited rows at original positions, without synthetic declarations.
    pub fn preview(&self) -> &str {
        &self.preview
    }

    pub fn module(&self) -> &str {
        &self.module
    }

    pub fn file(&self) -> &str {
        &self.file
    }

    pub fn read_counts(&self) -> &BTreeMap<String, usize> {
        &self.counts
    }

    /// No change to a combinational output, clock/reset input or process.
    pub fn internal_only(&self) -> bool {
        self.internal_only
    }

    /// For structural edits the prefix is replaced and only positions in
    /// the verified suffix change. Coordinates refer to the prior source.
    pub fn prefix_shift(&self) -> Option<vericore_ir::span::LineShift<'_>> {
        self.prefix.as_deref().map(prefix::Prefix::shift)
    }

    /// Whole-module reads for declarations in the replacement prefix.
    pub fn prefix_read_counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.prefix.iter().flat_map(|p| p.read_counts())
    }

    pub fn registered_outputs(&self) -> bool {
        self.registered_outputs
    }

    /// Changed read counts by position in the accepted IR symbol list.
    pub fn symbol_counts(&self) -> &[(usize, usize)] {
        &self.symbols
    }

    /// Driver indices and load ranges in the previous module, in source order.
    /// A structural edit cannot be represented by these ranges.
    pub fn assignments(&self) -> impl Iterator<Item = (usize, Range<usize>)> {
        self.changes
            .iter()
            .take_while(|_| self.prefix.is_none())
            .map(|r| (r.index, r.loads.clone()))
    }

    /// Replacements in descending order, indexed in the prior module.
    pub fn references(&self) -> impl Iterator<Item = (Range<usize>, &[SymbolRef])> {
        self.changes
            .iter()
            .rev()
            .map(|r| (r.refs.clone(), r.sites.as_slice()))
    }

    fn compatible(&self, ir: &ModuleIr) -> bool {
        ir.module_name == self.module
            && ir.source_file == self.file
            && self.changes.iter().all(|r| {
                ir.drivers.get(r.index).is_some_and(|d| {
                    d.driver_hier == r.driver.driver_hier && d.target_net == r.driver.target_net
                }) && r.loads.end <= ir.loads.len()
            })
    }

    fn patch(&self, ir: &mut ModuleIr, navigation: bool) {
        // Rows use coordinates in the prior module. Apply any prefix
        // replacement last so that all suffix spans move exactly once.
        for row in self.changes.iter().rev() {
            ir.drivers[row.index].span.clone_from(&row.driver.span);
            ir.loads
                .splice(row.loads.clone(), row.reads.iter().cloned());
            if navigation {
                ir.references
                    .splice(row.refs.clone(), row.sites.iter().cloned());
            }
        }
        if let Some(prefix) = &self.prefix {
            prefix.apply(ir, navigation);
        }
        if navigation {
            ir.diagnostics.clone_from(&self.diagnostics);
        }
    }

    /// Replace graph inputs only if the worker owns exactly this revision.
    pub fn update_graph_input(&self, ir: &mut ModuleIr, source: &mut String) -> bool {
        if *source != self.before
            || !self.compatible(ir)
            || self.prefix.as_ref().is_some_and(|p| !p.fits(ir, false))
        {
            return false;
        }
        self.patch(ir, false);
        source.clone_from(&self.after);
        true
    }

    /// Apply to the complete index IR for the same accepted revision.
    pub fn update_index(&self, ir: &mut ModuleIr) -> bool {
        if !self.compatible(ir)
            || self.prefix.as_ref().is_some_and(|p| !p.fits(ir, true))
            || self
                .changes
                .iter()
                .any(|r| r.refs.end > ir.references.len())
        {
            return false;
        }
        self.patch(ir, true);
        true
    }
}

impl VeriCoreDb {
    /// Use one bounded Slang elaboration for the preview and the accepted
    /// rows. A larger slice or any change of shape uses prepare_editor_unit.
    pub fn prepare_leaf_edit(&mut self, path: &Path, text: &str) -> Option<LeafEdit> {
        let name = self.large_single_module(path, text)?.to_owned();
        let old = self.file_contents.get(path)?;
        let summary = &self.file_records.get(path)?.summary;
        let ir = self.irs.get(&name)?;
        if old.len().max(text.len()) > 2 * 1024 * 1024
            || self
                .previous_unit
                .as_ref()
                .is_some_and(|(source, _)| source == text)
            || !summary.diagnostics.is_empty()
            || !summary.includes.is_empty()
            || !summary.instantiated_modules.is_empty()
            || summary.module_stubs.len() != 1
            || !summary.module_stubs[0].parameters.is_empty()
            || !self.config.defines.is_empty()
            || ir.source_file != summary.path
            || ir.module_name != name
            || ir.diagnostics.len() > 1024
            || summary.module_spans.len() != 1
            || self.ilms.get(&name) != Some(&ir.ilm)
        {
            return None;
        }
        let rows = changed_rows(old, text);
        let prefix = if rows.is_none() {
            Some(prefix::Window::find(old, text)?)
        } else {
            None
        };
        if self
            .leaf_layout
            .as_ref()
            .is_none_or(|layout| layout.module != name)
        {
            self.leaf_layout = Some(LeafLayout::build(ir, old)?);
        }
        let layout = self.leaf_layout.as_ref()?;
        if let Some(window) = prefix {
            return window.prepare(ir, layout, old, text);
        }
        let slice = layout.slice(ir, old, text, rows?)?;
        // Match the synchronous preview's source budget.
        if slice.source.len().max(slice.edit.preview.len()) > 32 * 1024 {
            return None;
        }
        slice.compile()
    }

    /// Commit the already checked module-body rows. Declaration spans, DAG,
    /// parameters, port feedthroughs and module summary are unchanged.
    pub fn accept_leaf_edit(
        &mut self,
        path: &Path,
        text: &str,
        edit: &LeafEdit,
        persist: bool,
    ) -> Result<Option<EditReport>, DbError> {
        let start = std::time::Instant::now();
        let Some(layout) = self.leaf_layout.as_mut() else {
            return Ok(None);
        };
        if !Arc::ptr_eq(&layout.stamp, &edit.stamp)
            || text != edit.after
            || self.file_contents.get(path) != Some(&edit.before)
            || self
                .dag
                .module_to_file
                .get(&edit.module)
                .is_none_or(|p| p != path)
        {
            return Ok(None);
        }
        let Some(ir) = self.irs.get_mut(&edit.module) else {
            return Ok(None);
        };
        let Some(record) = self.file_records.get_mut(path) else {
            return Ok(None);
        };
        if !edit.update_index(ir) {
            return Ok(None);
        }
        for (name, &count) in &edit.counts {
            if let Some(b) = layout.bindings.get_mut(name) {
                b.reads = count;
            }
        }
        if let Some(prefix) = &edit.prefix {
            prefix.install(layout, &mut record.summary.module_spans[0]);
        }
        layout.stamp = Arc::new(());
        record.content_hash = fnv1a_64(text.as_bytes());
        record.summary.content_hash = record.content_hash;
        record.summary.cache_hit = false;
        self.file_contents.insert(path.to_owned(), text.to_owned());
        self.main_session_files.remove(path);
        self.cached_diagnostics.remove(&edit.module);
        self.specialized_irs
            .retain(|(name, _), _| name != &edit.module);
        self.previous_unit = None;
        if persist {
            self.unsaved_files.remove(path);
            let ir = &self.irs[&edit.module];
            self.persist_ilm_record(&edit.module, path, &ir.ilm, &ir.diagnostics)?;
        } else {
            self.unsaved_files.insert(path.to_owned());
        }
        Ok(Some(EditReport {
            tier: EditTier::Tier1BodyOnly,
            reelaborated_modules: vec![edit.module.clone()],
            dirty_cone_modules: vec![edit.module.clone()],
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        }))
    }
}
