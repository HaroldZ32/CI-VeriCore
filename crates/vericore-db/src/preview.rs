//! Isolated editor analysis. Only commit a module if the rest of the compilation
//! unit still has the same context, dependencies and source positions.
use super::{
    ChildStubInput, ModuleIr, Path, SandboxElabRequest, SlangSession, SourceSpan, VeriCoreDb,
};
use std::sync::atomic::{AtomicBool, Ordering};

pub struct ModulePreview {
    pub previous: SourceSpan,
    pub line_delta: i32,
    pub source: String,
    pub ir: ModuleIr,
    baseline: u64,
    candidate: Option<u64>,
    end: SourceSpan,
    pub trivia_after: Option<u32>,
}

impl ModulePreview {
    pub fn shift(&self) -> vericore_ir::span::LineShift<'_> {
        vericore_ir::span::LineShift {
            file: &self.previous.file,
            canonical: &self.ir.source_file,
            after: self.trivia_after.unwrap_or(self.previous.end_line),
            delta: self.line_delta,
        }
    }
}

// Comparing blocks lets slice equality skip long unchanged stretches at
// memory speed. Resolve the final partial block exactly, including CRLF.
pub(super) fn shared_prefix(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let n = a
        .chunks_exact(512)
        .zip(b.chunks_exact(512))
        .take_while(|(x, y)| x == y)
        .count()
        * 512;
    n + a[n..]
        .iter()
        .zip(&b[n..])
        .take_while(|(x, y)| x == y)
        .count()
}

pub(super) fn shared_suffix(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let n = a
        .rchunks_exact(512)
        .zip(b.rchunks_exact(512))
        .take_while(|(x, y)| x == y)
        .count()
        * 512;
    n + a[..a.len() - n]
        .iter()
        .rev()
        .zip(b[..b.len() - n].iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

pub(super) fn shared_last_lines(a: &str, b: &str) -> usize {
    let n = shared_suffix(a, b);
    let tail = &a.as_bytes()[a.len() - n..];
    // A byte match can start inside a token or a UTF-8 code point.
    tail.iter()
        .position(|&c| c == b'\n')
        .map_or(0, |i| n - i - 1)
}

// Only permit complete comment/blank lines. Never classify directives in
// comments as inert; lint and synthesis pragmas have observable effects.
fn trivia_change(before: &str, after: &str) -> Option<u32> {
    let (long, short) = if before.len() > after.len() {
        (before, after)
    } else {
        (after, before)
    };
    let mut offset = 0;
    let mut shared = 0;
    for (a, b) in long.split_inclusive('\n').zip(short.split_inclusive('\n')) {
        if a != b {
            break;
        }
        offset += a.len();
        shared += 1;
    }
    let extra = long[offset..].strip_suffix(&short[offset..])?;
    if !extra.ends_with('\n') || !trivia(extra) || extra.contains(['`', '\\']) {
        return None;
    }
    let lower = extra.to_ascii_lowercase();
    (![
        "pragma",
        "synthesis",
        "translate",
        "vericore",
        "lint",
        "synopsys",
        "full_case",
        "parallel_case",
    ]
    .iter()
    .any(|k| lower.contains(k)))
    .then_some(shared)
}

fn trivia(text: &str) -> bool {
    text.lines().all(|line| {
        let trimmed = line.trim();
        trimmed.is_empty() || trimmed.starts_with("//")
    })
}

// Replay complete, unchanged file directives before the isolated module.
// Conditional compilation spanning declarations and multiline macros require
// the original compilation unit.
fn preamble(text: &str) -> bool {
    text.lines().all(|line| {
        let line = line.trim();
        line.is_empty()
            || line.starts_with("//")
            || (!line.ends_with('\\')
                && !line.contains("/*")
                && matches!(
                    line.split_whitespace().next(),
                    Some("`define" | "`timescale" | "`default_nettype" | "`include" | "`undef")
                ))
    })
}

fn local_macros(text: &str) -> bool {
    // A macro *use* can be replayed. Never omit a directive that may change
    // the interpretation of another declaration.
    !text.contains('`')
        || text.split('`').skip(1).all(|tail| {
            let word = tail
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next();
            !matches!(
                word,
                Some(
                    "define"
                        | "undef"
                        | "undefineall"
                        | "include"
                        | "ifdef"
                        | "ifndef"
                        | "elsif"
                        | "else"
                        | "endif"
                        | "timescale"
                        | "default_nettype"
                        | "line"
                        | "pragma"
                        | "resetall"
                        | "celldefine"
                        | "endcelldefine"
                        | "begin_keywords"
                        | "end_keywords"
                        | "unconnected_drive"
                        | "nounconnected_drive"
                )
            )
        })
}

fn ends_module(text: &str) -> bool {
    text.lines().next_back().is_some_and(|line| {
        line.split("//")
            .next()
            .is_some_and(|code| code.trim_end().ends_with("endmodule"))
    })
}

impl VeriCoreDb {
    /// For edits inside one independent declaration, use its real line numbers and
    /// the indexed headers of its children. Fall back to the full compilation unit
    /// if text outside a module could affect name lookup or preprocessing.
    pub fn preview_module_edit(&self, path: &Path, text: &str) -> Option<ModulePreview> {
        self.preview_module_edit_cancellable(path, text, &AtomicBool::new(false))
    }

    /// Slang calls run to completion. Check for superseding input between stages.
    pub fn preview_module_edit_cancellable(
        &self,
        path: &Path,
        text: &str,
        cancelled: &AtomicBool,
    ) -> Option<ModulePreview> {
        let record = self.file_records.get(path)?;
        let summary = &record.summary;
        let original = self.file_contents.get(path)?;
        if (!self.header_buffers.is_empty() && text.contains('`'))
            || summary.module_spans.len() < 2
            || summary.module_spans.len() != summary.declared_modules.len()
            || !summary.declared_packages.is_empty()
            || !summary.referenced_packages.is_empty()
            || original == text
            || cancelled.load(Ordering::Acquire)
        {
            return None;
        }

        let mut lines = vec![0];
        lines.extend(original.match_indices('\n').map(|(idx, _)| idx + 1));
        lines.push(original.len());
        let first = summary.module_spans.first()?.start_line.checked_sub(1)? as usize;
        let prefix = original.get(..*lines.get(first)?)?;
        if !preamble(prefix) {
            return None;
        }
        let mut previous_end = prefix.len();
        let mut changed = None;
        for (span, stub) in summary.module_spans.iter().zip(&summary.module_stubs) {
            let start = *lines.get(span.start_line.checked_sub(1)? as usize)?;
            let end = *lines.get(span.end_line as usize)?;
            if !trivia(original.get(previous_end..start)?) {
                return None;
            }
            let block = original.get(start..end)?;
            if !block.trim_start().starts_with("module ")
                || !ends_module(block)
                || !local_macros(block)
            {
                return None;
            }
            previous_end = end;
            if changed.is_none() && text.get(start..end) != Some(block) {
                let suffix = &original[end..];
                let body = text
                    .strip_prefix(&original[..start])?
                    .strip_suffix(suffix)?;
                if !body.trim_start().starts_with("module ")
                    || !ends_module(body)
                    || !local_macros(body)
                    || (end < original.len() && !body.ends_with('\n'))
                {
                    return None;
                }
                changed = Some((span, stub, body));
            }
        }
        if !trivia(&original[previous_end..]) {
            return None;
        }
        let (span, stub, body) = changed?;
        // A new preprocessor use needs a known environment. Unknown uses
        // require normal compilation-unit diagnostics.
        if body.contains('`') && !prefix.contains('`') && self.config.defines.is_empty() {
            return None;
        }
        let name = &stub.module_name;
        // Slang attaches leading comments to the first rendered stub. Keep
        // these comments on the original first declaration only.
        let mut source = String::new();
        for line in prefix.split_inclusive('\n') {
            if span.start_line as usize > first + 1 && line.trim_start().starts_with("//") {
                source.push('\n');
            } else {
                source.push_str(line);
            }
        }
        source.push_str(&"\n".repeat((span.start_line as usize - 1).checked_sub(first)?));
        source.push_str(body);
        // An exact undo can already contain the complete elaboration of
        // this leaf. Use it for the transient view when diagnostics changed
        // and the full unit (including its ancestors) must be restored.
        if let Some(unit) = self.editor_undo(path, text)
            && unit.summary.diagnostics.is_empty()
            && let Some(ir) = unit.modules.get(name)
            && ir.instances.is_empty()
            && self
                .irs
                .get(name)
                .is_some_and(|old| old.diagnostics != ir.diagnostics)
            && let Some((_, end)) = unit
                .summary
                .module_stubs
                .iter()
                .zip(&unit.summary.module_spans)
                .find(|(m, _)| &m.module_name == name)
            && end.start_line == span.start_line
            && end.end_line as usize == source.lines().count()
            && ir.diagnostics.iter().all(|d| {
                d.span.file == end.file
                    && (end.start_line..=end.end_line).contains(&d.span.start_line)
            })
        {
            return Some(ModulePreview {
                previous: span.clone(),
                baseline: record.content_hash,
                candidate: None,
                end: end.clone(),
                line_delta: end.end_line as i32 - span.end_line as i32,
                trivia_after: None,
                source,
                ir: ir.clone(),
            });
        }
        let mut session = SlangSession::new().ok()?;
        if cancelled.load(Ordering::Acquire) {
            return None;
        }
        let dirs: Vec<_> = self.include_dir_strs.iter().map(String::as_str).collect();
        let defs: Vec<_> = self.config.defines.iter().map(String::as_str).collect();
        let parsed = session
            .upsert_file(&record.path_str, &source, &dirs, &defs)
            .ok()?;
        if cancelled.load(Ordering::Acquire)
            || parsed.declared_modules.as_slice() != std::slice::from_ref(name)
            || !parsed.referenced_packages.is_empty()
            || !parsed.declared_packages.is_empty()
            || parsed.module_spans.first()?.end_line as usize != source.lines().count()
        {
            return None;
        }
        let children: Vec<_> = parsed
            .instantiated_modules
            .iter()
            .filter(|child| *child != name)
            .filter_map(|child| self.module_stubs.get(child))
            .map(|stub| ChildStubInput {
                module_name: &stub.module_name,
                stub_text: &stub.stub_text,
                stub_text_hash: stub.stub_text_hash,
            })
            .collect();
        let mut ir = session
            .elaborate_module_sandbox(SandboxElabRequest {
                target_module: name,
                target_file: &record.path_str,
                package_files: &[],
                child_stubs: &children,
                param_overrides: &[],
            })
            .ok()?;
        if cancelled.load(Ordering::Acquire) {
            return None;
        }
        let end = parsed.module_spans.first()?;
        let delta = end.end_line as i32 - span.end_line as i32;
        // A line-dependent built-in (possibly hidden in a macro expansion)
        // or an included source requires a fresh compilation unit.
        let movable = delta == 0
            || (!original.contains("`__LINE__")
                && !prefix.contains("`include")
                && self.config.defines.iter().all(|d| !d.contains("`__LINE__"))
                && summary
                    .declared_modules
                    .iter()
                    .all(|m| self.irs.contains_key(m)));
        let trivia_after = (delta != 0 && movable)
            .then(|| trivia_change(original, text))
            .flatten();
        let stable = movable
            && end.start_line == span.start_line
            && parsed.module_stubs.as_slice() == std::slice::from_ref(stub)
            && summary.module_children.get(name) == parsed.module_children.get(name)
            && summary.diagnostics.is_empty()
            && parsed.diagnostics.is_empty()
            && self
                .irs
                .get(name)
                .is_some_and(|old| old.ilm == ir.ilm && old.diagnostics == ir.diagnostics)
            && self.dag.module_to_file.get(name).is_some_and(|p| p == path)
            // A parent in this compilation unit can carry its own diagnostics
            // at the child's source location. Preserve their hierarchy.
            && !summary.declared_modules.iter().filter(|m| *m != name)
                .filter_map(|m| self.irs.get(m)).flat_map(|m| &m.diagnostics)
                .any(|d| (span.start_line..=span.end_line).contains(&d.span.start_line))
            && !self
                .file_diagnostics(path)
                .any(|d| d.severity == super::DiagSeverity::Error)
            && !ir
                .diagnostics
                .iter()
                .any(|d| d.severity == super::DiagSeverity::Error);
        for diag in parsed.diagnostics {
            if !ir.diagnostics.contains(&diag) {
                ir.diagnostics.push(diag);
            }
        }
        self.filter_blackbox_diagnostics(&mut ir);
        Some(ModulePreview {
            previous: span.clone(),
            baseline: record.content_hash,
            candidate: stable.then(|| super::fnv1a_64(text.as_bytes())),
            end: end.clone(),
            line_delta: delta,
            trivia_after,
            source,
            ir,
        })
    }

    /// Reuse an isolated elaboration without installing its partial syntax tree.
    /// Lazily reload the complete text if a later elaboration needs that tree.
    pub fn commit_module_preview(
        &mut self,
        path: &Path,
        text: &str,
        preview: &ModulePreview,
    ) -> bool {
        let Some(hash) = preview.candidate else {
            return false;
        };
        let Some(record) = self.file_records.get_mut(path) else {
            return false;
        };
        if record.content_hash != preview.baseline
            || super::fnv1a_64(text.as_bytes()) != hash
            || preview.ir.source_file != record.path_str
        {
            return false;
        }
        let Some(span) = record
            .summary
            .module_spans
            .iter_mut()
            .find(|s| **s == preview.previous)
        else {
            return false;
        };
        if preview.line_delta != 0 {
            let shift = preview.shift();
            for (decl, stub) in record
                .summary
                .module_spans
                .iter_mut()
                .zip(&mut record.summary.module_stubs)
            {
                let name = &stub.module_name;
                if name == &preview.ir.module_name {
                    *decl = preview.end.clone();
                    continue;
                }
                shift.apply(decl);
                for port in &mut stub.ports {
                    shift.apply(&mut port.span);
                }
                if let Some(stored) = self.module_stubs.get_mut(name) {
                    stored.stub = stub.clone();
                }
                if let Some(ir) = self.irs.get_mut(name) {
                    ir.relocate(shift);
                    self.ilms.insert(name.clone(), ir.ilm.clone());
                }
                self.cached_diagnostics.remove(name);
            }
            self.specialized_irs
                .retain(|(name, _), _| !record.summary.declared_modules.contains(name));
        } else {
            *span = preview.end.clone();
        }
        self.previous_unit = None;
        record.content_hash = hash;
        record.summary.content_hash = hash;
        self.file_contents.insert(path.to_owned(), text.to_owned());
        self.main_session_files.remove(path);
        self.unsaved_files.insert(path.to_owned());
        self.leaf_layout = None;
        let name = &preview.ir.module_name;
        self.specialized_irs.retain(|(m, _), _| m != name);
        self.cached_diagnostics.remove(name);
        if self.irs.get(name) != Some(&preview.ir) {
            self.irs.insert(name.clone(), preview.ir.clone());
        }
        true
    }
}

fn simple_items(line: &str) -> bool {
    let code = line.trim();
    code.is_empty()
        || (code.ends_with(';')
            && code.split_terminator(';').all(|item| {
                matches!(
                    item.split_whitespace().next(),
                    Some("wire" | "logic" | "assign" | "reg")
                )
            }))
}

// A range replacement can include two distant edits. Walk back from the
// last edited line in each revision and omit only byte-identical whole
// items between them. Return both offsets because a paste can shift lines.
fn middle_gap(
    original: &str,
    text: &str,
    header: usize,
    tail: usize,
) -> Option<(usize, usize, usize)> {
    let before_last = |src: &str| Some(src.get(..src.len() - tail)?.rfind('\n')? + 1);
    let old_end = before_last(original)?;
    let end = before_last(text)?;
    let old = original.get(header..old_end)?;
    let new = text.get(header..end)?;
    let shared = old
        .split_inclusive('\n')
        .rev()
        .zip(new.split_inclusive('\n').rev())
        .take_while(|(a, b)| a == b)
        .map(|(line, _)| line.len())
        .sum::<usize>();
    // Keep the first unchanged item as lookahead for the earlier edit.
    let keep = text[end - shared..end].find('\n')? + 1;
    let len = shared - keep;
    let start = end - len;
    let old_start = old_end - len;
    let old_head = &original[header..old_start];
    if old_head.contains(['`', '"', '\\'])
        || old_head.contains("/*")
        || old_head.contains("//")
        || !old_head.lines().all(simple_items)
        || !text[header..start].lines().all(simple_items)
    {
        return None;
    }
    Some((start, end, old_start))
}

/// Editor compilation prepared away from the database owner. It cannot
/// mutate the live DAG, IR or caches until the owner accepts its generation.
pub struct PreparedEdit {
    pub(super) baseline: u64,
    pub(super) summary: super::FileParseSummary,
    pub(super) modules: std::collections::BTreeMap<String, ModuleIr>,
}

impl PreparedEdit {
    /// An ordered, complete file is required for file-scoped scans. A
    /// partial dependency cone must be combined with the live siblings first.
    pub fn complete_modules(&self) -> Option<Vec<&ModuleIr>> {
        (self.modules.len() == self.summary.declared_modules.len())
            .then(|| self.modules.values().collect())
    }
}

impl VeriCoreDb {
    /// A large single declaration has no sibling that can be isolated.
    /// Only preview a bounded window ending at an unchanged module item.
    /// No partial tree or speculative IR ever enters the DB.
    pub fn large_single_module(&self, path: &Path, text: &str) -> Option<&str> {
        let rec = self.file_records.get(path)?;
        let [name] = rec.summary.declared_modules.as_slice() else {
            return None;
        };
        (text.len() >= 64 * 1024
            && (self.header_buffers.is_empty() || !text.contains('`'))
            && rec.summary.declared_packages.is_empty()
            && rec.summary.referenced_packages.is_empty()
            && self.dag.module_to_file.get(name).is_some_and(|p| p == path)
            && self.file_content(path)? != text)
            .then_some(name)
    }

    pub fn preview_window(
        &self,
        path: &Path,
        text: &str,
    ) -> Option<(String, Vec<super::Diagnostic>)> {
        let target = self.large_single_module(path, text)?;
        let original = self.file_content(path)?;
        // Use a real following item as lookahead, so a missing semicolon
        // points at the same location as in a complete parse. Reject context
        // whose interpretation could depend on omitted tokens.
        let tail = shared_suffix(original, text);
        let boundary = text.len() - tail;
        let rest = text.get(boundary..)?;
        let lookahead = rest.split_once('\n')?.1;
        let mut end = text.len() - lookahead.len();
        for line in lookahead.split_inclusive('\n') {
            end += line.len();
            if line.trim_end().ends_with(';') {
                break;
            }
        }
        let prefix = text.get(..end)?;
        if end >= text.len()
            || !prefix.trim_end().ends_with(';')
            || !prefix.trim_start().starts_with("module ")
            || text.contains('`')
            || prefix.contains('"')
            || prefix.contains('\\')
            || (prefix.contains('/') && (prefix.contains("/*") || prefix.contains("//")))
            || text.contains("import ")
        {
            return None;
        }
        // For edits far below the header, elide only whole, unchanged
        // declarations. Preserve newlines so Slang keeps real coordinates.
        const WINDOW: usize = 32 * 1024;
        let mut source = String::new();
        let mut skipped = "";
        let mut omitted_lines = 0..0;
        let mut before_gap = 0;
        if end > WINDOW {
            let header_end = prefix.find(';')? + 1;
            let header_end = header_end + prefix[header_end..].find('\n')? + 1;
            let shared = shared_prefix(original, text);
            let start = prefix.get(..shared.min(boundary))?.rfind('\n')? + 1;
            if start < header_end {
                return None;
            }
            let (gap, resume, old_gap) = if end - start + header_end <= WINDOW {
                (header_end, start, header_end)
            } else {
                middle_gap(original, text, header_end, tail)?
            };
            if end - resume + gap > WINDOW {
                return None;
            }
            skipped = &prefix[gap..resume];
            source.push_str(&prefix[..gap]);
            before_gap = source.lines().count() as u32;
            let first = original[..old_gap].lines().count() as u32 + 1;
            let count = skipped.lines().count();
            omitted_lines = first..first + count as u32;
            if !self
                .leaf_layout
                .as_ref()
                .is_some_and(|layout| layout.simple_gap(target, omitted_lines.end))
                && !skipped.lines().all(simple_items)
            {
                return None;
            }
            source.extend(std::iter::repeat_n('\n', count));
            source.push_str(&prefix[resume..]);
        } else {
            source.push_str(prefix);
        }
        source.push_str("endmodule\n");
        let file = path.to_str()?;
        let mut session = SlangSession::new().ok()?;
        let parsed = session.upsert_file(file, &source, &[], &[]).ok()?;
        if parsed.declared_modules != [target]
            || !parsed.instantiated_modules.is_empty()
            || !parsed.referenced_packages.is_empty()
        {
            return None;
        }
        let stop = source.lines().count().saturating_sub(1) as u32;
        let mut errors: Vec<_> = parsed
            .diagnostics
            .into_iter()
            .filter(|d| d.severity == super::DiagSeverity::Error)
            .collect();
        if errors.iter().any(|d| d.span.start_line > stop) {
            return None;
        }
        if errors.is_empty() {
            let ir = session
                .elaborate_module_sandbox(SandboxElabRequest {
                    target_module: target,
                    target_file: file,
                    package_files: &[],
                    child_stubs: &[],
                    param_overrides: &[],
                })
                .ok()?;
            // Later declarations can resolve names. Do not report a missing
            // name when the omitted part could contain its definition.
            let mut unresolved = std::collections::BTreeSet::new();
            for d in ir
                .diagnostics
                .into_iter()
                .filter(|d| d.severity == super::DiagSeverity::Error)
            {
                if d.span.start_line > stop {
                    return None;
                }
                let ident = d.message.split('\'').nth(1)?;
                // A nearby spelling in the window changes Slang's diagnostic
                // code. Check the original name, never the suggested one.
                match d.code.as_str() {
                    "UndeclaredIdentifier"
                        if !text[end..].contains(ident) && !skipped.contains(ident) =>
                    {
                        errors.push(d)
                    }
                    "UndeclaredIdentifier" | "TypoIdentifier" => {
                        // An earlier use cannot rely on a later, omitted declaration.
                        if d.span.start_line <= before_gap {
                            return None;
                        }
                        unresolved.insert(ident.to_owned());
                    }
                    _ => return None,
                }
            }
            if !unresolved.is_empty() {
                // A truncated window omits earlier declarations. Only suppress
                // its artificial missing-name errors when the accepted IR
                // locates those nets in the byte-identical omitted lines of the old revision.
                // Never rely on a name merely appearing in a use or comment.
                if omitted_lines.is_empty() {
                    return None;
                }
                let previous = self.irs.get(target)?;
                for net in &previous.nets {
                    if omitted_lines.contains(&net.span.start_line)
                        && net.span.file == previous.span.file
                    {
                        unresolved.remove(&net.name);
                        if unresolved.is_empty() {
                            break;
                        }
                    }
                }
                if !unresolved.is_empty() {
                    return None;
                }
            }
        }
        Some((source, errors))
    }

    /// Recover a complete editor revision by exact source equality. Its IR is
    /// moved to the worker and goes through the usual acceptance and lint path.
    fn editor_undo(&self, path: &Path, text: &str) -> Option<&PreparedEdit> {
        let (source, edit) = self.previous_unit.as_ref()?;
        let current = self.file_records.get(path)?;
        if source != text
            || edit.summary.path != current.path_str
            || edit.baseline != current.content_hash
        {
            return None;
        }
        Some(edit)
    }

    pub fn take_editor_undo(&mut self, path: &Path, text: &str) -> Option<PreparedEdit> {
        self.editor_undo(path, text)?;
        self.previous_unit.take().map(|(_, edit)| edit)
    }

    /// Evict a missed undo entry. The caller can drop the opaque allocation
    /// on its existing compilation worker instead of blocking the editor.
    pub fn retire_editor_history(&mut self) -> impl Send + 'static {
        self.previous_unit.take()
    }

    /// Prepare the full compilation unit corresponding to an isolated preview.
    pub fn prepare_editor_edit(
        &self,
        path: &Path,
        text: String,
        preview: &ModulePreview,
    ) -> Option<impl FnOnce(&AtomicBool) -> Option<PreparedEdit> + Send + 'static> {
        self.prepare_editor_unit(path, text, &preview.ir.module_name, None)
    }

    /// The worker owns the Slang session. Send syntax errors before
    /// elaborating the exact same tree, without crossing the FFI with it.
    pub fn prepare_editor_unit(
        &self,
        path: &Path,
        text: String,
        target: &str,
        early: Option<std::sync::mpsc::Sender<Vec<super::Diagnostic>>>,
    ) -> Option<impl FnOnce(&AtomicBool) -> Option<PreparedEdit> + Send + 'static> {
        let record = self.file_records.get(path)?;
        let old = record.summary.clone();
        let baseline = record.content_hash;
        let target = target.to_owned();
        let task = self.prepare_parallel_elab_task(&target, path).ok()?;
        if !task.package_files.is_empty() {
            return None;
        }
        let dirs = self.include_dir_strs.clone();
        let defs = self.config.defines.clone();
        let mut affected = std::collections::BTreeSet::new();
        let mut work = vec![target];
        while let Some(name) = work.pop() {
            if affected.insert(name.clone())
                && let Some(parents) = self.dag.parents.get(&name)
            {
                work.extend(
                    parents
                        .iter()
                        .filter(|m| old.declared_modules.contains(m))
                        .cloned(),
                );
            }
        }
        let movable = !text.contains("`__LINE__")
            && !text.contains("`include")
            && !defs.iter().any(|s| s.contains("`__LINE__"));
        let jobs = match self.config.jobs {
            0 => std::thread::available_parallelism().map_or(1, usize::from),
            n => n,
        }
        .min(4);
        Some(move |cancelled: &AtomicBool| {
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            let mut session = SlangSession::new().ok()?;
            let dirs: Vec<_> = dirs.iter().map(String::as_str).collect();
            let defs: Vec<_> = defs.iter().map(String::as_str).collect();
            let summary = session
                .upsert_file(&task.target_path_str, &text, &dirs, &defs)
                .ok()?;
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            if let Some(tx) = early
                && summary
                    .diagnostics
                    .iter()
                    .any(|d| d.severity == super::DiagSeverity::Error)
            {
                let _ = tx.send(summary.diagnostics.clone());
            }
            if old.declared_modules != summary.declared_modules
                || summary.instantiated_modules != old.instantiated_modules
                || !summary.declared_packages.is_empty()
                || !summary.referenced_packages.is_empty()
            {
                return None;
            }
            let local = movable
                && old.diagnostics.is_empty()
                && summary.diagnostics.is_empty()
                && old.module_children == summary.module_children
                && old.module_stubs.len() == summary.module_stubs.len()
                && old
                    .module_stubs
                    .iter()
                    .zip(&summary.module_stubs)
                    .all(|(a, b)| {
                        a.module_name == b.module_name
                            && a.raw_header_sv.is_some()
                            && a.raw_header_sv == b.raw_header_sv
                    });
            let children: Vec<_> = task
                .child_stubs
                .iter()
                .map(|(module_name, stub_text, hash)| ChildStubInput {
                    module_name,
                    stub_text,
                    stub_text_hash: *hash,
                })
                .collect();
            let names: Vec<_> = summary
                .declared_modules
                .iter()
                .filter(|name| !local || affected.contains(*name))
                .collect();
            // Interleave ancestors of different depths. Keep a single parse
            // per lane and stop between calls into the non-interruptible FFI.
            let lanes = jobs.min((names.len() / 4).max(1));
            let run = |session: &mut SlangSession, lane| {
                let mut modules = std::collections::BTreeMap::new();
                for name in names.iter().skip(lane).step_by(lanes).copied() {
                    if cancelled.load(Ordering::Acquire) {
                        return None;
                    }
                    let ir = session
                        .elaborate_module_sandbox(SandboxElabRequest {
                            target_module: name,
                            target_file: &task.target_path_str,
                            package_files: &[],
                            child_stubs: &children,
                            param_overrides: &[],
                        })
                        .ok()?;
                    modules.insert(name.clone(), ir);
                }
                Some(modules)
            };
            let modules = std::thread::scope(|scope| {
                let mut workers = Vec::new();
                for lane in 1..lanes {
                    let compile = || {
                        if cancelled.load(Ordering::Acquire) {
                            return None;
                        }
                        let mut session = SlangSession::new().ok()?;
                        session
                            .upsert_file(&task.target_path_str, &text, &dirs, &defs)
                            .ok()?;
                        Some(session)
                    };
                    let run = &run;
                    workers.push(
                        std::thread::Builder::new()
                            .name("vericore-ancestor".into())
                            .spawn_scoped(scope, move || run(&mut compile()?, lane))
                            .ok()?,
                    );
                }
                let mut modules = run(&mut session, 0)?;
                for worker in workers {
                    modules.extend(worker.join().ok()??);
                }
                Some(modules)
            })?;
            Some(PreparedEdit {
                baseline,
                summary,
                modules,
            })
        })
    }

    pub fn accept_editor_edit(
        &mut self,
        path: &Path,
        text: &str,
        prepared: PreparedEdit,
        persist: bool,
    ) -> Result<super::EditReport, super::DbError> {
        self.apply_edit(path, text, persist, None, Some(prepared))
    }
}
