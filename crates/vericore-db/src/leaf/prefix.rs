//! An insertion or deletion before a long unchanged suffix of a scalar
//! leaf. Compile the entire new prefix, including all of its declarations.
//! The suffix is reusable only if its references still bind to the same IDs.
use super::{Binding, Kind, LeafEdit, LeafLayout, assignment, compile, ident, render};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use vericore_ir::{ModuleIr, SourceSpan};

pub(super) struct Window<'a> {
    prefix: &'a str,
    before: u32,
    after: u32,
    rows: BTreeMap<u32, String>,
}

pub(super) struct Prefix {
    before: u32,
    delta: i32,
    old_drivers: usize,
    old_loads: usize,
    old_symbols: usize,
    old_refs: usize,
    old_nets: usize,
    ir: ModuleIr,
    bindings: HashMap<String, Binding>,
}

impl<'a> Window<'a> {
    pub(super) fn find(old: &str, new: &'a str) -> Option<Self> {
        // Align from the end. Independent RHS changes beyond the moved
        // block use the same checked Slang slice as a nonstructural edit.
        let tail = crate::preview::shared_last_lines(old, new);
        let (mut left, mut right) = (old.len() - tail, new.len() - tail);
        let mut suffix = 0;
        let mut changed = Vec::new();
        for (a, b) in old[..left]
            .split_inclusive('\n')
            .rev()
            .zip(new[..right].split_inclusive('\n').rev())
        {
            if a != b {
                if changed.len() >= 32 || !super::same_lhs(a, b) {
                    break;
                }
                changed.push((suffix, b.strip_suffix('\n')?));
            }
            left -= a.len();
            right -= b.len();
            suffix += 1;
        }
        let (prior, prefix) = (&old[..left], &new[..right]);
        if prefix.len().max(prior.len()) > 32 * 1024 || !prefix.is_ascii() {
            return None;
        }
        let (header, body) = prefix.split_once(';')?;
        let (original, _) = prior.split_once(';')?;
        let before = prior.lines().count() as u32;
        let after = prefix.lines().count() as u32;
        if header != original
            || before == after
            || (suffix == 0 && tail == 0)
            || !body.lines().all(|raw| {
                let line = raw.trim();
                line.is_empty()
                    || line
                        .strip_prefix("wire ")
                        .and_then(|s| s.strip_suffix(';'))
                        .is_some_and(|s| ident(s.trim()))
                    || assignment(line).is_some_and(|(_, rhs, _)| super::operands(rhs).all(ident))
            })
        {
            return None;
        }
        let rows = changed
            .into_iter()
            .map(|(offset, line)| (before + suffix - offset, line.to_owned()))
            .collect();
        Some(Self {
            prefix,
            before,
            after,
            rows,
        })
    }

    pub(super) fn prepare(
        self,
        old: &ModuleIr,
        layout: &LeafLayout,
        source: &str,
        text: &str,
    ) -> Option<LeafEdit> {
        let Self {
            prefix,
            before,
            after,
            rows,
        } = self;
        let delta = after as i32 - before as i32;
        if layout
            .processes
            .first_key_value()
            .is_some_and(|(&line, _)| line <= before)
        {
            return None;
        }
        let processes: BTreeMap<_, _> = layout
            .processes
            .iter()
            .chain(&rows)
            .map(|(&line, raw)| (line.saturating_add_signed(delta), raw.clone()))
            .collect();
        let preview = render(prefix.strip_suffix('\n')?, &processes)?;
        if preview.len() > 32 * 1024 {
            return None;
        }
        let unit = format!("{prefix}endmodule\n");
        let edits = if rows.is_empty() {
            None
        } else {
            let slice = layout.slice(old, source, text, rows)?;
            if slice.source.len() + unit.len() > 32 * 1024 {
                return None;
            }
            Some(slice.compile()?)
        };
        let mut ir = compile(&old.source_file, &old.module_name, &unit)?;
        if ir.ilm.ports != old.ilm.ports || ir.span != old.span {
            return None;
        }
        // Outputs are necessarily driven outside the isolated prefix.
        ir.diagnostics.retain(|d| d.code != "UndrivenPort");
        let region = LeafLayout::build(&ir, &unit)?;
        let internal = |b: &Binding| matches!(b.kind, Kind::Wire | Kind::Assigned);
        let old_drivers = old.drivers.partition_point(|d| d.span.start_line <= before);
        let old_nets = old.nets.partition_point(|n| n.span.start_line <= before);
        let old_symbols = old.symbols.partition_point(|s| s.span.start_line <= before);
        let old_loads = old.loads.partition_point(|l| l.span.start_line <= before);
        let old_refs = old
            .references
            .partition_point(|r| r.span.start_line <= before);
        // Every prefix net except the header ports must be driven exactly
        // once inside the prefix. No suffix assignment can be its driver.
        if !region.processes.is_empty()
            || !region.registered_outputs
            || old_nets != old_drivers + old.ilm.ports.len()
            || old.drivers[..old_drivers].iter().any(|d| {
                !layout
                    .bindings
                    .get(&d.target_net)
                    .is_some_and(|b| b.line <= before && internal(b))
            })
            || old.symbols[..old_symbols]
                .iter()
                .any(|s| s.span.start_line > before)
            || old.symbols[old_symbols..]
                .iter()
                .any(|s| s.span.start_line <= before)
        {
            return None;
        }

        let mut bindings = region.bindings;
        if bindings
            .keys()
            .any(|name| layout.bindings.get(name).is_some_and(|b| b.line > before))
        {
            return None;
        }
        let mut prior_reads = HashMap::<&str, usize>::new();
        for load in &old.loads[..old_loads] {
            *prior_reads.entry(&load.source_net).or_default() += 1;
        }
        for net in &old.nets[..old_nets] {
            let b = layout.bindings.get(&net.name)?;
            let remaining = edits
                .as_ref()
                .and_then(|e| e.counts.get(&net.name))
                .copied()
                .unwrap_or(b.reads)
                .checked_sub(*prior_reads.get(net.name.as_str()).unwrap_or(&0))?;
            if let Some(new) = bindings.get_mut(&net.name) {
                if b.symbols.iter().zip(new.symbols).any(|(&a, n)| {
                    (a == 0) != (n == 0)
                        || (a > 0
                            && old.symbols[a as usize - 1].id != ir.symbols[n as usize - 1].id)
                }) {
                    return None;
                }
                new.reads += remaining;
                new.control = b.control;
            } else if remaining != 0 || b.control {
                return None;
            }
        }

        // Keep only genuinely unused prefix declarations. Diagnostics
        // produced by the unchanged suffix move by the same line delta.
        let by_pos: HashMap<_, _> = bindings.values().map(|b| ((b.line, b.col), b)).collect();
        let mut diagnostics = Vec::new();
        for d in ir.diagnostics.drain(..) {
            let b = by_pos.get(&(d.span.start_line, d.span.start_col))?;
            if b.reads == 0 && !b.control && b.kind != Kind::Output {
                diagnostics.push(d);
            }
        }
        for d in edits.as_ref().map_or(&old.diagnostics, |e| &e.diagnostics) {
            if d.span.start_line > before {
                let mut moved = d.clone();
                shift(&mut moved.span, delta);
                diagnostics.push(moved);
            }
        }
        let prefix = Prefix {
            before,
            delta,
            old_drivers,
            old_nets,
            old_symbols,
            old_loads,
            old_refs,
            ir,
            bindings,
        };
        let mut edit = edits.unwrap_or_else(|| LeafEdit {
            stamp: layout.stamp.clone(),
            module: old.module_name.clone(),
            file: old.source_file.clone(),
            before: source.to_owned(),
            after: text.to_owned(),
            preview: String::new(),
            prefix: None,
            changes: Vec::new(),
            counts: BTreeMap::new(),
            symbols: Vec::new(),
            internal_only: false,
            registered_outputs: layout.registered_outputs,
            diagnostics: Vec::new(),
        });
        edit.preview = preview;
        edit.prefix = Some(Box::new(prefix));
        edit.internal_only = false;
        edit.diagnostics = diagnostics;
        Some(edit)
    }
}

fn shift(span: &mut SourceSpan, delta: i32) {
    span.start_line = span.start_line.saturating_add_signed(delta);
    span.end_line = span.end_line.saturating_add_signed(delta);
}

impl Prefix {
    pub(super) fn read_counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.bindings
            .iter()
            .map(|(name, b)| (name.as_str(), b.reads))
    }

    pub(super) fn shift(&self) -> vericore_ir::span::LineShift<'_> {
        vericore_ir::span::LineShift {
            file: &self.ir.span.file,
            canonical: &self.ir.source_file,
            after: self.before,
            delta: self.delta,
        }
    }

    pub(super) fn fits(&self, ir: &ModuleIr, navigation: bool) -> bool {
        self.old_nets <= ir.nets.len()
            && self.old_drivers <= ir.drivers.len()
            && self.old_loads <= ir.loads.len()
            && (self.old_drivers == self.ir.drivers.len()
                || ir.drivers[self.old_drivers..]
                    .iter()
                    .all(|d| d.driver_hier.contains('@')))
            && (!navigation
                || (self.old_symbols <= ir.symbols.len() && self.old_refs <= ir.references.len()))
    }

    pub(super) fn apply(&self, ir: &mut ModuleIr, navigation: bool) {
        let new = &self.ir;
        ir.nets.splice(..self.old_nets, new.nets.iter().cloned());
        for n in &mut ir.nets[new.nets.len()..] {
            shift(&mut n.span, self.delta);
        }
        ir.drivers
            .splice(..self.old_drivers, new.drivers.iter().cloned());
        ir.loads.splice(..self.old_loads, new.loads.iter().cloned());
        let mut loads = ir.loads[new.loads.len()..].iter_mut().peekable();
        for (i, drv) in ir.drivers.iter_mut().enumerate().skip(new.drivers.len()) {
            // The layout checked that every statement has one consecutive
            // @id and all its reads occupy the same line and use that id.
            let label = &mut drv.driver_hier;
            if new.drivers.len() != self.old_drivers {
                label.truncate(label.rfind('@').expect("verified statement label") + 1);
                write!(label, "{}", i + 1).expect("writing to a string");
            }
            while loads
                .peek()
                .is_some_and(|l| l.span.start_line == drv.span.start_line)
            {
                let load = loads.next().unwrap();
                shift(&mut load.span, self.delta);
                if new.drivers.len() != self.old_drivers {
                    load.consumer.clone_from(label);
                }
            }
            shift(&mut drv.span, self.delta);
        }
        if navigation {
            ir.references
                .splice(..self.old_refs, new.references.iter().cloned());
            ir.symbols
                .splice(..self.old_symbols, new.symbols.iter().cloned());
            for r in &mut ir.references[new.references.len()..] {
                shift(&mut r.span, self.delta);
            }
            for s in &mut ir.symbols[new.symbols.len()..] {
                shift(&mut s.span, self.delta);
            }
        }
    }

    pub(super) fn install(&self, layout: &mut LeafLayout, span: &mut SourceSpan) {
        span.end_line = span.end_line.saturating_add_signed(self.delta);
        let moved = self.ir.symbols.len() as i32 - self.old_symbols as i32;
        layout.bindings.retain(|_, b| {
            if b.line <= self.before {
                return false;
            }
            b.line = b.line.saturating_add_signed(self.delta);
            for index in &mut b.symbols {
                if *index != 0 {
                    *index = index.saturating_add_signed(moved);
                }
            }
            true
        });
        layout.bindings.extend(self.bindings.clone());
        layout.processes = std::mem::take(&mut layout.processes)
            .into_iter()
            .map(|(line, raw)| (line.saturating_add_signed(self.delta), raw))
            .collect();
    }
}
