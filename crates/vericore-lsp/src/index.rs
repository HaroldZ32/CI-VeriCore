//! Global cross-module symbol, port-binding, and package index for native LSP 3.17.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use vericore_db::VeriCoreDb;
use vericore_ir::{
    ClkRstRole, LintIlm, LogicValueKind, ModuleIr, PortDirection, SourceSpan, SymbolDef,
    SymbolKind, SymbolRef,
};

// Slang can report workspace-relative spans for an absolute source path.
// Accept that spelling only after checking the same canonical key used to
// index the file. Resolve once per module, never once per reference. Spans
// in included files or from line directives must use the full update path.
fn module_local_spans(ir: &ModuleIr, old: &ModuleIr) -> bool {
    let alias = &ir.span.file;
    if alias != &ir.source_file
        && normalize_file_key(Path::new(alias)) != normalize_file_key(Path::new(&ir.source_file))
    {
        return false;
    }
    let local = |span: &SourceSpan| span.file == *alias || span.file == ir.source_file;
    ir.symbols
        .iter()
        .chain(&old.symbols)
        .all(|s| local(&s.span))
        && ir
            .references
            .iter()
            .chain(&old.references)
            .all(|r| local(&r.span))
}

// A file may contain siblings before and after the edited module. Both
// file indexes append a module's entries as one contiguous group.
fn module_range<T>(
    items: &[T],
    count: usize,
    belongs: impl Fn(&T) -> bool,
) -> Option<std::ops::Range<usize>> {
    let start = items.iter().position(&belongs)?;
    let end = start + count;
    items
        .get(start..end)?
        .iter()
        .all(belongs)
        .then_some(start..end)
}

fn owns_file_refs(
    modules: Option<&Vec<String>>,
    sites: Option<&Vec<(String, SymbolRef)>>,
    old: &ModuleIr,
) -> bool {
    modules.is_some_and(|names| names.len() == 1 && names[0] == old.module_name)
        && sites.is_some_and(|refs| {
            refs.len() == old.references.len()
                && refs.iter().all(|(owner, _)| owner == &old.module_name)
        })
}

// An expression can gain or lose operands near the top of a large module.
// Compare the suffix aligned from the end so its reads are not treated as
// thousands of removals and insertions.
fn changed_range<T: PartialEq>(
    old: &[T],
    new: &[T],
) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let tail = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    (prefix..old.len() - tail, prefix..new.len() - tail)
}

// Resynchronize contiguous records after an insertion or deletion. Reuse
// existing strings on both sides of the edit, including statement labels
// whose sequence number changed. Stop at the first unmatched payload.
fn reconcile<T: Clone + PartialEq>(
    old: &mut Vec<T>,
    new: &[T],
    mut refresh: impl FnMut(&mut T, &T),
) {
    let first = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let mut tail = 0;
    for (a, b) in old[first..].iter_mut().rev().zip(new[first..].iter().rev()) {
        refresh(a, b);
        if a != b {
            break;
        }
        tail += 1;
    }
    old.splice(
        first..old.len() - tail,
        new[first..new.len() - tail].iter().cloned(),
    );
}

fn coordinates(old: &mut SourceSpan, new: &SourceSpan) {
    old.start_line = new.start_line;
    old.end_line = new.end_line;
    old.start_col = new.start_col;
    old.end_col = new.end_col;
}

#[derive(Default)]
struct SymbolInfo {
    direction: Option<PortDirection>,
    signed: Option<bool>,
    logic: Option<LogicValueKind>,
    role: Option<ClkRstRole>,
    drivers: usize,
    reads: usize,
    first: Option<usize>,
}

impl SymbolInfo {
    fn declarations(ir: &ModuleIr, nets: usize) -> HashMap<&str, Self> {
        let mut by_name = HashMap::<&str, Self>::with_capacity(nets + ir.ilm.ports.len());
        for net in &ir.nets[..nets] {
            let info = by_name.entry(&net.name).or_default();
            info.signed = Some(net.is_signed);
            info.logic = Some(net.logic_kind);
        }
        for port in &ir.ilm.ports {
            let info = by_name.entry(&port.name).or_default();
            info.direction = Some(port.direction);
            info.signed = Some(port.is_signed);
            info.logic = Some(port.logic_kind);
        }
        for role in &ir.ilm.clock_reset_roles {
            by_name.entry(&role.port_name).or_default().role = Some(role.role);
        }
        by_name
    }

    fn collect(ir: &ModuleIr) -> HashMap<&str, Self> {
        let mut by_name = Self::declarations(ir, ir.nets.len());
        for d in &ir.drivers {
            by_name.entry(&d.target_net).or_default().drivers += 1;
        }
        for l in &ir.loads {
            by_name.entry(&l.source_net).or_default().reads += 1;
        }
        for (i, sym) in ir.symbols.iter().enumerate() {
            by_name.entry(&sym.name).or_default().first.get_or_insert(i);
        }
        by_name
    }

    fn indexed(&self, module: &str, def: &SymbolDef) -> IndexedSymbol {
        IndexedSymbol {
            module_name: module.to_owned(),
            def: def.clone(),
            port_direction: self.direction,
            is_signed: self.signed,
            logic_kind: self.logic,
            clk_rst_role: self.role,
            driver_count: self.drivers,
            load_count: self.reads,
        }
    }

    fn refresh(&self, item: &mut IndexedSymbol, def: &SymbolDef) {
        coordinates(&mut item.def.span, &def.span);
        if item.def != *def {
            item.def.clone_from(def);
        }
        item.driver_count = self.drivers;
        item.load_count = self.reads;
        item.port_direction = self.direction;
        item.is_signed = self.signed;
        item.logic_kind = self.logic;
        item.clk_rst_role = self.role;
    }
}

/// Enriched metadata for a single symbol inside a module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedSymbol {
    pub module_name: String,
    pub def: SymbolDef,
    pub port_direction: Option<PortDirection>,
    pub is_signed: Option<bool>,
    pub logic_kind: Option<LogicValueKind>,
    pub clk_rst_role: Option<ClkRstRole>,
    pub driver_count: usize,
    pub load_count: usize,
}

/// Cross-module reference to a child module's port inside a parent instantiation (`.port(...)`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortBindingSite {
    pub parent_module: String,
    pub instance_name: String,
    pub child_module: String,
    pub port_name: String,
    /// Exact span covering the `.port_name` identifier inside the parent source file.
    pub port_name_span: SourceSpan,
    pub expr_span: SourceSpan,
}

/// Exported declaration inside a SystemVerilog `package`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageExport {
    pub package_name: String,
    pub name: String,
    pub kind: SymbolKind,
    pub detail: String,
    pub span: SourceSpan,
}

/// Global inverted index synchronized from [`VeriCoreDb`] for O(1) LSP queries.
#[derive(Clone, Debug, Default)]
pub struct SymbolIndex {
    pub module_spans: BTreeMap<String, SourceSpan>,
    pub module_files: BTreeMap<String, PathBuf>,
    pub ilms: BTreeMap<String, LintIlm>,
    pub irs: BTreeMap<String, ModuleIr>,
    /// `(module_name, symbol_name)` -> enriched symbol record.
    pub symbols: BTreeMap<(String, String), IndexedSymbol>,
    /// `canonical_file_str` -> symbols declared in that file.
    pub file_symbols: BTreeMap<String, Vec<IndexedSymbol>>,
    /// `canonical_file_str` -> module names declared in that file.
    pub file_modules: BTreeMap<String, Vec<String>>,
    /// `canonical_file_str` -> references occurring in that file (tagged with enclosing module).
    pub file_refs: BTreeMap<String, Vec<(String, SymbolRef)>>,
    /// `(child_module, port_name)` -> all `.port(...)` binding sites in parent modules.
    pub port_bindings: BTreeMap<(String, String), Vec<PortBindingSite>>,
    /// `child_module` -> all instantiation sites in parent modules.
    pub module_instantiations: BTreeMap<String, Vec<SourceSpan>>,
    /// `package_name` -> exported types/parameters/localparams.
    pub package_exports: BTreeMap<String, Vec<PackageExport>>,
    /// Latest known source text per file (used for port-name span resolution & completion).
    pub file_texts: BTreeMap<String, String>,
}

impl SymbolIndex {
    /// Rebuilds the index from `db` and optional in-memory dirty file buffers (`open_buffers`).
    pub fn build_from_db(
        db: &mut VeriCoreDb,
        open_buffers: &BTreeMap<PathBuf, String>,
    ) -> Result<Self, vericore_db::DbError> {
        let mut index = Self::default();

        // Populate file text cache (prefer open editor buffers over disk).
        for path in db.file_paths() {
            let key = normalize_file_key(&path);
            if let Some(buf) = open_buffers.get(&path) {
                index.file_texts.insert(key, buf.clone());
            } else if let Ok(disk) = fs::read_to_string(&path) {
                index.file_texts.insert(key, disk);
            }
        }
        for (path, text) in open_buffers {
            let key = normalize_file_key(path);
            index.file_texts.insert(key, text.clone());
        }

        // Ensure every module in the DAG has an elaborated `ModuleIr` for complete navigation.
        let all_modules: Vec<String> = db.dag().modules.iter().cloned().collect();
        for mod_name in &all_modules {
            let _ = db.ensure_ir(mod_name)?;
        }

        index.ilms = db.all_ilms().clone();
        let irs_snapshot = db.all_irs().clone();

        for (mod_name, file_path) in &db.dag().module_to_file {
            index
                .module_files
                .insert(mod_name.clone(), file_path.clone());
            let file_key = normalize_file_key(file_path);
            index
                .file_modules
                .entry(file_key)
                .or_default()
                .push(mod_name.clone());
        }

        // Index per-module symbols, references, driver/load counts, and child instantiations.
        for (mod_name, ir) in &irs_snapshot {
            index.index_single_module(mod_name, ir);
        }
        index.irs = irs_snapshot;

        // Index package exports from registered package source files.
        for (pkg_name, pkg_path) in db.package_files() {
            let key = normalize_file_key(pkg_path);
            if let Some(src) = index.file_texts.get(&key) {
                let exports = scan_package_exports(pkg_name, &key, src);
                index.package_exports.insert(pkg_name.clone(), exports);
            }
        }

        Ok(index)
    }

    /// Install exact reference ranges for a closed leaf. The caller has
    /// already installed the accepted text. Require exclusive ownership of
    /// the reference list so module offsets are also file offsets.
    pub fn update_leaf(&mut self, edit: &vericore_db::LeafEdit) -> bool {
        let name = edit.module();
        let file = edit.file();
        let (Some(ir), Some(refs), Some(symbols)) = (
            self.irs.get_mut(name),
            self.file_refs.get_mut(file),
            self.file_symbols.get_mut(file),
        ) else {
            return false;
        };
        // The layout verified that every symbol and reference uses the
        // module's source file. Equal lengths exclude foreign include sites.
        if !self
            .file_modules
            .get(file)
            .is_some_and(|m| m.len() == 1 && m[0] == name)
            || normalize_file_key(Path::new(&ir.span.file)) != file
            || refs.len() != ir.references.len()
            || symbols.len() != ir.symbols.len()
            || edit.symbol_counts().iter().any(|&(i, _)| {
                symbols
                    .get(i)
                    .is_none_or(|s| s.module_name != name || s.def != ir.symbols[i])
            })
            || !edit.update_index(ir)
        {
            return false;
        }
        for (range, updated) in edit.references() {
            refs.splice(range, updated.iter().map(|r| (name.to_owned(), r.clone())));
        }
        for (id, &reads) in edit.read_counts() {
            if let Some(sym) = self.symbols.get_mut(&(name.to_owned(), id.clone())) {
                sym.load_count = reads;
            }
        }
        for &(i, reads) in edit.symbol_counts() {
            symbols[i].load_count = reads;
        }
        if let Some(shift) = edit.prefix_shift() {
            // Prefix declarations have no writes or unresolved users in
            // the suffix. Preserve suffix IDs, metadata and reference order.
            let end = shift.after.saturating_add_signed(shift.delta);
            let old_refs = refs.partition_point(|(_, r)| r.span.start_line <= shift.after);
            let new_refs = ir.references.partition_point(|r| r.span.start_line <= end);
            refs.splice(
                ..old_refs,
                ir.references[..new_refs]
                    .iter()
                    .map(|r| (name.to_owned(), r.clone())),
            );
            for (_, site) in &mut refs[new_refs..] {
                shift.apply(&mut site.span);
            }

            let old_defs = symbols.partition_point(|s| s.def.span.start_line <= shift.after);
            let new_defs = ir.symbols.partition_point(|s| s.span.start_line <= end);
            for site in &symbols[..old_defs] {
                self.symbols
                    .remove(&(name.to_owned(), site.def.name.clone()));
            }
            for (key, site) in self.symbols.range_mut((name.to_owned(), String::new())..) {
                if key.0 != name {
                    break;
                }
                shift.apply(&mut site.def.span);
            }
            // Use the DB's whole-module read counts for the replaced
            // declarations. Outputs in the header can have suffix drivers.
            let nets = ir.nets.partition_point(|n| n.span.start_line <= end);
            let mut info = SymbolInfo::declarations(ir, nets);
            for (id, reads) in edit.prefix_read_counts() {
                if let Some(s) = info.get_mut(id) {
                    s.reads = reads;
                }
            }
            for d in &ir.drivers {
                if let Some(s) = info.get_mut(d.target_net.as_str()) {
                    s.drivers += 1;
                }
            }
            symbols.splice(
                ..old_defs,
                ir.symbols[..new_defs]
                    .iter()
                    .map(|s| info.entry(&s.name).or_default().indexed(name, s)),
            );
            for site in &symbols[..new_defs] {
                self.symbols
                    .entry((name.to_owned(), site.def.name.clone()))
                    .or_insert_with(|| site.clone());
            }
            for site in &mut symbols[new_defs..] {
                shift.apply(&mut site.def.span);
            }
        }
        true
    }

    /// Incrementally updates only the dirty modules affected by an edit to `edited_file`,
    /// avoiding a full workspace re-index on Tier-1 keystrokes (`O(|dirty modules|)`).
    pub fn update_modules_from_db(
        &mut self,
        db: &mut VeriCoreDb,
        edited_file: &Path,
        text: &str,
        dirty_modules: &[String],
    ) -> Result<(), vericore_db::DbError> {
        let edited_key = normalize_file_key(edited_file);
        self.file_texts.insert(edited_key.clone(), text.to_string());

        for (pkg_name, pkg_path) in db.package_files() {
            let key = normalize_file_key(pkg_path);
            if key == edited_key {
                let exports = scan_package_exports(pkg_name, &key, text);
                self.package_exports.insert(pkg_name.clone(), exports);
            }
        }

        for mod_name in dirty_modules {
            if let Some(ir) = db.get_ir(mod_name)
                && let Some(old) = self.irs.get_mut(mod_name)
                && self.module_files.get(mod_name) == db.dag().module_to_file.get(mod_name)
                && (ir.instances.is_empty()
                    || self
                        .module_files
                        .get(mod_name)
                        .is_some_and(|p| p != edited_file))
            {
                // Parent diagnostics can change without any change to the
                // indexed symbols or references of that parent.
                old.diagnostics.clone_from(&ir.diagnostics);
                if old == ir {
                    continue;
                }
                if ir.instances.is_empty()
                    && old.instances.is_empty()
                    && ir.symbols == old.symbols
                    && ir.nets == old.nets
                    && ir.ilm == old.ilm
                    && ir.drivers.len() == old.drivers.len()
                    && ir
                        .drivers
                        .iter()
                        .zip(&old.drivers)
                        .all(|(a, b)| a.target_net == b.target_net)
                    && ir.span == old.span
                    && ir.source_file == old.source_file
                    && (ir.references.len() == old.references.len()
                        || (ir.source_file == edited_key
                            && owns_file_refs(
                                self.file_modules.get(&edited_key),
                                self.file_refs.get(&edited_key),
                                old,
                            )))
                    && module_local_spans(ir, old)
                {
                    // Changing an RHS can move the driver span. Driver counts
                    // are keyed only by target, so retain the declaration index
                    // while refreshing the complete driver records.
                    for (site, new) in old.drivers.iter_mut().zip(&ir.drivers) {
                        if site != new {
                            site.clone_from(new);
                        }
                    }
                    let file = normalize_file_key(Path::new(&ir.source_file));
                    let (removed, added) = changed_range(&old.loads, &ir.loads);
                    let mut changes = HashMap::<&str, isize>::new();
                    for prior in &old.loads[removed.clone()] {
                        *changes.entry(&prior.source_net).or_default() -= 1;
                    }
                    for next in &ir.loads[added.clone()] {
                        *changes.entry(&next.source_net).or_default() += 1;
                    }
                    changes.retain(|_, delta| *delta != 0);
                    for (name, delta) in &changes {
                        if let Some(sym) = self
                            .symbols
                            .get_mut(&(mod_name.clone(), (*name).to_owned()))
                        {
                            sym.load_count = sym.load_count.saturating_add_signed(*delta);
                        }
                    }
                    if let Some(symbols) = self.file_symbols.get_mut(&file) {
                        for sym in symbols.iter_mut().filter(|s| s.module_name == *mod_name) {
                            if let Some(delta) = changes.get(sym.def.name.as_str()) {
                                sym.load_count = sym.load_count.saturating_add_signed(*delta);
                            }
                        }
                    }
                    old.loads.splice(removed, ir.loads[added].iter().cloned());
                    let (removed, added) = changed_range(&old.references, &ir.references);
                    let updated = &ir.references[added];
                    if let Some(refs) = self.file_refs.get_mut(&file) {
                        if removed.len() != updated.len() {
                            // The size-changing case is restricted above to an
                            // isolated module owning every reference in this file.
                            refs.splice(
                                removed.clone(),
                                updated.iter().map(|r| (mod_name.clone(), r.clone())),
                            );
                        } else if !updated.is_empty() {
                            let sites = refs
                                .iter_mut()
                                .filter(|(m, _)| m == mod_name)
                                .skip(removed.start);
                            for ((_, site), new) in sites.zip(updated) {
                                site.clone_from(new);
                            }
                        }
                    }
                    if ir.references.is_empty()
                        && self.file_refs.get(&file).is_some_and(Vec::is_empty)
                    {
                        self.file_refs.remove(&file);
                    }
                    old.references.splice(removed, updated.iter().cloned());
                    old.param_hash = ir.param_hash;
                    continue;
                }
            }
            if let Some(ir) = db.get_ir(mod_name)
                && self.module_files.get(mod_name) == db.dag().module_to_file.get(mod_name)
                && let Some(ilm) = db.all_ilms().get(mod_name)
                && self.refresh_leaf(&edited_key, mod_name, ir)
            {
                self.ilms.insert(mod_name.clone(), ilm.clone());
                continue;
            }
            self.remove_module_entries(mod_name);
            let _ = db.ensure_ir(mod_name)?;

            if let Some(ilm) = db.all_ilms().get(mod_name).cloned() {
                self.ilms.insert(mod_name.clone(), ilm);
            }
            if let Some(file_path) = db.dag().module_to_file.get(mod_name).cloned() {
                self.module_files
                    .insert(mod_name.clone(), file_path.clone());
                let fk = normalize_file_key(&file_path);
                let mods = self.file_modules.entry(fk).or_default();
                if !mods.contains(mod_name) {
                    mods.push(mod_name.clone());
                }
            }
            if let Some(ir) = db.get_ir(mod_name) {
                self.index_single_module(mod_name, ir);
                self.irs.insert(mod_name.clone(), ir.clone());
            }
        }

        Ok(())
    }

    // Refresh a leaf in place even if a paste renumbers every subsequent
    // statement. Validate both groups before splicing either one.
    fn refresh_leaf(&mut self, file: &str, name: &str, ir: &ModuleIr) -> bool {
        let (Some(old), Some(sites), Some(refs)) = (
            self.irs.get_mut(name),
            self.file_symbols.get_mut(file),
            self.file_refs.get_mut(file),
        ) else {
            return false;
        };
        if !ir.instances.is_empty()
            || !old.instances.is_empty()
            || ir.source_file != file
            || old.source_file != file
            || ir.symbols.is_empty()
            || !module_local_spans(ir, old)
        {
            return false;
        }
        let Some(defs) = module_range(sites, old.symbols.len(), |s| s.module_name == name) else {
            return false;
        };
        let Some(uses) = module_range(refs, old.references.len(), |(owner, _)| owner == name)
        else {
            return false;
        };
        let prefix = old
            .references
            .iter()
            .zip(&ir.references)
            .take_while(|(a, b)| a == b)
            .count();
        let tail = old.references[prefix..]
            .iter()
            .rev()
            .zip(ir.references[prefix..].iter().rev())
            .take_while(|(a, b)| {
                a.context == b.context
                    && a.span.file == b.span.file
                    && a.target_name == b.target_name
                    && a.target_symbol_id == b.target_symbol_id
            })
            .count();
        let new_tail = ir.references.len() - tail;
        refs.splice(
            uses.start + prefix..uses.end - tail,
            ir.references[prefix..new_tail]
                .iter()
                .map(|r| (name.to_owned(), r.clone())),
        );
        old.references.splice(
            prefix..old.references.len() - tail,
            ir.references[prefix..new_tail].iter().cloned(),
        );
        for i in new_tail..ir.references.len() {
            let r = &ir.references[i].span;
            for span in [
                &mut refs[uses.start + i].1.span,
                &mut old.references[i].span,
            ] {
                coordinates(span, r);
            }
        }
        if refs.is_empty() {
            self.file_refs.remove(file);
        }

        let mut info = SymbolInfo::collect(ir);
        let prior = &sites[defs.clone()];
        let first = prior
            .iter()
            .zip(&ir.symbols)
            .take_while(|(a, b)| a.def.name == b.name)
            .count();
        let tail = prior[first..]
            .iter()
            .rev()
            .zip(ir.symbols[first..].iter().rev())
            .take_while(|(a, b)| a.def.name == b.name)
            .count();
        let added = &ir.symbols[first..ir.symbols.len() - tail];
        sites.splice(
            defs.start + first..defs.end - tail,
            added.iter().map(|s| info[s.name.as_str()].indexed(name, s)),
        );
        let sites = &mut sites[defs.start..defs.start + ir.symbols.len()];
        for (site, def) in sites.iter_mut().zip(&ir.symbols) {
            info[def.name.as_str()].refresh(site, def);
        }
        // The lookup map stores the first declaration of each name
        // (typically the port, before the corresponding net declaration).
        let mut removed = Vec::new();
        for (key, site) in self.symbols.range_mut((name.to_owned(), String::new())..) {
            if key.0 != name {
                break;
            }
            if let Some(details) = info.get_mut(key.1.as_str())
                && let Some(i) = details.first.take()
            {
                details.refresh(site, &ir.symbols[i]);
            } else {
                removed.push(key.clone());
            }
        }
        for key in removed {
            self.symbols.remove(&key);
        }
        for (id, details) in info {
            if let Some(i) = details.first {
                self.symbols
                    .insert((name.to_owned(), id.to_owned()), sites[i].clone());
            }
        }
        self.module_spans.insert(name.to_owned(), ir.span.clone());
        old.param_hash = ir.param_hash;
        old.span.clone_from(&ir.span);
        old.ilm.clone_from(&ir.ilm);
        old.diagnostics.clone_from(&ir.diagnostics);
        reconcile(&mut old.nets, &ir.nets, |a, b| {
            coordinates(&mut a.span, &b.span)
        });
        reconcile(&mut old.symbols, &ir.symbols, |a, b| {
            coordinates(&mut a.span, &b.span)
        });
        reconcile(&mut old.drivers, &ir.drivers, |a, b| {
            coordinates(&mut a.span, &b.span);
            a.driver_hier.clone_from(&b.driver_hier);
        });
        reconcile(&mut old.loads, &ir.loads, |a, b| {
            coordinates(&mut a.span, &b.span);
            a.consumer.clone_from(&b.consumer);
        });
        true
    }

    /// Publish a module for navigation while the owner checks its parents.
    pub fn replace_module(&mut self, ir: &ModuleIr) {
        let name = &ir.module_name;
        if self.refresh_leaf(&ir.source_file, name, ir) {
            self.ilms.insert(name.clone(), ir.ilm.clone());
            return;
        }
        self.remove_module_entries(name);
        self.ilms.insert(name.clone(), ir.ilm.clone());
        self.index_single_module(name, ir);
        self.irs.insert(name.clone(), ir.clone());
    }

    /// Reposition declarations after an edit without rebuilding binding or
    /// reference indexes. Symbol ids stay stable across line-only movement.
    pub fn relocate_file(&mut self, key: &str, shift: vericore_ir::span::LineShift<'_>) {
        let Some(modules) = self.file_modules.get(key) else {
            return;
        };
        let mut children = HashSet::new();
        let mut bindings = HashSet::new();
        for module in modules {
            if let Some(ir) = self.irs.get_mut(module) {
                ir.relocate(shift);
                for inst in &ir.instances {
                    children.insert(inst.module_name.clone());
                    for conn in &inst.connections {
                        bindings.insert((inst.module_name.clone(), conn.port_name.clone()));
                    }
                }
                self.module_spans.insert(module.clone(), ir.span.clone());
                self.ilms.insert(module.clone(), ir.ilm.clone());
            }
            for ((owner, _), sym) in self.symbols.range_mut((module.clone(), String::new())..) {
                if owner != module {
                    break;
                }
                shift.apply(&mut sym.def.span);
            }
        }
        for child in children {
            if let Some(spans) = self.module_instantiations.get_mut(&child) {
                for span in spans {
                    shift.apply(span);
                }
            }
        }
        for binding in bindings {
            if let Some(sites) = self.port_bindings.get_mut(&binding) {
                for site in sites {
                    shift.apply(&mut site.port_name_span);
                    shift.apply(&mut site.expr_span);
                }
            }
        }
        if let Some(symbols) = self.file_symbols.get_mut(key) {
            for sym in symbols {
                shift.apply(&mut sym.def.span);
            }
        }
        if let Some(refs) = self.file_refs.get_mut(key) {
            for (_, r) in refs {
                shift.apply(&mut r.span);
            }
        }
    }

    fn remove_module_entries(&mut self, mod_name: &str) {
        self.module_spans.remove(mod_name);
        self.ilms.remove(mod_name);

        let Some(old_ir) = self.irs.remove(mod_name) else {
            return;
        };

        // Each symbol and reference usually points into the same source. Resolve
        // each distinct path once, rather than calling realpath for every token.
        let mut affected_sym_files = HashSet::new();
        for sym in &old_ir.symbols {
            self.symbols
                .remove(&(mod_name.to_string(), sym.name.clone()));
            affected_sym_files.insert(&sym.span.file);
        }
        for file in affected_sym_files {
            let key = normalize_file_key(Path::new(file));
            if let Some(list) = self.file_symbols.get_mut(&key) {
                list.retain(|s| s.module_name != mod_name);
                if list.is_empty() {
                    self.file_symbols.remove(&key);
                }
            }
        }
        let affected_ref_files: HashSet<_> =
            old_ir.references.iter().map(|r| &r.span.file).collect();
        for file in affected_ref_files {
            let key = normalize_file_key(Path::new(file));
            if let Some(list) = self.file_refs.get_mut(&key) {
                list.retain(|(m, _)| m != mod_name);
                if list.is_empty() {
                    self.file_refs.remove(&key);
                }
            }
        }

        for inst in &old_ir.instances {
            if let Some(spans) = self.module_instantiations.get_mut(&inst.module_name) {
                spans.retain(|sp| sp != &inst.span);
            }
            for conn in &inst.connections {
                if let Some(sites) = self
                    .port_bindings
                    .get_mut(&(inst.module_name.clone(), conn.port_name.clone()))
                {
                    sites.retain(|s| s.parent_module != mod_name);
                }
            }
        }
    }

    fn index_single_module(&mut self, mod_name: &str, ir: &ModuleIr) {
        self.module_spans
            .insert(mod_name.to_string(), ir.span.clone());
        let file_key = normalize_file_key(Path::new(&ir.source_file));
        // All named bindings in a module share the same source. Avoid copying
        // the buffer or splitting the entire file for every child instance.
        let lines: Vec<_> = self
            .file_texts
            .get(&file_key)
            .filter(|_| !ir.instances.is_empty())
            .map(|source| source.lines().collect())
            .unwrap_or_default();

        let details = SymbolInfo::collect(ir);
        let mut paths = HashMap::new();
        for sym in &ir.symbols {
            let indexed = details[sym.name.as_str()].indexed(mod_name, sym);
            self.symbols
                .entry((mod_name.to_string(), sym.name.clone()))
                .or_insert_with(|| indexed.clone());
            let sym_file_key = paths
                .entry(&sym.span.file)
                .or_insert_with(|| normalize_file_key(Path::new(&sym.span.file)))
                .clone();
            self.file_symbols
                .entry(sym_file_key)
                .or_default()
                .push(indexed);
        }

        for r in &ir.references {
            let ref_file_key = paths
                .entry(&r.span.file)
                .or_insert_with(|| normalize_file_key(Path::new(&r.span.file)))
                .clone();
            self.file_refs
                .entry(ref_file_key)
                .or_default()
                .push((mod_name.to_string(), r.clone()));
        }

        for inst in &ir.instances {
            self.module_instantiations
                .entry(inst.module_name.clone())
                .or_default()
                .push(inst.span.clone());

            let binding_spans = locate_named_port_spans(
                &lines,
                &ir.source_file,
                &inst.instance_name,
                inst.span.start_line,
            );

            for conn in &inst.connections {
                let port_name_span = binding_spans
                    .get(&conn.port_name)
                    .cloned()
                    .unwrap_or_else(|| conn.span.clone());
                let site = PortBindingSite {
                    parent_module: mod_name.to_string(),
                    instance_name: inst.instance_name.clone(),
                    child_module: inst.module_name.clone(),
                    port_name: conn.port_name.clone(),
                    port_name_span,
                    expr_span: conn.span.clone(),
                };
                self.port_bindings
                    .entry((inst.module_name.clone(), conn.port_name.clone()))
                    .or_default()
                    .push(site);
            }
        }
    }

    /// Finds the enclosing module name at 1-based `line` in `file_key`.
    #[must_use]
    pub fn enclosing_module(&self, file_key: &str, line: u32) -> Option<String> {
        let mods = self.file_modules.get(file_key)?;
        if mods.len() == 1 {
            return Some(mods[0].clone());
        }
        // Choose the module whose declaration starts closest at or before `line`.
        mods.iter()
            .filter_map(|m| {
                let start = self.module_spans.get(m).map_or(1, |s| s.start_line);
                (start <= line).then_some((start, m))
            })
            .max_by_key(|(start, _)| *start)
            .map(|(_, m)| m.clone())
            .or_else(|| mods.first().cloned())
    }
}

/// Normalizes a filesystem path into a canonical lookup key string.
#[must_use]
pub fn normalize_file_key(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

/// Scans an instantiation in `source` near `inst_line` to find exact 1-based spans of every
/// `.port_name` identifier in named port connections.
fn locate_named_port_spans(
    lines: &[&str],
    file_path: &str,
    instance_name: &str,
    inst_line: u32,
) -> BTreeMap<String, SourceSpan> {
    let f_low = file_path.to_ascii_lowercase();
    if f_low.ends_with(".vhd") || f_low.ends_with(".vhdl") {
        return locate_vhdl_named_port_spans(lines, file_path, instance_name, inst_line);
    }

    let mut map = BTreeMap::new();
    if lines.is_empty() {
        return map;
    }

    // Search forward from `inst_line.saturating_sub(1)` to the matching `);` of this instance.
    let start_idx = (inst_line.saturating_sub(1) as usize).min(lines.len().saturating_sub(1));
    let mut found_inst = false;
    let mut paren_depth: i32 = 0;
    let mut in_port_list = false;

    for (line_idx, raw_line) in lines.iter().enumerate().skip(start_idx) {
        let line_no = (line_idx + 1) as u32;
        let code = raw_line.split("//").next().unwrap_or(raw_line);
        let bytes = code.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            if !found_inst {
                if let Some(pos) = code[i..].find(instance_name) {
                    found_inst = true;
                    i += pos + instance_name.len();
                    continue;
                }
                break;
            }

            let b = bytes[i];
            if b == b'(' {
                if !in_port_list {
                    in_port_list = true;
                }
                paren_depth += 1;
                i += 1;
                continue;
            }
            if b == b')' {
                paren_depth -= 1;
                i += 1;
                if in_port_list && paren_depth <= 0 {
                    return map;
                }
                continue;
            }
            if in_port_list && paren_depth == 1 && b == b'.' {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let name_start = j;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                if j > name_start {
                    let pname = &code[name_start..j];
                    let span = SourceSpan::clamped(
                        file_path,
                        line_no,
                        (name_start + 1) as u32,
                        line_no,
                        j as u32,
                    );
                    map.entry(pname.to_string()).or_insert(span);
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }

    map
}

/// Scans a VHDL instantiation `port map (formal => actual, ...)` near `inst_line` to find exact
/// 1-based spans of every named formal port identifier.
fn locate_vhdl_named_port_spans(
    lines: &[&str],
    file_path: &str,
    instance_name: &str,
    inst_line: u32,
) -> BTreeMap<String, SourceSpan> {
    let mut map = BTreeMap::new();
    if lines.is_empty() {
        return map;
    }
    let start_idx = (inst_line.saturating_sub(1) as usize).min(lines.len().saturating_sub(1));
    let inst_low = instance_name.to_ascii_lowercase();
    let mut found_inst = false;
    let mut found_port_map = false;
    let mut paren_depth: i32 = 0;

    for (line_idx, raw_line) in lines.iter().enumerate().skip(start_idx) {
        let line_no = (line_idx + 1) as u32;
        let code = raw_line.split("--").next().unwrap_or(raw_line);
        let code_low = code.to_ascii_lowercase();

        if !found_inst {
            if code_low.contains(&inst_low) {
                found_inst = true;
            } else {
                continue;
            }
        }
        if !found_port_map {
            if let Some(pm) = code_low.find("port")
                && code_low[pm + 4..].trim_start().starts_with("map")
            {
                found_port_map = true;
            } else {
                continue;
            }
        }

        // Record `formal =>` identifiers at paren depth 1.
        if let Some(arrow_pos) = code.find("=>") {
            let lhs = code[..arrow_pos].trim_end();
            let trimmed_lhs = lhs.rsplit(['(', ',']).next().unwrap_or(lhs).trim();
            let formal: String = trimmed_lhs
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !formal.is_empty()
                && let Some(col_idx) = code[..arrow_pos].rfind(&formal)
            {
                let span = SourceSpan::clamped(
                    file_path,
                    line_no,
                    (col_idx + 1) as u32,
                    line_no,
                    (col_idx + formal.len()) as u32,
                );
                map.entry(formal).or_insert(span);
            }
        }

        for b in code.bytes() {
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
                if paren_depth <= 0 {
                    return map;
                }
            }
        }
    }
    map
}

/// Lightweight package symbol scanner extracting exported `localparam`, `parameter`, and `typedef`
/// declarations (SystemVerilog `package`) or `constant`, `type`, `subtype` (VHDL `package`).
fn scan_package_exports(pkg_name: &str, file_path: &str, source: &str) -> Vec<PackageExport> {
    let f_low = file_path.to_ascii_lowercase();
    if f_low.ends_with(".vhd") || f_low.ends_with(".vhdl") {
        return scan_vhdl_package_exports(pkg_name, file_path, source);
    }

    let mut exports = Vec::new();
    let mut in_pkg = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let code = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        if let Some(rest) = code.strip_prefix("package ") {
            let declared = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if declared == pkg_name {
                in_pkg = true;
            }
            continue;
        }
        if code.starts_with("endpackage") {
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }

        if code.starts_with("localparam ") || code.starts_with("parameter ") {
            let kind = if code.starts_with("localparam ") {
                SymbolKind::Localparam
            } else {
                SymbolKind::Parameter
            };
            if let Some(lhs) = code.split('=').next()
                && let Some(name) = lhs
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .rfind(|s| !s.is_empty())
                && let Some(col_idx) = raw_line.find(name)
            {
                exports.push(PackageExport {
                    package_name: pkg_name.to_string(),
                    name: name.to_string(),
                    kind,
                    detail: code.to_string(),
                    span: SourceSpan::clamped(
                        file_path,
                        line_no,
                        (col_idx + 1) as u32,
                        line_no,
                        (col_idx + name.len()) as u32,
                    ),
                });
            }
        } else if code.starts_with("typedef ")
            && let Some(before_semi) = code.strip_suffix(';')
            && let Some(name) = before_semi
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .rfind(|s| !s.is_empty())
            && let Some(col_idx) = raw_line.rfind(name)
        {
            exports.push(PackageExport {
                package_name: pkg_name.to_string(),
                name: name.to_string(),
                kind: SymbolKind::TypeDef,
                detail: code.to_string(),
                span: SourceSpan::clamped(
                    file_path,
                    line_no,
                    (col_idx + 1) as u32,
                    line_no,
                    (col_idx + name.len()) as u32,
                ),
            });
        }
    }

    exports
}

fn scan_vhdl_package_exports(pkg_name: &str, file_path: &str, source: &str) -> Vec<PackageExport> {
    let mut exports = Vec::new();
    let pkg_low = pkg_name.to_ascii_lowercase();
    let mut in_pkg = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let code = raw_line.split("--").next().unwrap_or(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        let low = code.to_ascii_lowercase();
        if low.starts_with("package ") && !low.starts_with("package body ") {
            let declared = low["package ".len()..]
                .trim_start()
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
                .unwrap_or("");
            if declared == pkg_low {
                in_pkg = true;
            }
            continue;
        }
        if low.starts_with("end package") || (low.starts_with("end ") && low.contains(&pkg_low)) {
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }

        let (kind, rest) = if low.starts_with("constant ") {
            (
                SymbolKind::Localparam,
                code["constant ".len()..].trim_start(),
            )
        } else if low.starts_with("type ") {
            (SymbolKind::TypeDef, code["type ".len()..].trim_start())
        } else if low.starts_with("subtype ") {
            (SymbolKind::TypeDef, code["subtype ".len()..].trim_start())
        } else if low.starts_with("function ") {
            (SymbolKind::Function, code["function ".len()..].trim_start())
        } else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty()
            && let Some(col_idx) = raw_line.find(&name)
        {
            exports.push(PackageExport {
                package_name: pkg_name.to_string(),
                name: name.clone(),
                kind,
                detail: code.to_string(),
                span: SourceSpan::clamped(
                    file_path,
                    line_no,
                    (col_idx + 1) as u32,
                    line_no,
                    (col_idx + name.len()) as u32,
                ),
            });
        }
    }

    exports
}
