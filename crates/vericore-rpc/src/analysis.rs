//! The analysis thread owns one persistent copy of graph inputs. Its mailbox
//! merges deltas, never dropping an earlier document's edits when a newer one
//! arrives. Only the newest generation may publish a result.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use vericore_db::LeafEdit;
use vericore_graph::{DesignGraph, GraphBuildOptions};
use vericore_ir::{LintIlm, ModuleIr};
use vericore_libdb::LibDb;
use vericore_rules::{PolicyConfig, RuleEngine, RuleFinding};
use vericore_sgdc::ConstraintSet;

pub(super) type GraphInputs = (BTreeMap<String, ModuleIr>, BTreeMap<String, LintIlm>);

pub(super) struct Inputs {
    pub irs: BTreeMap<String, ModuleIr>,
    pub ilms: BTreeMap<String, LintIlm>,
    pub sources: BTreeMap<String, String>,
    pub policy: PolicyConfig,
    pub library: Option<LibDb>,
    pub constraints: Option<ConstraintSet>,
    pub tops: Vec<String>,
    pub options: GraphBuildOptions,
    pub cache: vericore_graph::IncrementalGraph,
    pub initial: Option<ResultSet>,
}

#[derive(Clone)]
pub(super) struct Shift {
    file: String,
    canonical: String,
    after: u32,
    delta: i32,
}

impl From<vericore_ir::span::LineShift<'_>> for Shift {
    fn from(s: vericore_ir::span::LineShift<'_>) -> Self {
        Self {
            file: s.file.to_owned(),
            canonical: s.canonical.to_owned(),
            after: s.after,
            delta: s.delta,
        }
    }
}

impl Shift {
    fn as_shift(&self) -> vericore_ir::span::LineShift<'_> {
        vericore_ir::span::LineShift {
            file: &self.file,
            canonical: &self.canonical,
            after: self.after,
            delta: self.delta,
        }
    }
}

#[derive(Default)]
pub(super) struct Delta {
    pub shifts: Vec<Shift>,
    pub modules: BTreeMap<String, ModuleIr>,
    pub removed: BTreeSet<String>,
    pub sources: BTreeMap<String, String>,
}

// Keep only fields consumed by connectivity, clock/reset and bit graph passes.
// Symbol references and frontend diagnostics belong to the navigation owner.
pub(super) fn graph_input(ir: &ModuleIr) -> ModuleIr {
    ModuleIr {
        module_name: ir.module_name.clone(),
        param_hash: ir.param_hash,
        source_file: ir.source_file.clone(),
        span: ir.span.clone(),
        ilm: ir.ilm.clone(),
        instances: ir.instances.clone(),
        nets: ir.nets.clone(),
        drivers: ir.drivers.clone(),
        loads: ir.loads.clone(),
        symbols: parameters(ir).cloned().collect(),
        references: Vec::new(),
        diagnostics: Vec::new(),
    }
}

fn parameters(ir: &ModuleIr) -> impl Iterator<Item = &vericore_ir::SymbolDef> {
    ir.symbols.iter().filter(|s| {
        matches!(
            s.kind,
            vericore_ir::SymbolKind::Parameter | vericore_ir::SymbolKind::Localparam
        )
    })
}

// Compare the same projection as graph_input without cloning it on undo.
fn same_graph_input(a: &ModuleIr, b: &ModuleIr) -> bool {
    a.module_name == b.module_name
        && a.source_file == b.source_file
        && a.param_hash == b.param_hash
        && a.span == b.span
        && a.ilm == b.ilm
        && a.instances == b.instances
        && a.nets == b.nets
        && a.drivers == b.drivers
        && a.loads == b.loads
        && parameters(a).eq(parameters(b))
}

#[derive(Clone)]
pub(super) struct ResultSet {
    pub graph: Arc<DesignGraph>,
    pub topology: vericore_graph::DeferredTopology,
    pub findings: Arc<Vec<RuleFinding>>,
}

struct Undo {
    ir: ModuleIr,
    text: String,
    result: ResultSet,
    // A full replacement may move the other declarations in its file.
    shift: Option<Shift>,
}

impl Undo {
    fn matches(&self, ir: &ModuleIr, text: &str, shift: Option<&Shift>) -> bool {
        let reversed = match (&self.shift, shift) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.canonical == b.canonical
                    && a.file == b.file
                    && a.delta.checked_neg() == Some(b.delta)
                    && a.after.checked_add_signed(a.delta) == Some(b.after)
            }
            _ => false,
        };
        reversed && self.text == text && same_graph_input(&self.ir, ir)
    }
}

#[derive(Default)]
struct Mailbox {
    // Only queued on an empty mailbox, before all coalesced replacements.
    leaf: Option<Arc<LeafEdit>>,
    // A single displaced leaf. Move it back to delta on exact undo so the
    // document owner need not construct a second full set of graph inputs.
    undo: Option<Undo>,
    restored: Option<ResultSet>,
    delta: Delta,
    generation: Option<u64>,
    stopped: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Mailbox>,
    ready: Condvar,
    latest: AtomicU64,
}

pub(super) struct Worker {
    shared: Arc<Shared>,
    results: mpsc::Receiver<(u64, ResultSet)>,
}

impl Worker {
    pub fn start(mut inputs: Inputs) -> std::io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let state = shared.clone();
        let (tx, results) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("vericore-design".into())
            .spawn(move || {
                let engine = RuleEngine::new(inputs.policy);
                let mut cache = inputs.cache;
                let mut dirty = std::collections::BTreeSet::new();
                let mut last = inputs.initial;
                // Structural leaf patches update the worker IR in place.
                // Retain only the displaced text and shared solved snapshot.
                let mut prior_leaf: Option<(String, String, ResultSet)> = None;
                loop {
                    let (generation, leaf, delta, retired, mut restored) = {
                        let Ok(lock) = state.queue.lock() else { break };
                        let Ok(mut queue) = state
                            .ready
                            .wait_while(lock, |q| !q.stopped && q.generation.is_none())
                        else {
                            break;
                        };
                        if queue.stopped {
                            break;
                        }
                        (
                            queue.generation.take().unwrap(),
                            queue.leaf.take(),
                            std::mem::take(&mut queue.delta),
                            queue.undo.take(),
                            queue.restored.take(),
                        )
                    };
                    // Install the new baseline even if a newer generation
                    // has already arrived. Its patches are relative to this one.
                    let no_replacements = delta.modules.is_empty()
                        && delta.removed.is_empty()
                        && delta.shifts.is_empty()
                        && delta.sources.is_empty();
                    let obsolete = || state.latest.load(Ordering::Acquire) != generation;
                    if no_replacements
                        && leaf.is_none()
                        && let Some(result) = &last
                    {
                        // A save can request a new revision of the same snapshot.
                        if !obsolete() && tx.send((generation, result.clone())).is_err() {
                            break;
                        }
                        continue;
                    }
                    let undo_leaf = prior_leaf.take();
                    let mut rewires = Vec::new();
                    let structural = no_replacements
                        && leaf.as_ref().is_some_and(|e| e.prefix_shift().is_some());
                    if let Some(edit) = &leaf {
                        // A cancelled solve, undo or coalesced replacement can
                        // leave graph fragments from a different revision.
                        if no_replacements && dirty.is_empty() && !structural {
                            rewires.extend(edit.assignments());
                        }
                        let Some(ir) = inputs.irs.get_mut(edit.module()) else {
                            break;
                        };
                        let Some(source) = inputs.sources.get_mut(edit.file()) else {
                            break;
                        };
                        if structural
                            && let Some(result) = last.take()
                            && ir.nets.len()
                                + ir.drivers.len()
                                + ir.loads.len()
                                + result.findings.len()
                                <= 250_000
                        {
                            prior_leaf = Some((edit.file().to_owned(), source.clone(), result));
                        }
                        if !edit.update_graph_input(ir, source) {
                            // A disconnected result channel makes the owner
                            // rebuild from the accepted workspace.
                            break;
                        }
                        if structural {
                            // Each intervening input consumes the one-slot
                            // history. No other file or policy can have changed.
                            if let Some((path, old, result)) = undo_leaf
                                && path == edit.file()
                                && old == *source
                            {
                                restored = Some(result);
                            } else if let Some(old) = &retired
                                && old.matches(ir, source, None)
                            {
                                restored = Some(old.result.clone());
                            }
                        }
                        dirty.insert(edit.module().to_owned());
                    }
                    let shift = delta.shifts.first().cloned();
                    let reversible = leaf.is_none()
                        && delta.removed.is_empty()
                        && delta.shifts.len() <= 1
                        && delta.modules.len() == 1
                        && delta.sources.len() == 1
                        && delta.modules.iter().all(|(name, ir)| {
                            name == &ir.module_name
                                && ir.instances.is_empty()
                                && shift.as_ref().is_none_or(|s| s.canonical == ir.source_file)
                                && delta.sources.get(&ir.source_file).is_some_and(|src| {
                                    (64 * 1024..=2 * 1024 * 1024).contains(&src.len())
                                })
                                && inputs.irs.get(name).is_some_and(|old| {
                                    old.source_file == ir.source_file
                                        && old.instances.is_empty()
                                        && old.nets.len() + old.drivers.len() + old.loads.len()
                                            <= 250_000
                                })
                        });
                    // A verified internal rewire cannot change any local issue.
                    // An L3 finding on an edited line still needs a new fingerprint.
                    let reuse =
                        !rewires.is_empty() && leaf.as_ref().is_some_and(|e| e.internal_only());
                    let mut prior = if reuse { last.take() } else { None };
                    if !reversible {
                        if !structural {
                            restored = None;
                        }
                        last = None;
                    }
                    for key in delta.removed {
                        inputs.irs.remove(&key);
                        inputs.ilms.remove(&key);
                        dirty.insert(key);
                    }
                    for movement in delta.shifts {
                        let shift = movement.as_shift();
                        cache.relocate(shift);
                        for (name, ir) in &mut inputs.irs {
                            if ir.source_file == shift.canonical
                                && !delta.modules.contains_key(name)
                            {
                                ir.relocate(shift);
                                inputs.ilms.insert(name.clone(), ir.ilm.clone());
                            }
                        }
                    }
                    for (name, ir) in delta.modules {
                        // Equal generated variants in untouched files can
                        // retain both the graph fragment and its solved regions.
                        if !delta.sources.contains_key(&ir.source_file)
                            && inputs.irs.get(&name) == Some(&ir)
                        {
                            continue;
                        }
                        dirty.insert(name.clone());
                        inputs.ilms.insert(name.clone(), ir.ilm.clone());
                        if reversible {
                            if let Some(old) = &retired
                                && let Some(text) = delta.sources.get(&ir.source_file)
                                && old.matches(&ir, text, shift.as_ref())
                            {
                                restored = Some(old.result.clone());
                            }
                            if let Some(result) = last.take().filter(|r| r.findings.len() < 4096)
                                && let Some(old_src) = inputs.sources.remove(&ir.source_file)
                                && let Some(old) = inputs.irs.remove(&name)
                            {
                                let Ok(mut queue) = state.queue.lock() else {
                                    return;
                                };
                                queue.undo = Some(Undo {
                                    ir: old,
                                    text: old_src,
                                    result,
                                    shift: shift.clone(),
                                });
                            }
                        }
                        inputs.irs.insert(name, ir);
                    }
                    inputs.sources.extend(delta.sources);
                    // Keep the leaf topology in sync even if a newer
                    // edit arrived. Only the current revision may publish.
                    if let Some(mut result) = prior.take()
                        && let Some(edit) = &leaf
                        && let Some(ir) = inputs.irs.get(edit.module())
                        && !result.findings.iter().any(|f| {
                            (f.span.file == edit.file() || f.span.file == ir.span.file)
                                && rewires.iter().any(|(i, _)| {
                                    ir.drivers[*i].span.start_line == f.span.start_line
                                })
                        })
                        && cache.try_rewire_leaf(
                            ir,
                            &inputs.sources[edit.file()],
                            &rewires,
                            edit.registered_outputs(),
                            &mut result.topology,
                        )
                    {
                        dirty.clear();
                        last = Some(result.clone());
                        if !obsolete() && tx.send((generation, result)).is_err() {
                            break;
                        }
                        continue;
                    }
                    if obsolete() {
                        continue;
                    }
                    if let Some(result) = restored {
                        // The bit graph still represents the previous input. Keep
                        // dirty populated so a subsequent new edit reconciles it.
                        last = Some(result.clone());
                        if tx.send((generation, result)).is_err() {
                            break;
                        }
                        continue;
                    }
                    let Some((graph, topology)) = cache.update_rewired_deferred(
                        &inputs.irs,
                        &inputs.ilms,
                        inputs.library.as_ref(),
                        inputs.constraints.as_ref(),
                        &inputs.sources,
                        &inputs.tops,
                        &inputs.options,
                        &dirty,
                        &rewires,
                        obsolete,
                    ) else {
                        continue;
                    };
                    dirty.clear();
                    if obsolete() {
                        continue;
                    }
                    let findings = engine.evaluate_design_l3(&graph, &inputs.sources);
                    let result = ResultSet {
                        graph: Arc::new(graph),
                        topology,
                        findings: Arc::new(findings),
                    };
                    if reversible || leaf.is_some() {
                        last = Some(result.clone());
                    }
                    if !obsolete() && tx.send((generation, result)).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self { shared, results })
    }

    pub fn supersede(&self, generation: u64) {
        self.shared.latest.store(generation, Ordering::Release);
    }

    pub fn submit_leaf(&self, generation: u64, edit: &Arc<LeafEdit>) -> bool {
        let Ok(mut queue) = self.shared.queue.lock() else {
            return false;
        };
        if queue.generation.is_some() || queue.stopped {
            return false;
        }
        self.supersede(generation);
        queue.leaf = Some(Arc::clone(edit));
        queue.generation = Some(generation);
        self.shared.ready.notify_one();
        true
    }

    pub fn submit_undo(&self, generation: u64, ir: &ModuleIr, source: &str) -> bool {
        let Ok(mut queue) = self.shared.queue.lock() else {
            return false;
        };
        if queue.generation.is_some()
            || queue.stopped
            || !queue
                .undo
                .as_ref()
                .is_some_and(|old| old.matches(ir, source, None))
        {
            return false;
        }
        let Undo {
            ir: old,
            text,
            result,
            ..
        } = queue.undo.take().unwrap();
        self.supersede(generation);
        queue.delta.sources.insert(old.source_file.clone(), text);
        queue.delta.modules.insert(old.module_name.clone(), old);
        queue.restored = Some(result);
        queue.generation = Some(generation);
        self.shared.ready.notify_one();
        true
    }

    pub fn submit(&self, generation: u64, delta: Delta) {
        self.supersede(generation);
        if let Ok(mut queue) = self.shared.queue.lock() {
            // Preserve queued inputs, but a coalesced delta invalidates the
            // exact-snapshot shortcut even if the dirty name is unchanged.
            queue.restored = None;
            for name in delta.removed {
                queue.delta.modules.remove(&name);
                queue.delta.removed.insert(name);
            }
            for name in delta.modules.keys() {
                queue.delta.removed.remove(name);
            }
            // Already queued replacements predate these movements.
            for movement in &delta.shifts {
                for (name, ir) in &mut queue.delta.modules {
                    if !delta.modules.contains_key(name) {
                        ir.relocate(movement.as_shift());
                    }
                }
            }
            queue.delta.shifts.extend(delta.shifts);
            queue.delta.modules.extend(delta.modules);
            queue.delta.sources.extend(delta.sources);
            queue.generation = Some(generation);
            self.shared.ready.notify_one();
        }
    }

    pub fn take(&self, generation: u64, wait: bool) -> Result<Option<ResultSet>, ()> {
        loop {
            let (id, result) = if wait {
                self.results.recv().map_err(|_| ())?
            } else {
                match self.results.try_recv() {
                    Ok(next) => next,
                    Err(mpsc::TryRecvError::Empty) => return Ok(None),
                    Err(mpsc::TryRecvError::Disconnected) => return Err(()),
                }
            };
            if generation == id {
                return Ok(Some(result));
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.shared.latest.fetch_add(1, Ordering::Release);
        if let Ok(mut queue) = self.shared.queue.lock() {
            queue.stopped = true;
            self.shared.ready.notify_one();
        }
    }
}
