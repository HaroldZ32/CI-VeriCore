//! The analysis thread owns one persistent copy of graph inputs. Its mailbox
//! merges deltas, never dropping an earlier document's edits when a newer one
//! arrives. Only the newest generation may publish a result.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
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
}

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

pub(super) struct ResultSet {
    pub graph: DesignGraph,
    pub topology: vericore_graph::DeferredTopology,
    pub findings: Vec<RuleFinding>,
}

#[derive(Default)]
struct Mailbox {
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
                loop {
                    let (generation, delta) = {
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
                            std::mem::take(&mut queue.delta),
                        )
                    };
                    // Install the new baseline even if a newer generation
                    // has already arrived. Its patches are relative to this one.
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
                        inputs.irs.insert(name, ir);
                    }
                    inputs.sources.extend(delta.sources);
                    let obsolete = || state.latest.load(Ordering::Acquire) != generation;
                    if obsolete() {
                        continue;
                    }
                    let Some((graph, topology)) = cache.update_deferred(
                        &inputs.irs,
                        &inputs.ilms,
                        inputs.library.as_ref(),
                        inputs.constraints.as_ref(),
                        &inputs.sources,
                        &inputs.tops,
                        &inputs.options,
                        &dirty,
                        obsolete,
                    ) else {
                        continue;
                    };
                    dirty.clear();
                    if obsolete() {
                        continue;
                    }
                    let findings = engine.evaluate_design_l3(&graph, &inputs.sources);
                    if !obsolete()
                        && tx
                            .send((
                                generation,
                                ResultSet {
                                    graph,
                                    topology,
                                    findings,
                                },
                            ))
                            .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self { shared, results })
    }

    pub fn supersede(&self, generation: u64) {
        self.shared.latest.store(generation, Ordering::Release);
    }

    pub fn submit(&self, generation: u64, delta: Delta) {
        self.supersede(generation);
        if let Ok(mut queue) = self.shared.queue.lock() {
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
