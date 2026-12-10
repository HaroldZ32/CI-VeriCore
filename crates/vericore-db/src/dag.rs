use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Dependency graph of declared SystemVerilog modules, child/parent instantiation edges,
/// file ownership, and package dependents.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleDag {
    pub modules: BTreeSet<String>,
    pub children: BTreeMap<String, BTreeSet<String>>,
    pub parents: BTreeMap<String, BTreeSet<String>>,
    pub module_to_file: BTreeMap<String, PathBuf>,
    pub file_to_modules: BTreeMap<PathBuf, Vec<String>>,
    pub package_dependents: BTreeMap<String, BTreeSet<String>>,
}

impl ModuleDag {
    /// Computes a deterministic bottom-up topological ordering of `self.modules` (children
    /// before parents). Falls back cleanly if cyclic instantiations appear in malformed RTL.
    #[must_use]
    pub fn bottom_up_order(&self) -> Vec<String> {
        self.bottom_up_waves().into_iter().flatten().collect()
    }

    /// Groups `self.modules` into bottom-up topological waves where every module in a wave
    /// has zero dependencies on any other module in the same wave (safe for parallel elaboration).
    #[must_use]
    pub fn bottom_up_waves(&self) -> Vec<Vec<String>> {
        let mut remaining_children: BTreeMap<String, usize> = BTreeMap::new();
        let mut ready: BTreeSet<String> = BTreeSet::new();
        let mut unvisited: BTreeSet<String> = self.modules.clone();

        for module in &self.modules {
            let mod_file = self.module_to_file.get(module);
            let count = self
                .children
                .get(module)
                .map(|kids| {
                    kids.iter()
                        .filter(|kid| {
                            *kid != module
                                && self.modules.contains(*kid)
                                && (mod_file.is_none() || self.module_to_file.get(*kid) != mod_file)
                        })
                        .count()
                })
                .unwrap_or(0);
            remaining_children.insert(module.clone(), count);
            if count == 0 {
                ready.insert(module.clone());
            }
        }

        let mut waves = Vec::new();
        while !unvisited.is_empty() {
            let current_wave: Vec<String> = if !ready.is_empty() {
                std::mem::take(&mut ready).into_iter().collect()
            } else {
                // Cycle-safe fallback: break cycle deterministically by picking smallest unvisited.
                vec![
                    unvisited
                        .iter()
                        .next()
                        .cloned()
                        .expect("unvisited is non-empty"),
                ]
            };

            let mut emitted = Vec::with_capacity(current_wave.len());
            for next in current_wave {
                if !unvisited.remove(&next) {
                    continue;
                }
                emitted.push(next.clone());

                let next_file = self.module_to_file.get(&next);
                if let Some(parents) = self.parents.get(&next) {
                    for parent in parents {
                        if !unvisited.contains(parent)
                            || parent == &next
                            || (next_file.is_some() && self.module_to_file.get(parent) == next_file)
                        {
                            continue;
                        }
                        if let Some(rem) = remaining_children.get_mut(parent) {
                            if *rem > 0 {
                                *rem -= 1;
                            }
                            if *rem == 0 {
                                ready.insert(parent.clone());
                            }
                        }
                    }
                }
            }

            if !emitted.is_empty() {
                waves.push(emitted);
            }
        }

        waves
    }
}
