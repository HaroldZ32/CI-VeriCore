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
        let mut remaining_children: BTreeMap<String, usize> = BTreeMap::new();
        let mut ready: BTreeSet<String> = BTreeSet::new();
        let mut unvisited: BTreeSet<String> = self.modules.clone();

        for module in &self.modules {
            let count = self
                .children
                .get(module)
                .map(|kids| {
                    kids.iter()
                        .filter(|kid| *kid != module && self.modules.contains(*kid))
                        .count()
                })
                .unwrap_or(0);
            remaining_children.insert(module.clone(), count);
            if count == 0 {
                ready.insert(module.clone());
            }
        }

        let mut order = Vec::with_capacity(self.modules.len());
        while !unvisited.is_empty() {
            let next = if let Some(m) = ready.pop_first() {
                m
            } else {
                // Cycle-safe fallback: break cycle deterministically by picking smallest unvisited.
                unvisited
                    .iter()
                    .next()
                    .cloned()
                    .expect("unvisited is non-empty")
            };

            if !unvisited.remove(&next) {
                continue;
            }
            order.push(next.clone());

            if let Some(parents) = self.parents.get(&next) {
                for parent in parents {
                    if !unvisited.contains(parent) || parent == &next {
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

        order
    }
}
