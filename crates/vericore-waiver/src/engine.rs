//! Object-anchored waiver matching and stale-waiver audit engine.

use crate::glob::{matches_hier_glob, matches_simple_glob};
use crate::model::{WaiverEntry, WaiverFile};
use serde::{Deserialize, Serialize};
use vericore_rules::RuleFinding;

/// A [`RuleFinding`] annotated with the waiver ID that suppressed it, if any.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedFinding {
    pub finding: RuleFinding,
    pub waived_by: Option<String>,
}

/// Per-waiver hit count record produced by [`apply_waivers`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverUsage {
    pub waiver_id: String,
    pub rule_id: String,
    pub hier_path: String,
    pub hit_count: usize,
}

/// Complete waiver application and stale-waiver audit summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverAuditReport {
    pub total_findings: usize,
    pub waived_findings: usize,
    pub active_findings: usize,
    pub usages: Vec<WaiverUsage>,
    pub stale_waivers: Vec<WaiverEntry>,
}

/// Checks whether `waiver` matches `finding` strictly via object anchors (`rule_id`,
/// `hier_path`, optional `signal`, and optional `ast_fingerprint`).
#[must_use]
pub fn waiver_matches_finding(waiver: &WaiverEntry, finding: &RuleFinding) -> bool {
    if !matches_simple_glob(&waiver.rule_id, &finding.rule_id) {
        return false;
    }

    if !matches_hier_glob(&waiver.hier_path, finding.hier_path.as_str()) {
        return false;
    }

    if let Some(sig_pat) = &waiver.signal {
        match &finding.signal {
            Some(actual_sig) if matches_simple_glob(sig_pat, actual_sig) => {}
            _ => return false,
        }
    }

    if let Some(expected_fp) = &waiver.ast_fingerprint
        && !expected_fp.eq_ignore_ascii_case(&finding.ast_fingerprint)
    {
        return false;
    }

    true
}

/// Applies all waivers in `waiver_file` to `findings` and builds a [`WaiverAuditReport`]
/// tracking per-waiver hit counts and unmatched (stale) waivers.
#[must_use]
pub fn apply_waivers(
    waiver_file: &WaiverFile,
    findings: &[RuleFinding],
) -> (Vec<EvaluatedFinding>, WaiverAuditReport) {
    evaluate_waivers(waiver_file, findings.iter().cloned())
}

/// Consume a temporary batch without duplicating each finding and its edits.
#[must_use]
pub fn apply_waivers_owned(
    waiver_file: &WaiverFile,
    findings: Vec<RuleFinding>,
) -> (Vec<EvaluatedFinding>, WaiverAuditReport) {
    evaluate_waivers(waiver_file, findings.into_iter())
}

fn evaluate_waivers(
    waiver_file: &WaiverFile,
    findings: impl ExactSizeIterator<Item = RuleFinding>,
) -> (Vec<EvaluatedFinding>, WaiverAuditReport) {
    let mut hit_counts = vec![0usize; waiver_file.waivers.len()];
    let mut evaluated = Vec::with_capacity(findings.len());
    let mut waived_findings = 0usize;

    for finding in findings {
        let mut matched_id: Option<String> = None;
        for (idx, waiver) in waiver_file.waivers.iter().enumerate() {
            if waiver_matches_finding(waiver, &finding) {
                hit_counts[idx] += 1;
                if matched_id.is_none() {
                    matched_id = Some(waiver.id.clone());
                }
            }
        }
        if matched_id.is_some() {
            waived_findings += 1;
        }
        evaluated.push(EvaluatedFinding {
            finding,
            waived_by: matched_id,
        });
    }

    let report = audit_report(waiver_file, hit_counts, evaluated.len(), waived_findings);
    (evaluated, report)
}

fn audit_report(
    waiver_file: &WaiverFile,
    hit_counts: Vec<usize>,
    total_findings: usize,
    waived_findings: usize,
) -> WaiverAuditReport {
    let mut usages = Vec::with_capacity(waiver_file.waivers.len());
    let mut stale_waivers = Vec::new();

    for (waiver, count) in waiver_file.waivers.iter().zip(hit_counts) {
        usages.push(WaiverUsage {
            waiver_id: waiver.id.clone(),
            rule_id: waiver.rule_id.clone(),
            hier_path: waiver.hier_path.clone(),
            hit_count: count,
        });
        if count == 0 {
            stale_waivers.push(waiver.clone());
        }
    }

    WaiverAuditReport {
        total_findings,
        waived_findings,
        active_findings: total_findings.saturating_sub(waived_findings),
        usages,
        stale_waivers,
    }
}

/// Reuse all matching waiver indices, including overlapping globs. A single
/// displayed waiver ID is insufficient to reconstruct the audit counters.
#[derive(Default)]
pub struct WaiverCache {
    policy: WaiverFile,
    matches: std::collections::HashMap<String, Vec<(usize, usize)>>,
}

impl WaiverCache {
    /// Inputs are in deterministic file order. Cache entries are relative to
    /// each file, so an insertion in one file never shifts another's matches.
    pub fn evaluate_sorted(
        &mut self,
        waivers: &WaiverFile,
        findings: Vec<RuleFinding>,
        previous: &[EvaluatedFinding],
    ) -> (Vec<EvaluatedFinding>, WaiverAuditReport) {
        if self.policy != *waivers {
            self.matches.clear();
            self.policy.clone_from(waivers);
        }
        if waivers.waivers.is_empty() {
            return apply_waivers_owned(waivers, findings);
        }
        let mut old = std::mem::take(&mut self.matches);
        let mut counts = vec![0; waivers.waivers.len()];
        let mut waived = 0;
        let mut entries: Vec<_> = findings
            .into_iter()
            .map(|finding| EvaluatedFinding {
                finding,
                waived_by: None,
            })
            .collect();
        for group in entries.chunk_by_mut(|a, b| a.finding.span.file == b.finding.span.file) {
            let file = group[0].finding.span.file.clone();
            let hits = old
                .remove(&file)
                .filter(|_| {
                    let begin = previous.partition_point(|e| e.finding.span.file < file);
                    let end = previous.partition_point(|e| e.finding.span.file <= file);
                    previous[begin..end]
                        .iter()
                        .map(|e| &e.finding)
                        .eq(group.iter().map(|e| &e.finding))
                })
                .unwrap_or_else(|| {
                    let mut hits = Vec::new();
                    for (i, entry) in group.iter().enumerate() {
                        for (w, waiver) in waivers.waivers.iter().enumerate() {
                            if waiver_matches_finding(waiver, &entry.finding) {
                                hits.push((i, w));
                            }
                        }
                    }
                    hits
                });
            for &(i, w) in &hits {
                counts[w] += 1;
                if group[i].waived_by.is_none() {
                    group[i].waived_by = Some(waivers.waivers[w].id.clone());
                    waived += 1;
                }
            }
            self.matches.insert(file, hits);
        }
        let report = audit_report(waivers, counts, entries.len(), waived);
        (entries, report)
    }
}
