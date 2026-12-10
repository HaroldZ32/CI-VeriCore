//! Automated differential benchmark harness comparing `CI-VeriCore` reports against external
//! baseline Lint reports (SARIF 2.1.0, CSV/TSV, or standard EDA tabular text reports).

use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use vericore_rules::ALL_RULES;

/// Normalized finding record extracted from either `CI-VeriCore` or an external baseline report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DiffItem {
    pub raw_rule: String,
    pub canonical_rule: Option<String>,
    pub file: String,
    pub file_basename: String,
    pub line: u32,
    pub severity: String,
    pub message: String,
}

/// Per-rule differential statistics on mapped canonical rules.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PerRuleDiff {
    pub rule_id: String,
    pub matched: usize,
    pub vericore_only: usize,
    pub baseline_only: usize,
    pub precision: f64,
    pub recall: f64,
}

/// Full differential benchmark report comparing `CI-VeriCore` against an external baseline.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct BaselineDiffReport {
    pub vericore_source: String,
    pub baseline_source: String,
    pub line_window: u32,
    pub vericore_active_findings: usize,
    pub baseline_total_findings: usize,
    pub baseline_mapped_findings: usize,
    pub baseline_unmapped_findings: usize,
    pub matched_count: usize,
    pub vericore_only_count: usize,
    pub baseline_only_mapped_count: usize,
    pub precision_on_mapped: f64,
    pub recall_on_mapped: f64,
    pub per_rule: Vec<PerRuleDiff>,
    pub unmapped_baseline_rules: BTreeMap<String, usize>,
    pub sample_vericore_only: Vec<DiffItem>,
    pub sample_baseline_only: Vec<DiffItem>,
}

/// Executes differential comparison between a `CI-VeriCore` JSON/SARIF report and an external
/// baseline report.
pub fn run_baseline_diff(
    vericore_path: &Path,
    baseline_path: &Path,
    line_window: u32,
) -> Result<BaselineDiffReport, String> {
    let tag_map = build_rule_tag_map();

    let vc_raw = fs::read_to_string(vericore_path)
        .map_err(|e| format!("failed to read '{}': {e}", vericore_path.display()))?;
    let base_raw = fs::read_to_string(baseline_path)
        .map_err(|e| format!("failed to read '{}': {e}", baseline_path.display()))?;

    let vc_items = parse_vericore_report(&vc_raw, &tag_map)?;
    let base_items = parse_baseline_report(&base_raw, &tag_map)?;

    let mut base_mapped: Vec<DiffItem> = Vec::new();
    let mut unmapped_counts: BTreeMap<String, usize> = BTreeMap::new();
    for item in base_items {
        if item.canonical_rule.is_some() {
            base_mapped.push(item);
        } else {
            *unmapped_counts.entry(item.raw_rule).or_insert(0) += 1;
        }
    }

    let baseline_total_findings = base_mapped.len() + unmapped_counts.values().sum::<usize>();
    let baseline_mapped_findings = base_mapped.len();
    let baseline_unmapped_findings = baseline_total_findings - baseline_mapped_findings;

    // Greedy 1-to-1 matching by `(canonical_rule, file_basename, |line_a - line_b| <= line_window)`.
    let mut base_used = vec![false; base_mapped.len()];
    let mut vc_matched = vec![false; vc_items.len()];

    let mut per_rule_matched: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_rule_vc_only: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_rule_base_only: BTreeMap<String, usize> = BTreeMap::new();

    for (vi, vc) in vc_items.iter().enumerate() {
        let Some(vc_rule) = &vc.canonical_rule else {
            continue;
        };
        let mut best_match: Option<(usize, u32)> = None;
        for (bi, base) in base_mapped.iter().enumerate() {
            if base_used[bi] {
                continue;
            }
            if base.canonical_rule.as_deref() != Some(vc_rule.as_str()) {
                continue;
            }
            if base.file_basename != vc.file_basename {
                continue;
            }
            let dist = vc.line.abs_diff(base.line);
            if dist <= line_window {
                match best_match {
                    None => best_match = Some((bi, dist)),
                    Some((_, best_dist)) if dist < best_dist => best_match = Some((bi, dist)),
                    _ => {}
                }
            }
        }
        if let Some((bi, _)) = best_match {
            base_used[bi] = true;
            vc_matched[vi] = true;
            *per_rule_matched.entry(vc_rule.clone()).or_insert(0) += 1;
        }
    }

    let mut sample_vc_only = Vec::new();
    let mut vc_only_count = 0usize;
    for (vi, vc) in vc_items.iter().enumerate() {
        if !vc_matched[vi] {
            vc_only_count += 1;
            if let Some(rule) = &vc.canonical_rule {
                *per_rule_vc_only.entry(rule.clone()).or_insert(0) += 1;
            }
            if sample_vc_only.len() < 50 {
                sample_vc_only.push(vc.clone());
            }
        }
    }

    let mut sample_base_only = Vec::new();
    let mut base_only_count = 0usize;
    for (bi, base) in base_mapped.iter().enumerate() {
        if !base_used[bi] {
            base_only_count += 1;
            if let Some(rule) = &base.canonical_rule {
                *per_rule_base_only.entry(rule.clone()).or_insert(0) += 1;
            }
            if sample_base_only.len() < 50 {
                sample_base_only.push(base.clone());
            }
        }
    }

    let matched_count: usize = per_rule_matched.values().sum();
    let precision = ratio(matched_count, matched_count + vc_only_count);
    let recall = ratio(matched_count, matched_count + base_only_count);

    let mut all_rule_ids: BTreeMap<String, ()> = BTreeMap::new();
    for k in per_rule_matched
        .keys()
        .chain(per_rule_vc_only.keys())
        .chain(per_rule_base_only.keys())
    {
        all_rule_ids.insert(k.clone(), ());
    }

    let per_rule: Vec<PerRuleDiff> = all_rule_ids
        .into_keys()
        .map(|rule_id| {
            let m = per_rule_matched.get(&rule_id).copied().unwrap_or(0);
            let v = per_rule_vc_only.get(&rule_id).copied().unwrap_or(0);
            let b = per_rule_base_only.get(&rule_id).copied().unwrap_or(0);
            PerRuleDiff {
                rule_id,
                matched: m,
                vericore_only: v,
                baseline_only: b,
                precision: ratio(m, m + v),
                recall: ratio(m, m + b),
            }
        })
        .collect();

    Ok(BaselineDiffReport {
        vericore_source: vericore_path.to_string_lossy().into_owned(),
        baseline_source: baseline_path.to_string_lossy().into_owned(),
        line_window,
        vericore_active_findings: vc_items.len(),
        baseline_total_findings,
        baseline_mapped_findings,
        baseline_unmapped_findings,
        matched_count,
        vericore_only_count: vc_only_count,
        baseline_only_mapped_count: base_only_count,
        precision_on_mapped: precision,
        recall_on_mapped: recall,
        per_rule,
        unmapped_baseline_rules: unmapped_counts,
        sample_vericore_only: sample_vc_only,
        sample_baseline_only: sample_base_only,
    })
}

/// Renders a human-readable Markdown summary for [`BaselineDiffReport`].
#[must_use]
pub fn render_diff_markdown(rep: &BaselineDiffReport) -> String {
    let mut md = String::new();
    md.push_str("# CI-VeriCore Baseline Differential Report\n\n");
    md.push_str(&format!(
        "- **VeriCore Report**: `{}`\n",
        rep.vericore_source
    ));
    md.push_str(&format!(
        "- **Baseline Report**: `{}`\n",
        rep.baseline_source
    ));
    md.push_str(&format!(
        "- **Line Match Window**: +/- {} lines\n\n",
        rep.line_window
    ));

    md.push_str("## Overall Metrics\n\n");
    md.push_str("| Metric | Value |\n| :--- | ---: |\n");
    md.push_str(&format!(
        "| VeriCore Active Findings | {} |\n",
        rep.vericore_active_findings
    ));
    md.push_str(&format!(
        "| Baseline Total Findings | {} |\n",
        rep.baseline_total_findings
    ));
    md.push_str(&format!(
        "| Baseline Mapped Findings | {} |\n",
        rep.baseline_mapped_findings
    ));
    md.push_str(&format!(
        "| Baseline Unmapped Findings | {} |\n",
        rep.baseline_unmapped_findings
    ));
    md.push_str(&format!("| Matched (TP) | {} |\n", rep.matched_count));
    md.push_str(&format!(
        "| VeriCore-Only (Extra / Candidate FP) | {} |\n",
        rep.vericore_only_count
    ));
    md.push_str(&format!(
        "| Baseline-Only Mapped (Candidate FN) | {} |\n",
        rep.baseline_only_mapped_count
    ));
    md.push_str(&format!(
        "| Precision (on mapped) | {:.2}% |\n",
        rep.precision_on_mapped * 100.0
    ));
    md.push_str(&format!(
        "| Recall (on mapped) | {:.2}% |\n\n",
        rep.recall_on_mapped * 100.0
    ));

    if !rep.per_rule.is_empty() {
        md.push_str("## Per-Rule Comparison\n\n");
        md.push_str("| Rule ID | Matched | VeriCore-Only | Baseline-Only | Precision | Recall |\n");
        md.push_str("| :--- | ---: | ---: | ---: | ---: | ---: |\n");
        for r in &rep.per_rule {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {:.1}% | {:.1}% |\n",
                r.rule_id,
                r.matched,
                r.vericore_only,
                r.baseline_only,
                r.precision * 100.0,
                r.recall * 100.0
            ));
        }
        md.push('\n');
    }

    if !rep.unmapped_baseline_rules.is_empty() {
        md.push_str("## Top Unmapped Baseline Rules (Candidates for Future Rules)\n\n");
        md.push_str("| Baseline Rule | Count |\n| :--- | ---: |\n");
        let mut sorted: Vec<(&String, &usize)> = rep.unmapped_baseline_rules.iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (rule, cnt) in sorted.into_iter().take(30) {
            md.push_str(&format!("| `{rule}` | {cnt} |\n"));
        }
        md.push('\n');
    }

    md
}

fn build_rule_tag_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for rule in ALL_RULES {
        map.insert(rule.id.to_ascii_lowercase(), rule.id.to_string());
        map.insert(rule.name.to_ascii_lowercase(), rule.id.to_string());
        for tag in rule.ref_tags {
            map.entry(tag.to_ascii_lowercase())
                .or_insert_with(|| rule.id.to_string());
        }
    }
    map
}

fn map_rule(raw: &str, tag_map: &HashMap<String, String>) -> Option<String> {
    let low = raw.trim().to_ascii_lowercase();
    if let Some(id) = tag_map.get(&low) {
        return Some(id.clone());
    }
    // Strip common `-ML` / `-L` suffix variants if base tag matches.
    if let Some(base) = low.strip_suffix("-ml")
        && let Some(id) = tag_map.get(base)
    {
        return Some(id.clone());
    }
    None
}

fn parse_vericore_report(
    raw: &str,
    tag_map: &HashMap<String, String>,
) -> Result<Vec<DiffItem>, String> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| format!("failed to parse VeriCore JSON/SARIF report: {e}"))?;

    // Handle SARIF 2.1.0 format.
    if val.get("runs").and_then(Value::as_array).is_some() {
        return Ok(parse_sarif_value(&val, tag_map));
    }

    // Handle `vericore-cli ci-run --json-out` format (`findings` array of EvaluatedFinding).
    let Some(findings) = val.get("findings").and_then(Value::as_array) else {
        return Err(
            "VeriCore JSON must contain 'findings' array or SARIF 'runs' array".to_string(),
        );
    };

    let mut items = Vec::new();
    for ef in findings {
        // Skip waived findings.
        if ef.get("waived_by").is_some_and(|w| !w.is_null()) {
            continue;
        }
        let f = ef.get("finding").unwrap_or(ef);
        let rule_id = f
            .get("rule_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let file = f
            .get("span")
            .and_then(|s| s.get("file"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let line = f
            .get("span")
            .and_then(|s| s.get("start_line"))
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32;
        let severity = f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("Warning")
            .to_string();
        let message = f
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        items.push(DiffItem {
            canonical_rule: map_rule(&rule_id, tag_map).or_else(|| Some(rule_id.clone())),
            raw_rule: rule_id,
            file_basename: basename_lower(&file),
            file,
            line,
            severity,
            message,
        });
    }
    Ok(items)
}

fn parse_baseline_report(
    raw: &str,
    tag_map: &HashMap<String, String>,
) -> Result<Vec<DiffItem>, String> {
    let trimmed = raw.trim_start();
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("failed to parse JSON baseline report: {e}"))?;
        if val.get("runs").and_then(Value::as_array).is_some() {
            return Ok(parse_sarif_value(&val, tag_map));
        }
        if val.get("findings").is_some() {
            return parse_vericore_report(trimmed, tag_map);
        }
    }

    // Check CSV/TSV format (header row containing rule + file + line).
    if let Some(first_line) = raw.lines().find(|l| !l.trim().is_empty()) {
        let fl = first_line.to_ascii_lowercase();
        if (fl.contains(',') || fl.contains('\t'))
            && fl.contains("rule")
            && fl.contains("file")
            && fl.contains("line")
        {
            return Ok(parse_delimited_baseline(raw, tag_map));
        }
    }

    // Default: standard EDA tabular / moresimple text report parser.
    Ok(parse_tabular_text_baseline(raw, tag_map))
}

fn parse_sarif_value(val: &Value, tag_map: &HashMap<String, String>) -> Vec<DiffItem> {
    let mut items = Vec::new();
    let Some(runs) = val.get("runs").and_then(Value::as_array) else {
        return items;
    };
    for run in runs {
        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };
        for r in results {
            // Skip externally suppressed findings.
            if r.get("suppressions")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                continue;
            }
            let rule_id = r
                .get("ruleId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let loc = r
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|l| l.get("physicalLocation"));
            let file = loc
                .and_then(|p| p.get("artifactLocation"))
                .and_then(|a| a.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim_start_matches("file://")
                .to_string();
            let line = loc
                .and_then(|p| p.get("region"))
                .and_then(|reg| reg.get("startLine"))
                .and_then(Value::as_u64)
                .unwrap_or(1) as u32;
            let severity = r
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("warning")
                .to_string();
            let message = r
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            items.push(DiffItem {
                canonical_rule: map_rule(&rule_id, tag_map),
                raw_rule: rule_id,
                file_basename: basename_lower(&file),
                file,
                line,
                severity,
                message,
            });
        }
    }
    items
}

fn parse_delimited_baseline(raw: &str, tag_map: &HashMap<String, String>) -> Vec<DiffItem> {
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let sep = if header.contains('\t') { '\t' } else { ',' };
    let cols: Vec<String> = header
        .split(sep)
        .map(|c| c.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    let rule_idx = cols.iter().position(|c| c.contains("rule")).unwrap_or(0);
    let file_idx = cols.iter().position(|c| c.contains("file")).unwrap_or(1);
    let line_idx = cols.iter().position(|c| c.contains("line")).unwrap_or(2);
    let sev_idx = cols.iter().position(|c| c.contains("sev"));
    let msg_idx = cols
        .iter()
        .position(|c| c.contains("msg") || c.contains("message"));

    let mut out = Vec::new();
    for row in lines {
        let fields: Vec<&str> = row.split(sep).map(|s| s.trim().trim_matches('"')).collect();
        let Some(&rule) = fields.get(rule_idx) else {
            continue;
        };
        let Some(&file) = fields.get(file_idx) else {
            continue;
        };
        let line = fields
            .get(line_idx)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if rule.is_empty() || file.is_empty() || line == 0 {
            continue;
        }
        let sev = sev_idx
            .and_then(|i| fields.get(i))
            .copied()
            .unwrap_or("Warning");
        let msg = msg_idx.and_then(|i| fields.get(i)).copied().unwrap_or("");
        out.push(DiffItem {
            canonical_rule: map_rule(rule, tag_map),
            raw_rule: rule.to_string(),
            file_basename: basename_lower(file),
            file: file.to_string(),
            line,
            severity: sev.to_string(),
            message: msg.to_string(),
        });
    }
    out
}

/// Parses standard EDA tabular lint reports (`moresimple.rpt` style or `file.sv:line` lines).
fn parse_tabular_text_baseline(raw: &str, tag_map: &HashMap<String, String>) -> Vec<DiffItem> {
    let mut out = Vec::new();
    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('=')
            || trimmed.starts_with('-')
            || trimmed.starts_with('+')
        {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }

        // Pattern A: Locate a token looking like a Verilog/SV path (`*.sv`, `*.v`, `*.svh`, `*.vh`)
        // followed by a numeric line token, or `path.sv:123`.
        let mut found_file_line: Option<(usize, String, u32)> = None;
        for (idx, &tok) in tokens.iter().enumerate() {
            if let Some((f, l)) = split_file_colon_line(tok) {
                found_file_line = Some((idx, f, l));
                break;
            }
            if looks_like_rtl_file(tok)
                && let Some(line_num) = tokens.get(idx + 1).and_then(|t| t.parse::<u32>().ok())
            {
                found_file_line = Some((idx, tok.to_string(), line_num));
                break;
            }
        }

        let Some((file_idx, file, line)) = found_file_line else {
            continue;
        };

        // Extract rule name from the tokens preceding the file token (skip leading `[ID]` or severity).
        let mut rule_tok: Option<&str> = None;
        let mut severity = "Warning";
        for &tok in &tokens[..file_idx] {
            if (tok.starts_with('[') && tok.ends_with(']'))
                || tok.chars().all(|c| c.is_ascii_digit())
            {
                continue;
            }
            let low = tok.to_ascii_lowercase();
            if matches!(low.as_str(), "error" | "warning" | "info" | "fatal") {
                severity = tok;
                continue;
            }
            if rule_tok.is_none() {
                rule_tok = Some(tok);
            }
        }
        let Some(rule) = rule_tok else {
            continue;
        };

        let msg_start = (file_idx + 2).min(tokens.len());
        let msg = tokens[msg_start..].join(" ");
        out.push(DiffItem {
            canonical_rule: map_rule(rule, tag_map),
            raw_rule: rule.to_string(),
            file_basename: basename_lower(&file),
            file,
            line,
            severity: severity.to_string(),
            message: msg,
        });
    }
    out
}

fn split_file_colon_line(tok: &str) -> Option<(String, u32)> {
    let clean = tok.trim_end_matches(':');
    let (file, rest) = clean.split_once(':')?;
    if !looks_like_rtl_file(file) {
        return None;
    }
    let line_str = rest.split(':').next()?;
    let line = line_str.parse::<u32>().ok()?;
    Some((file.to_string(), line))
}

fn looks_like_rtl_file(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low.ends_with(".sv")
        || low.ends_with(".v")
        || low.ends_with(".svh")
        || low.ends_with(".vh")
        || low.ends_with(".vp")
}

fn basename_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase()
}

fn ratio(num: usize, den: usize) -> f64 {
    if den == 0 {
        1.0
    } else {
        num as f64 / den as f64
    }
}
