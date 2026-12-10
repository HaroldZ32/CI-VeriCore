//! Extended SARIF 2.1.0 report exporter carrying object-anchored hierarchy, AST fingerprints,
//! Graph-RCA cluster IDs, and waiver status.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use vericore_ir::DiagSeverity;
use vericore_rules::ALL_RULES;
use vericore_waiver::EvaluatedFinding;

/// Builds a SARIF 2.1.0 JSON report from evaluated lint findings.
#[must_use]
pub fn export_sarif(evaluated: &[EvaluatedFinding]) -> Value {
    export_sarif_with_clusters(evaluated, &BTreeMap::new())
}

/// Builds a SARIF 2.1.0 JSON report attaching optional Graph-RCA `cluster_id` metadata.
#[must_use]
pub fn export_sarif_with_clusters(
    evaluated: &[EvaluatedFinding],
    cluster_map: &BTreeMap<usize, String>,
) -> Value {
    let rules_json: Vec<Value> = ALL_RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.summary },
                "defaultConfiguration": {
                    "level": sarif_level(r.default_severity),
                },
                "properties": {
                    "tier": format!("{:?}", r.tier),
                    "category": format!("{:?}", r.category),
                    "ref_tags": r.ref_tags,
                    "has_quick_fix": r.has_quick_fix,
                }
            })
        })
        .collect();

    let results_json: Vec<Value> = evaluated
        .iter()
        .enumerate()
        .map(|(idx, ef)| {
            let f = &ef.finding;
            let cluster_id = cluster_map.get(&idx).cloned();
            let mut result = json!({
                "ruleId": f.rule_id,
                "level": sarif_level(f.severity),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.span.file },
                        "region": {
                            "startLine": f.span.start_line,
                            "startColumn": f.span.start_col,
                            "endLine": f.span.end_line,
                            "endColumn": f.span.end_col,
                        }
                    }
                }],
                "partialFingerprints": {
                    "vericore/astFingerprint/v1": f.ast_fingerprint,
                },
                "properties": {
                    "tier": format!("{:?}", f.tier),
                    "hier_path": f.hier_path.as_str(),
                    "signal": f.signal,
                    "ast_fingerprint": f.ast_fingerprint,
                    "ref_tags": f.ref_tags,
                    "waived_by": ef.waived_by,
                    "cluster_id": cluster_id,
                }
            });

            if let Some(waiver_id) = &ef.waived_by {
                result["suppressions"] = json!([{
                    "kind": "external",
                    "status": "accepted",
                    "justification": format!("Waived by {waiver_id}"),
                }]);
            }

            result
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CI-VeriCore",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules_json,
                }
            },
            "results": results_json,
        }]
    })
}

fn sarif_level(sev: DiagSeverity) -> &'static str {
    match sev {
        DiagSeverity::Error => "error",
        DiagSeverity::Warning => "warning",
        DiagSeverity::Info | DiagSeverity::Hint => "note",
    }
}
