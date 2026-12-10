//! Rule evaluation engine combining Tier 0 single-file checks, Slang semantic/DFA mappings,
//! and elaborated `ModuleIr` structural rules.

use crate::catalog::lookup_rule;
use crate::config::PolicyConfig;
use crate::finding::{RuleFinding, compute_ast_fingerprint};
use crate::l2_extra::evaluate_m2_l2_rules;
use crate::l3_eval::evaluate_design_l3;
use crate::slang_map::map_slang_diagnostic;
use crate::sv_scan::{scan_file_l1, scan_module_procedural_and_ports};
use crate::vhdl_scan::{is_vhdl_path, scan_vhdl_file_l1, scan_vhdl_module_procedural_and_ports};
use std::collections::{BTreeMap, HashSet};
use vericore_graph::DesignGraph;
use vericore_ir::{HierPath, ModuleIr, SymbolKind};

/// Configurable lint rule engine for L1 and L2 checks.
#[derive(Clone, Debug, Default)]
pub struct RuleEngine {
    policy: PolicyConfig,
}

impl RuleEngine {
    /// Creates a new [`RuleEngine`] using the provided [`PolicyConfig`].
    #[must_use]
    pub fn new(policy: PolicyConfig) -> Self {
        Self { policy }
    }

    /// Returns the active [`PolicyConfig`].
    #[must_use]
    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    /// Runs fast single-file Tier 0 (L1) rules directly on source text without elaboration
    /// (supporting both Verilog/SystemVerilog and VHDL-2008 with full parity).
    #[must_use]
    pub fn evaluate_file_tier0(&self, file_path: &str, source: &str) -> Vec<RuleFinding> {
        let mut findings = if is_vhdl_path(file_path) {
            scan_vhdl_file_l1(file_path, source, None, &self.policy)
        } else {
            scan_file_l1(file_path, source, None, &self.policy)
        };
        dedup_and_sort(&mut findings);
        findings
    }

    /// Runs all enabled L1 and L2 rules against an elaborated [`ModuleIr`] (and its source text
    /// when available).
    #[must_use]
    pub fn evaluate_module(&self, ir: &ModuleIr, source: Option<&str>) -> Vec<RuleFinding> {
        let mut findings = Vec::new();
        let source_lines: Vec<&str> = source.map_or_else(Vec::new, |s| s.lines().collect());

        // 1. Map Slang frontend & DFA diagnostics to canonical VC-L1/VC-L2 rules.
        for diag in &ir.diagnostics {
            if let Some(f) =
                map_slang_diagnostic(diag, &ir.module_name, &source_lines, &self.policy)
            {
                findings.push(f);
            }
        }

        // 2. ModuleIr semantic naming convention checks (`VC-L1-NAMING-CONVENTION`).
        self.check_naming_conventions(ir, &source_lines, &mut findings);

        // 3. Source-backed L1 lexical/style + L2 procedural/case/positional-port + M2 X-prop rules
        //    (dispatched equivalently for Verilog/SystemVerilog and VHDL-2008).
        if let Some(src) = source {
            if is_vhdl_path(&ir.source_file) {
                findings.extend(scan_vhdl_file_l1(
                    &ir.source_file,
                    src,
                    Some(&ir.module_name),
                    &self.policy,
                ));
                findings.extend(scan_vhdl_module_procedural_and_ports(ir, src, &self.policy));
            } else {
                findings.extend(scan_file_l1(
                    &ir.source_file,
                    src,
                    Some(&ir.module_name),
                    &self.policy,
                ));
                findings.extend(scan_module_procedural_and_ports(ir, src, &self.policy));
            }
        }
        evaluate_m2_l2_rules(ir, source, &self.policy, &mut findings);

        dedup_and_sort(&mut findings);
        findings
    }

    /// Evaluates all enabled L3 structural rules against a built [`DesignGraph`].
    #[must_use]
    pub fn evaluate_design_l3(
        &self,
        graph: &DesignGraph,
        sources: &BTreeMap<String, String>,
    ) -> Vec<RuleFinding> {
        let mut findings = evaluate_design_l3(graph, &self.policy, sources);
        dedup_and_sort(&mut findings);
        findings
    }

    fn check_naming_conventions(
        &self,
        ir: &ModuleIr,
        source_lines: &[&str],
        findings: &mut Vec<RuleFinding>,
    ) {
        let Some(meta) = lookup_rule("VC-L1-NAMING-CONVENTION") else {
            return;
        };
        if !self.policy.is_rule_enabled(meta) {
            return;
        }

        if self.policy.style.check_module_snake_case && !is_snake_case(&ir.module_name) {
            let snippet = source_lines
                .get(ir.span.start_line.saturating_sub(1) as usize)
                .copied()
                .unwrap_or(&ir.module_name);
            let fp =
                compute_ast_fingerprint(meta.id, &ir.module_name, Some(&ir.module_name), snippet);
            findings.push(RuleFinding {
                rule_id: meta.id.to_string(),
                rule_name: meta.name.to_string(),
                tier: meta.tier,
                severity: self.policy.effective_severity(meta),
                message: format!(
                    "Module name '{}' should follow lowercase snake_case naming convention.",
                    ir.module_name
                ),
                span: ir.span.clone(),
                hier_path: HierPath::new(&ir.module_name),
                signal: Some(ir.module_name.clone()),
                ast_fingerprint: fp,
                ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                quick_fix: None,
            });
        }

        if self.policy.style.check_param_upper_snake {
            for sym in &ir.symbols {
                if matches!(sym.kind, SymbolKind::Parameter | SymbolKind::Localparam)
                    && !is_upper_snake_case(&sym.name)
                {
                    let snippet = source_lines
                        .get(sym.span.start_line.saturating_sub(1) as usize)
                        .copied()
                        .unwrap_or(&sym.name);
                    let fp =
                        compute_ast_fingerprint(meta.id, &ir.module_name, Some(&sym.name), snippet);
                    findings.push(RuleFinding {
                        rule_id: meta.id.to_string(),
                        rule_name: meta.name.to_string(),
                        tier: meta.tier,
                        severity: self.policy.effective_severity(meta),
                        message: format!(
                            "Parameter/localparam '{}' should follow UPPER_SNAKE_CASE naming convention.",
                            sym.name
                        ),
                        span: sym.span.clone(),
                        hier_path: HierPath::new(&ir.module_name).join(&sym.name),
                        signal: Some(sym.name.clone()),
                        ast_fingerprint: fp,
                        ref_tags: meta.ref_tags.iter().map(|s| (*s).to_string()).collect(),
                        quick_fix: None,
                    });
                }
            }
        }
    }
}

fn is_snake_case(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && first != '_' {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_upper_snake_case(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_uppercase() && first != '_' {
        return false;
    }
    chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn dedup_and_sort(findings: &mut Vec<RuleFinding>) {
    let mut seen: HashSet<(String, u32, u32, String, String)> = HashSet::new();
    findings.retain(|f| {
        seen.insert((
            f.span.file.clone(),
            f.span.start_line,
            f.span.start_col,
            f.rule_id.clone(),
            f.message.clone(),
        ))
    });
    findings.sort_by(|a, b| {
        a.span
            .file
            .cmp(&b.span.file)
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.span.start_col.cmp(&b.span.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
}
