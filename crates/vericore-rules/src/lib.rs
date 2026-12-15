//! Modular L1/L2/L3 RTL lint rule catalog, policy configuration, and evaluation engine.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod config;
pub mod engine;
pub mod finding;
mod l2_extra;
pub mod l3_eval;
pub mod slang_map;
pub mod sv_scan;
pub mod vhdl_scan;

pub use catalog::{ALL_RULES, RuleCategory, RuleMetadata, RuleTier, lookup_rule};
pub use config::{
    AnalysisConfig, ConfigError, ConfigSeverity, DEFAULT_CONFIG_FILENAME, LintProfile,
    PolicyConfig, RuleOverride, StyleThresholds, discover_config, discover_config_with_home,
};
pub use engine::RuleEngine;
pub use finding::{QuickFix, RuleFinding, TextEdit, compute_ast_fingerprint};
pub use slang_map::{extract_quoted_identifier, map_slang_code_to_rule_id, map_slang_diagnostic};
