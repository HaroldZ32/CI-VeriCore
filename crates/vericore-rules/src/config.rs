//! Policy configuration (`.vericore.toml`) loading and upward discovery.

use crate::catalog::{RuleMetadata, RuleTier};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use vericore_ir::DiagSeverity;

/// Default policy configuration file name.
pub const DEFAULT_CONFIG_FILENAME: &str = ".vericore.toml";

/// Errors returned when reading or parsing an existing `.vericore.toml` file.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config file '{path}' exists but could not be read: {source}")]
    Unreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse config file '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
}

/// Configurable severity level in `.vericore.toml`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigSeverity {
    Error,
    Warning,
    Info,
    Hint,
}

impl From<ConfigSeverity> for DiagSeverity {
    fn from(value: ConfigSeverity) -> Self {
        match value {
            ConfigSeverity::Error => Self::Error,
            ConfigSeverity::Warning => Self::Warning,
            ConfigSeverity::Info => Self::Info,
            ConfigSeverity::Hint => Self::Hint,
        }
    }
}

/// Per-rule override entry in `[rules.<RULE_ID>]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub severity: Option<ConfigSeverity>,
}

/// Tunable thresholds for L1 coding style and naming rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StyleThresholds {
    #[serde(default = "default_max_line_length")]
    pub max_line_length: usize,
    #[serde(default = "default_true")]
    pub forbid_tabs: bool,
    #[serde(default = "default_true")]
    pub forbid_trailing_whitespace: bool,
    #[serde(default = "default_true")]
    pub check_module_snake_case: bool,
    #[serde(default = "default_true")]
    pub check_param_upper_snake: bool,
}

const fn default_max_line_length() -> usize {
    120
}

const fn default_true() -> bool {
    true
}

impl Default for StyleThresholds {
    fn default() -> Self {
        Self {
            max_line_length: default_max_line_length(),
            forbid_tabs: true,
            forbid_trailing_whitespace: true,
            check_module_snake_case: true,
            check_param_upper_snake: true,
        }
    }
}

const fn default_max_logic_depth() -> u32 {
    32
}

/// Top-level `.vericore.toml` rule policy configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_true")]
    pub enable_l1: bool,
    #[serde(default = "default_true")]
    pub enable_l2: bool,
    #[serde(default = "default_true")]
    pub enable_l3: bool,
    #[serde(default = "default_true")]
    pub enable_l4: bool,
    #[serde(default = "default_max_logic_depth")]
    pub max_logic_depth: u32,
    #[serde(default)]
    pub allow_unresolved_blackbox: bool,
    #[serde(default)]
    pub blackboxes: Vec<String>,
    #[serde(default)]
    pub style: StyleThresholds,
    #[serde(default)]
    pub rules: BTreeMap<String, RuleOverride>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            enable_l1: true,
            enable_l2: true,
            enable_l3: true,
            enable_l4: true,
            max_logic_depth: default_max_logic_depth(),
            allow_unresolved_blackbox: false,
            blackboxes: Vec::new(),
            style: StyleThresholds::default(),
            rules: BTreeMap::new(),
        }
    }
}

impl PolicyConfig {
    /// Parses a `.vericore.toml` policy string.
    pub fn parse_toml(raw: &str, path: &Path) -> Result<Self, ConfigError> {
        toml::from_str(raw).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Loads a `.vericore.toml` file from an explicit path.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::Unreadable {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw, path)
    }

    /// Returns whether `rule` is enabled under this policy.
    #[must_use]
    pub fn is_rule_enabled(&self, rule: &RuleMetadata) -> bool {
        if let Some(ov) = self.rules.get(rule.id)
            && let Some(enabled) = ov.enabled
        {
            return enabled;
        }
        match rule.tier {
            RuleTier::L1 => self.enable_l1,
            RuleTier::L2 => self.enable_l2,
            RuleTier::L3 => self.enable_l3,
            RuleTier::L4 => self.enable_l4,
        }
    }

    /// Resolves effective severity for `rule` under this policy.
    #[must_use]
    pub fn effective_severity(&self, rule: &RuleMetadata) -> DiagSeverity {
        self.rules
            .get(rule.id)
            .and_then(|ov| ov.severity)
            .map_or(rule.default_severity, DiagSeverity::from)
    }
}

/// Discovers `.vericore.toml` walking upward from `start_dir`, stopping at `$HOME` (or filesystem
/// root when `start_dir` is outside `$HOME`).
///
/// Missing optional configuration is normal and returns `Ok(None)`. Only an existing file that
/// cannot be read or parsed returns `Err`.
pub fn discover_config(start_dir: &Path) -> Result<Option<(PathBuf, PolicyConfig)>, ConfigError> {
    let home = env::var_os("HOME").map(PathBuf::from);
    discover_config_with_home(start_dir, home.as_deref())
}

/// Deterministic helper for [`discover_config`] with an explicit optional `home_dir` boundary.
pub fn discover_config_with_home(
    start_dir: &Path,
    home_dir: Option<&Path>,
) -> Result<Option<(PathBuf, PolicyConfig)>, ConfigError> {
    let mut current = if start_dir.is_file() {
        start_dir.parent().unwrap_or(start_dir).to_path_buf()
    } else {
        start_dir.to_path_buf()
    };

    let stop_at_home = home_dir.is_some_and(|h| current.starts_with(h));

    loop {
        let candidate = current.join(DEFAULT_CONFIG_FILENAME);
        if candidate.exists() {
            let cfg = PolicyConfig::load_from_path(&candidate)?;
            return Ok(Some((candidate, cfg)));
        }

        if stop_at_home && home_dir.is_some_and(|h| current == h) {
            return Ok(None);
        }

        match current.parent() {
            Some(parent) if parent != current => current = parent.to_path_buf(),
            _ => return Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::lookup_rule;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "vericore_rules_cfg_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn missing_optional_config_is_not_an_error_and_stops_at_home() {
        let root = temp_dir("home_bound");
        let fake_home = root.join("home");
        let proj = fake_home.join("work/rtl");
        fs::create_dir_all(&proj).expect("create proj dir");

        // Place a config ABOVE fake_home; upward search must stop at fake_home and ignore it.
        fs::write(root.join(DEFAULT_CONFIG_FILENAME), "enable_l1 = false\n").expect("write above");

        let found = discover_config_with_home(&proj, Some(&fake_home)).expect("missing is ok");
        assert!(found.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_overrides_and_rejects_malformed_config() {
        let dir = temp_dir("parse_cfg");
        let cfg_path = dir.join(DEFAULT_CONFIG_FILENAME);
        fs::write(
            &cfg_path,
            r#"
enable_l1 = true
enable_l2 = true

[style]
max_line_length = 100
forbid_tabs = false

[rules."VC-L2-WIDTH-EXPAND"]
enabled = false

[rules."VC-L2-INFER-LATCH"]
severity = "error"
"#,
        )
        .expect("write cfg");

        let (found_path, cfg) = discover_config_with_home(&dir, Some(&dir))
            .expect("valid cfg")
            .expect("found");
        assert_eq!(found_path, cfg_path);
        assert_eq!(cfg.style.max_line_length, 100);
        assert!(!cfg.style.forbid_tabs);
        assert!(!cfg.is_rule_enabled(lookup_rule("VC-L2-WIDTH-EXPAND").expect("rule")));
        assert_eq!(
            cfg.effective_severity(lookup_rule("VC-L2-INFER-LATCH").expect("rule")),
            DiagSeverity::Error
        );

        fs::write(&cfg_path, "this is = [not valid toml\n").expect("write broken");
        let err = discover_config_with_home(&dir, Some(&dir)).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));

        let _ = fs::remove_dir_all(&dir);
    }
}
