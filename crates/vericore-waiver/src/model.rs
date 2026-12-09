//! `.vcw.toml` object-anchored waiver schema, persistence, and Block-to-Top promotion.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Current `.vcw.toml` waiver file schema version.
pub const WAIVER_SCHEMA_VERSION: u32 = 1;

/// Errors returned while loading, mutating, or saving `.vcw.toml` waiver files.
#[derive(Debug, Error)]
pub enum WaiverError {
    #[error("waiver file '{path}' exists but could not be read: {source}")]
    Unreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write waiver file '{path}': {source}")]
    WriteFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse waiver file '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to serialize waiver file: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("duplicate waiver id '{0}'")]
    DuplicateId(String),
}

/// A single object-anchored waiver record (intentionally never bound to line numbers).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverEntry {
    pub id: String,
    pub rule_id: String,
    pub hier_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ast_fingerprint: Option<String>,
    pub author: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

const fn default_schema_version() -> u32 {
    WAIVER_SCHEMA_VERSION
}

/// Top-level `.vcw.toml` waiver collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, rename = "waiver")]
    pub waivers: Vec<WaiverEntry>,
}

impl Default for WaiverFile {
    fn default() -> Self {
        Self {
            schema_version: WAIVER_SCHEMA_VERSION,
            waivers: Vec::new(),
        }
    }
}

impl WaiverFile {
    /// Parses a `.vcw.toml` string into a [`WaiverFile`].
    pub fn parse_toml(raw: &str, path: &Path) -> Result<Self, WaiverError> {
        let parsed: Self = toml::from_str(raw).map_err(|source| WaiverError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        let mut seen = std::collections::HashSet::new();
        for w in &parsed.waivers {
            if !seen.insert(w.id.as_str()) {
                return Err(WaiverError::DuplicateId(w.id.clone()));
            }
        }
        Ok(parsed)
    }

    /// Loads a `.vcw.toml` waiver file from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, WaiverError> {
        let raw = fs::read_to_string(path).map_err(|source| WaiverError::Unreadable {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_toml(&raw, path)
    }

    /// Loads an optional waiver file: returns `Ok(WaiverFile::default())` if `path` does not exist,
    /// and returns `Err` if the file exists but is unreadable or malformed.
    pub fn load_optional(path: &Path) -> Result<Self, WaiverError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load_from_path(path)
    }

    /// Serializes this [`WaiverFile`] into canonical pretty-printed TOML.
    pub fn to_toml_string(&self) -> Result<String, WaiverError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Atomically writes this [`WaiverFile`] to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), WaiverError> {
        let rendered = self.to_toml_string()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| WaiverError::WriteFailed {
                path: path.to_path_buf(),
                source,
            })?;
        }
        let tmp = path.with_extension(format!("vcw.tmp.{}", std::process::id()));
        fs::write(&tmp, rendered).map_err(|source| WaiverError::WriteFailed {
            path: tmp.clone(),
            source,
        })?;
        fs::rename(&tmp, path).map_err(|source| {
            let _ = fs::remove_file(&tmp);
            WaiverError::WriteFailed {
                path: path.to_path_buf(),
                source,
            }
        })
    }

    /// Adds a waiver entry, rejecting duplicate IDs.
    pub fn add_waiver(&mut self, entry: WaiverEntry) -> Result<(), WaiverError> {
        if self.waivers.iter().any(|w| w.id == entry.id) {
            return Err(WaiverError::DuplicateId(entry.id));
        }
        self.waivers.push(entry);
        Ok(())
    }

    /// Removes a waiver entry by `id`, returning `true` if one was removed.
    pub fn remove_waiver(&mut self, id: &str) -> bool {
        let before = self.waivers.len();
        self.waivers.retain(|w| w.id != id);
        self.waivers.len() < before
    }

    /// Promotes block-level waivers to a higher integration hierarchy by prepending `parent_prefix`
    /// (e.g., `"top.u_sub"`) to each waiver's `hier_path`.
    ///
    /// Waivers starting with `**` or already prefixed by `parent_prefix.` are preserved without
    /// double-prefixing.
    #[must_use]
    pub fn promote(&self, parent_prefix: &str) -> Self {
        let clean_prefix = parent_prefix.trim().trim_matches('.');
        if clean_prefix.is_empty() {
            return self.clone();
        }
        let dot_prefix = format!("{clean_prefix}.");
        let promoted = self
            .waivers
            .iter()
            .cloned()
            .map(|mut w| {
                let trimmed = w.hier_path.trim().trim_matches('.');
                if trimmed.is_empty() {
                    w.hier_path = clean_prefix.to_string();
                } else if trimmed.starts_with("**")
                    || trimmed == clean_prefix
                    || trimmed.starts_with(&dot_prefix)
                {
                    w.hier_path = trimmed.to_string();
                } else {
                    w.hier_path = format!("{clean_prefix}.{trimmed}");
                }
                w
            })
            .collect();

        Self {
            schema_version: self.schema_version,
            waivers: promoted,
        }
    }
}
