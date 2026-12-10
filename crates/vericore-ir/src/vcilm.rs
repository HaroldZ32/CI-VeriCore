//! Formal hierarchical `Lint-ILM` abstraction archive (`.vcilm`) for billion-gate SoC integration.
//!
//! A `.vcilm` file packages a signed-off subsystem's:
//! - Transitive boundary [`LintIlm`] (ports, multi-level combinational feedthroughs, propagated
//!   clock/reset roles, and propagated constant outputs),
//! - Empty-body [`ModuleStub`] for zero-re-elaboration Slang integration at higher hierarchy levels,
//! - Per-feedthrough combinational logic depth weights for cross-boundary depth checks,
//! - Embedded block-level waivers ready for automatic Block-to-Top promotion, and
//! - Provenance & integrity metadata.

use crate::ilm::{LINT_ILM_SCHEMA_VERSION, LintIlm, ModuleStub};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Magic format tag embedded in every `.vcilm` archive.
pub const VCILM_MAGIC: &str = "VCILM_V1";

/// Current schema version for `.vcilm` abstraction archives.
pub const VCILM_SCHEMA_VERSION: u32 = 1;

/// Maximum combinational logic depth carried across a specific input-to-output port feedthrough
/// inside an abstracted subsystem.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcIlmFeedthroughDepth {
    pub in_port: String,
    pub out_port: String,
    pub max_comb_depth: u32,
}

/// Serializable block-level waiver embedded inside a `.vcilm` archive for Block-to-Top promotion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcIlmWaiver {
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

/// Provenance and summary statistics recorded when exporting a `.vcilm` archive.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcIlmMetadata {
    pub tool_version: String,
    pub abstracted_module_count: usize,
    #[serde(default)]
    pub abstracted_modules: Vec<String>,
    pub source_digest: u64,
    pub max_internal_comb_depth: u32,
}

/// Portable, self-contained `.vcilm` formal interface abstraction archive for one signed-off module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcIlmArchive {
    pub magic: String,
    pub schema_version: u32,
    pub module_name: String,
    pub ilm: LintIlm,
    pub stub: ModuleStub,
    #[serde(default)]
    pub feedthrough_depths: Vec<VcIlmFeedthroughDepth>,
    #[serde(default)]
    pub waivers: Vec<VcIlmWaiver>,
    #[serde(default)]
    pub metadata: VcIlmMetadata,
}

impl VcIlmArchive {
    /// Creates a validated `.vcilm` archive for `module_name`, ensuring ILM hashes are up to date.
    #[must_use]
    pub fn new(
        module_name: impl Into<String>,
        mut ilm: LintIlm,
        stub: ModuleStub,
        feedthrough_depths: Vec<VcIlmFeedthroughDepth>,
        waivers: Vec<VcIlmWaiver>,
        metadata: VcIlmMetadata,
    ) -> Self {
        let name = module_name.into();
        ilm.module_name = name.clone();
        ilm.schema_version = LINT_ILM_SCHEMA_VERSION;
        ilm.compute_hashes();
        Self {
            magic: VCILM_MAGIC.to_string(),
            schema_version: VCILM_SCHEMA_VERSION,
            module_name: name,
            ilm,
            stub,
            feedthrough_depths,
            waivers,
            metadata,
        }
    }

    /// Verifies archive header magic, schema version, module naming, and deterministic ILM hashes.
    pub fn validate(&self) -> Result<(), String> {
        if self.magic != VCILM_MAGIC {
            return Err(format!(
                "invalid .vcilm magic '{}': expected '{}'",
                self.magic, VCILM_MAGIC
            ));
        }
        if self.schema_version != VCILM_SCHEMA_VERSION {
            return Err(format!(
                "unsupported .vcilm schema_version {}: expected {}",
                self.schema_version, VCILM_SCHEMA_VERSION
            ));
        }
        if self.module_name.trim().is_empty() {
            return Err("invalid .vcilm archive: empty module_name".to_string());
        }
        if self.ilm.module_name != self.module_name {
            return Err(format!(
                ".vcilm module_name mismatch: archive '{}' vs ilm '{}'",
                self.module_name, self.ilm.module_name
            ));
        }
        if self.stub.module_name != self.module_name {
            return Err(format!(
                ".vcilm module_name mismatch: archive '{}' vs stub '{}'",
                self.module_name, self.stub.module_name
            ));
        }
        let mut check = self.ilm.clone();
        check.compute_hashes();
        if check.interface_hash != self.ilm.interface_hash
            || check.summary_hash != self.ilm.summary_hash
        {
            return Err(format!(
                ".vcilm integrity check failed for '{}': ILM hash mismatch",
                self.module_name
            ));
        }
        Ok(())
    }

    /// Atomically serializes and writes this `.vcilm` archive to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory '{}': {e}", parent.display()))?;
        }
        let rendered = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize .vcilm '{}': {e}", self.module_name))?;
        let tmp_name = format!(
            "{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("model.vcilm"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, rendered)
            .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!(
                "failed to move '{}' -> '{}': {e}",
                tmp_path.display(),
                path.display()
            )
        })
    }

    /// Loads and validates a `.vcilm` archive from disk.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read .vcilm '{}': {e}", path.display()))?;
        let archive: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse .vcilm '{}': {e}", path.display()))?;
        archive.validate()?;
        Ok(archive)
    }

    /// Recursively discovers and loads all `*.vcilm` files inside `dir` in deterministic path order.
    pub fn load_dir(dir: &Path) -> Result<Vec<Self>, String> {
        if !dir.is_dir() {
            return Err(format!(
                ".vcilm directory '{}' does not exist or is not a directory",
                dir.display()
            ));
        }
        let mut paths = Vec::new();
        collect_vcilm_paths(dir, &mut paths)?;
        paths.sort();
        let mut archives = Vec::with_capacity(paths.len());
        for p in paths {
            archives.push(Self::load_from_path(&p)?);
        }
        Ok(archives)
    }
}

fn collect_vcilm_paths(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read .vcilm directory '{}': {e}", dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_vcilm_paths(&p, out)?;
        } else if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("vcilm"))
        {
            out.push(p);
        }
    }
    Ok(())
}
