use crate::DbError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use vericore_ir::{Diagnostic, LINT_ILM_SCHEMA_VERSION, LintIlm};

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// On-disk Lint-ILM cache record stored at `<cache_dir>/ilm/<module>_<param_hash:016x>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedIlmRecord {
    pub schema_version: u32,
    pub source_content_hash: u64,
    pub package_hashes: BTreeMap<String, u64>,
    pub child_interface_hashes: BTreeMap<String, u64>,
    pub ilm: LintIlm,
    #[serde(default)]
    pub diagnostics: Vec<Diagnostic>,
}

fn sanitize_module_filename(module_name: &str) -> String {
    module_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn ilm_cache_path(cache_dir: &Path, module_name: &str, param_hash: u64) -> PathBuf {
    let safe_mod = sanitize_module_filename(module_name);
    cache_dir
        .join("ilm")
        .join(format!("{safe_mod}_{param_hash:016x}.json"))
}

pub(crate) fn try_load_valid_ilm(
    cache_dir: &Path,
    module_name: &str,
    param_hash: u64,
    expected_source_hash: u64,
    expected_package_hashes: &BTreeMap<String, u64>,
    expected_child_interface_hashes: &BTreeMap<String, u64>,
) -> Option<CachedIlmRecord> {
    let path = ilm_cache_path(cache_dir, module_name, param_hash);
    let bytes = fs::read(&path).ok()?;
    let record: CachedIlmRecord = serde_json::from_slice(&bytes).ok()?;

    if record.schema_version != LINT_ILM_SCHEMA_VERSION {
        return None;
    }
    if record.ilm.schema_version != LINT_ILM_SCHEMA_VERSION {
        return None;
    }
    if record.ilm.module_name != module_name || record.ilm.param_hash != param_hash {
        return None;
    }
    if record.source_content_hash != expected_source_hash {
        return None;
    }
    if &record.package_hashes != expected_package_hashes {
        return None;
    }
    if &record.child_interface_hashes != expected_child_interface_hashes {
        return None;
    }

    Some(record)
}

pub(crate) fn write_ilm_record_atomic(
    cache_dir: &Path,
    module_name: &str,
    param_hash: u64,
    record: &CachedIlmRecord,
) -> Result<(), DbError> {
    let ilm_dir = cache_dir.join("ilm");
    fs::create_dir_all(&ilm_dir).map_err(|source| DbError::Io {
        path: ilm_dir.clone(),
        source,
    })?;

    let safe_mod = sanitize_module_filename(module_name);
    let final_path = ilm_dir.join(format!("{safe_mod}_{param_hash:016x}.json"));
    let pid = std::process::id();
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = ilm_dir.join(format!(".{safe_mod}_{param_hash:016x}.{pid}.{seq}.tmp"));

    let json = serde_json::to_vec(record)?;
    fs::write(&tmp_path, json).map_err(|source| DbError::Io {
        path: tmp_path.clone(),
        source,
    })?;

    fs::rename(&tmp_path, &final_path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        DbError::Io {
            path: final_path,
            source,
        }
    })?;

    Ok(())
}
