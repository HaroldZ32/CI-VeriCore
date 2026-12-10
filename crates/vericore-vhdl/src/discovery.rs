//! Optional VHDL tool discovery following strict precedence:
//! `explicit > bundled > local checkout > PATH > env`.

use crate::config::{ResolvedVhdlTool, VhdlConfig, VhdlToolSource, VhdlToolchainStatus};
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Fast zero-subprocess resolution of `(vhdl_worker_bin, ghdl_bin)` using identical precedence
/// (`explicit > bundled > local checkout > PATH > env`) without spawning `--version` probes.
#[must_use]
pub fn resolve_vhdl_tool_paths(cfg: &VhdlConfig) -> (Option<PathBuf>, Option<PathBuf>) {
    let worker = resolve_tool_path_fast(
        cfg.explicit_worker.as_deref(),
        cfg.bundled_dir.as_deref(),
        cfg.workspace_root.as_deref(),
        &["vericore-vhdl-worker", "rust_hdl_worker"],
        "VERICORE_VHDL_WORKER",
    );
    let ghdl = resolve_tool_path_fast(
        cfg.explicit_ghdl.as_deref(),
        cfg.bundled_dir.as_deref(),
        cfg.workspace_root.as_deref(),
        &["ghdl"],
        "VERICORE_GHDL",
    );
    (worker, ghdl)
}

fn resolve_tool_path_fast(
    explicit: Option<&Path>,
    bundled_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    binary_names: &[&str],
    env_var: &str,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return is_executable_file(p).then(|| p.to_path_buf());
    }
    if let Some(bdir) = bundled_dir {
        for bin in binary_names {
            let cand = bdir.join(bin);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    if let Some(root) = workspace_root {
        for rel in ["tools/bin", ".vericore/tools"] {
            for bin in binary_names {
                let cand = root.join(rel).join(bin);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            for bin in binary_names {
                let cand = dir.join(bin);
                if is_executable_file(&cand) {
                    return Some(cand);
                }
            }
        }
    }
    if let Some(raw) = env::var_os(env_var) {
        let p = PathBuf::from(raw);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    None
}

/// Discovers optional external VHDL worker binaries (`vericore-vhdl-worker` / `ghdl`) without
/// failing when absent.
#[must_use]
pub fn discover_vhdl_toolchain(cfg: &VhdlConfig) -> VhdlToolchainStatus {
    let vhdl_worker = resolve_tool(
        "vhdl_worker",
        cfg.explicit_worker.as_deref(),
        cfg.bundled_dir.as_deref(),
        cfg.workspace_root.as_deref(),
        &["vericore-vhdl-worker", "rust_hdl_worker"],
        "VERICORE_VHDL_WORKER",
        "Built-in pure-Rust VHDL-2008 interface parser is always active; set --vhdl-worker or VERICORE_VHDL_WORKER to enable an external JSON worker.",
    );
    let ghdl = resolve_tool(
        "ghdl",
        cfg.explicit_ghdl.as_deref(),
        cfg.bundled_dir.as_deref(),
        cfg.workspace_root.as_deref(),
        &["ghdl"],
        "VERICORE_GHDL",
        "Optional external ghdl not installed; VHDL entities use built-in interface/structural extraction without GPL linkage.",
    );

    let active_mode = if !cfg.enable_external_worker {
        "builtin_only"
    } else if vhdl_worker.path.is_some() {
        "external_worker"
    } else if ghdl.path.is_some() {
        "ghdl_and_builtin"
    } else {
        "builtin_only"
    }
    .to_string();

    VhdlToolchainStatus {
        builtin_interface_parser: true,
        vhdl_worker,
        ghdl,
        active_mode,
    }
}

fn resolve_tool(
    logical_name: &str,
    explicit: Option<&Path>,
    bundled_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    binary_names: &[&str],
    env_var: &str,
    missing_hint: &str,
) -> ResolvedVhdlTool {
    // 1. Explicit CLI / RPC path
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return ResolvedVhdlTool {
                name: logical_name.to_string(),
                path: Some(p.to_path_buf()),
                source: VhdlToolSource::Explicit,
                version: probe_version(p),
                hint: None,
            };
        }
        return ResolvedVhdlTool {
            name: logical_name.to_string(),
            path: None,
            source: VhdlToolSource::Missing,
            version: None,
            hint: Some(format!(
                "explicit {logical_name} path '{}' does not exist or is not executable; {missing_hint}",
                p.display()
            )),
        };
    }

    // 2. Bundled directory
    if let Some(bdir) = bundled_dir {
        for bin in binary_names {
            let cand = bdir.join(bin);
            if is_executable_file(&cand) {
                return ResolvedVhdlTool {
                    name: logical_name.to_string(),
                    path: Some(cand.clone()),
                    source: VhdlToolSource::Bundled,
                    version: probe_version(&cand),
                    hint: None,
                };
            }
        }
    }

    // 3. Local checkout (`<root>/tools/bin/<bin>` or `<root>/.vericore/tools/<bin>`)
    if let Some(root) = workspace_root {
        for rel in ["tools/bin", ".vericore/tools"] {
            for bin in binary_names {
                let cand = root.join(rel).join(bin);
                if is_executable_file(&cand) {
                    return ResolvedVhdlTool {
                        name: logical_name.to_string(),
                        path: Some(cand.clone()),
                        source: VhdlToolSource::LocalCheckout,
                        version: probe_version(&cand),
                        hint: None,
                    };
                }
            }
        }
    }

    // 4. PATH
    if let Some(path_os) = env::var_os("PATH") {
        for dir in env::split_paths(&path_os) {
            for bin in binary_names {
                let cand = dir.join(bin);
                if is_executable_file(&cand) {
                    return ResolvedVhdlTool {
                        name: logical_name.to_string(),
                        path: Some(cand.clone()),
                        source: VhdlToolSource::Path,
                        version: probe_version(&cand),
                        hint: None,
                    };
                }
            }
        }
    }

    // 5. Environment variable fallback
    if let Some(env_val) = env::var_os(env_var) {
        let p = PathBuf::from(env_val);
        if is_executable_file(&p) {
            return ResolvedVhdlTool {
                name: logical_name.to_string(),
                path: Some(p.clone()),
                source: VhdlToolSource::Env,
                version: probe_version(&p),
                hint: None,
            };
        }
    }

    ResolvedVhdlTool {
        name: logical_name.to_string(),
        path: None,
        source: VhdlToolSource::Missing,
        version: None,
        hint: Some(missing_hint.to_string()),
    }
}

#[cfg(unix)]
fn is_executable_file(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata()
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(p: &Path) -> bool {
    p.is_file()
}

fn probe_version(bin: &Path) -> Option<String> {
    let mut child = Command::new(bin)
        .arg("--version")
        .current_dir(env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    if let Some(line) = txt.lines().find(|l| !l.trim().is_empty()) {
        return Some(line.trim().chars().take(120).collect());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    err.lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().chars().take(120).collect())
}
