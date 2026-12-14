//! Optional external formal toolchain discovery (`yosys`/`sby` + `rIC3`/`btormc`/`bitwuzla`/`yosys-smtbmc`/`z3`).
//!
//! Strictly enforces the `AGENT.md` resolution precedence:
//! **`RPC/CLI explicit` > `bundled` > `local checkout` > `PATH` > `env`**
//! (`VERICORE_YOSYS` / `VERICORE_YOSYS_DIR`, `VERICORE_FORMAL_SOLVER` / `VERICORE_FORMAL_SOLVER_DIR`).

use crate::config::{
    FormalConfig, FormalFrontendKind, FormalSolverKind, FormalToolStatus, FormalToolchainReport,
    FormalToolchainSource,
};
use crate::runner::{SubprocessOutcome, run_isolated_command};
use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const FRONTEND_CANDIDATES: &[&str] = &["yosys", "sby"];
const SOLVER_CANDIDATES: &[&str] = &["rIC3", "ric3", "btormc", "bitwuzla", "yosys-smtbmc", "z3"];

/// Discovers optional formal frontend (`yosys`/`sby`) and backend solver binaries
/// using the current process environment and [`FormalConfig`].
#[must_use]
pub fn discover_formal_toolchain(cfg: &FormalConfig) -> FormalToolchainReport {
    let path_env = env::var_os("PATH");
    let env_yosys = env::var_os("VERICORE_YOSYS").map(PathBuf::from);
    let env_yosys_dir = env::var_os("VERICORE_YOSYS_DIR").map(PathBuf::from);
    let env_solver = env::var_os("VERICORE_FORMAL_SOLVER").map(PathBuf::from);
    let env_solver_dir = env::var_os("VERICORE_FORMAL_SOLVER_DIR").map(PathBuf::from);
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    discover_formal_toolchain_with_inputs(
        cfg,
        exe_dir.as_deref(),
        path_env.as_deref(),
        env_yosys.as_deref(),
        env_yosys_dir.as_deref(),
        env_solver.as_deref(),
        env_solver_dir.as_deref(),
    )
}

/// Deterministic discovery entry point with injectable environment inputs (for unit tests).
#[must_use]
pub fn discover_formal_toolchain_with_inputs(
    cfg: &FormalConfig,
    bundled_exe_dir: Option<&Path>,
    path_env: Option<&OsStr>,
    env_yosys: Option<&Path>,
    env_yosys_dir: Option<&Path>,
    env_solver: Option<&Path>,
    env_solver_dir: Option<&Path>,
) -> FormalToolchainReport {
    let frontend = discover_binary(
        "formal_yosys",
        FRONTEND_CANDIDATES,
        cfg.explicit_yosys.as_deref(),
        bundled_exe_dir,
        cfg.workspace_root.as_deref(),
        path_env,
        env_yosys,
        env_yosys_dir,
        "VERICORE_YOSYS",
        "Optional formal frontend (yosys / sby) not found; Tier-3 formal worker disabled.",
    );

    let frontend_kind = frontend
        .resolved_path
        .as_deref()
        .map(|p| classify_frontend(p, cfg.prefer_yosys_slang));

    let solver = discover_binary(
        "formal_solver",
        SOLVER_CANDIDATES,
        cfg.explicit_solver.as_deref(),
        bundled_exe_dir,
        cfg.workspace_root.as_deref(),
        path_env,
        env_solver,
        env_solver_dir,
        "VERICORE_FORMAL_SOLVER",
        "Optional formal solver (rIC3 / btormc / bitwuzla / yosys-smtbmc / z3) not found; Tier-3 formal worker disabled.",
    );

    let solver_kind = solver.resolved_path.as_deref().map(classify_solver);

    // SymbiYosys (`sby`) can orchestrate its own internal solver, whereas `yosys` requires a solver.
    let sby_standalone = matches!(frontend_kind, Some(FormalFrontendKind::Sby));
    let worker_ready = frontend.available && (solver.available || sby_standalone);

    let worker_summary = if worker_ready {
        let primary_path = solver
            .resolved_path
            .clone()
            .or_else(|| frontend.resolved_path.clone());
        let primary_source = if frontend.source == FormalToolchainSource::Explicit
            || solver.source == FormalToolchainSource::Explicit
        {
            FormalToolchainSource::Explicit
        } else {
            frontend.source
        };
        let note = match (frontend_kind, solver_kind) {
            (Some(fk), Some(sk)) => format!(
                "Tier-3 Auto-Formal ready ({fk:?} + {sk:?}; max_depth={}, timeout={}s, max_mem={}MiB).",
                cfg.max_depth, cfg.timeout_sec, cfg.max_mem_mb
            ),
            (Some(fk), None) => format!(
                "Tier-3 Auto-Formal ready ({fk:?}; max_depth={}, timeout={}s, max_mem={}MiB).",
                cfg.max_depth, cfg.timeout_sec, cfg.max_mem_mb
            ),
            _ => "Tier-3 Auto-Formal ready.".to_string(),
        };
        FormalToolStatus {
            tool: "formal_worker".to_string(),
            available: true,
            source: primary_source,
            resolved_path: primary_path,
            note,
        }
    } else {
        let missing_note = match (frontend.available, solver.available) {
            (false, false) => {
                "Optional Tier-3 formal tools not found (install yosys + rIC3/btormc/bitwuzla/z3 or set VERICORE_YOSYS / VERICORE_FORMAL_SOLVER); core L1-L3 lint unaffected.".to_string()
            }
            (false, true) => {
                "Optional formal frontend (yosys / sby) missing while solver is present; Tier-3 formal disabled.".to_string()
            }
            (true, false) => {
                "Optional formal solver (rIC3 / btormc / bitwuzla / yosys-smtbmc / z3) missing while yosys is present; Tier-3 formal disabled.".to_string()
            }
            (true, true) => unreachable!(),
        };
        FormalToolStatus {
            tool: "formal_worker".to_string(),
            available: false,
            source: FormalToolchainSource::Missing,
            resolved_path: None,
            note: missing_note,
        }
    };

    FormalToolchainReport {
        frontend,
        frontend_kind,
        solver,
        solver_kind,
        worker_summary,
    }
}

#[allow(clippy::too_many_arguments)]
fn discover_binary(
    tool_name: &str,
    candidates: &[&str],
    explicit_bin: Option<&Path>,
    bundled_exe_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    path_env: Option<&OsStr>,
    env_bin: Option<&Path>,
    env_dir: Option<&Path>,
    env_var_name: &str,
    missing_note: &str,
) -> FormalToolStatus {
    // 1. Explicit RPC/CLI path.
    if let Some(bin) = explicit_bin {
        if is_executable_file(bin) {
            return FormalToolStatus {
                tool: tool_name.to_string(),
                available: true,
                source: FormalToolchainSource::Explicit,
                resolved_path: Some(bin.to_path_buf()),
                note: format!("Using explicit {tool_name} '{}'.", bin.display()),
            };
        }
        return FormalToolStatus {
            tool: tool_name.to_string(),
            available: false,
            source: FormalToolchainSource::Missing,
            resolved_path: None,
            note: format!(
                "Configured explicit {tool_name} '{}' not found or not executable; formal feature disabled.",
                bin.display()
            ),
        };
    }

    // 2. Bundled (`<exe_dir>/bin/<tool>` or `<exe_dir>/<tool>`).
    if let Some(dir) = bundled_exe_dir {
        for sub in [dir.join("bin"), dir.to_path_buf()] {
            if let Some(found) = probe_dir_candidates(&sub, candidates) {
                return FormalToolStatus {
                    tool: tool_name.to_string(),
                    available: true,
                    source: FormalToolchainSource::Bundled,
                    resolved_path: Some(found),
                    note: format!("Using bundled {tool_name}."),
                };
            }
        }
    }

    // 3. Local checkout (`.vericore/tools/bin`, `build/formal/bin`).
    if let Some(root) = workspace_root {
        for rel in [".vericore/tools/bin", "build/formal/bin"] {
            if let Some(found) = probe_dir_candidates(&root.join(rel), candidates) {
                return FormalToolStatus {
                    tool: tool_name.to_string(),
                    available: true,
                    source: FormalToolchainSource::LocalCheckout,
                    resolved_path: Some(found),
                    note: format!("Using local-checkout {tool_name}."),
                };
            }
        }
    }

    // 4. PATH.
    if let Some(paths) = path_env {
        for dir in env::split_paths(paths) {
            if let Some(found) = probe_dir_candidates(&dir, candidates) {
                return FormalToolStatus {
                    tool: tool_name.to_string(),
                    available: true,
                    source: FormalToolchainSource::Path,
                    resolved_path: Some(found),
                    note: format!("Using {tool_name} from PATH."),
                };
            }
        }
    }

    // 5. Environment (`VERICORE_*` / `VERICORE_*_DIR`).
    if let Some(bin) = env_bin
        && is_executable_file(bin)
    {
        return FormalToolStatus {
            tool: tool_name.to_string(),
            available: true,
            source: FormalToolchainSource::Env,
            resolved_path: Some(bin.to_path_buf()),
            note: format!("Using {tool_name} from {env_var_name}."),
        };
    }
    if let Some(dir) = env_dir
        && let Some(found) = probe_dir_candidates(dir, candidates)
    {
        return FormalToolStatus {
            tool: tool_name.to_string(),
            available: true,
            source: FormalToolchainSource::Env,
            resolved_path: Some(found),
            note: format!("Using {tool_name} from {env_var_name}_DIR."),
        };
    }

    FormalToolStatus {
        tool: tool_name.to_string(),
        available: false,
        source: FormalToolchainSource::Missing,
        resolved_path: None,
        note: missing_note.to_string(),
    }
}

/// Classifies a resolved frontend binary path into `Sby`, `YosysSlang`, or `YosysBuiltin`.
#[must_use]
pub fn classify_frontend(path: &Path, prefer_yosys_slang: bool) -> FormalFrontendKind {
    let fname = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname.contains("sby") {
        return FormalFrontendKind::Sby;
    }
    if prefer_yosys_slang && detect_yosys_slang_plugin(path) {
        return FormalFrontendKind::YosysSlang;
    }
    FormalFrontendKind::YosysBuiltin
}

/// Probes whether `yosys` can load the `slang` plugin without failing or hanging.
fn detect_yosys_slang_plugin(yosys_bin: &Path) -> bool {
    if let Some(val) = env::var_os("VERICORE_YOSYS_SLANG") {
        let s = val.to_string_lossy();
        if s == "1" || s.eq_ignore_ascii_case("true") {
            return true;
        }
        if s == "0" || s.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    // Lightweight probe: check sibling plugin dir first to avoid unnecessary process spawns.
    if let Some(parent) = yosys_bin.parent() {
        for rel in [
            "../share/yosys/plugins/slang.so",
            "../lib/yosys/plugins/slang.so",
            "slang.so",
        ] {
            if parent.join(rel).is_file() {
                return true;
            }
        }
    }
    // Check standard `yosys -m slang -p "help read_slang"` only if the binary looks like real yosys.
    let fname = yosys_bin
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname != "yosys" {
        return false;
    }
    // Toolchain discovery runs on the same RPC thread as workspace queries.
    probe_yosys_slang(yosys_bin, Duration::from_secs(2))
}

fn probe_yosys_slang(bin: &Path, timeout: Duration) -> bool {
    let args = ["-q", "-m", "slang", "-p", "help read_slang"].map(String::from);
    matches!(
        run_isolated_command(bin, &args, &env::temp_dir(), timeout, crate::DEFAULT_MAX_MEM_MB, None),
        SubprocessOutcome::Exited { exit_code: Some(0), stdout, .. } if stdout.contains("read_slang")
    )
}

/// Classifies a resolved formal solver binary name.
#[must_use]
pub fn classify_solver(path: &Path) -> FormalSolverKind {
    let fname = path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if fname.contains("ric3") {
        FormalSolverKind::RIc3
    } else if fname.contains("btormc") {
        FormalSolverKind::Btormc
    } else if fname.contains("bitwuzla") {
        FormalSolverKind::Bitwuzla
    } else if fname.contains("smtbmc") {
        FormalSolverKind::YosysSmtbmc
    } else if fname == "z3" || fname.starts_with("z3-") || fname.ends_with("-z3") {
        FormalSolverKind::Z3
    } else {
        FormalSolverKind::Custom
    }
}

fn probe_dir_candidates(dir: &Path, candidates: &[&str]) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    for name in candidates {
        let p = dir.join(name);
        if is_executable_file(&p) {
            return Some(p);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_fake_exec(dir: &Path, name: &str) -> PathBuf {
        fs::create_dir_all(dir).expect("mkdir");
        let p = dir.join(name);
        fs::write(&p, "#!/bin/sh\nexit 0\n").expect("write exec");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).expect("chmod");
        }
        p
    }

    #[cfg(unix)]
    #[test]
    fn yosys_probe_requires_success_within_deadline() {
        let dir = crate::SandboxDir::create("yosys_probe").unwrap();
        let bin = make_fake_exec(dir.path(), "yosys");
        fs::write(&bin, "#!/bin/sh\necho read_slang\n").unwrap();
        assert!(probe_yosys_slang(&bin, Duration::from_secs(2)));
        fs::write(&bin, "#!/bin/sh\necho read_slang\nexec sleep 5\n").unwrap();
        let start = std::time::Instant::now();
        assert!(!probe_yosys_slang(&bin, Duration::from_millis(100)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn precedence_order_is_explicit_bundled_local_path_env() {
        let base = env::temp_dir().join(format!("vericore_formal_disc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let explicit_dir = base.join("explicit");
        let bundled_dir = base.join("bundled");
        let ws_root = base.join("ws");
        let local_dir = ws_root.join(".vericore/tools/bin");
        let path_dir = base.join("path_bin");
        let env_dir = base.join("env_bin");

        let exp_y = make_fake_exec(&explicit_dir, "yosys");
        let exp_s = make_fake_exec(&explicit_dir, "rIC3");
        let _bun_y = make_fake_exec(&bundled_dir.join("bin"), "yosys");
        let _bun_s = make_fake_exec(&bundled_dir.join("bin"), "btormc");
        let _loc_y = make_fake_exec(&local_dir, "yosys");
        let _loc_s = make_fake_exec(&local_dir, "bitwuzla");
        let _pth_y = make_fake_exec(&path_dir, "yosys");
        let _pth_s = make_fake_exec(&path_dir, "z3");
        let env_y = make_fake_exec(&env_dir, "yosys");
        let env_s = make_fake_exec(&env_dir, "yosys-smtbmc");

        let cfg_exp = FormalConfig {
            explicit_yosys: Some(exp_y.clone()),
            explicit_solver: Some(exp_s.clone()),
            workspace_root: Some(ws_root.clone()),
            prefer_yosys_slang: false,
            ..FormalConfig::default()
        };
        let r1 = discover_formal_toolchain_with_inputs(
            &cfg_exp,
            Some(&bundled_dir),
            Some(path_dir.as_os_str()),
            Some(&env_y),
            None,
            Some(&env_s),
            None,
        );
        assert!(r1.is_ready());
        assert_eq!(r1.frontend.source, FormalToolchainSource::Explicit);
        assert_eq!(r1.solver.source, FormalToolchainSource::Explicit);
        assert_eq!(r1.solver_kind, Some(FormalSolverKind::RIc3));

        // Without explicit -> bundled wins.
        let cfg_auto = FormalConfig {
            workspace_root: Some(ws_root.clone()),
            prefer_yosys_slang: false,
            ..FormalConfig::default()
        };
        let r2 = discover_formal_toolchain_with_inputs(
            &cfg_auto,
            Some(&bundled_dir),
            Some(path_dir.as_os_str()),
            Some(&env_y),
            None,
            Some(&env_s),
            None,
        );
        assert_eq!(r2.frontend.source, FormalToolchainSource::Bundled);
        assert_eq!(r2.solver.source, FormalToolchainSource::Bundled);
        assert_eq!(r2.solver_kind, Some(FormalSolverKind::Btormc));

        // Without bundled -> local checkout wins.
        let r3 = discover_formal_toolchain_with_inputs(
            &cfg_auto,
            None,
            Some(path_dir.as_os_str()),
            Some(&env_y),
            None,
            Some(&env_s),
            None,
        );
        assert_eq!(r3.frontend.source, FormalToolchainSource::LocalCheckout);
        assert_eq!(r3.solver.source, FormalToolchainSource::LocalCheckout);
        assert_eq!(r3.solver_kind, Some(FormalSolverKind::Bitwuzla));

        // Without local checkout -> PATH wins.
        let cfg_no_ws = FormalConfig {
            prefer_yosys_slang: false,
            ..FormalConfig::default()
        };
        let r4 = discover_formal_toolchain_with_inputs(
            &cfg_no_ws,
            None,
            Some(path_dir.as_os_str()),
            Some(&env_y),
            None,
            Some(&env_s),
            None,
        );
        assert_eq!(r4.frontend.source, FormalToolchainSource::Path);
        assert_eq!(r4.solver.source, FormalToolchainSource::Path);
        assert_eq!(r4.solver_kind, Some(FormalSolverKind::Z3));

        // Without PATH -> Env wins.
        let r5 = discover_formal_toolchain_with_inputs(
            &cfg_no_ws,
            None,
            None,
            Some(&env_y),
            None,
            Some(&env_s),
            None,
        );
        assert_eq!(r5.frontend.source, FormalToolchainSource::Env);
        assert_eq!(r5.solver.source, FormalToolchainSource::Env);
        assert_eq!(r5.solver_kind, Some(FormalSolverKind::YosysSmtbmc));

        // None available -> graceful missing, not panic.
        let r6 =
            discover_formal_toolchain_with_inputs(&cfg_no_ws, None, None, None, None, None, None);
        assert!(!r6.is_ready());
        assert_eq!(r6.worker_summary.source, FormalToolchainSource::Missing);

        let _ = fs::remove_dir_all(&base);
    }
}
