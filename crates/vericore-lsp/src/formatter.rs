//! Optional external SystemVerilog formatter discovery and pipe-safe subprocess runner.

use serde::{Deserialize, Serialize};
use std::env;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use vericore_ir::SourceSpan;
use vericore_rules::TextEdit;

/// Source from which an external optional tool binary was resolved.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainSource {
    Explicit,
    Bundled,
    LocalCheckout,
    Path,
    Env,
    Missing,
}

/// Resolution status reported via `vericore/workspace/toolchainStatus`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainStatus {
    pub tool: String,
    pub available: bool,
    pub source: ToolchainSource,
    pub resolved_path: Option<PathBuf>,
    pub note: String,
}

/// Configuration for optional external formatter discovery & execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatterConfig {
    pub explicit_bin: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub timeout: Duration,
    pub workspace_root: Option<PathBuf>,
}

impl Default for FormatterConfig {
    fn default() -> Self {
        Self {
            explicit_bin: None,
            extra_args: Vec::new(),
            timeout: Duration::from_secs(5),
            workspace_root: None,
        }
    }
}

/// Outcome of invoking the optional external formatter subprocess.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatOutcome {
    /// Formatted document replacement edits (empty if unchanged).
    Formatted(Vec<TextEdit>),
    /// Optional formatter tool is not installed (normal graceful degradation, not an error).
    Unavailable(String),
    /// Subprocess crashed, broke pipe (`EPIPE`), timed out, or returned non-zero.
    Degraded(String),
}

const FORMATTER_CANDIDATES: &[&str] = &["verible-verilog-format", "slang-format"];

/// Resolves an optional formatter binary following strict precedence:
/// `explicit > bundled > local checkout > PATH > env`.
#[must_use]
pub fn discover_formatter(cfg: &FormatterConfig) -> ToolchainStatus {
    let path_env = env::var_os("PATH");
    let env_bin = env::var_os("VERICORE_FORMATTER").map(PathBuf::from);
    let env_dir = env::var_os("VERICORE_FORMATTER_DIR").map(PathBuf::from);
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    discover_formatter_with_inputs(
        cfg.explicit_bin.as_deref(),
        exe_dir.as_deref(),
        cfg.workspace_root.as_deref(),
        path_env.as_deref(),
        env_bin.as_deref(),
        env_dir.as_deref(),
    )
}

/// Deterministic helper for [`discover_formatter`] with injectable environment inputs.
#[must_use]
pub fn discover_formatter_with_inputs(
    explicit_bin: Option<&Path>,
    bundled_exe_dir: Option<&Path>,
    workspace_root: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
    env_bin: Option<&Path>,
    env_dir: Option<&Path>,
) -> ToolchainStatus {
    // 1. Explicit RPC/CLI path.
    if let Some(bin) = explicit_bin {
        if is_executable_file(bin) {
            return ToolchainStatus {
                tool: "formatter".to_string(),
                available: true,
                source: ToolchainSource::Explicit,
                resolved_path: Some(bin.to_path_buf()),
                note: format!("Using explicit formatter '{}'", bin.display()),
            };
        }
        return ToolchainStatus {
            tool: "formatter".to_string(),
            available: false,
            source: ToolchainSource::Missing,
            resolved_path: None,
            note: format!(
                "Configured explicit formatter '{}' not found or not executable; formatting disabled.",
                bin.display()
            ),
        };
    }

    // 2. Bundled (`<exe_dir>/bin/<tool>` or `<exe_dir>/<tool>`).
    if let Some(dir) = bundled_exe_dir {
        for sub in [dir.join("bin"), dir.to_path_buf()] {
            if let Some(found) = probe_dir_candidates(&sub) {
                return ToolchainStatus {
                    tool: "formatter".to_string(),
                    available: true,
                    source: ToolchainSource::Bundled,
                    resolved_path: Some(found),
                    note: "Using bundled external formatter.".to_string(),
                };
            }
        }
    }

    // 3. Local checkout (`.vericore/tools/bin`, `build/formatter/bin`).
    if let Some(root) = workspace_root {
        for rel in [".vericore/tools/bin", "build/formatter/bin"] {
            if let Some(found) = probe_dir_candidates(&root.join(rel)) {
                return ToolchainStatus {
                    tool: "formatter".to_string(),
                    available: true,
                    source: ToolchainSource::LocalCheckout,
                    resolved_path: Some(found),
                    note: "Using local-checkout external formatter.".to_string(),
                };
            }
        }
    }

    // 4. PATH.
    if let Some(paths) = path_env {
        for dir in env::split_paths(paths) {
            if let Some(found) = probe_dir_candidates(&dir) {
                return ToolchainStatus {
                    tool: "formatter".to_string(),
                    available: true,
                    source: ToolchainSource::Path,
                    resolved_path: Some(found),
                    note: "Using external formatter from PATH.".to_string(),
                };
            }
        }
    }

    // 5. Environment (`VERICORE_FORMATTER` / `VERICORE_FORMATTER_DIR`).
    if let Some(bin) = env_bin
        && is_executable_file(bin)
    {
        return ToolchainStatus {
            tool: "formatter".to_string(),
            available: true,
            source: ToolchainSource::Env,
            resolved_path: Some(bin.to_path_buf()),
            note: "Using external formatter from VERICORE_FORMATTER.".to_string(),
        };
    }
    if let Some(dir) = env_dir
        && let Some(found) = probe_dir_candidates(dir)
    {
        return ToolchainStatus {
            tool: "formatter".to_string(),
            available: true,
            source: ToolchainSource::Env,
            resolved_path: Some(found),
            note: "Using external formatter from VERICORE_FORMATTER_DIR.".to_string(),
        };
    }

    ToolchainStatus {
        tool: "formatter".to_string(),
        available: false,
        source: ToolchainSource::Missing,
        resolved_path: None,
        note: "Optional external formatter (verible-verilog-format / slang-format) not found; formatting disabled.".to_string(),
    }
}

/// Formats `source` by piping it through the resolved optional external formatter subprocess.
///
/// Enforces timeout killing and catches `EPIPE`/non-zero exits cleanly without ever panicking.
#[must_use]
pub fn format_document(file_path: &str, source: &str, cfg: &FormatterConfig) -> FormatOutcome {
    let status = discover_formatter(cfg);
    format_document_with_status(file_path, source, &status, cfg)
}

/// Formats `source` using a pre-resolved [`ToolchainStatus`].
#[must_use]
pub fn format_document_with_status(
    file_path: &str,
    source: &str,
    status: &ToolchainStatus,
    cfg: &FormatterConfig,
) -> FormatOutcome {
    let Some(bin) = &status.resolved_path else {
        return FormatOutcome::Unavailable(status.note.clone());
    };

    let mut cmd = Command::new(bin);
    if !cfg.extra_args.is_empty() {
        cmd.args(&cfg.extra_args);
    } else if bin
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.contains("verible-verilog-format"))
    {
        cmd.arg("-");
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return FormatOutcome::Degraded(format!(
                "failed to spawn formatter '{}': {err}",
                bin.display()
            ));
        }
    };

    // Drain stdout and stderr concurrently to avoid pipe-buffer deadlocks on large files.
    let stdout_handle = child.stdout.take().map(|mut out| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });

    // Write document to stdin, capturing EPIPE / BrokenPipe cleanly as degraded state.
    let mut write_broken_pipe: Option<String> = None;
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(source.as_bytes()) {
            write_broken_pipe = Some(format!("formatter stdin write failed ({err})"));
        }
        drop(stdin);
    }

    // Wait with explicit timeout; kill child if it exceeds timeout.
    let deadline = Instant::now() + cfg.timeout;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "formatter '{}' timed out after {}ms and was terminated",
                        bin.display(),
                        cfg.timeout.as_millis()
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                let _ = child.kill();
                break Err(format!("formatter wait failed: {err}"));
            }
        }
    };

    let status = match exit_status {
        Ok(st) => st,
        Err(msg) => {
            // Do not block joining pipe reader threads on timeout/kill: an orphaned grandchild
            // could keep stdout/stderr open briefly after the direct child is terminated.
            return FormatOutcome::Degraded(msg);
        }
    };

    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !status.success() {
        let stderr_str = String::from_utf8_lossy(&stderr_bytes);
        let pipe_note = write_broken_pipe
            .map(|p| format!("; {p}"))
            .unwrap_or_default();
        return FormatOutcome::Degraded(format!(
            "formatter exited with status {status}{pipe_note}: {}",
            stderr_str.trim()
        ));
    }

    if let Some(pipe_err) = write_broken_pipe {
        return FormatOutcome::Degraded(pipe_err);
    }

    let Ok(formatted) = String::from_utf8(stdout_bytes) else {
        return FormatOutcome::Degraded("formatter produced non-UTF-8 output".to_string());
    };

    if formatted == source {
        return FormatOutcome::Formatted(Vec::new());
    }

    let line_count = source.lines().count().max(1) as u32;
    let last_line_len = source
        .lines()
        .last()
        .map_or(1, |l| l.chars().count().max(1) as u32);
    let full_span = SourceSpan::clamped(file_path, 1, 1, line_count, last_line_len);

    FormatOutcome::Formatted(vec![TextEdit {
        span: full_span,
        replacement: formatted,
    }])
}

fn probe_dir_candidates(dir: &Path) -> Option<PathBuf> {
    for name in FORMATTER_CANDIDATES {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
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
