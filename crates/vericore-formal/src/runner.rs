//! Isolated temporary sandbox directory and resource-bounded subprocess execution.
//!
//! Enforces:
//! - Isolated per-job sandbox directory (automatic cleanup on drop)
//! - Explicit wall-clock timeout with forced `SIGKILL` (`Child::kill`)
//! - Explicit virtual memory cap (`ulimit -v` on Unix, zero `unsafe` code)
//! - Bounded stdout/stderr capture and `EPIPE`-resilient stdin streaming

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(1);
/// Cap captured stdout/stderr per subprocess to 4 MiB so noisy solvers never OOM the daemon.
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// RAII isolated temporary directory for a single formal worker run.
#[derive(Debug)]
pub struct SandboxDir {
    path: PathBuf,
    cleanup_on_drop: bool,
}

impl SandboxDir {
    /// Creates a fresh isolated temporary sandbox directory for `tag`.
    pub fn create(tag: &str) -> io::Result<Self> {
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let safe_tag: String = tag
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(32)
            .collect();
        let dir = env::temp_dir().join(format!(
            "vericore_formal_{}_{}_{}",
            std::process::id(),
            seq,
            safe_tag
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir,
            cleanup_on_drop: true,
        })
    }

    /// Returns the root path of this sandbox directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a UTF-8 file relative to the sandbox root, creating parent dirs if needed.
    pub fn write_file(&self, rel: &str, content: &str) -> io::Result<PathBuf> {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, content)?;
        Ok(target)
    }

    /// Disables automatic cleanup on drop (for diagnostic debugging).
    pub fn keep(mut self) -> PathBuf {
        self.cleanup_on_drop = false;
        self.path.clone()
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Typed outcome of invoking an isolated external formal subprocess.
#[derive(Clone, Debug, PartialEq)]
pub enum SubprocessOutcome {
    /// Process exited cleanly or with a non-zero exit code within resource limits.
    Exited {
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        elapsed_ms: f64,
    },
    /// Process exceeded wall-clock timeout and was forcibly killed.
    TimedOut {
        stdout: String,
        stderr: String,
        elapsed_ms: f64,
    },
    /// Process tripped the configured virtual memory limit (`max_mem_mb`).
    ResourceLimit {
        exit_code: Option<i32>,
        stdout: String,
        stderr: String,
        elapsed_ms: f64,
    },
    /// Failed to spawn subprocess (e.g., missing executable or OS error).
    SpawnError(String),
}

/// Runs `bin` with `args` inside `cwd` under explicit wall-clock `timeout` and virtual memory cap `max_mem_mb`.
///
/// Guarantees:
/// - Never panics on `EPIPE`, non-UTF8 output, timeout, or child OOM.
/// - Always reaps the child process so no zombie processes accumulate in long-lived daemons.
#[must_use]
pub fn run_isolated_command(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    max_mem_mb: u64,
    stdin_payload: Option<&[u8]>,
) -> SubprocessOutcome {
    let start = Instant::now();

    let mut cmd = build_limited_command(bin, args, cwd, timeout, max_mem_mb);
    cmd.stdin(if stdin_payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return SubprocessOutcome::SpawnError(format!(
                "failed to spawn '{}': {err}",
                bin.display()
            ));
        }
    };

    // Write optional stdin payload on a dedicated thread, ignoring `BrokenPipe` (`EPIPE`).
    let stdin_handle = if let (Some(payload), Some(mut stdin)) = (stdin_payload, child.stdin.take())
    {
        let owned = payload.to_vec();
        Some(thread::spawn(move || {
            let _ = stdin.write_all(&owned);
            let _ = stdin.flush();
            drop(stdin);
        }))
    } else {
        drop(child.stdin.take());
        None
    };

    let (stdout_tx, stdout_rx) = mpsc::channel();
    if let Some(mut out) = child.stdout.take() {
        thread::spawn(move || {
            let text = read_bounded(&mut out, MAX_CAPTURE_BYTES);
            let _ = stdout_tx.send(text);
        });
    }
    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(mut err) = child.stderr.take() {
        thread::spawn(move || {
            let text = read_bounded(&mut err, MAX_CAPTURE_BYTES);
            let _ = stderr_tx.send(text);
        });
    }

    let mut timed_out = false;
    let exit_status;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_status = Some(status);
                break;
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    terminate_process_tree(child.id());
                    let _ = child.kill();
                    exit_status = child.wait().ok();
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                terminate_process_tree(child.id());
                let _ = child.kill();
                exit_status = child.wait().ok();
                break;
            }
        }
    }

    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    let drain_wait = if timed_out {
        Duration::from_millis(150)
    } else {
        Duration::from_secs(5)
    };
    let stdout = stdout_rx.recv_timeout(drain_wait).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(drain_wait).unwrap_or_default();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    if timed_out {
        return SubprocessOutcome::TimedOut {
            stdout,
            stderr,
            elapsed_ms,
        };
    }

    let exit_code = exit_status.and_then(|s| s.code());
    if looks_like_oom(exit_status, &stderr, &stdout, max_mem_mb) {
        return SubprocessOutcome::ResourceLimit {
            exit_code,
            stdout,
            stderr,
            elapsed_ms,
        };
    }

    SubprocessOutcome::Exited {
        exit_code,
        stdout,
        stderr,
        elapsed_ms,
    }
}

#[cfg(unix)]
fn build_limited_command(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    max_mem_mb: u64,
) -> Command {
    if max_mem_mb == 0 {
        let mut cmd = Command::new(bin);
        cmd.args(args).current_dir(cwd);
        return cmd;
    }

    // Wrap via POSIX `/bin/sh` with `ulimit -v` (virtual memory KiB) + `ulimit -t` (CPU seconds)
    // and `exec "$@"` so the child PID directly becomes the target binary with zero `unsafe` code.
    let mem_kb = max_mem_mb.saturating_mul(1024);
    let cpu_sec = timeout.as_secs().saturating_add(5).max(2);
    let mut cmd = Command::new("/bin/sh");
    cmd.current_dir(cwd)
        .arg("-c")
        .arg("ulimit -v \"$1\" 2>/dev/null || true; ulimit -t \"$2\" 2>/dev/null || true; shift 2; exec \"$@\"")
        .arg("--")
        .arg(mem_kb.to_string())
        .arg(cpu_sec.to_string())
        .arg(bin)
        .args(args);
    cmd
}

#[cfg(not(unix))]
fn build_limited_command(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    _timeout: Duration,
    _max_mem_mb: u64,
) -> Command {
    let mut cmd = Command::new(bin);
    cmd.args(args).current_dir(cwd);
    cmd
}

fn terminate_process_tree(root_pid: u32) {
    #[cfg(target_os = "linux")]
    {
        let mut descendants = Vec::new();
        collect_linux_descendants(root_pid, &mut descendants);
        if !descendants.is_empty() {
            let mut args = vec!["-9".to_string()];
            for pid in descendants.into_iter().rev() {
                args.push(pid.to_string());
            }
            let _ = Command::new("/bin/kill")
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = root_pid;
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_descendants(pid: u32, out: &mut Vec<u32>) {
    let task_dir = format!("/proc/{pid}/task");
    let Ok(entries) = fs::read_dir(&task_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let children_path = entry.path().join("children");
        let Ok(content) = fs::read_to_string(children_path) else {
            continue;
        };
        for tok in content.split_whitespace() {
            if let Ok(child_pid) = tok.parse::<u32>()
                && !out.contains(&child_pid)
            {
                out.push(child_pid);
                collect_linux_descendants(child_pid, out);
            }
        }
    }
}

fn read_bounded<R: Read>(reader: &mut R, limit: usize) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = limit.saturating_sub(buf.len());
                if remaining > 0 {
                    buf.extend_from_slice(&chunk[..n.min(remaining)]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn looks_like_oom(
    status: Option<std::process::ExitStatus>,
    stderr: &str,
    stdout: &str,
    max_mem_mb: u64,
) -> bool {
    if max_mem_mb == 0 {
        return false;
    }
    let failed = status.is_none_or(|s| !s.success());
    if !failed {
        return false;
    }
    let combined = format!("{stderr}\n{stdout}").to_ascii_lowercase();
    if combined.contains("memoryerror")
        || combined.contains("cannot allocate memory")
        || combined.contains("std::bad_alloc")
        || combined.contains("out of memory")
        || combined.contains("memory exhausted")
        || combined.contains("allocation failed")
    {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.and_then(|s| s.signal())
            && (sig == 6 || sig == 9 || sig == 11)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_runaway_subprocess_without_panicking() {
        let sandbox = SandboxDir::create("timeout_test").expect("sandbox");
        let outcome = run_isolated_command(
            Path::new("/bin/sh"),
            &["-c".to_string(), "sleep 15".to_string()],
            sandbox.path(),
            Duration::from_millis(250),
            512,
            None,
        );
        match outcome {
            SubprocessOutcome::TimedOut { elapsed_ms, .. } => {
                assert!(
                    elapsed_ms < 4000.0,
                    "timeout kill took too long: {elapsed_ms}ms"
                );
            }
            other => panic!("expected TimedOut, got {other:?}"),
        }
    }

    #[test]
    fn epipe_on_early_exit_child_does_not_panic() {
        let sandbox = SandboxDir::create("epipe_test").expect("sandbox");
        let big_payload = vec![b'x'; 512 * 1024];
        let outcome = run_isolated_command(
            Path::new("/bin/sh"),
            &["-c".to_string(), "exit 0".to_string()],
            sandbox.path(),
            Duration::from_secs(5),
            512,
            Some(&big_payload),
        );
        match outcome {
            SubprocessOutcome::Exited { exit_code, .. } => assert_eq!(exit_code, Some(0)),
            other => panic!("expected clean Exited(0) on EPIPE, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn memory_limit_trips_resource_limit_without_crashing_parent() {
        if !Path::new("/usr/bin/python3").is_file() {
            return;
        }
        let sandbox = SandboxDir::create("oom_test").expect("sandbox");
        let outcome = run_isolated_command(
            Path::new("/usr/bin/python3"),
            &[
                "-c".to_string(),
                "a = bytearray(256 * 1024 * 1024); print(len(a))".to_string(),
            ],
            sandbox.path(),
            Duration::from_secs(5),
            96,
            None,
        );
        match outcome {
            SubprocessOutcome::ResourceLimit { .. } => {}
            other => panic!("expected ResourceLimit on OOM child, got {other:?}"),
        }
    }
}
