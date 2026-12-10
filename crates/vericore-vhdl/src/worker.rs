//! Process-isolated external VHDL worker runner (`ghdl` or JSON worker) with RAII sandbox,
//! strict timeout + process-tree termination, bounded pipe capture, and zero GPL linkage.

use crate::config::{ExtractedVhdlEntity, VhdlAnalysisResult, VhdlConfig};
use crate::discovery::discover_vhdl_toolchain;
use crate::parser::extract_vhdl_sources;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use vericore_ir::{DiagSeverity, Diagnostic, HierPath, SourceSpan};

const MAX_CAPTURED_BYTES: usize = 512 * 1024;
static SANDBOX_SEQ: AtomicU64 = AtomicU64::new(0);

struct SandboxDir {
    path: PathBuf,
}

impl SandboxDir {
    fn create() -> Result<Self, String> {
        let seq = SANDBOX_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = env::temp_dir().join(format!("vericore_vhdl_{}_{}", std::process::id(), seq));
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create VHDL sandbox '{}': {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Deserialize)]
struct ExternalWorkerPayload {
    #[serde(default)]
    entities: Vec<ExtractedVhdlEntity>,
    #[serde(default)]
    diagnostics: Vec<Diagnostic>,
}

/// Analyzes VHDL source files `(path, content)` using:
/// 1. Built-in pure-Rust VHDL-2008 interface & structural extractor (always active, zero GPL), AND
/// 2. Optional process-isolated external JSON worker (`--vhdl-worker` / `VERICORE_VHDL_WORKER`) or
///    `ghdl -a` syntax/semantic checker (`--ghdl` / `VERICORE_GHDL` / `PATH`) when installed.
///
/// Missing external tools never cause a fatal error; analysis degrades gracefully to the built-in
/// extractor and reports the reason in [`VhdlAnalysisResult::degraded_reason`].
#[must_use]
pub fn analyze_vhdl_files(files: &[(PathBuf, String)], cfg: &VhdlConfig) -> VhdlAnalysisResult {
    if files.is_empty() {
        return VhdlAnalysisResult {
            backend_used: "none".to_string(),
            ..VhdlAnalysisResult::default()
        };
    }

    let str_files: Vec<(String, String)> = files
        .iter()
        .map(|(p, c)| (p.to_string_lossy().into_owned(), c.clone()))
        .collect();
    let (builtin_entities, mut diagnostics) = extract_vhdl_sources(&str_files);

    if !cfg.enable_external_worker {
        return VhdlAnalysisResult {
            entities: builtin_entities,
            diagnostics,
            backend_used: "builtin_only".to_string(),
            degraded_reason: None,
        };
    }

    let status = discover_vhdl_toolchain(cfg);

    // 1. Prefer explicit/discovered external JSON VHDL worker (e.g., isolated `rust_hdl` helper).
    if let Some(worker_bin) = status.vhdl_worker.path.as_deref() {
        match run_external_json_worker(worker_bin, files, cfg.timeout_sec) {
            Ok(payload) => {
                let merged_entities = merge_entities(payload.entities, builtin_entities);
                diagnostics.extend(payload.diagnostics);
                return VhdlAnalysisResult {
                    entities: merged_entities,
                    diagnostics,
                    backend_used: "external_worker".to_string(),
                    degraded_reason: None,
                };
            }
            Err(reason) => {
                return VhdlAnalysisResult {
                    entities: builtin_entities,
                    diagnostics,
                    backend_used: "builtin_fallback".to_string(),
                    degraded_reason: Some(reason),
                };
            }
        }
    }

    // 2. Otherwise, if `ghdl` is available, run isolated `ghdl -a` in a sandbox directory to
    //    augment built-in entity ILMs with full IEEE-1076 semantic/type diagnostics.
    if let Some(ghdl_bin) = status.ghdl.path.as_deref() {
        match run_ghdl_analyze(ghdl_bin, files, &cfg.vhdl_std, cfg.timeout_sec) {
            Ok(ghdl_diags) => {
                diagnostics.extend(ghdl_diags);
                return VhdlAnalysisResult {
                    entities: builtin_entities,
                    diagnostics,
                    backend_used: "ghdl_and_builtin".to_string(),
                    degraded_reason: None,
                };
            }
            Err(reason) => {
                return VhdlAnalysisResult {
                    entities: builtin_entities,
                    diagnostics,
                    backend_used: "builtin_fallback".to_string(),
                    degraded_reason: Some(reason),
                };
            }
        }
    }

    // 3. No external VHDL tool installed: graceful degradation to built-in pure-Rust extractor.
    VhdlAnalysisResult {
        entities: builtin_entities,
        diagnostics,
        backend_used: "builtin_only".to_string(),
        degraded_reason: status.ghdl.hint,
    }
}

fn merge_entities(
    primary: Vec<ExtractedVhdlEntity>,
    fallback: Vec<ExtractedVhdlEntity>,
) -> Vec<ExtractedVhdlEntity> {
    let mut by_lower: BTreeMap<String, ExtractedVhdlEntity> = BTreeMap::new();
    for e in fallback {
        by_lower.insert(e.entity_name.to_ascii_lowercase(), e);
    }
    for mut e in primary {
        e.ilm.compute_hashes();
        by_lower.insert(e.entity_name.to_ascii_lowercase(), e);
    }
    by_lower.into_values().collect()
}

fn run_external_json_worker(
    worker_bin: &Path,
    files: &[(PathBuf, String)],
    timeout_sec: u64,
) -> Result<ExternalWorkerPayload, String> {
    let sandbox = SandboxDir::create()?;
    let out_json = sandbox.path.join("vhdl_worker_out.json");
    let mut args = vec!["--out".to_string(), out_json.to_string_lossy().into_owned()];
    for (idx, (orig_path, content)) in files.iter().enumerate() {
        if orig_path.is_file() {
            args.push(orig_path.to_string_lossy().into_owned());
        } else {
            let staged = sandbox.path.join(format!("unit_{idx}.vhd"));
            fs::write(&staged, content)
                .map_err(|e| format!("failed to stage VHDL file '{}': {e}", staged.display()))?;
            args.push(staged.to_string_lossy().into_owned());
        }
    }

    let (exit_code, stdout, stderr, timed_out) =
        run_isolated_subprocess(worker_bin, &args, &sandbox.path, timeout_sec)?;
    if timed_out {
        return Err(format!(
            "VHDL worker '{}' timed out after {timeout_sec}s; degraded to built-in VHDL extractor",
            worker_bin.display()
        ));
    }
    if exit_code != Some(0) {
        return Err(format!(
            "VHDL worker '{}' exited with {:?}: {}",
            worker_bin.display(),
            exit_code,
            stderr.lines().next().unwrap_or(stdout.trim())
        ));
    }

    let raw = if out_json.is_file() {
        fs::read_to_string(&out_json)
            .map_err(|e| format!("failed to read worker JSON '{}': {e}", out_json.display()))?
    } else {
        stdout
    };
    serde_json::from_str::<ExternalWorkerPayload>(&raw).map_err(|e| {
        format!(
            "invalid JSON from VHDL worker '{}': {e}",
            worker_bin.display()
        )
    })
}

fn run_ghdl_analyze(
    ghdl_bin: &Path,
    files: &[(PathBuf, String)],
    vhdl_std: &str,
    timeout_sec: u64,
) -> Result<Vec<Diagnostic>, String> {
    let sandbox = SandboxDir::create()?;
    let workdir = sandbox.path.join("work");
    fs::create_dir_all(&workdir)
        .map_err(|e| format!("failed to create ghdl workdir '{}': {e}", workdir.display()))?;

    let mut staged_paths: Vec<(PathBuf, String)> = Vec::with_capacity(files.len());
    for (idx, (orig_path, content)) in files.iter().enumerate() {
        if orig_path.is_file() {
            staged_paths.push((orig_path.clone(), orig_path.to_string_lossy().into_owned()));
        } else {
            let staged = sandbox.path.join(format!("unit_{idx}.vhd"));
            fs::write(&staged, content)
                .map_err(|e| format!("failed to stage VHDL file '{}': {e}", staged.display()))?;
            staged_paths.push((staged, orig_path.to_string_lossy().into_owned()));
        }
    }

    let mut args = vec![
        "-a".to_string(),
        format!("--std={vhdl_std}"),
        format!("--workdir={}", workdir.display()),
    ];
    for (p, _) in &staged_paths {
        args.push(p.to_string_lossy().into_owned());
    }

    let (exit_code, stdout, stderr, timed_out) =
        run_isolated_subprocess(ghdl_bin, &args, &sandbox.path, timeout_sec)?;
    if timed_out {
        return Err(format!(
            "ghdl subprocess timed out after {timeout_sec}s; degraded to built-in VHDL extractor"
        ));
    }

    let combined = format!("{stdout}\n{stderr}");
    let mut diags = parse_ghdl_diagnostics(&combined);
    if exit_code != Some(0) && diags.is_empty() {
        return Err(format!(
            "ghdl exited with {:?} without structured diagnostics",
            exit_code
        ));
    }
    // Remap staged sandbox paths back to caller-supplied paths if any were in-memory buffers.
    for d in &mut diags {
        for (staged, orig) in &staged_paths {
            if d.span.file == staged.to_string_lossy() {
                d.span.file = orig.clone();
            }
        }
    }
    Ok(diags)
}

/// Parses standard GHDL diagnostic lines (`path.vhd:12:5:error: message` or `warning:`).
#[must_use]
pub fn parse_ghdl_diagnostics(output: &str) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        // Match `<file>:<line>:<col>:<severity>: <msg>` or `<file>:<line>:<col>: <msg>`
        let parts: Vec<&str> = line.splitn(4, ':').collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(line_no) = parts[1].trim().parse::<u32>() else {
            continue;
        };
        let Ok(col_no) = parts[2].trim().parse::<u32>() else {
            continue;
        };
        let rest = parts[3].trim();
        let (severity, msg) = if let Some(m) = rest.strip_prefix("error:") {
            (DiagSeverity::Error, m.trim())
        } else if let Some(m) = rest.strip_prefix("warning:") {
            (DiagSeverity::Warning, m.trim())
        } else if let Some(m) = rest.strip_prefix("note:") {
            (DiagSeverity::Info, m.trim())
        } else {
            (DiagSeverity::Error, rest)
        };
        if msg.is_empty() {
            continue;
        }
        let file = parts[0].trim();
        diags.push(Diagnostic {
            code: "GhdlDiagnostic".to_string(),
            severity,
            message: msg.to_string(),
            span: SourceSpan::clamped(
                file,
                line_no.max(1),
                col_no.max(1),
                line_no.max(1),
                col_no.max(1),
            ),
            hier_path: Some(HierPath::new(
                Path::new(file)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("vhdl"),
            )),
            source: "ghdl".to_string(),
        });
    }
    diags
}

fn run_isolated_subprocess(
    bin: &Path,
    args: &[String],
    cwd: &Path,
    timeout_sec: u64,
) -> Result<(Option<i32>, String, String, bool), String> {
    let mut child = Command::new(bin)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn '{}': {e}", bin.display()))?;

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();

    if let Some(mut stdout) = child.stdout.take() {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if buf.len() < MAX_CAPTURED_BYTES {
                    let keep = (MAX_CAPTURED_BYTES - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..keep]);
                }
            }
            let _ = out_tx.send(String::from_utf8_lossy(&buf).into_owned());
        });
    } else {
        let _ = out_tx.send(String::new());
    }

    if let Some(mut stderr) = child.stderr.take() {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stderr.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if buf.len() < MAX_CAPTURED_BYTES {
                    let keep = (MAX_CAPTURED_BYTES - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..keep]);
                }
            }
            let _ = err_tx.send(String::from_utf8_lossy(&buf).into_owned());
        });
    } else {
        let _ = err_tx.send(String::new());
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_sec.max(1));
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    terminate_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                terminate_process_tree(child.id());
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let drain_timeout = if timed_out {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(2)
    };
    let stdout = out_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stderr = err_rx.recv_timeout(drain_timeout).unwrap_or_default();
    Ok((exit_code, stdout, stderr, timed_out))
}

/// Best-effort descendant process termination on Linux `/proc` (zero `unsafe`).
fn terminate_process_tree(root_pid: u32) {
    #[cfg(target_os = "linux")]
    {
        let mut to_kill = BTreeSet::new();
        let mut stack = vec![root_pid];
        while let Some(pid) = stack.pop() {
            let task_dir = PathBuf::from(format!("/proc/{pid}/task"));
            if let Ok(entries) = fs::read_dir(task_dir) {
                for entry in entries.flatten() {
                    let children_path = entry.path().join("children");
                    if let Ok(raw) = fs::read_to_string(children_path) {
                        for tok in raw.split_whitespace() {
                            if let Ok(cpid) = tok.parse::<u32>()
                                && to_kill.insert(cpid)
                            {
                                stack.push(cpid);
                            }
                        }
                    }
                }
            }
        }
        for pid in to_kill {
            let _ = Command::new("/bin/kill")
                .args(["-9", &pid.to_string()])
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
