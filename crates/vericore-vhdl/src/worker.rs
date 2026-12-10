//! Process-isolated external VHDL worker runner (`ghdl` or JSON worker) with RAII sandbox,
//! strict timeout + process-tree termination, bounded pipe capture, and zero GPL linkage.

use crate::config::{ExtractedVhdlEntity, VhdlAnalysisResult, VhdlConfig};
use crate::discovery::discover_vhdl_toolchain;
use crate::parser::extract_vhdl_sources_with_stubs;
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
use vericore_ir::{DiagSeverity, Diagnostic, HierPath, ModuleStub, SourceSpan};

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
    analyze_vhdl_files_with_stubs(files, &[], cfg)
}

/// Analyzes VHDL source files with visibility into external module stubs (SystemVerilog modules,
/// Liberty cells, `.vcilm` abstracts) for full cross-language port resolution & lint parity.
#[must_use]
pub fn analyze_vhdl_files_with_stubs(
    files: &[(PathBuf, String)],
    external_stubs: &[ModuleStub],
    cfg: &VhdlConfig,
) -> VhdlAnalysisResult {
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
    let (builtin_entities, mut diagnostics, package_files) =
        extract_vhdl_sources_with_stubs(&str_files, external_stubs);

    if !cfg.enable_external_worker {
        return VhdlAnalysisResult {
            entities: builtin_entities,
            diagnostics,
            package_files,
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
                    package_files,
                    backend_used: "external_worker".to_string(),
                    degraded_reason: None,
                };
            }
            Err(reason) => {
                return VhdlAnalysisResult {
                    entities: builtin_entities,
                    diagnostics,
                    package_files,
                    backend_used: "builtin_fallback".to_string(),
                    degraded_reason: Some(reason),
                };
            }
        }
    }

    // 2. Otherwise, if `ghdl` is available, run isolated `ghdl -a` in a sandbox directory to
    //    augment built-in entity ILMs with full IEEE-1076 semantic/type diagnostics.
    if let Some(ghdl_bin) = status.ghdl.path.as_deref() {
        match run_ghdl_analyze(
            ghdl_bin,
            files,
            &builtin_entities,
            &package_files,
            &cfg.vhdl_std,
            cfg.timeout_sec,
        ) {
            Ok(ghdl_diags) => {
                diagnostics.extend(ghdl_diags);
                return VhdlAnalysisResult {
                    entities: builtin_entities,
                    diagnostics,
                    package_files,
                    backend_used: "ghdl_and_builtin".to_string(),
                    degraded_reason: None,
                };
            }
            Err(reason) => {
                return VhdlAnalysisResult {
                    entities: builtin_entities,
                    diagnostics,
                    package_files,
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
        package_files,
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
        let key = e.entity_name.to_ascii_lowercase();
        e.ilm.compute_hashes();
        // If external JSON worker omitted full `ModuleIr`, preserve built-in `ir` so L2/L3/LSP stay complete.
        if e.ir.module_name.is_empty()
            && let Some(prev) = by_lower.get(&key)
        {
            e.ir = prev.ir.clone();
            e.ir.ilm = e.ilm.clone();
        }
        by_lower.insert(key, e);
    }
    by_lower.into_values().collect()
}

fn stage_vhdl_content(
    sandbox_dir: &Path,
    idx: usize,
    orig_path: &Path,
    content: &str,
) -> Result<(PathBuf, String), String> {
    // Always stage the supplied in-memory buffer into the isolated sandbox (even when `orig_path`
    // exists on disk) so unsaved LSP/editor edits are never shadowed by stale disk contents.
    let stem = orig_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unit".to_string());
    let staged = sandbox_dir.join(format!("unit_{idx}_{stem}.vhd"));
    fs::write(&staged, content)
        .map_err(|e| format!("failed to stage VHDL file '{}': {e}", staged.display()))?;
    Ok((staged, orig_path.to_string_lossy().into_owned()))
}

fn remap_staged_file(file: &mut String, staged_paths: &[(PathBuf, String)]) {
    if file.is_empty() {
        return;
    }
    let file_path = Path::new(file.as_str());
    let file_canon = fs::canonicalize(file_path).ok();
    for (staged, orig) in staged_paths {
        if *file == staged.to_string_lossy()
            || file_canon.is_some() && file_canon == fs::canonicalize(staged).ok()
        {
            *file = orig.clone();
            return;
        }
    }
}

fn remap_entity_staged_paths(ent: &mut ExtractedVhdlEntity, staged_paths: &[(PathBuf, String)]) {
    remap_staged_file(&mut ent.source_file, staged_paths);
    for p in &mut ent.ilm.ports {
        remap_staged_file(&mut p.span.file, staged_paths);
    }
    for p in &mut ent.stub.ports {
        remap_staged_file(&mut p.span.file, staged_paths);
    }
    remap_staged_file(&mut ent.ir.source_file, staged_paths);
    remap_staged_file(&mut ent.ir.span.file, staged_paths);
    for p in &mut ent.ir.ilm.ports {
        remap_staged_file(&mut p.span.file, staged_paths);
    }
    for n in &mut ent.ir.nets {
        remap_staged_file(&mut n.span.file, staged_paths);
    }
    for s in &mut ent.ir.symbols {
        remap_staged_file(&mut s.span.file, staged_paths);
    }
    for r in &mut ent.ir.references {
        remap_staged_file(&mut r.span.file, staged_paths);
    }
    for d in &mut ent.ir.diagnostics {
        remap_staged_file(&mut d.span.file, staged_paths);
    }
    for drv in &mut ent.ir.drivers {
        remap_staged_file(&mut drv.span.file, staged_paths);
    }
    for ld in &mut ent.ir.loads {
        remap_staged_file(&mut ld.span.file, staged_paths);
    }
    for inst in &mut ent.ir.instances {
        remap_staged_file(&mut inst.span.file, staged_paths);
        for c in &mut inst.connections {
            remap_staged_file(&mut c.span.file, staged_paths);
        }
    }
}

fn run_external_json_worker(
    worker_bin: &Path,
    files: &[(PathBuf, String)],
    timeout_sec: u64,
) -> Result<ExternalWorkerPayload, String> {
    let sandbox = SandboxDir::create()?;
    let out_json = sandbox.path.join("vhdl_worker_out.json");
    let mut args = vec!["--out".to_string(), out_json.to_string_lossy().into_owned()];
    let mut staged_paths: Vec<(PathBuf, String)> = Vec::with_capacity(files.len());
    for (idx, (orig_path, content)) in files.iter().enumerate() {
        let (staged, orig_str) = stage_vhdl_content(&sandbox.path, idx, orig_path, content)?;
        args.push(staged.to_string_lossy().into_owned());
        staged_paths.push((staged, orig_str));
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
    let mut payload = serde_json::from_str::<ExternalWorkerPayload>(&raw).map_err(|e| {
        format!(
            "invalid JSON from VHDL worker '{}': {e}",
            worker_bin.display()
        )
    })?;
    for ent in &mut payload.entities {
        remap_entity_staged_paths(ent, &staged_paths);
    }
    for d in &mut payload.diagnostics {
        remap_staged_file(&mut d.span.file, &staged_paths);
    }
    Ok(payload)
}

fn detect_vhdl_work_library(files: &[(PathBuf, String)]) -> Option<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, content) in files {
        for raw_line in content.lines() {
            let line = raw_line.split("--").next().unwrap_or("").trim();
            if line.len() > 8
                && line[..7].eq_ignore_ascii_case("library")
                && !line.as_bytes()[7].is_ascii_alphanumeric()
            {
                let rest = line[7..].split(';').next().unwrap_or("");
                for tok in rest.split(',') {
                    let lib = tok.trim().to_ascii_lowercase();
                    if !lib.is_empty()
                        && lib.as_bytes()[0].is_ascii_alphabetic()
                        && lib.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !matches!(
                            lib.as_str(),
                            "ieee"
                                | "std"
                                | "work"
                                | "vital"
                                | "unisim"
                                | "altera"
                                | "altera_mf"
                                | "lpm"
                        )
                    {
                        *counts.entry(lib).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(lib, _)| lib)
}

/// Topologically orders VHDL files so packages come first and child entities precede parent
/// architectures (avoiding false GHDL `"unit not found in library"` errors on alphabetical filelists).
fn order_vhdl_files_for_ghdl(
    files: &[(PathBuf, String)],
    entities: &[ExtractedVhdlEntity],
    package_files: &BTreeMap<String, String>,
) -> Vec<usize> {
    let n = files.len();
    let path_to_idx: BTreeMap<String, usize> = files
        .iter()
        .enumerate()
        .map(|(i, (p, _))| (p.to_string_lossy().into_owned(), i))
        .collect();

    let mut is_pkg_file = vec![false; n];
    for pfile in package_files.values() {
        if let Some(&idx) = path_to_idx.get(pfile) {
            is_pkg_file[idx] = true;
        }
    }

    // Map entity_lower -> defining file index.
    let mut ent_to_file: BTreeMap<String, usize> = BTreeMap::new();
    for e in entities {
        if let Some(&idx) = path_to_idx.get(&e.source_file) {
            ent_to_file.insert(e.entity_name.to_ascii_lowercase(), idx);
        }
    }

    // Build dependency edges: dep_idx -> user_idx (dep must be analyzed before user).
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg = vec![0usize; n];
    let mut seen_edges: std::collections::BTreeSet<(usize, usize)> =
        std::collections::BTreeSet::new();

    // Every package file precedes every non-package file; and within package files, packages
    // referencing another package (`use <lib>.<pkg>.all;`) come after the referenced package.
    let pkg_indices: Vec<usize> = (0..n).filter(|&i| is_pkg_file[i]).collect();
    for &pi in &pkg_indices {
        for j in 0..n {
            if !is_pkg_file[j] && seen_edges.insert((pi, j)) {
                adj[pi].push(j);
                indeg[j] += 1;
            }
        }
    }
    for (pkg_lower, pfile) in package_files {
        if let Some(&pi) = path_to_idx.get(pfile) {
            for &other in &pkg_indices {
                if other != pi
                    && files[other]
                        .1
                        .to_ascii_lowercase()
                        .contains(&format!(".{pkg_lower}."))
                    && seen_edges.insert((pi, other))
                {
                    adj[pi].push(other);
                    indeg[other] += 1;
                }
            }
        }
    }

    // Entity instantiation dependencies: child defining file precedes parent defining file.
    for e in entities {
        let Some(&parent_idx) = path_to_idx.get(&e.source_file) else {
            continue;
        };
        for inst in &e.ir.instances {
            if let Some(&child_idx) = ent_to_file.get(&inst.module_name.to_ascii_lowercase())
                && child_idx != parent_idx
                && seen_edges.insert((child_idx, parent_idx))
            {
                adj[child_idx].push(parent_idx);
                indeg[parent_idx] += 1;
            }
        }
    }

    // Deterministic Kahn's topological sort (min-heap / BTreeSet for stable order).
    let mut ready: std::collections::BTreeSet<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut order = Vec::with_capacity(n);
    while let Some(u) = ready.pop_first() {
        order.push(u);
        for &v in &adj[u] {
            indeg[v] = indeg[v].saturating_sub(1);
            if indeg[v] == 0 {
                ready.insert(v);
            }
        }
    }
    // Append any cycle participants deterministically.
    if order.len() < n {
        for i in 0..n {
            if !order.contains(&i) {
                order.push(i);
            }
        }
    }
    order
}

fn run_ghdl_analyze(
    ghdl_bin: &Path,
    files: &[(PathBuf, String)],
    entities: &[ExtractedVhdlEntity],
    package_files: &BTreeMap<String, String>,
    vhdl_std: &str,
    timeout_sec: u64,
) -> Result<Vec<Diagnostic>, String> {
    let sandbox = SandboxDir::create()?;
    let workdir = sandbox.path.join("work");
    fs::create_dir_all(&workdir)
        .map_err(|e| format!("failed to create ghdl workdir '{}': {e}", workdir.display()))?;

    let ordered_indices = order_vhdl_files_for_ghdl(files, entities, package_files);
    let mut staged_paths: Vec<(PathBuf, String)> = Vec::with_capacity(files.len());
    for idx in ordered_indices {
        let (orig_path, content) = &files[idx];
        let (staged, orig_str) = stage_vhdl_content(&sandbox.path, idx, orig_path, content)?;
        staged_paths.push((staged, orig_str));
    }

    let mut args = vec![
        "-a".to_string(),
        format!("--std={vhdl_std}"),
        format!("--workdir={}", workdir.display()),
    ];
    if let Some(work_lib) = detect_vhdl_work_library(files) {
        args.push(format!("--work={work_lib}"));
    }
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
    // Remap staged sandbox paths back to caller-supplied paths so diagnostics point to original files.
    for d in &mut diags {
        remap_staged_file(&mut d.span.file, &staged_paths);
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
