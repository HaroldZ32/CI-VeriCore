//! Industrial EDA filelist (`.f`) parser supporting nested `-f`/`-F`, `$ENV_VAR` expansion,
//! `+incdir+`/`+define+`, `-v`/`-y`/`+libext+`, `-top`, comments, and simulator flag tolerance.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

/// Source HDL language classified by file extension.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum SourceLanguage {
    Verilog,
    SystemVerilog,
    Vhdl,
    Unknown,
}

/// Classifies a source file path by its HDL extension (`.v`/`.vh` -> Verilog, `.sv`/`.svh` ->
/// SystemVerilog, `.vhd`/`.vhdl` -> VHDL).
#[must_use]
pub fn classify_source_language(path: &Path) -> SourceLanguage {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("v" | "vh" | "vl") => SourceLanguage::Verilog,
        Some("sv" | "svh" | "svp") => SourceLanguage::SystemVerilog,
        Some("vhd" | "vhdl") => SourceLanguage::Vhdl,
        _ => SourceLanguage::Unknown,
    }
}

/// Parsed contents of an industrial mixed-language SystemVerilog / Verilog / VHDL filelist tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedFilelist {
    /// Verilog / SystemVerilog source files routed to Slang.
    pub source_files: Vec<PathBuf>,
    /// VHDL source files (`.vhd` / `.vhdl`) routed to the optional isolated VHDL extractor.
    pub vhdl_files: Vec<PathBuf>,
    pub include_dirs: Vec<PathBuf>,
    pub defines: Vec<String>,
    pub top_modules: Vec<String>,
    pub ignored_flags: Vec<String>,
}

/// Parses an EDA filelist (`.f`) recursively, supporting:
/// - `-f <sub.f>` and `-F <sub.f>` nested includes (with cycle detection)
/// - `$VAR`, `${VAR}`, and leading `~/` expansion
/// - `+incdir+d1+d2`, `-I <dir>`, `-I<dir>`
/// - `+define+A=1+B`, `-D <DEF>`, `-D<DEF>`
/// - `-v <lib_file.v>` and `-y <lib_dir>` with `+libext+.v+.sv+...`
/// - `-top <mod>` / `--top <mod>`
/// - `/* ... */` block comments, `//` and `#` inline comments, and quoted paths
/// - Graceful ignoring of simulator/synthesis flags (`-sv`, `-sverilog`, `+v2k`, `-timescale=...`, etc.)
pub fn parse_filelist(filelist_path: &Path) -> Result<ParsedFilelist, String> {
    let mut out = ParsedFilelist::default();
    let mut visited = HashSet::new();
    let mut lib_dirs: Vec<PathBuf> = Vec::new();
    let mut lib_exts: Vec<String> = Vec::new();
    let mut seen_sources = HashSet::new();
    let mut seen_vhdl = HashSet::new();
    let mut seen_incdirs = HashSet::new();

    parse_filelist_recursive(
        filelist_path,
        &mut visited,
        &mut out,
        &mut lib_dirs,
        &mut lib_exts,
        &mut seen_sources,
        &mut seen_vhdl,
        &mut seen_incdirs,
    )?;

    // Expand `-y <dir>` library directories using configured `+libext+` (default `.v`, `.sv`).
    if lib_exts.is_empty() {
        lib_exts.push(".v".to_string());
        lib_exts.push(".sv".to_string());
    }
    for dir in lib_dirs {
        if !dir.is_dir() {
            continue;
        }
        let mut dir_files = Vec::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let fname = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if lib_exts
                    .iter()
                    .any(|ext| fname.ends_with(&ext.to_ascii_lowercase()))
                {
                    dir_files.push(p);
                }
            }
        }
        dir_files.sort();
        for p in dir_files {
            if classify_source_language(&p) == SourceLanguage::Vhdl {
                push_unique_path(&mut out.vhdl_files, &mut seen_vhdl, p);
            } else {
                push_unique_path(&mut out.source_files, &mut seen_sources, p);
            }
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn parse_filelist_recursive(
    filelist_path: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut ParsedFilelist,
    lib_dirs: &mut Vec<PathBuf>,
    lib_exts: &mut Vec<String>,
    seen_sources: &mut HashSet<PathBuf>,
    seen_vhdl: &mut HashSet<PathBuf>,
    seen_incdirs: &mut HashSet<PathBuf>,
) -> Result<(), String> {
    let canon = fs::canonicalize(filelist_path).unwrap_or_else(|_| filelist_path.to_path_buf());
    if !visited.insert(canon) {
        // Cycle guard: already visited this filelist.
        return Ok(());
    }

    let raw = fs::read_to_string(filelist_path)
        .map_err(|e| format!("failed to read filelist '{}': {e}", filelist_path.display()))?;
    let base_dir = filelist_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let stripped = strip_comments(&raw);
    let tokens = tokenize_filelist(&stripped);

    let mut i = 0usize;
    while i < tokens.len() {
        let raw_tok = &tokens[i];
        let tok = expand_env_vars(raw_tok);
        i += 1;

        if tok.is_empty() {
            continue;
        }

        match tok.as_str() {
            "-f" | "-F" | "-file" => {
                let Some(next) = tokens.get(i) else {
                    return Err(format!(
                        "{tok} requires a filelist path in '{}'",
                        filelist_path.display()
                    ));
                };
                i += 1;
                let expanded = expand_env_vars(next);
                let sub_path = resolve_sub_filelist(base_dir, &expanded, tok == "-F");
                parse_filelist_recursive(
                    &sub_path,
                    visited,
                    out,
                    lib_dirs,
                    lib_exts,
                    seen_sources,
                    seen_vhdl,
                    seen_incdirs,
                )?;
            }
            "-I" => {
                let Some(next) = tokens.get(i) else {
                    return Err("-I requires an include directory".to_string());
                };
                i += 1;
                let resolved = resolve_rel(base_dir, &expand_env_vars(next));
                push_unique_path(&mut out.include_dirs, seen_incdirs, resolved);
            }
            "-D" => {
                let Some(next) = tokens.get(i) else {
                    return Err("-D requires a macro definition".to_string());
                };
                i += 1;
                out.defines.push(expand_env_vars(next));
            }
            "-v" => {
                let Some(next) = tokens.get(i) else {
                    return Err("-v requires a library file path".to_string());
                };
                i += 1;
                let resolved = resolve_rel(base_dir, &expand_env_vars(next));
                if classify_source_language(&resolved) == SourceLanguage::Vhdl {
                    push_unique_path(&mut out.vhdl_files, seen_vhdl, resolved);
                } else {
                    push_unique_path(&mut out.source_files, seen_sources, resolved);
                }
            }
            "-vhdl" | "--vhdl" => {
                let Some(next) = tokens.get(i) else {
                    return Err(format!("{tok} requires a VHDL source file path"));
                };
                i += 1;
                let resolved = resolve_rel(base_dir, &expand_env_vars(next));
                push_unique_path(&mut out.vhdl_files, seen_vhdl, resolved);
            }
            "-y" => {
                let Some(next) = tokens.get(i) else {
                    return Err("-y requires a library directory path".to_string());
                };
                i += 1;
                let resolved = resolve_rel(base_dir, &expand_env_vars(next));
                if !lib_dirs.contains(&resolved) {
                    lib_dirs.push(resolved);
                }
            }
            "-top" | "--top" => {
                let Some(next) = tokens.get(i) else {
                    return Err(format!("{tok} requires a top module name"));
                };
                i += 1;
                let top = expand_env_vars(next);
                if !top.is_empty() && !out.top_modules.contains(&top) {
                    out.top_modules.push(top);
                }
            }
            // Common 2-argument simulator flags skipped gracefully.
            "-work" | "-timescale" | "-l" | "-o" | "-Mdir" => {
                out.ignored_flags.push(tok);
                if i < tokens.len() {
                    i += 1;
                }
            }
            _ => {
                if let Some(inc) = tok.strip_prefix("+incdir+") {
                    for dir in inc.split('+').filter(|d| !d.is_empty()) {
                        let resolved = resolve_rel(base_dir, dir);
                        push_unique_path(&mut out.include_dirs, seen_incdirs, resolved);
                    }
                } else if let Some(def) = tok.strip_prefix("+define+") {
                    for d in def.split('+').filter(|d| !d.is_empty()) {
                        out.defines.push(d.to_string());
                    }
                } else if let Some(exts) = tok.strip_prefix("+libext+") {
                    for ext in exts.split('+').filter(|e| !e.is_empty()) {
                        let normalized = if ext.starts_with('.') {
                            ext.to_string()
                        } else {
                            format!(".{ext}")
                        };
                        if !lib_exts.contains(&normalized) {
                            lib_exts.push(normalized);
                        }
                    }
                } else if let Some(inc) = tok.strip_prefix("-I") {
                    let resolved = resolve_rel(base_dir, inc);
                    push_unique_path(&mut out.include_dirs, seen_incdirs, resolved);
                } else if let Some(def) = tok.strip_prefix("-D") {
                    out.defines.push(def.to_string());
                } else if tok.starts_with('+') || tok.starts_with('-') {
                    // Gracefully ignore simulator/tool flags (`-sv`, `-sverilog`, `+v2k`, `-timescale=...`).
                    out.ignored_flags.push(tok);
                } else {
                    let resolved = resolve_rel(base_dir, &tok);
                    if classify_source_language(&resolved) == SourceLanguage::Vhdl {
                        push_unique_path(&mut out.vhdl_files, seen_vhdl, resolved);
                    } else {
                        push_unique_path(&mut out.source_files, seen_sources, resolved);
                    }
                }
            }
        }
    }

    Ok(())
}

fn push_unique_path(list: &mut Vec<PathBuf>, seen: &mut HashSet<PathBuf>, path: PathBuf) {
    let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if seen.insert(key) {
        list.push(path);
    }
}

fn resolve_sub_filelist(base_dir: &Path, token: &str, prefer_relative_to_parent: bool) -> PathBuf {
    let p = Path::new(token);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    if prefer_relative_to_parent {
        return base_dir.join(p);
    }
    // For `-f`, try relative to parent filelist first, then fall back to CWD if only CWD exists.
    let rel_parent = base_dir.join(p);
    if rel_parent.exists() || !p.exists() {
        rel_parent
    } else {
        p.to_path_buf()
    }
}

fn resolve_rel(base_dir: &Path, token: &str) -> PathBuf {
    let p = Path::new(token);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

/// Expands `$VAR`, `${VAR}`, and leading `~/` using process environment variables.
#[must_use]
pub fn expand_env_vars(input: &str) -> String {
    let mut s = input.to_string();
    if let Some(rest) = s.strip_prefix("~/")
        && let Ok(home) = env::var("HOME")
    {
        s = format!("{home}/{rest}");
    }

    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'{') {
                if let Some(close) = s[i + 2..].find('}') {
                    let var_name = &s[i + 2..i + 2 + close];
                    if let Ok(val) = env::var(var_name) {
                        out.push_str(&val);
                    } else {
                        out.push_str(&s[i..=i + 2 + close]);
                    }
                    i += 3 + close;
                    continue;
                }
            } else if i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                let var_name = &s[start..end];
                if let Ok(val) = env::var(var_name) {
                    out.push_str(&val);
                } else {
                    out.push_str(&s[i..end]);
                }
                i = end;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn strip_comments(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut in_quote = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            out.push(b as char);
            if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if (b == b'/' && bytes.get(i + 1) == Some(&b'/')) || b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn tokenize_filelist(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            tokens.push(text[start..i].to_string());
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            tokens.push(text[start..i].to_string());
        }
    }
    tokens
}
