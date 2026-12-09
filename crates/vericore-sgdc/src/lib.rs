//! Optional SGDC / SDC constraint subset parser and resolver for CI-VeriCore.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors returned while loading or parsing SGDC / SDC constraint files.
#[derive(Debug, Error)]
pub enum SgdcError {
    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("constraint parse error in '{source_name}' line {line}: {message}")]
    Parse {
        source_name: String,
        line: usize,
        message: String,
    },
}

/// Explicit clock root declaration (`clock` / `create_clock`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ClockConstraint {
    pub name: String,
    pub period_ns: Option<f64>,
    pub module: Option<String>,
}

/// Explicit reset declaration (`reset`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetConstraint {
    pub name: String,
    pub active_value: Option<u8>,
    pub is_sync: bool,
    pub module: Option<String>,
}

/// Abstract port boundary declaration (`abstract_port`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbstractPortConstraint {
    pub ports: Vec<String>,
    pub module: Option<String>,
    pub clock: Option<String>,
}

/// Merged SGDC / SDC constraints used by `VeriCoreDb` and `DesignGraph`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ConstraintSet {
    pub current_design: Option<String>,
    pub clocks: Vec<ClockConstraint>,
    pub resets: Vec<ResetConstraint>,
    pub case_analyses: BTreeMap<String, u8>,
    pub quasi_statics: BTreeSet<String>,
    pub blackboxes: BTreeSet<String>,
    pub abstract_ports: Vec<AbstractPortConstraint>,
    pub source_files: Vec<String>,
    pub ignored_commands: usize,
}

impl ConstraintSet {
    /// Parses an SGDC or SDC constraint string into a [`ConstraintSet`].
    pub fn parse_str(source_name: &str, content: &str) -> Result<Self, SgdcError> {
        let mut set = Self {
            source_files: vec![source_name.to_string()],
            ..Self::default()
        };

        let logical_lines = join_continued_lines(content);
        for (line_no, raw_line) in logical_lines {
            let clean = strip_inline_comment(&raw_line);
            let trimmed = clean.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Handle `;`-separated statements on one line.
            for stmt in split_semicolon_statements(trimmed) {
                let tokens = tokenize_tcl_line(stmt);
                if tokens.is_empty() {
                    continue;
                }
                let cmd = tokens[0].to_ascii_lowercase();
                let args = &tokens[1..];
                let cur = set.current_design.clone();
                match cmd.as_str() {
                    "current_design" => {
                        if let Some(design) = args.first() {
                            set.current_design = Some(clean_ident(design));
                        }
                    }
                    "clock" => parse_sgdc_clock(args, cur.as_deref(), &mut set),
                    "create_clock" => {
                        parse_sdc_create_clock(args, cur.as_deref(), &mut set);
                    }
                    "reset" => parse_sgdc_reset(args, cur.as_deref(), &mut set),
                    "set_case_analysis" => {
                        parse_case_analysis(source_name, line_no, args, &mut set)?;
                    }
                    "quasi_static" => parse_quasi_static(args, &mut set),
                    "blackbox" | "stop" => parse_blackbox(args, &mut set),
                    "abstract_port" => {
                        parse_abstract_port(args, cur.as_deref(), &mut set);
                    }
                    _ => {
                        // Production SGDC/SDC files frequently include CDC/UPF/timing commands
                        // outside pure Lint scope; skip them gracefully without failing.
                        set.ignored_commands += 1;
                    }
                }
            }
        }

        Ok(set)
    }

    /// Loads and parses a single `.sgdc` or `.sdc` file from disk.
    pub fn load_file(path: &Path) -> Result<Self, SgdcError> {
        let content = fs::read_to_string(path).map_err(|source| SgdcError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse_str(&path.to_string_lossy(), &content)
    }

    /// Merges another [`ConstraintSet`] into `self` (later entries override conflicting case values).
    pub fn merge(&mut self, other: Self) {
        if other.current_design.is_some() {
            self.current_design = other.current_design;
        }
        self.clocks.extend(other.clocks);
        self.resets.extend(other.resets);
        self.case_analyses.extend(other.case_analyses);
        self.quasi_statics.extend(other.quasi_statics);
        self.blackboxes.extend(other.blackboxes);
        self.abstract_ports.extend(other.abstract_ports);
        for src in other.source_files {
            if !self.source_files.contains(&src) {
                self.source_files.push(src);
            }
        }
        self.ignored_commands += other.ignored_commands;
    }

    /// Returns true if `module` is explicitly marked as a blackbox (`blackbox` / `stop`).
    #[must_use]
    pub fn is_blackbox(&self, module: &str) -> bool {
        self.blackboxes.contains(module)
    }

    /// Looks up a `set_case_analysis` constant value (`0` or `1`) for `signal_or_hier`.
    ///
    /// Matches exact name, normalized `.` / `/` hierarchy separators, or unqualified leaf name.
    #[must_use]
    pub fn case_value(&self, signal_or_hier: &str) -> Option<u8> {
        let norm = normalize_hier(signal_or_hier);
        if let Some(&v) = self.case_analyses.get(&norm) {
            return Some(v);
        }
        let leaf = norm.rsplit('.').next().unwrap_or(&norm);
        if let Some(&v) = self.case_analyses.get(leaf) {
            return Some(v);
        }
        for (k, &v) in &self.case_analyses {
            if norm.ends_with(&format!(".{k}")) || k.ends_with(&format!(".{norm}")) {
                return Some(v);
            }
        }
        None
    }

    /// Returns true if `signal_or_hier` matches an explicit SGDC/SDC clock declaration.
    #[must_use]
    pub fn is_declared_clock(&self, signal_or_hier: &str) -> bool {
        let norm = normalize_hier(signal_or_hier);
        let leaf = norm.rsplit('.').next().unwrap_or(&norm);
        self.clocks.iter().any(|c| {
            let cn = normalize_hier(&c.name);
            cn == norm || cn == leaf || norm.ends_with(&format!(".{cn}"))
        })
    }

    /// Returns true if `signal_or_hier` matches an explicit SGDC reset declaration.
    #[must_use]
    pub fn declared_reset(&self, signal_or_hier: &str) -> Option<&ResetConstraint> {
        let norm = normalize_hier(signal_or_hier);
        let leaf = norm.rsplit('.').next().unwrap_or(&norm);
        self.resets.iter().find(|r| {
            let rn = normalize_hier(&r.name);
            rn == norm || rn == leaf || norm.ends_with(&format!(".{rn}"))
        })
    }

    /// Returns true if `signal_or_hier` is declared `quasi_static`.
    #[must_use]
    pub fn is_quasi_static(&self, signal_or_hier: &str) -> bool {
        let norm = normalize_hier(signal_or_hier);
        let leaf = norm.rsplit('.').next().unwrap_or(&norm);
        self.quasi_statics.contains(&norm)
            || self.quasi_statics.contains(leaf)
            || self
                .quasi_statics
                .iter()
                .any(|q| norm.ends_with(&format!(".{q}")))
    }
}

fn parse_sgdc_clock(args: &[String], current_design: Option<&str>, set: &mut ConstraintSet) {
    let mut names: Vec<String> = Vec::new();
    let mut period: Option<f64> = None;
    let mut module = current_design.map(ToString::to_string);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-name" => {
                if let Some(val) = args.get(i + 1) {
                    names.extend(expand_object_list(val));
                    i += 2;
                    continue;
                }
            }
            "-period" => {
                if let Some(val) = args.get(i + 1) {
                    period = val.parse::<f64>().ok();
                    i += 2;
                    continue;
                }
            }
            "-module" | "-design" => {
                if let Some(val) = args.get(i + 1) {
                    module = Some(clean_ident(val));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    for name in names {
        set.clocks.push(ClockConstraint {
            name: normalize_hier(&name),
            period_ns: period,
            module: module.clone(),
        });
    }
}

fn parse_sdc_create_clock(args: &[String], current_design: Option<&str>, set: &mut ConstraintSet) {
    let mut explicit_name: Option<String> = None;
    let mut period: Option<f64> = None;
    let mut targets: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-name" => {
                if let Some(val) = args.get(i + 1) {
                    explicit_name = Some(clean_ident(val));
                    i += 2;
                    continue;
                }
            }
            "-period" => {
                if let Some(val) = args.get(i + 1) {
                    period = val.parse::<f64>().ok();
                    i += 2;
                    continue;
                }
            }
            "-waveform" => {
                i += 2;
                continue;
            }
            tok if tok.starts_with('-') => {
                i += 1;
                continue;
            }
            tok => {
                targets.extend(expand_object_list(tok));
            }
        }
        i += 1;
    }
    if targets.is_empty()
        && let Some(n) = explicit_name
    {
        targets.push(n);
    }
    for name in targets {
        set.clocks.push(ClockConstraint {
            name: normalize_hier(&name),
            period_ns: period,
            module: current_design.map(ToString::to_string),
        });
    }
}

fn parse_sgdc_reset(args: &[String], current_design: Option<&str>, set: &mut ConstraintSet) {
    let mut names: Vec<String> = Vec::new();
    let mut active_value: Option<u8> = None;
    let mut is_sync = false;
    let mut module = current_design.map(ToString::to_string);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-name" => {
                if let Some(val) = args.get(i + 1) {
                    names.extend(expand_object_list(val));
                    i += 2;
                    continue;
                }
            }
            "-value" => {
                if let Some(val) = args.get(i + 1) {
                    active_value = parse_bit_val(val);
                    i += 2;
                    continue;
                }
            }
            "-sync" => {
                is_sync = true;
            }
            "-async" => {
                is_sync = false;
            }
            "-module" | "-design" => {
                if let Some(val) = args.get(i + 1) {
                    module = Some(clean_ident(val));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    for name in names {
        set.resets.push(ResetConstraint {
            name: normalize_hier(&name),
            active_value,
            is_sync,
            module: module.clone(),
        });
    }
}

fn parse_case_analysis(
    source_name: &str,
    line: usize,
    args: &[String],
    set: &mut ConstraintSet,
) -> Result<(), SgdcError> {
    let mut names: Vec<String> = Vec::new();
    let mut value: Option<u8> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-name" => {
                if let Some(val) = args.get(i + 1) {
                    names.extend(expand_object_list(val));
                    i += 2;
                    continue;
                }
            }
            "-value" => {
                if let Some(val) = args.get(i + 1) {
                    value = Some(parse_bit_val(val).ok_or_else(|| SgdcError::Parse {
                        source_name: source_name.to_string(),
                        line,
                        message: format!(
                            "invalid set_case_analysis -value '{val}' (expected 0 or 1)"
                        ),
                    })?);
                    i += 2;
                    continue;
                }
            }
            tok if tok.starts_with('-') => {
                i += 1;
                continue;
            }
            tok => positional.push(tok),
        }
        i += 1;
    }

    // SDC syntax: `set_case_analysis 0 [get_ports scan_mode]`
    if value.is_none() && positional.len() >= 2 {
        value = Some(
            parse_bit_val(positional[0]).ok_or_else(|| SgdcError::Parse {
                source_name: source_name.to_string(),
                line,
                message: format!(
                    "invalid set_case_analysis value '{}' (expected 0 or 1)",
                    positional[0]
                ),
            })?,
        );
        for p in &positional[1..] {
            names.extend(expand_object_list(p));
        }
    }

    let Some(val) = value else {
        return Err(SgdcError::Parse {
            source_name: source_name.to_string(),
            line,
            message: "set_case_analysis missing 0|1 value".to_string(),
        });
    };
    for name in names {
        set.case_analyses.insert(normalize_hier(&name), val);
    }
    Ok(())
}

fn parse_quasi_static(args: &[String], set: &mut ConstraintSet) {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-name"
            && let Some(val) = args.get(i + 1)
        {
            for n in expand_object_list(val) {
                set.quasi_statics.insert(normalize_hier(&n));
            }
            i += 2;
            continue;
        }
        i += 1;
    }
}

fn parse_blackbox(args: &[String], set: &mut ConstraintSet) {
    let mut found_flag = false;
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "-module" | "-name" | "-du")
            && let Some(val) = args.get(i + 1)
        {
            found_flag = true;
            for n in expand_object_list(val) {
                set.blackboxes.insert(clean_ident(&n));
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    if !found_flag {
        for tok in args {
            if !tok.starts_with('-') {
                for n in expand_object_list(tok) {
                    set.blackboxes.insert(clean_ident(&n));
                }
            }
        }
    }
}

fn parse_abstract_port(args: &[String], current_design: Option<&str>, set: &mut ConstraintSet) {
    let mut ports: Vec<String> = Vec::new();
    let mut module = current_design.map(ToString::to_string);
    let mut clock: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-ports" | "-port" => {
                if let Some(val) = args.get(i + 1) {
                    ports.extend(expand_object_list(val));
                    i += 2;
                    continue;
                }
            }
            "-module" | "-design" => {
                if let Some(val) = args.get(i + 1) {
                    module = Some(clean_ident(val));
                    i += 2;
                    continue;
                }
            }
            "-clock" => {
                if let Some(val) = args.get(i + 1) {
                    clock = Some(normalize_hier(val));
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !ports.is_empty() {
        set.abstract_ports.push(AbstractPortConstraint {
            ports,
            module,
            clock,
        });
    }
}

fn parse_bit_val(raw: &str) -> Option<u8> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "1'b0" | "low" | "zero" => Some(0),
        "1" | "1'b1" | "high" | "one" => Some(1),
        _ => None,
    }
}

fn join_continued_lines(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line = 1usize;

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = line.trim_end();
        if buf.is_empty() {
            start_line = line_no;
        }
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            buf.push_str(prefix);
            buf.push(' ');
        } else {
            buf.push_str(trimmed_end);
            out.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        out.push((start_line, buf));
    }
    out
}

fn strip_inline_comment(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut in_quote = false;
    let mut brace_depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => in_quote = !in_quote,
            b'{' if !in_quote => brace_depth += 1,
            b'}' if !in_quote && brace_depth > 0 => brace_depth -= 1,
            b'#' if !in_quote && brace_depth == 0 => return line[..i].to_string(),
            b'/' if !in_quote && brace_depth == 0 && bytes.get(i + 1) == Some(&b'/') => {
                return line[..i].to_string();
            }
            _ => {}
        }
        i += 1;
    }
    line.to_string()
}

fn split_semicolon_statements(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quote = false;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_quote = !in_quote,
            b'{' if !in_quote => brace_depth += 1,
            b'}' if !in_quote && brace_depth > 0 => brace_depth -= 1,
            b'[' if !in_quote => bracket_depth += 1,
            b']' if !in_quote && bracket_depth > 0 => bracket_depth -= 1,
            b';' if !in_quote && brace_depth == 0 && bracket_depth == 0 => {
                let s = line[start..i].trim();
                if !s.is_empty() {
                    out.push(s);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn tokenize_tcl_line(stmt: &str) -> Vec<String> {
    let bytes = stmt.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'"' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                tokens.push(stmt[start..i].to_string());
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'{' => {
                i += 1;
                let start = i;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                tokens.push(stmt[start..i].to_string());
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'[' => {
                i += 1;
                let start = i;
                let mut depth = 1usize;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'[' {
                        depth += 1;
                    } else if bytes[i] == b']' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                tokens.push(format!("[{}]", &stmt[start..i]));
                if i < bytes.len() {
                    i += 1;
                }
            }
            _ => {
                let start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                tokens.push(stmt[start..i].to_string());
            }
        }
    }

    tokens
}

/// Unwraps Tcl SDC getters (`[get_ports {a b}]`, `[get_pins u_sub/clk]`, `[list x y]`) and
/// splits whitespace-separated object lists.
fn expand_object_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let sub = tokenize_tcl_line(inner);
        if sub.is_empty() {
            return Vec::new();
        }
        let head = sub[0].to_ascii_lowercase();
        let start_idx = if matches!(
            head.as_str(),
            "get_ports" | "get_pins" | "get_nets" | "get_cells" | "get_clocks" | "list"
        ) {
            1
        } else {
            0
        };
        let mut out = Vec::new();
        for tok in &sub[start_idx..] {
            if !tok.starts_with('-') {
                out.extend(expand_object_list(tok));
            }
        }
        return out;
    }

    trimmed
        .split_whitespace()
        .map(clean_ident)
        .filter(|s| !s.is_empty())
        .collect()
}

fn clean_ident(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'))
        .to_string()
}

fn normalize_hier(raw: &str) -> String {
    clean_ident(raw).replace('/', ".")
}

/// Returns the crate name for workspace verification.
#[must_use]
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
