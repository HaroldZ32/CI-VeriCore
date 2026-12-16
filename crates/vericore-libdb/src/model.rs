//! Data model, `.libdb` persistence, and `ModuleStub`/`LintIlm` conversion for Liberty libraries.

use crate::parser::parse_lib_str;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use vericore_ir::{
    BitFeedthrough, ClkRstRole, ConstPortSlice, LintIlm, LogicValueKind, ModuleStub, PortClkRst,
    PortDirection, PortSummary, SourceSpan,
};

/// Current binary/JSON schema version for serialized `.libdb` caches.
pub const LIBDB_SCHEMA_VERSION: u32 = 1;

/// Errors produced while loading, parsing, or caching Liberty libraries.
#[derive(Debug, Error)]
pub enum LibError {
    #[error("invalid or truncated binary .libdb cache")]
    InvalidBinary,
    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Liberty parse error in '{source_name}': {message}")]
    Parse {
        source_name: String,
        message: String,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported .libdb schema version {actual} (expected {expected})")]
    UnsupportedSchema { expected: u32, actual: u32 },
}

/// Direction of a Liberty cell pin.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LibPinDir {
    Input,
    Output,
    Inout,
    Internal,
}

/// Structural attributes of a single signal pin or bus on a Liberty cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibPin {
    pub name: String,
    pub direction: LibPinDir,
    pub width: u32,
    pub msb: i64,
    pub lsb: i64,
    pub is_clock: bool,
    pub is_clock_gate_clock: bool,
    pub is_clock_gate_enable: bool,
    pub is_clock_gate_out: bool,
    pub is_three_state: bool,
    pub function: Option<String>,
    pub const_tie: Option<String>,
}

impl LibPin {
    /// Returns true if this pin is visible on RTL instantiations (excludes internal/PG pins).
    #[must_use]
    pub fn is_rtl_visible(&self) -> bool {
        self.direction != LibPinDir::Internal
    }
}

/// Extracted sequential metadata from `ff(...)` / `ff_bank(...)` / `latch(...)` groups.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibSeqInfo {
    pub is_latch: bool,
    pub clocked_on: Option<String>,
    pub next_state: Option<String>,
    pub clear: Option<String>,
    pub preset: Option<String>,
    pub enable: Option<String>,
    pub data_in: Option<String>,
}

/// Lint-relevant structural model of a single Liberty technology cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibCell {
    pub name: String,
    pub library_name: String,
    pub is_macro: bool,
    pub is_memory: bool,
    pub is_pad: bool,
    pub is_clock_gate: bool,
    pub is_sequential_ff: bool,
    pub is_latch: bool,
    pub dont_use: bool,
    pub dont_touch: bool,
    pub seq: Option<LibSeqInfo>,
    pub pins: Vec<LibPin>,
}

impl LibCell {
    /// Builds an empty-body SystemVerilog [`ModuleStub`] for sandbox elaboration of RTL parents.
    ///
    /// Internal pins (`direction : internal`) and power/ground pins (`pg_pin`) are omitted so
    /// RTL instantiations without explicit PG connections do not produce spurious warnings.
    #[must_use]
    pub fn to_module_stub(&self) -> ModuleStub {
        let ports = self.to_port_summaries();
        ModuleStub {
            module_name: self.name.clone(),
            parameters: Vec::new(),
            ports,
            raw_header_sv: None,
        }
    }

    /// Builds a [`LintIlm`] carrying port widths, clock/reset pin roles, tie constants, and
    /// combinational/ICG feedthrough edges for cross-hierarchy L3 graph analysis.
    #[must_use]
    pub fn to_lint_ilm(&self) -> LintIlm {
        let mut ilm = LintIlm::new(&self.name, 0);
        ilm.ports = self.to_port_summaries();

        let input_pins: BTreeMap<&str, &LibPin> = self
            .pins
            .iter()
            .filter(|p| matches!(p.direction, LibPinDir::Input | LibPinDir::Inout))
            .map(|p| (p.name.as_str(), p))
            .collect();

        // 1. Clock and reset roles from explicit pin attributes and ff/latch expressions.
        let mut role_map: BTreeMap<String, ClkRstRole> = BTreeMap::new();
        for pin in &self.pins {
            if !pin.is_rtl_visible() {
                continue;
            }
            if pin.is_clock || pin.is_clock_gate_clock {
                role_map.insert(pin.name.clone(), ClkRstRole::Clock);
            }
        }
        if let Some(seq) = &self.seq {
            if let Some(clk_expr) = &seq.clocked_on {
                for (ident, _neg) in extract_expr_pins(clk_expr) {
                    if input_pins.contains_key(ident.as_str()) {
                        role_map.entry(ident).or_insert(ClkRstRole::Clock);
                    }
                }
            }
            for rst_expr in [&seq.clear, &seq.preset].into_iter().flatten() {
                for (ident, is_neg) in extract_expr_pins(rst_expr) {
                    if input_pins.contains_key(ident.as_str()) {
                        let role = if is_neg {
                            ClkRstRole::AsyncResetActiveLow
                        } else {
                            ClkRstRole::AsyncResetActiveHigh
                        };
                        role_map.insert(ident, role);
                    }
                }
            }
        }
        for (port_name, role) in role_map {
            ilm.clock_reset_roles.push(PortClkRst { port_name, role });
        }

        // 2. Constant tie outputs (e.g. TIEHI / TIELO cells).
        for pin in &self.pins {
            if matches!(pin.direction, LibPinDir::Output | LibPinDir::Inout)
                && let Some(tie_val) = &pin.const_tie
            {
                let (msb, lsb) = normalized_u32_range(pin.msb, pin.lsb, pin.width);
                ilm.const_outputs.push(ConstPortSlice {
                    port_name: pin.name.clone(),
                    msb,
                    lsb,
                    const_value: tie_val.clone(),
                });
            }
        }

        // 3. Combinational feedthroughs (pure combinational cells + ICG clock-in -> clock-out).
        if self.is_clock_gate {
            let clk_in = self
                .pins
                .iter()
                .find(|p| p.is_clock_gate_clock || p.is_clock);
            let clk_out = self
                .pins
                .iter()
                .find(|p| p.is_clock_gate_out || p.direction == LibPinDir::Output);
            if let (Some(inp), Some(outp)) = (clk_in, clk_out) {
                let (in_msb, in_lsb) = normalized_u32_range(inp.msb, inp.lsb, inp.width);
                let (out_msb, out_lsb) = normalized_u32_range(outp.msb, outp.lsb, outp.width);
                ilm.feedthroughs.push(BitFeedthrough {
                    in_port: inp.name.clone(),
                    in_msb,
                    in_lsb,
                    out_port: outp.name.clone(),
                    out_msb,
                    out_lsb,
                });
            }
        } else if !self.is_sequential_ff && !self.is_latch && !self.is_memory {
            for out_pin in self
                .pins
                .iter()
                .filter(|p| matches!(p.direction, LibPinDir::Output | LibPinDir::Inout))
            {
                let Some(func) = &out_pin.function else {
                    continue;
                };
                let (out_msb, out_lsb) =
                    normalized_u32_range(out_pin.msb, out_pin.lsb, out_pin.width);
                let mut seen_inputs = BTreeSet::new();
                for (ident, _) in extract_expr_pins(func) {
                    if let Some(in_pin) = input_pins.get(ident.as_str())
                        && seen_inputs.insert(in_pin.name.clone())
                    {
                        let (in_msb, in_lsb) =
                            normalized_u32_range(in_pin.msb, in_pin.lsb, in_pin.width);
                        ilm.feedthroughs.push(BitFeedthrough {
                            in_port: in_pin.name.clone(),
                            in_msb,
                            in_lsb,
                            out_port: out_pin.name.clone(),
                            out_msb,
                            out_lsb,
                        });
                    }
                }
            }
        }

        ilm.compute_hashes();
        ilm
    }

    fn to_port_summaries(&self) -> Vec<PortSummary> {
        let mut ports = Vec::new();
        let synthetic_src = format!("<libdb>/{}", self.library_name);
        for pin in &self.pins {
            if !pin.is_rtl_visible() {
                continue;
            }
            let direction = match pin.direction {
                LibPinDir::Input => PortDirection::Input,
                LibPinDir::Output => PortDirection::Output,
                LibPinDir::Inout => PortDirection::Inout,
                LibPinDir::Internal => continue,
            };
            // In SystemVerilog, `inout` ports must be net types (`wire`), whereas `input`/`output`
            // work cleanly with `logic`.
            let base_ty = if direction == PortDirection::Inout {
                "wire"
            } else {
                "logic"
            };
            let type_text = if pin.width > 1 || pin.msb != pin.lsb {
                format!("{base_ty} [{}:{}]", pin.msb, pin.lsb)
            } else {
                base_ty.to_string()
            };
            ports.push(PortSummary {
                name: pin.name.clone(),
                direction,
                width: pin.width.max(1),
                msb: pin.msb,
                lsb: pin.lsb,
                is_signed: false,
                logic_kind: LogicValueKind::FourState,
                type_text,
                span: SourceSpan::synthetic(&synthetic_src),
            });
        }
        ports
    }
}

/// Parsed cells from a single Liberty `library(...)` block.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibLibrary {
    pub name: String,
    pub source_file: String,
    pub cells: BTreeMap<String, LibCell>,
}

/// Summary statistics for a loaded [`LibDb`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibDbStats {
    pub libraries: usize,
    pub cells: usize,
    pub clock_gates: usize,
    pub sequential_ffs: usize,
    pub latches: usize,
    pub macros: usize,
    pub memories: usize,
    pub pads: usize,
    pub dont_use_cells: usize,
    pub skipped_compressed_files: usize,
}

/// Merged, serializable Liberty cell database (`.libdb`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibDb {
    pub schema_version: u32,
    pub source_files: Vec<String>,
    pub libraries: Vec<String>,
    pub cells: BTreeMap<String, LibCell>,
    #[serde(default)]
    pub skipped_compressed_files: usize,
}

impl Default for LibDb {
    fn default() -> Self {
        Self::new()
    }
}

impl LibDb {
    /// Creates an empty [`LibDb`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: LIBDB_SCHEMA_VERSION,
            source_files: Vec::new(),
            libraries: Vec::new(),
            cells: BTreeMap::new(),
            skipped_compressed_files: 0,
        }
    }

    /// Parses Liberty source text into a [`LibLibrary`].
    pub fn parse_lib_str(source_name: &str, content: &str) -> Result<LibLibrary, LibError> {
        parse_lib_str(source_name, content)
    }

    /// Merges all cells from `lib` into `self` (later definitions override earlier ones).
    pub fn merge_library(&mut self, lib: LibLibrary) {
        if !lib.source_file.is_empty() && !self.source_files.contains(&lib.source_file) {
            self.source_files.push(lib.source_file);
        }
        if !lib.name.is_empty() && !self.libraries.contains(&lib.name) {
            self.libraries.push(lib.name);
        }
        for (name, cell) in lib.cells {
            self.cells.insert(name, cell);
        }
    }

    /// Merges another [`LibDb`] into `self`.
    pub fn merge_db(&mut self, other: LibDb) {
        for src in other.source_files {
            if !self.source_files.contains(&src) {
                self.source_files.push(src);
            }
        }
        for lib in other.libraries {
            if !self.libraries.contains(&lib) {
                self.libraries.push(lib);
            }
        }
        for (name, cell) in other.cells {
            self.cells.insert(name, cell);
        }
        self.skipped_compressed_files += other.skipped_compressed_files;
    }

    /// Loads a single `.lib` text file (or `.libdb` cache if extension is `.libdb`).
    pub fn load_lib_file(&mut self, path: &Path) -> Result<(), LibError> {
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("libdb"))
        {
            let loaded = Self::load_libdb(path)?;
            self.merge_db(loaded);
            return Ok(());
        }

        let content = fs::read_to_string(path).map_err(|source| LibError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let source_name = path.to_string_lossy().into_owned();
        let lib = parse_lib_str(&source_name, &content)?;
        self.merge_library(lib);
        Ok(())
    }

    /// Recursively discovers and loads all `*.lib` and `*.libdb` files in `dir` in sorted order.
    ///
    /// Compressed `*.lib.gz` files are counted in `skipped_compressed_files` rather than failing
    /// so callers can surface a clear tip without aborting a multi-library run.
    pub fn load_lib_dir(&mut self, dir: &Path) -> Result<usize, LibError> {
        let mut files = Vec::new();
        collect_lib_files_recursive(dir, &mut files, &mut self.skipped_compressed_files)?;
        files.sort();
        for file in &files {
            self.load_lib_file(file)?;
        }
        Ok(files.len())
    }

    /// Persists `self` atomically to `path` as a `.libdb` cache file.
    pub fn save_libdb(&self, path: &Path) -> Result<(), LibError> {
        Self::save_bytes(path, &serde_json::to_vec(self)?)
    }

    /// Opt-in binary format for local caches. Older readers require JSON.
    pub fn save_binary_libdb(&self, path: &Path) -> Result<(), LibError> {
        Self::save_bytes(path, &crate::binary::encode(self)?)
    }

    fn save_bytes(path: &Path, bytes: &[u8]) -> Result<(), LibError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|source| LibError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let tmp_path = path.with_extension(format!("libdb.tmp.{}", std::process::id()));
        fs::write(&tmp_path, bytes).map_err(|source| LibError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        fs::rename(&tmp_path, path).map_err(|source| LibError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Loads a pre-compiled `.libdb` cache from `path`.
    pub fn load_libdb(path: &Path) -> Result<Self, LibError> {
        let bytes = fs::read(path).map_err(|source| LibError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let db: Self = if let Some(payload) = bytes.strip_prefix(crate::binary::MAGIC) {
            crate::binary::decode(payload)?
        } else {
            serde_json::from_slice(&bytes)?
        };
        if db.schema_version != LIBDB_SCHEMA_VERSION {
            return Err(LibError::UnsupportedSchema {
                expected: LIBDB_SCHEMA_VERSION,
                actual: db.schema_version,
            });
        }
        Ok(db)
    }

    /// Looks up a technology cell by name.
    #[must_use]
    pub fn get_cell(&self, name: &str) -> Option<&LibCell> {
        self.cells.get(name)
    }

    /// Returns true if no cells are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// Computes summary statistics across all loaded libraries and cells.
    #[must_use]
    pub fn stats(&self) -> LibDbStats {
        let mut s = LibDbStats {
            libraries: self.libraries.len(),
            cells: self.cells.len(),
            skipped_compressed_files: self.skipped_compressed_files,
            ..LibDbStats::default()
        };
        for cell in self.cells.values() {
            if cell.is_clock_gate {
                s.clock_gates += 1;
            }
            if cell.is_sequential_ff {
                s.sequential_ffs += 1;
            }
            if cell.is_latch {
                s.latches += 1;
            }
            if cell.is_macro {
                s.macros += 1;
            }
            if cell.is_memory {
                s.memories += 1;
            }
            if cell.is_pad {
                s.pads += 1;
            }
            if cell.dont_use {
                s.dont_use_cells += 1;
            }
        }
        s
    }
}

fn collect_lib_files_recursive(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    skipped_gz: &mut usize,
) -> Result<(), LibError> {
    let entries = fs::read_dir(dir).map_err(|source| LibError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| LibError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_lib_files_recursive(&path, out, skipped_gz)?;
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name.ends_with(".lib.gz") {
            *skipped_gz += 1;
        } else if name.ends_with(".lib") || name.ends_with(".libdb") {
            out.push(path);
        }
    }
    Ok(())
}

fn normalized_u32_range(msb: i64, lsb: i64, width: u32) -> (u32, u32) {
    if width <= 1 && msb == lsb {
        let bit = u32::try_from(lsb.max(0)).unwrap_or(0);
        return (bit, bit);
    }
    let hi = u32::try_from(msb.max(lsb).max(0)).unwrap_or(width.saturating_sub(1));
    let lo = u32::try_from(msb.min(lsb).max(0)).unwrap_or(0);
    (hi, lo)
}

/// Extracts `(pin_name, is_inverted)` pairs from a Liberty boolean expression like `"!CDN"`,
/// `"A * B + !C"`, or `"CK'"`.
pub(crate) fn extract_expr_pins(expr: &str) -> Vec<(String, bool)> {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            let mut neg = false;
            // Check preceding non-whitespace character for `!` or `~`.
            let mut back = start;
            while back > 0 && bytes[back - 1].is_ascii_whitespace() {
                back -= 1;
            }
            if back > 0 && (bytes[back - 1] == b'!' || bytes[back - 1] == b'~') {
                neg = true;
            }
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let ident = &expr[start..i];
            // Check trailing `'` negation operator used in Liberty boolean expressions.
            let mut fwd = i;
            while fwd < bytes.len() && bytes[fwd].is_ascii_whitespace() {
                fwd += 1;
            }
            if fwd < bytes.len() && bytes[fwd] == b'\'' {
                neg = !neg;
            }
            out.push((ident.to_string(), neg));
        } else {
            i += 1;
        }
    }
    out
}
