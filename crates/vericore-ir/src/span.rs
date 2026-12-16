use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

/// Lazily split each source once per analysis, even when many instances,
/// graph passes or diagnostic fingerprints reference the same file.
pub struct SourceLines<'a> {
    files: &'a BTreeMap<String, String>,
    lines: HashMap<&'a str, Vec<&'a str>>,
}

impl<'a> SourceLines<'a> {
    #[must_use]
    pub fn new(files: &'a BTreeMap<String, String>) -> Self {
        Self {
            files,
            lines: HashMap::new(),
        }
    }

    pub fn get(&mut self, path: &str) -> &[&'a str] {
        let Some((key, text)) = self.files.get_key_value(path) else {
            return &[];
        };
        self.lines
            .entry(key)
            .or_insert_with(|| text.lines().collect())
    }
}

/// Error returned when constructing a [`SourceSpan`] with an invalid range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidSourceSpan {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl fmt::Display for InvalidSourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid source span ({}:{}..{}:{}): start must not follow end",
            self.start_line, self.start_col, self.end_line, self.end_col
        )
    }
}

impl std::error::Error for InvalidSourceSpan {}

/// 1-based source location range within a file.
///
/// Invariant: `start_line <= end_line`, and when `start_line == end_line`, `start_col <= end_col`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    pub file: String,
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl SourceSpan {
    /// Constructs a validated [`SourceSpan`], enforcing `start <= end`.
    pub fn new(
        file: impl Into<String>,
        start_line: u32,
        start_col: u32,
        end_line: u32,
        end_col: u32,
    ) -> Result<Self, InvalidSourceSpan> {
        let span = Self {
            file: file.into(),
            start_line,
            start_col,
            end_line,
            end_col,
        };
        if span.is_valid() {
            Ok(span)
        } else {
            Err(InvalidSourceSpan {
                start_line,
                start_col,
                end_line,
                end_col,
            })
        }
    }

    /// Constructs a [`SourceSpan`], clamping `end` up to `start` if the raw range is inverted.
    #[must_use]
    pub fn clamped(
        file: impl Into<String>,
        start_line: u32,
        start_col: u32,
        end_line: u32,
        end_col: u32,
    ) -> Self {
        let (end_line, end_col) = if end_line < start_line {
            (start_line, start_col)
        } else if end_line == start_line && end_col < start_col {
            (end_line, start_col)
        } else {
            (end_line, end_col)
        };
        Self {
            file: file.into(),
            start_line,
            start_col,
            end_line,
            end_col,
        }
    }

    /// Constructs a synthetic 1:1..1:1 span for generated or locationless items.
    #[must_use]
    pub fn synthetic(file: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 1,
        }
    }

    /// Checks whether the ordering invariant holds.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.start_line < self.end_line
            || (self.start_line == self.end_line && self.start_col <= self.end_col)
    }
}

impl Default for SourceSpan {
    fn default() -> Self {
        Self::synthetic("")
    }
}

/// Hierarchical RTL path (dot-separated instance/signal segments).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct HierPath(pub String);

impl HierPath {
    /// Creates a new [`HierPath`] from a string-like value.
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self(path.into())
    }

    /// Appends a child segment separated by `.`, avoiding leading/trailing dots on empty segments.
    #[must_use]
    pub fn join(&self, seg: &str) -> Self {
        let trimmed = seg.trim_matches('.');
        if self.0.is_empty() {
            Self(trimmed.to_string())
        } else if trimmed.is_empty() {
            self.clone()
        } else {
            Self(format!("{}.{}", self.0, trimmed))
        }
    }

    /// Returns the path as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for HierPath {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl From<String> for HierPath {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for HierPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Relocate cached positions after a complete line insertion or deletion.
/// Source filenames are the original Slang spelling or the canonical path.
#[derive(Clone, Copy, Debug)]
pub struct LineShift<'a> {
    pub file: &'a str,
    pub canonical: &'a str,
    pub after: u32,
    pub delta: i32,
}

impl LineShift<'_> {
    pub fn affects(self, span: &SourceSpan) -> bool {
        self.delta != 0
            && (span.start_line > self.after || span.end_line > self.after)
            && (span.file == self.file || span.file == self.canonical)
    }

    pub fn apply(self, span: &mut SourceSpan) {
        if !self.affects(span) {
            return;
        }
        if span.start_line > self.after {
            span.start_line = span.start_line.saturating_add_signed(self.delta);
        }
        if span.end_line > self.after {
            span.end_line = span.end_line.saturating_add_signed(self.delta);
        }
    }
}
