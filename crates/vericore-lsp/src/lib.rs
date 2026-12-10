//! Native LSP 3.17 capabilities for CI-VeriCore: symbol indexing, cross-module navigation &
//! synchronized port rename, EDA-enhanced hover, inlay hints, fault-tolerant completion, and
//! pipe-safe optional external formatter forwarding.

#![forbid(unsafe_code)]

pub mod completion;
pub mod formatter;
pub mod index;
pub mod navigation;

pub use completion::{
    CompletionItem, CompletionKind, CursorContext, complete_at, detect_cursor_context,
};
pub use formatter::{
    FormatOutcome, FormatterConfig, ToolchainSource, ToolchainStatus, discover_formatter,
    discover_formatter_with_inputs, format_document, format_document_with_status,
};
pub use index::{IndexedSymbol, PackageExport, PortBindingSite, SymbolIndex, normalize_file_key};
pub use navigation::{
    HoverInfo, InlayHint, LspCodeAction, LspLocation, OutlineSymbol, WorkspaceEdit,
    code_actions_for_range, document_symbols, find_references, goto_definition, hover_at,
    inlay_hints, rename_symbol, workspace_symbols,
};
