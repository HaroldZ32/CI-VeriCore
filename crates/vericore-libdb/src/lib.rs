//! Optional Liberty (`.lib` / `.libdb`) streaming parser and cell model abstraction for CI-VeriCore.

#![forbid(unsafe_code)]

mod binary;
mod lexer;
mod model;
mod parser;

pub use model::{
    LIBDB_SCHEMA_VERSION, LibCell, LibDb, LibDbStats, LibError, LibLibrary, LibPin, LibPinDir,
    LibSeqInfo,
};

/// Returns the crate name for workspace verification.
#[must_use]
pub fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}
