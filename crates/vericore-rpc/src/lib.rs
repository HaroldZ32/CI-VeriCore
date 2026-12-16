//! Unified LSP 3.17 + `vericore/*` JSON-RPC 2.0 daemon and SARIF 2.1.0 exporter.

#![forbid(unsafe_code)]

mod analysis;
mod diagnostics;
pub mod framing;
mod jobs;
pub mod sarif;
pub mod server;
mod text_sync;
pub mod transport;

pub use framing::{read_frame, write_frame};
pub use sarif::{export_sarif, export_sarif_with_clusters};
pub use server::{ServerConfig, VeriCoreServer, path_to_uri, uri_to_path};
#[cfg(unix)]
pub use transport::serve_unix;
pub use transport::{ServerHandle, serve_stdio, serve_stream, serve_stream_local, serve_tcp};
