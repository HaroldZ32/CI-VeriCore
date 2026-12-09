//! Transport loops for `vericore-daemon` over stdio, TCP loopback, and Unix domain sockets.

use crate::framing::{read_frame, write_frame};
use crate::server::{ServerConfig, VeriCoreServer};
use serde_json::Value;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc;
use std::thread;

enum ServerCmd {
    Message {
        msg: Value,
        reply: mpsc::Sender<(Vec<Value>, bool)>,
    },
    BuildIndex {
        reply: mpsc::Sender<Result<Value, String>>,
    },
}

/// Thread-safe handle to a single-owner [`VeriCoreServer`] actor thread.
///
/// Keeping [`VeriCoreServer`] (and its single-owner `SlangSession`) pinned to one
/// dedicated thread allows multiple TCP or Unix-socket clients to share a single
/// hot incremental database with zero unsafe code.
#[derive(Clone)]
pub struct ServerHandle {
    tx: mpsc::Sender<ServerCmd>,
}

impl ServerHandle {
    /// Spawns the dedicated [`VeriCoreServer`] actor thread with `config`.
    pub fn spawn(config: ServerConfig) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<ServerCmd>();
        thread::Builder::new()
            .name("vericore-server".to_string())
            .spawn(move || {
                let mut server = VeriCoreServer::new(config);
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        ServerCmd::Message { msg, reply } => {
                            let resp = server.handle_message(msg);
                            let _ = reply.send(resp);
                        }
                        ServerCmd::BuildIndex { reply } => {
                            let res = server.build_index();
                            let _ = reply.send(res);
                        }
                    }
                }
            })?;
        Ok(Self { tx })
    }

    /// Triggers an initial cold/warm index build on the server actor thread.
    pub fn build_index(&self) -> Result<Value, String> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(ServerCmd::BuildIndex { reply })
            .map_err(|_| "vericore server actor terminated".to_string())?;
        rx.recv()
            .map_err(|_| "vericore server actor terminated".to_string())?
    }

    /// Dispatches one JSON-RPC 2.0 message to the server actor thread.
    pub fn handle_message(&self, msg: Value) -> io::Result<(Vec<Value>, bool)> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(ServerCmd::Message { msg, reply })
            .map_err(|_| io::Error::other("vericore server actor terminated"))?;
        rx.recv()
            .map_err(|_| io::Error::other("vericore server actor terminated"))
    }
}

/// Serves a single JSON-RPC 2.0 / LSP 3.17 session over an arbitrary `Read`/`Write` pair
/// backed by a shared [`ServerHandle`].
pub fn serve_stream<R: Read, W: Write>(
    reader: R,
    writer: W,
    handle: ServerHandle,
) -> io::Result<()> {
    let mut buf_reader = BufReader::new(reader);
    let mut buf_writer = BufWriter::new(writer);

    while let Some(msg) = read_frame(&mut buf_reader)? {
        let (responses, should_exit) = handle.handle_message(msg)?;
        for out in responses {
            if let Err(err) = write_frame(&mut buf_writer, &out) {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(err);
            }
        }
        if should_exit {
            break;
        }
    }
    Ok(())
}

/// Serves a single JSON-RPC 2.0 / LSP 3.17 session directly on the current thread.
pub fn serve_stream_local<R: Read, W: Write>(
    reader: R,
    writer: W,
    server: &mut VeriCoreServer,
) -> io::Result<()> {
    let mut buf_reader = BufReader::new(reader);
    let mut buf_writer = BufWriter::new(writer);

    while let Some(msg) = read_frame(&mut buf_reader)? {
        let (responses, should_exit) = server.handle_message(msg);
        for out in responses {
            if let Err(err) = write_frame(&mut buf_writer, &out) {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return Ok(());
                }
                return Err(err);
            }
        }
        if should_exit {
            break;
        }
    }
    Ok(())
}

/// Serves standard LSP / JSON-RPC over `stdin`/`stdout`.
pub fn serve_stdio(server: &mut VeriCoreServer) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_stream_local(stdin.lock(), stdout.lock(), server)
}

/// Binds a TCP listener (recommended: `127.0.0.1:<port>` for local or SSH-tunnel remote mode)
/// and spawns one worker thread per client sharing the hot [`ServerHandle`].
pub fn serve_tcp(bind_addr: &str, handle: ServerHandle) -> io::Result<()> {
    let listener = TcpListener::bind(bind_addr)?;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(err) => {
                eprintln!("vericore-daemon tcp accept error: {err}");
                continue;
            }
        };
        let peer_reader = stream.try_clone()?;
        let srv = handle.clone();
        thread::spawn(move || {
            let _ = serve_stream(peer_reader, stream, srv);
        });
    }
    Ok(())
}

/// Binds a local Unix domain socket for multi-client shared-memory daemon access.
#[cfg(unix)]
pub fn serve_unix(socket_path: &Path, handle: ServerHandle) -> io::Result<()> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => s,
            Err(err) => {
                eprintln!("vericore-daemon unix accept error: {err}");
                continue;
            }
        };
        let peer_reader = stream.try_clone()?;
        let srv = handle.clone();
        thread::spawn(move || {
            let _ = serve_stream(peer_reader, stream, srv);
        });
    }
    Ok(())
}
