//! Transport loops for `vericore-daemon` over stdio, TCP loopback, and Unix domain sockets.

use crate::framing::{Outgoing, read_frame, write_frame};
use crate::jobs::{Jobs, Route};
use crate::server::{ServerConfig, VeriCoreServer};
use serde_json::Value;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::TcpListener;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;
static NEXT_STREAM: AtomicU64 = AtomicU64::new(1);
type Batch = (Vec<Outgoing>, bool, bool);

type JobResult = (Batch, Value);

enum ServerCmd {
    Full {
        id: u64,
        msg: Value,
        reply: mpsc::Sender<JobResult>,
    },
    Stream {
        id: u64,
        msg: Option<Value>,
        cancelled: Arc<AtomicBool>,
        reply: mpsc::Sender<Batch>,
    },
    Message {
        msg: Value,
        cancelled: Arc<AtomicBool>,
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
    jobs: Jobs,
    tx: mpsc::Sender<ServerCmd>,
}

impl ServerHandle {
    /// Spawns the dedicated [`VeriCoreServer`] actor thread with `config`.
    pub fn spawn(config: ServerConfig) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<ServerCmd>();
        let jobs = Jobs::default();
        let policy = config.load_policy().map_err(io::Error::other)?;
        jobs.set_wait(policy.analysis.rpc_wait_ms);
        let tracker = jobs.clone();
        thread::Builder::new()
            .name("vericore-server".to_string())
            .spawn(move || {
                let mut server = VeriCoreServer::with_policy(config, policy, tracker);
                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        ServerCmd::Full { id, msg, reply } => {
                            let request_id = msg["id"].clone();
                            let batch = server.stream_event(id, Some(msg), &AtomicBool::new(false));
                            let status = match batch
                                .0
                                .iter()
                                .filter_map(Outgoing::json)
                                .find(|v| v.get("id") == Some(&request_id))
                            {
                                Some(response) => server.jobs.finish(response),
                                None => server.jobs.finish(&crate::server::rpc_error(
                                    request_id,
                                    -32603,
                                    "Missing analysis response",
                                )),
                            };
                            let _ = reply.send((batch, status));
                        }
                        ServerCmd::Stream {
                            id,
                            msg,
                            cancelled,
                            reply,
                        } => {
                            let batch = server.stream_event(id, msg, &cancelled);
                            let _ = reply.send(batch);
                        }
                        ServerCmd::Message {
                            msg,
                            cancelled,
                            reply,
                        } => {
                            let resp = server.handle_cancellable(msg, &cancelled);
                            let _ = reply.send(resp);
                        }
                        ServerCmd::BuildIndex { reply } => {
                            let res = server.build_stream_index();
                            let _ = reply.send(res);
                        }
                    }
                }
            })?;
        Ok(Self { tx, jobs })
    }

    fn full_request(
        &self,
        id: u64,
        msg: Value,
        status: Value,
        wait_ms: Option<u64>,
        background: &mut Option<mpsc::Receiver<JobResult>>,
    ) -> io::Result<Batch> {
        let (reply, done) = mpsc::channel();
        let request_id = msg["id"].clone();
        self.tx
            .send(ServerCmd::Full { id, msg, reply })
            .map_err(|_| io::Error::other("server stopped"))?;
        match wait_ms {
            None => {
                return done
                    .recv()
                    .map(|(batch, _)| batch)
                    .map_err(|_| io::Error::other("server stopped"));
            }
            Some(0) => {}
            Some(ms) => match done.recv_timeout(Duration::from_millis(ms)) {
                Ok((batch, _)) => return Ok(batch),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("server stopped"));
                }
            },
        }
        *background = Some(done);
        let latest = self.jobs.status();
        let status = if latest["job_id"] == status["job_id"] && latest["state"] == "running" {
            latest
        } else {
            status
        };
        let reply = serde_json::json!({"jsonrpc":"2.0","id":request_id,"result":status});
        Ok((vec![Outgoing::Json(reply)], false, false))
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
        self.dispatch(msg, Arc::default())
    }

    fn dispatch(&self, msg: Value, cancelled: Arc<AtomicBool>) -> io::Result<(Vec<Value>, bool)> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(ServerCmd::Message {
                msg,
                cancelled,
                reply,
            })
            .map_err(|_| io::Error::other("vericore server actor terminated"))?;
        rx.recv()
            .map_err(|_| io::Error::other("vericore server actor terminated"))
    }
}

// A queued snapshot owns only the newest text. Once taken, its cancellation
// flag remains accessible to the reader until a barrier or another revision.
struct Work {
    msg: Value,
    cancelled: Arc<AtomicBool>,
}
type Slot = Arc<Mutex<Option<Work>>>;

fn full_change(msg: &Value) -> Option<&str> {
    if msg.get("id").is_some() || msg.get("method")? != "textDocument/didChange" {
        return None;
    }
    let last = msg.pointer("/params/contentChanges")?.as_array()?.last()?;
    if !last["range"].is_null() || !last.get("text")?.is_string() {
        return None;
    }
    msg.pointer("/params/textDocument/uri")?.as_str()
}

fn receive(reader: impl Read, tx: mpsc::SyncSender<io::Result<Slot>>) -> io::Result<()> {
    let mut input = BufReader::new(reader);
    let mut pending: Option<(String, Slot, Arc<AtomicBool>)> = None;
    let mut last_version = None;
    // Compose ranges before coalescing. Dropping an already superseded
    // analysis must never drop a patch needed by the next revision.
    use crate::text_sync::Document;
    let mut open = std::collections::HashMap::<String, (Document, Option<i64>)>::new();
    while let Some(mut msg) = read_frame(&mut input)? {
        let method = msg["method"].as_str().unwrap_or("");
        if let Some(uri) = msg
            .pointer("/params/textDocument/uri")
            .and_then(Value::as_str)
        {
            let doc = &msg["params"]["textDocument"];
            let v = doc["version"].as_i64();
            match method {
                "textDocument/didOpen" => {
                    if let Some(text) = doc["text"].as_str() {
                        open.insert(uri.to_owned(), (Document::new(text), v));
                    }
                }
                "textDocument/didClose" => {
                    open.remove(uri);
                }
                "textDocument/didSave" => {
                    if let Some((buf, _)) = open.get_mut(uri)
                        && let Some(text) = msg["params"]["text"].as_str()
                    {
                        *buf = Document::new(text);
                    }
                }
                "textDocument/didChange" if msg.get("id").is_none() => {
                    if let Some((text, old)) = open.get_mut(uri) {
                        if v.zip(*old).is_some_and(|(v, old)| v < old) {
                            continue;
                        }
                        if let Some(full) = msg["params"]["contentChanges"]
                            .as_array()
                            .and_then(|c| c.last())
                            .filter(|c| c["range"].is_null())
                            .and_then(|c| c["text"].as_str())
                        {
                            *text = Document::new(full);
                        } else {
                            let Some(changes) = msg["params"]["contentChanges"]
                                .as_array()
                                .filter(|a| !a.is_empty())
                            else {
                                continue;
                            };
                            if text.update(changes).is_none() {
                                continue;
                            }
                            msg["params"]["contentChanges"] =
                                serde_json::json!([{"text":text.text}]);
                        }
                        *old = v;
                    }
                }
                _ => {}
            }
        }
        let exit = msg.get("method").and_then(Value::as_str) == Some("exit");
        let key = full_change(&msg).map(str::to_owned);
        let version = msg
            .pointer("/params/textDocument/version")
            .and_then(Value::as_i64);
        let cancelled = Arc::new(AtomicBool::new(false));
        let work = Work {
            msg,
            cancelled: cancelled.clone(),
        };
        // Only adjacent full snapshots of the same URI supersede one another.
        // A save, another document, an unresolved range or a request is a barrier.
        if let Some((uri, slot, token)) = &mut pending
            && key.as_ref() == Some(uri)
        {
            if version
                .zip(last_version)
                .is_some_and(|(new, old)| new < old)
            {
                continue;
            }
            token.store(true, Ordering::Release);
            let mut queued = slot
                .lock()
                .map_err(|_| io::Error::other("edit slot poisoned"))?;
            if queued.is_some() {
                *queued = Some(work);
                *token = cancelled;
                last_version = version;
                continue;
            }
        }
        let slot = Arc::new(Mutex::new(Some(work)));
        last_version = version;
        pending = key.map(|uri| (uri, slot.clone(), cancelled));
        if tx.send(Ok(slot)).is_err() || exit {
            break;
        }
    }
    Ok(())
}

fn serve<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
    actor: Option<(&ServerHandle, u64)>,
    mut dispatch: impl FnMut(Option<Value>, Arc<AtomicBool>) -> io::Result<Batch>,
) -> io::Result<()> {
    // Keep reading while Slang runs on its owner thread. Bound non-replaceable
    // traffic so large documents cannot accumulate without backpressure.
    let (tx, rx) = mpsc::sync_channel(4);
    thread::Builder::new()
        .name("vericore-reader".into())
        .spawn(move || {
            if let Err(error) = receive(reader, tx.clone()) {
                let _ = tx.send(Err(error));
            }
        })?;
    let mut writer = BufWriter::new(writer);
    let mut pending = false;
    let mut next_poll = None;
    let mut background: Option<mpsc::Receiver<JobResult>> = None;
    // JSON-RPC responses may arrive out of order. Keep slow snapshot reads
    // here, off the workspace actor, so hover and newer edits can overtake.
    let mut deferred = std::collections::VecDeque::<Work>::new();
    loop {
        // While a full build owns the database, keep the stream responsive.
        // Only the owning stream publishes the final notification and LSP batch.
        let event = if let Some(done) = &background {
            match done.try_recv() {
                Ok(((responses, _, more), status)) => {
                    background = None;
                    pending = more;
                    write_frame(
                        &mut writer,
                        &serde_json::json!({"jsonrpc":"2.0",
                        "method":"vericore/workspace/analysisFinished","params":status}),
                    )?;
                    for out in responses {
                        if out.json().is_none_or(|v| v.get("id").is_none()) {
                            out.write(&mut writer)?;
                        }
                    }
                    continue;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(io::Error::other("server stopped"));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
            if deferred.len() >= 64 {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(frame) => Some(frame?),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    thread::sleep(Duration::from_millis(20));
                    continue;
                }
            }
        } else if !pending && !deferred.is_empty() {
            None
        } else if pending {
            // A shorter first poll still gives queued cancellation and
            // navigation messages priority. Keep the usual idle cadence.
            let timeout = next_poll.take().unwrap_or(Duration::from_millis(3));
            match rx.recv_timeout(timeout) {
                Ok(frame) => Some(frame?),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) if !deferred.is_empty() => {
                    thread::sleep(Duration::from_millis(1));
                    None
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else {
            match rx.recv() {
                Ok(frame) => Some(frame?),
                Err(_) => break,
            }
        };
        let (msg, cancelled) = if let Some(slot) = event {
            let Some(work) = slot
                .lock()
                .map_err(|_| io::Error::other("edit slot poisoned"))?
                .take()
            else {
                continue;
            };
            let method = work.msg["method"].as_str().unwrap_or("");
            if background.is_some()
                && !matches!(method, "exit" | "$/cancelRequest")
                && work.msg.get("id").is_none()
            {
                deferred.push_back(work);
                continue;
            }
            if background.is_some() && method == "exit" {
                return Ok(());
            }
            if pending
                && work.msg.get("id").is_some()
                && matches!(
                    method,
                    "textDocument/codeAction"
                        | "vericore/analysis/getDiagnostics"
                        | "vericore/analysis/getRootCauseClusters"
                        | "vericore/analysis/getConeOfInfluence"
                        | "vericore/hierarchy/getTree"
                        | "vericore/hierarchy/getIlmSummary"
                        | "vericore/hierarchy/resolveSymbol"
                        | "vericore/waiver/audit"
                        | "vericore/waiver/list"
                )
                && deferred.len() < 64
            {
                // The snapshot may already be ready.
                next_poll = Some(Duration::ZERO);
                deferred.push_back(work);
                continue;
            }
            if method == "$/cancelRequest" {
                if let Some(index) = deferred
                    .iter()
                    .position(|w| w.msg["id"] == work.msg["params"]["id"])
                    && let Some(request) = deferred.remove(index)
                {
                    write_frame(
                        &mut writer,
                        &crate::server::rpc_error(
                            request.msg["id"].clone(),
                            -32800,
                            "Request cancelled",
                        ),
                    )?;
                }
                continue;
            }
            if matches!(
                method,
                "shutdown"
                    | "exit"
                    | "vericore/workspace/configure"
                    | "vericore/workspace/buildIndex"
                    | "vericore/analysis/runLint"
                    | "vericore/workspace/reloadConstraints"
                    | "textDocument/didChange"
                    | "textDocument/didClose"
                    | "textDocument/didOpen"
            ) {
                let editing = method.starts_with("textDocument/");
                let mut keep = std::collections::VecDeque::new();
                for request in deferred.drain(..) {
                    if request.msg.get("id").is_none()
                        || (editing && request.msg["method"] != "textDocument/codeAction")
                    {
                        keep.push_back(request);
                    } else {
                        write_frame(
                            &mut writer,
                            &crate::server::rpc_error(
                                request.msg["id"].clone(),
                                -32801,
                                "Content modified",
                            ),
                        )?;
                    }
                }
                deferred = keep;
            }
            (Some(work.msg), work.cancelled)
        } else if !pending && let Some(work) = deferred.pop_front() {
            (Some(work.msg), work.cancelled)
        } else {
            (None, Arc::default())
        };
        let changed = msg
            .as_ref()
            .is_some_and(|m| m["method"] == "textDocument/didChange");
        let (responses, should_exit, more) =
            if let (Some((handle, id)), Some(request)) = (actor, msg.as_ref()) {
                match handle.jobs.route(request, background.is_some()) {
                    Route::Drain => {
                        deferred.push_back(Work {
                            msg: msg.unwrap(),
                            cancelled,
                        });
                        continue;
                    }
                    Route::Reply(response) => {
                        write_frame(&mut writer, &response)?;
                        continue;
                    }
                    Route::Start { status, wait_ms } => {
                        handle.full_request(id, msg.unwrap(), status, wait_ms, &mut background)?
                    }
                    Route::Dispatch => dispatch(msg, cancelled.clone())?,
                }
            } else {
                dispatch(msg, cancelled.clone())?
            };
        pending = more;
        // A verified edit has no intermediate notification. Give the graph
        // worker a short head start before the first poll after indexing.
        if changed && more && responses.is_empty() {
            next_poll = Some(Duration::from_micros(500));
        }
        for out in responses {
            if cancelled.load(Ordering::Acquire) {
                break;
            }
            if let Err(err) = out.write(&mut writer) {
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

/// Serves a session backed by a shared server actor.
pub fn serve_stream<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
    handle: ServerHandle,
) -> io::Result<()> {
    let id = NEXT_STREAM.fetch_add(1, Ordering::Relaxed);
    serve(reader, writer, Some((&handle, id)), |msg, cancelled| {
        let (reply, rx) = mpsc::channel();
        handle
            .tx
            .send(ServerCmd::Stream {
                id,
                msg,
                cancelled,
                reply,
            })
            .map_err(|_| io::Error::other("server stopped"))?;
        rx.recv().map_err(|_| io::Error::other("server stopped"))
    })
}

/// Serves a session with analysis pinned to the calling thread.
pub fn serve_stream_local<R: Read + Send + 'static, W: Write>(
    reader: R,
    writer: W,
    server: &mut VeriCoreServer,
) -> io::Result<()> {
    let id = NEXT_STREAM.fetch_add(1, Ordering::Relaxed);
    serve(reader, writer, None, |msg, cancel| {
        Ok(server.stream_event(id, msg, &cancel))
    })
}

/// Serves standard LSP / JSON-RPC over stdin and stdout.
pub fn serve_stdio(server: &mut VeriCoreServer) -> io::Result<()> {
    serve_stream_local(io::stdin(), io::stdout().lock(), server)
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn change(uri: &str, version: u32) -> Value {
        json!({"method":"textDocument/didChange","params":{
            "textDocument":{"uri":uri,"version":version},
            "contentChanges":[{"text":format!("revision {version}")}]
        }})
    }

    #[test]
    fn queued_ranges_use_the_previous_unpublished_revision() {
        let mut input = Vec::new();
        let patch = |v, start, end, text: &str| {
            json!({"method":"textDocument/didChange","params":{
                "textDocument":{"uri":"u","version":v},"contentChanges":[{
                    "range":{"start":{"line":0,"character":start},"end":{"line":0,"character":end}},"text":text}]
            }})
        };
        for msg in [
            json!({"method":"textDocument/didOpen","params":{"textDocument":{"uri":"u","text":"🌍abc","version":1}}}),
            patch(2, 2, 3, "de"),
            patch(4, 4, 5, "!"),
            patch(3, 2, 3, "stale"),
        ] {
            write_frame(&mut input, &msg).unwrap();
        }
        let (tx, rx) = mpsc::sync_channel(4);
        receive(&input[..], tx).unwrap();
        let mut frames = rx
            .into_iter()
            .map(|slot| slot.unwrap().lock().unwrap().take().unwrap().msg);
        assert_eq!(frames.next().unwrap()["method"], "textDocument/didOpen");
        let last = frames.next().unwrap();
        assert_eq!(last["params"]["textDocument"]["version"], 4);
        assert_eq!(last["params"]["contentChanges"][0]["text"], "🌍de!c");
        assert!(frames.next().is_none());
    }

    #[test]
    fn navigation_overtakes_pending_snapshot_and_cancel_drops_queued_request() {
        let mut input = Vec::new();
        for msg in [
            change("u", 2),
            json!({"id":1,"method":"vericore/analysis/getDiagnostics"}),
            json!({"id":2,"method":"vericore/hierarchy/getTree"}),
            json!({"method":"$/cancelRequest","params":{"id":2}}),
            json!({"id":3,"method":"textDocument/hover"}),
        ] {
            write_frame(&mut input, &msg).unwrap();
        }
        let mut output = Vec::new();
        let mut pending = true;
        let mut hovered = false;
        serve(std::io::Cursor::new(input), &mut output, None, |msg, _| {
            if let Some(req) = msg {
                if req["id"] == 3 {
                    hovered = true;
                }
                if let Some(id) = req.get("id") {
                    return Ok((vec![Outgoing::Json(json!({"id":id}))], false, pending));
                }
            } else if hovered {
                pending = false;
            }
            Ok((vec![], false, pending))
        })
        .unwrap();
        let mut reader = &output[..];
        let cancelled = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(cancelled["id"], 2);
        assert_eq!(cancelled["error"]["code"], -32800);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap()["id"], 3);
        assert_eq!(read_frame(&mut reader).unwrap().unwrap()["id"], 1);
    }

    #[test]
    fn queued_changes_respect_versions_and_barriers() {
        let mut patch = change("a", 9);
        patch["params"]["contentChanges"][0]["range"] =
            json!({"start":{"line":0,"character":0},"end":{"line":0,"character":2}});
        let save = json!({"method":"textDocument/didSave","params":{"textDocument":{"uri":"a"}}});
        let query = json!({"id":1,"method":"textDocument/hover"});
        let mut input = Vec::new();
        for msg in [
            change("a", 1),
            change("a", 3),
            change("a", 2),
            save.clone(),
            change("a", 4),
            change("b", 5),
            change("a", 6),
            query.clone(),
            change("a", 7),
            change("a", 8),
            patch.clone(),
            change("a", 10),
        ] {
            write_frame(&mut input, &msg).unwrap();
        }
        let (tx, rx) = mpsc::sync_channel(16);
        receive(&input[..], tx).unwrap();
        let messages: Vec<_> = rx
            .into_iter()
            .map(|slot| {
                let work = slot.unwrap().lock().unwrap().take().unwrap();
                assert!(!work.cancelled.load(Ordering::Acquire));
                work.msg
            })
            .collect();
        assert_eq!(
            messages,
            [
                change("a", 3),
                save,
                change("a", 4),
                change("b", 5),
                change("a", 6),
                query,
                change("a", 8),
                patch,
                change("a", 10)
            ]
        );
    }

    #[test]
    fn reader_cancels_in_flight_work_and_suppresses_obsolete_output() {
        // The reader gets the second frame only once dispatch has taken the first.
        struct Frames(mpsc::Receiver<Vec<u8>>);
        impl Read for Frames {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let Ok(frame) = self.0.recv() else {
                    return Ok(0);
                };
                buf[..frame.len()].copy_from_slice(&frame);
                Ok(frame.len())
            }
        }
        let (tx, rx) = mpsc::channel();
        let mut first = Vec::new();
        write_frame(&mut first, &change("a", 1)).unwrap();
        tx.send(first).unwrap();
        let mut output = Vec::new();
        serve(Frames(rx), &mut output, None, |msg, token| {
            let msg = msg.unwrap();
            if msg == change("a", 1) {
                let mut second = Vec::new();
                write_frame(&mut second, &change("a", 2)).unwrap();
                tx.send(second).unwrap();
                let start = std::time::Instant::now();
                while !token.load(Ordering::Acquire) {
                    assert!(start.elapsed().as_secs() < 5);
                    thread::yield_now();
                }
                Ok((vec![Outgoing::Json(msg)], false, false))
            } else {
                Ok((vec![Outgoing::Json(msg)], true, false))
            }
        })
        .unwrap();
        let mut frames = &output[..];
        assert_eq!(read_frame(&mut frames).unwrap(), Some(change("a", 2)));
        assert!(frames.is_empty());
    }
}
