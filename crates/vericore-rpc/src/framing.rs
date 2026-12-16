//! Standard LSP / JSON-RPC 2.0 `Content-Length` framing over arbitrary `Read`/`Write` streams.

use serde_json::Value;
use std::io::{self, BufRead, Write};

const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

/// Reads one `Content-Length`-framed JSON-RPC 2.0 message. Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut header_line = String::new();

    loop {
        header_line.clear();
        let n = reader.read_line(&mut header_line)?;
        if n == 0 {
            if content_length.is_none() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF while reading JSON-RPC headers",
            ));
        }
        let trimmed = header_line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("Content-Length")
        {
            let parsed = v.trim().parse::<usize>().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Content-Length header: {e}"),
                )
            })?;
            content_length = Some(parsed);
        }
    }

    let len = content_length.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Content-Length header in JSON-RPC frame",
        )
    })?;
    if len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("JSON-RPC payload ({len} bytes) exceeds limit ({MAX_MESSAGE_BYTES})"),
        ));
    }

    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let val: Value = serde_json::from_slice(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid JSON: {e}")))?;
    Ok(Some(val))
}

/// Writes one `Content-Length`-framed JSON-RPC 2.0 message and flushes.
pub fn write_frame<W: Write>(writer: &mut W, msg: &Value) -> io::Result<()> {
    write_payload(writer, serde_json::to_vec(msg))
}

// Keep responses inspectable for request matching. A completed diagnostic
// notification may already have been encoded from borrowed server state.
pub(crate) enum Outgoing {
    Json(Value),
    Notification(serde_json::Result<Vec<u8>>),
}

impl Outgoing {
    pub fn json(&self) -> Option<&Value> {
        match self {
            Self::Json(value) => Some(value),
            Self::Notification(_) => None,
        }
    }

    pub fn write<W: Write>(self, writer: &mut W) -> io::Result<()> {
        match self {
            Self::Json(value) => write_frame(writer, &value),
            Self::Notification(bytes) => write_payload(writer, bytes),
        }
    }
}

fn write_payload<W: Write>(writer: &mut W, payload: serde_json::Result<Vec<u8>>) -> io::Result<()> {
    let bytes = payload
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("JSON encode: {e}")))?;
    write!(writer, "Content-Length: {}\r\n\r\n", bytes.len())?;
    writer.write_all(&bytes)?;
    writer.flush()
}
