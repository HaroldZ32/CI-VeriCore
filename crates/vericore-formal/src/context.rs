//! Recreate the compilation context without interpolating project paths or
//! macro values into Yosys commands.
use crate::{FormalConfig, SandboxDir};
use std::fmt::Write;
use std::io;
use std::path::Path;

pub(crate) fn stage_context(
    sandbox: &SandboxDir,
    config: &FormalConfig,
    source: &Path,
) -> io::Result<(usize, String)> {
    let mut dirs = Vec::new();
    for dir in source
        .parent()
        .into_iter()
        .chain(config.include_dirs.iter().map(|p| p.as_path()))
    {
        let dir = std::path::absolute(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?;
        if !dir.is_dir() || dirs.contains(&dir) {
            continue;
        }
        // Keep paths containing spaces and Yosys metacharacters out of run.ys.
        let alias = sandbox.path().join(format!("inc_{}", dirs.len()));
        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, alias)?;
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(&dir, alias)?;
        dirs.push(dir);
    }
    let mut prelude = String::new();
    for def in &config.defines {
        let (name, value) = def.split_once('=').unwrap_or((def, "1"));
        if name.is_empty()
            || !name.bytes().all(crate::fsm::is_ident_char)
            || value.contains(['\n', '\r'])
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid preprocessor definition",
            ));
        }
        if name != "FORMAL" {
            let _ = writeln!(prelude, "`define {name} {value}");
        }
    }
    Ok((dirs.len(), prelude))
}

/// Ignore only literal intra-assignment delays in the cycle model. Leave
/// procedural timing, parameter overrides, strings and comments untouched.
pub(crate) fn cycle_source(source: &str) -> (String, usize) {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                    i += 1;
                }
                i += 2;
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                i += 2;
                while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                    i += 1;
                }
                if bytes.get(i) != Some(&b'#') {
                    continue;
                }
                let start = i;
                i += 1;
                while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                if i > start + 1 && bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
                    out[start..i].fill(b' ');
                    count += 1;
                }
            }
            _ => i += 1,
        }
    }
    (
        String::from_utf8(out).expect("only ASCII delays replaced"),
        count,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_integer_nonblocking_delays_are_removed() {
        let text = r#"q <= #12 d; #2 q <= d; q <= #1.5 d; // <= #3 d
/* <= #2 x */ initial $display("x <= #4 y"); sub #(.N(2)) u();"#;
        let (src, count) = cycle_source(text);
        assert_eq!(count, 1);
        assert_eq!(src, text.replace("#12", "   "));
    }
}
