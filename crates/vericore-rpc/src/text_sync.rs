//! LSP 3.17 TextDocumentContentChangeEvent. Positions use UTF-16 code units.
//! Each range is relative to the result of the preceding change.
use serde_json::Value;

fn offset(text: &str, position: &Value) -> Option<usize> {
    let line = usize::try_from(position.get("line")?.as_u64()?).ok()?;
    let units = usize::try_from(position.get("character")?.as_u64()?).ok()?;
    let start = if line == 0 {
        0
    } else {
        text.match_indices('\n').nth(line - 1)?.0 + 1
    };
    let rest = &text[start..];
    let row = rest.split_once('\n').map_or(rest, |(line, _)| line);
    let row = row.strip_suffix('\r').unwrap_or(row);
    let mut col = 0;
    for (i, ch) in row.char_indices() {
        if col == units {
            return Some(start + i);
        }
        col += ch.len_utf16();
        if col > units {
            return None;
        }
    }
    Some(start + row.len())
}

pub(crate) fn apply(base: Option<&str>, changes: &[Value]) -> Option<String> {
    let (mut text, edits) = match changes.iter().rposition(|e| e["range"].is_null()) {
        Some(i) => (changes[i]["text"].as_str()?.to_owned(), &changes[i + 1..]),
        None => (base?.to_owned(), changes),
    };
    for edit in edits {
        replace_range(&mut text, edit)?;
    }
    Some(text)
}

fn replace_range(text: &mut String, edit: &Value) -> Option<()> {
    let range = &edit["range"];
    let start = offset(text, &range["start"])?;
    let end = offset(text, &range["end"])?;
    if start > end {
        return None;
    }
    text.replace_range(start..end, edit["text"].as_str()?);
    Some(())
}

/// Validate the common single edit before mutating the reader's buffer.
/// A multi-edit notification must succeed as a unit.
pub(crate) fn update(text: &mut String, changes: &[Value]) -> Option<()> {
    if let [edit] = changes
        && !edit["range"].is_null()
    {
        return replace_range(text, edit);
    }
    *text = apply(Some(text), changes)?;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn changes_are_ordered_utf16_and_atomic() {
        let patch = |row, start, end, text: &str| {
            json!({"range":{
            "start":{"line":row,"character":start},"end":{"line":row,"character":end}
        },"text":text})
        };
        let base = "🌍abc\r\nend";
        assert_eq!(
            apply(
                Some(base),
                &[
                    patch(0, 2, 3, "x\ny"),
                    patch(1, 1, 3, "!"),
                    patch(2, 3, 3, ".")
                ]
            )
            .as_deref(),
            Some("🌍x\ny!\r\nend.")
        );
        assert!(apply(Some(base), &[patch(0, 1, 2, "x")]).is_none());
        let mut live = base.to_owned();
        assert!(update(&mut live, &[patch(0, 1, 2, "x")]).is_none());
        assert!(update(&mut live, &[patch(0, 2, 3, "x"), patch(2, 0, 1, "!")]).is_none());
        assert_eq!(live, base);
        update(&mut live, &[patch(0, 2, 3, "z")]).unwrap();
        assert_eq!(live, "🌍zbc\r\nend");
        assert_eq!(
            apply(None, &[json!({"text":base}), patch(1, 0, 3, "new")]).as_deref(),
            Some("🌍abc\r\nnew")
        );
    }
}
