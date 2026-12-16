//! LSP 3.17 TextDocumentContentChangeEvent. Positions use UTF-16 code units.
//! Each range is relative to the result of the preceding change.
use serde_json::Value;

fn offset(text: &str, starts: &[usize], position: &Value) -> Option<usize> {
    let line = usize::try_from(position.get("line")?.as_u64()?).ok()?;
    let units = usize::try_from(position.get("character")?.as_u64()?).ok()?;
    let start = *starts.get(line)?;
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

#[derive(Clone)]
pub(crate) struct Document {
    pub text: String,
    starts: Vec<usize>,
}

impl Document {
    pub fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            starts: std::iter::once(0)
                .chain(text.match_indices('\n').map(|(i, _)| i + 1))
                .collect(),
        }
    }

    // Validate both endpoints before touching the buffer. A start exactly at
    // the edit boundary belongs to the preceding newline, which survives.
    fn replace(&mut self, edit: &Value) -> Option<()> {
        let range = &edit["range"];
        let start = offset(&self.text, &self.starts, &range["start"])?;
        let end = offset(&self.text, &self.starts, &range["end"])?;
        if start > end {
            return None;
        }
        let insert = edit["text"].as_str()?;
        let first = self.starts.partition_point(|&p| p <= start);
        let last = self.starts.partition_point(|&p| p <= end);
        if insert.len() != end - start {
            for p in &mut self.starts[last..] {
                *p = *p - (end - start) + insert.len();
            }
        }
        self.starts.splice(
            first..last,
            insert.match_indices('\n').map(|(i, _)| start + i + 1),
        );
        self.text.replace_range(start..end, insert);
        Some(())
    }

    pub fn update(&mut self, changes: &[Value]) -> Option<()> {
        if let [edit] = changes
            && !edit["range"].is_null()
        {
            return self.replace(edit);
        }
        // Only commit a multi-edit notification once every range succeeded.
        let (mut next, edits) = match changes.iter().rposition(|e| e["range"].is_null()) {
            Some(i) => (Self::new(changes[i]["text"].as_str()?), &changes[i + 1..]),
            None => (self.clone(), changes),
        };
        for edit in edits {
            next.replace(edit)?;
        }
        *self = next;
        Some(())
    }
}

pub(crate) fn apply(base: Option<&str>, changes: &[Value]) -> Option<String> {
    let mut doc = Document::new(if changes.iter().any(|e| e["range"].is_null()) {
        ""
    } else {
        base?
    });
    doc.update(changes)?;
    Some(doc.text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn line_index_matches_rebuild_after_splices() {
        let mut doc = Document::new("a🌍\r\nfoo\nbar\n");
        for (a, b, c, d, insert) in [
            (0, 1, 1, 2, "y\n🌍\n"),
            (2, 0, 3, 0, ""),
            (0, 0, 0, 0, "\n"),
            (4, 0, 4, 0, "end"),
            (1, 0, 3, 3, ""),
        ] {
            doc.update(&[json!({"range":{"start":{"line":a,"character":b},"end":{"line":c,"character":d}},"text":insert})]).unwrap();
            assert_eq!(doc.starts, Document::new(&doc.text).starts);
        }
    }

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
        let mut live = Document::new(base);
        assert!(live.update(&[patch(0, 1, 2, "x")]).is_none());
        assert!(
            live.update(&[patch(0, 2, 3, "x"), patch(2, 0, 1, "!")])
                .is_none()
        );
        assert_eq!(live.text, base);
        live.update(&[patch(0, 2, 3, "z")]).unwrap();
        assert_eq!(live.text, "🌍zbc\r\nend");
        assert_eq!(
            apply(None, &[json!({"text":base}), patch(1, 0, 3, "new")]).as_deref(),
            Some("🌍abc\r\nnew")
        );
    }
}
