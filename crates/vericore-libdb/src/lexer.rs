//! Fast byte-oriented streaming lexer for Liberty (`.lib`) syntax with raw brace-block skipping.

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    Ident(String),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Colon,
    Semi,
    Comma,
}

/// Byte-slice streaming lexer over Liberty text.
///
/// Supports `/* ... */` block comments, `//` line comments, `"..."` quoted strings (with `\"`
/// escapes), `\` line continuations, and raw O(N) skipping of uninteresting braced groups such as
/// `timing()`, `internal_power()`, `leakage_power()`, and `ccs_*` tables.
pub(crate) struct LibLexer<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> LibLexer<'a> {
    pub(crate) fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    pub(crate) fn next_token(&mut self) -> Option<Token> {
        self.skip_ws_and_comments();
        let &b = self.bytes.get(self.pos)?;
        match b {
            b'(' => {
                self.pos += 1;
                Some(Token::LParen)
            }
            b')' => {
                self.pos += 1;
                Some(Token::RParen)
            }
            b'{' => {
                self.pos += 1;
                Some(Token::LBrace)
            }
            b'}' => {
                self.pos += 1;
                Some(Token::RBrace)
            }
            b':' => {
                self.pos += 1;
                Some(Token::Colon)
            }
            b';' => {
                self.pos += 1;
                Some(Token::Semi)
            }
            b',' => {
                self.pos += 1;
                Some(Token::Comma)
            }
            b'"' => Some(Token::Str(self.read_quoted_string())),
            _ => Some(Token::Ident(self.read_bare_word())),
        }
    }

    /// Peeks the next token without consuming it.
    pub(crate) fn peek_token(&mut self) -> Option<Token> {
        let saved = self.pos;
        let tok = self.next_token();
        self.pos = saved;
        tok
    }

    /// Reads raw text up to the next `;`, `}`, or newline (handling quoted strings and `\`
    /// continuations), used for simple attribute values (`attr : value;`).
    pub(crate) fn read_attr_value(&mut self) -> String {
        self.skip_ws_and_comments();
        let mut out = String::new();
        let mut in_quote = false;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if in_quote {
                if b == b'\\' && self.pos + 1 < self.bytes.len() {
                    let next = self.bytes[self.pos + 1];
                    if next == b'\n' {
                        self.pos += 2;
                        continue;
                    }
                    if next == b'\r' && self.bytes.get(self.pos + 2) == Some(&b'\n') {
                        self.pos += 3;
                        continue;
                    }
                    out.push(next as char);
                    self.pos += 2;
                    continue;
                }
                if b == b'"' {
                    in_quote = false;
                    self.pos += 1;
                    continue;
                }
                out.push(b as char);
                self.pos += 1;
                continue;
            }

            match b {
                b'"' => {
                    in_quote = true;
                    self.pos += 1;
                }
                b';' => {
                    self.pos += 1;
                    break;
                }
                b'}' => {
                    // Leave `}` unconsumed for enclosing group.
                    break;
                }
                b'\n' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                        self.pos += 2;
                    } else if self.bytes.get(self.pos + 1) == Some(&b'\r')
                        && self.bytes.get(self.pos + 2) == Some(&b'\n')
                    {
                        self.pos += 3;
                    } else {
                        out.push('\\');
                        self.pos += 1;
                    }
                }
                b'/' if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    self.skip_block_comment();
                }
                b'/' if self.bytes.get(self.pos + 1) == Some(&b'/') => {
                    self.skip_line_comment();
                    break;
                }
                _ => {
                    out.push(b as char);
                    self.pos += 1;
                }
            }
        }
        out.trim().to_string()
    }

    /// Skips a balanced `{ ... }` group body immediately after the opening `{` has been consumed.
    ///
    /// Runs at raw byte scanning speed without allocating tokens — essential for skipping 95%+
    /// NLDM/CCS timing & power tables in 100MB+ technology `.lib` files.
    pub(crate) fn skip_braced_body(&mut self) {
        let mut depth: usize = 1;
        while self.pos < self.bytes.len() && depth > 0 {
            let b = self.bytes[self.pos];
            match b {
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    self.pos += 1;
                }
                b'"' => {
                    self.pos += 1;
                    while self.pos < self.bytes.len() {
                        let sb = self.bytes[self.pos];
                        if sb == b'\\' && self.pos + 1 < self.bytes.len() {
                            self.pos += 2;
                        } else if sb == b'"' {
                            self.pos += 1;
                            break;
                        } else {
                            self.pos += 1;
                        }
                    }
                }
                b'/' if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    self.skip_block_comment();
                }
                b'/' if self.bytes.get(self.pos + 1) == Some(&b'/') => {
                    self.skip_line_comment();
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
    }

    /// Skips a parenthesized argument list `( ... )` after `(` has been consumed, returning the
    /// raw argument items split on top-level commas.
    pub(crate) fn read_paren_args(&mut self) -> Vec<String> {
        let mut args = Vec::new();
        let mut cur = String::new();
        let mut depth: usize = 1;

        while self.pos < self.bytes.len() && depth > 0 {
            self.skip_ws_and_comments();
            if self.pos >= self.bytes.len() {
                break;
            }
            let b = self.bytes[self.pos];
            match b {
                b'(' => {
                    depth += 1;
                    cur.push('(');
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    self.pos += 1;
                    if depth == 0 {
                        let t = cur.trim();
                        if !t.is_empty() {
                            args.push(t.to_string());
                        }
                        break;
                    }
                    cur.push(')');
                }
                b',' if depth == 1 => {
                    let t = cur.trim();
                    if !t.is_empty() {
                        args.push(t.to_string());
                    }
                    cur.clear();
                    self.pos += 1;
                }
                b'"' => {
                    cur.push_str(&self.read_quoted_string());
                }
                _ => {
                    cur.push(b as char);
                    self.pos += 1;
                }
            }
        }
        args
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() {
                return;
            }
            let b = self.bytes[self.pos];
            if b == b'\\' {
                if self.bytes.get(self.pos + 1) == Some(&b'\n') {
                    self.pos += 2;
                    continue;
                }
                if self.bytes.get(self.pos + 1) == Some(&b'\r')
                    && self.bytes.get(self.pos + 2) == Some(&b'\n')
                {
                    self.pos += 3;
                    continue;
                }
            }
            if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'*') {
                self.skip_block_comment();
                continue;
            }
            if b == b'/' && self.bytes.get(self.pos + 1) == Some(&b'/') {
                self.skip_line_comment();
                continue;
            }
            break;
        }
    }

    fn skip_block_comment(&mut self) {
        self.pos += 2;
        while self.pos + 1 < self.bytes.len() {
            if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                self.pos += 2;
                return;
            }
            self.pos += 1;
        }
        self.pos = self.bytes.len();
    }

    fn skip_line_comment(&mut self) {
        self.pos += 2;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
    }

    fn read_quoted_string(&mut self) -> String {
        self.pos += 1; // opening `"`
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'\\' && self.pos + 1 < self.bytes.len() {
                let next = self.bytes[self.pos + 1];
                if next == b'\n' {
                    self.pos += 2;
                    continue;
                }
                if next == b'\r' && self.bytes.get(self.pos + 2) == Some(&b'\n') {
                    self.pos += 3;
                    continue;
                }
                out.push(next as char);
                self.pos += 2;
                continue;
            }
            if b == b'"' {
                self.pos += 1;
                break;
            }
            out.push(b as char);
            self.pos += 1;
        }
        out
    }

    fn read_bare_word(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace()
                || matches!(b, b'(' | b')' | b'{' | b'}' | b':' | b';' | b',' | b'"')
            {
                break;
            }
            if b == b'/' && matches!(self.bytes.get(self.pos + 1), Some(&b'*') | Some(&b'/')) {
                break;
            }
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned()
    }
}
