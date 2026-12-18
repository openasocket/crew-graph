// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

/// Lexical comment and string-literal rules for a language family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentStyle {
    /// `//`, `/* ... */`, `'...'`, `"..."`, JS template `` `...${...}...` ``, single-line `/regex/`, leading `#!`.
    JsTs,
    /// `//`, nested `/* ... */`, `"..."`, `r#"..."#`, char `'c'` vs lifetime `'a`.
    Rust,
    /// `#`, `'...'`, `"..."`, `'''...'''`, `"""..."""` (with string prefixes `r`, `f`, `b`, `u`).
    Python,
    /// `//`, `/* ... */`, `"..."`, raw `` `...` ``, rune `'c'`.
    Go,
    /// Standard C-style `//`, `/* ... */`, `'...'`, `"..."` (reusable by JVM, C/C++/ObjC, C#, Swift, Dart, Zig, Protobuf).
    CStyle,
    /// `#` line comments plus `//` and `/* ... */`, `'...'`, `"..."` (reusable by PHP and Terraform/HCL).
    CAndHash,
    /// `#` line comments, `'...'`, `"..."` (reusable by Ruby, Elixir, Shell).
    Hash,
    /// `--` line comments, `--[[ ... ]]` block comments, `'...'`, `"..."`, `[[ ... ]]` raw strings (Lua).
    Lua,
}

/// Captured string literal in source code (outside comments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringLit {
    /// Byte offset of the opening quote in `masked`.
    pub start: usize,
    /// Exclusive byte offset after the closing quote in `masked`.
    pub end: usize,
    /// 1-based line number where the string literal starts.
    pub line: usize,
    /// Unescaped literal content without surrounding quotes.
    pub value: String,
}

/// Comment- and string-stripped view of a source file.
///
/// `masked` preserves exact byte offsets and `\n` positions from the original source while
/// replacing all comments and string-literal interiors with spaces (`' '`), leaving opening and
/// closing quote delimiters in place so statement parsers can locate string arguments via
/// [`StrippedSource::literal_at`] without ever matching keywords inside strings or comments.
#[derive(Debug, Clone)]
pub struct StrippedSource {
    pub masked: String,
    pub literals: Vec<StringLit>,
    by_start: BTreeMap<usize, usize>,
}

impl StrippedSource {
    /// Look up the string literal whose opening delimiter begins at `start_byte`.
    pub fn literal_at(&self, start_byte: usize) -> Option<&StringLit> {
        let idx = *self.by_start.get(&start_byte)?;
        self.literals.get(idx)
    }

    /// Find the first string literal starting within `range_start..range_end`.
    pub fn first_literal_in(&self, range_start: usize, range_end: usize) -> Option<&StringLit> {
        let (_, &idx) = self.by_start.range(range_start..range_end).next()?;
        self.literals.get(idx)
    }

    /// Return all string literals starting within `range_start..range_end` in source order.
    pub fn literals_in(&self, range_start: usize, range_end: usize) -> Vec<&StringLit> {
        self.by_start
            .range(range_start..range_end)
            .filter_map(|(_, &idx)| self.literals.get(idx))
            .collect()
    }
}

/// Strip comments and mask string-literal interiors according to `style`.
pub fn strip_comments_and_strings(src: &str, style: CommentStyle) -> StrippedSource {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = vec![b' '; len];
    let mut literals = Vec::new();
    let mut line = 1usize;

    // Copy newlines upfront so line numbers always align 1:1.
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            out[idx] = b'\n';
        }
    }

    let mut i = 0usize;

    // Optional leading shebang `#!...` (preserve Rust inner attributes `#![...]` on line 1)
    if len >= 2
        && bytes[0] == b'#'
        && bytes[1] == b'!'
        && !(style == CommentStyle::Rust && bytes.get(2) == Some(&b'['))
    {
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
    }

    // Stack of active JS template `${ ... }` brace depths.
    let mut js_tpl_brace_stack: Vec<usize> = Vec::new();
    let mut prev_sig_byte: u8 = 0;
    let mut prev_word_start: usize = 0;
    let mut prev_word_end: usize = 0;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        // Handle returning from `${ ... }` inside a JS template literal.
        if style == CommentStyle::JsTs && !js_tpl_brace_stack.is_empty() {
            if b == b'{' {
                if let Some(top) = js_tpl_brace_stack.last_mut() {
                    *top += 1;
                }
                out[i] = b'{';
                prev_sig_byte = b'{';
                i += 1;
                continue;
            } else if b == b'}' {
                let done_expr = if let Some(top) = js_tpl_brace_stack.last_mut() {
                    if *top == 0 {
                        true
                    } else {
                        *top -= 1;
                        false
                    }
                } else {
                    false
                };
                out[i] = b'}';
                i += 1;
                if done_expr {
                    js_tpl_brace_stack.pop();
                    out[i - 1] = b')';
                    // Resume consuming template literal text until closing `` ` `` or next `${`.
                    i = consume_js_template_continuation(
                        bytes,
                        &mut out,
                        i,
                        &mut line,
                        &mut js_tpl_brace_stack,
                    );
                    prev_sig_byte = b')';
                } else {
                    prev_sig_byte = b'}';
                }
                continue;
            }
        }

        // Line comments: `//`
        if matches!(
            style,
            CommentStyle::JsTs
                | CommentStyle::Rust
                | CommentStyle::Go
                | CommentStyle::CStyle
                | CommentStyle::CAndHash
        ) && b == b'/'
            && i + 1 < len
            && bytes[i + 1] == b'/'
        {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Block comments: `/* ... */` (nested for Rust)
        if matches!(
            style,
            CommentStyle::JsTs
                | CommentStyle::Rust
                | CommentStyle::Go
                | CommentStyle::CStyle
                | CommentStyle::CAndHash
        ) && b == b'/'
            && i + 1 < len
            && bytes[i + 1] == b'*'
        {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if style == CommentStyle::Rust
                    && bytes[i] == b'/'
                    && i + 1 < len
                    && bytes[i + 1] == b'*'
                {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }

        // Hash line comments: `#`
        if matches!(
            style,
            CommentStyle::Python | CommentStyle::CAndHash | CommentStyle::Hash
        ) && b == b'#'
        {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Lua comments: `--[[ ... ]]` and `-- ...`
        if style == CommentStyle::Lua && b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            if i + 3 < len && bytes[i + 2] == b'[' && bytes[i + 3] == b'[' {
                i += 4;
                while i < len {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if bytes[i] == b']' && i + 1 < len && bytes[i + 1] == b']' {
                        i += 2;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }

        // Rust raw strings: `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`
        if style == CommentStyle::Rust {
            if let Some((prefix_len, hashes)) = detect_rust_raw_string(bytes, i) {
                let start = i;
                let start_line = line;
                out[start] = b'"';
                i += prefix_len; // points past opening `"`
                let val_start = i;
                let mut val_end = i;
                let mut closed = false;
                while i < len {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                        continue;
                    }
                    if bytes[i] == b'"' && has_n_hashes(bytes, i + 1, hashes) {
                        val_end = i;
                        i += 1 + hashes;
                        out[i - 1] = b'"';
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    val_end = len;
                }
                let value = String::from_utf8_lossy(&bytes[val_start..val_end]).into_owned();
                literals.push(StringLit {
                    start,
                    end: i,
                    line: start_line,
                    value,
                });
                prev_sig_byte = b'"';
                continue;
            }
        }

        // Triple-quoted strings: `'''...'''` / `"""..."""` (Python) and `"""..."""` (CStyle, Hash)
        if ((style == CommentStyle::Python && (b == b'\'' || b == b'"'))
            || (matches!(style, CommentStyle::CStyle | CommentStyle::Hash) && b == b'"'))
            && i + 2 < len
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let quote = b;
            let start = i;
            let start_line = line;
            out[start] = quote;
            i += 3;
            let mut raw_val = Vec::new();
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                    raw_val.push(b'\n');
                    i += 1;
                    continue;
                }
                if bytes[i] == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    } else {
                        raw_val.push(bytes[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == quote && i + 2 < len && bytes[i + 1] == quote && bytes[i + 2] == quote
                {
                    i += 3;
                    out[i - 1] = quote;
                    break;
                }
                raw_val.push(bytes[i]);
                i += 1;
            }
            literals.push(StringLit {
                start,
                end: i,
                line: start_line,
                value: String::from_utf8_lossy(&raw_val).into_owned(),
            });
            prev_sig_byte = quote;
            continue;
        }

        // Lua raw bracket strings: `[[ ... ]]`
        if style == CommentStyle::Lua && b == b'[' && i + 1 < len && bytes[i + 1] == b'[' {
            let start = i;
            let start_line = line;
            out[start] = b'"';
            i += 2;
            let val_start = i;
            let mut val_end = len;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b']' && i + 1 < len && bytes[i + 1] == b']' {
                    val_end = i;
                    i += 2;
                    out[i - 1] = b'"';
                    break;
                } else {
                    i += 1;
                }
            }
            literals.push(StringLit {
                start,
                end: i,
                line: start_line,
                value: String::from_utf8_lossy(&bytes[val_start..val_end]).into_owned(),
            });
            prev_sig_byte = b'"';
            continue;
        }

        // Go raw backtick strings: `` `...` ``
        if style == CommentStyle::Go && b == b'`' {
            let start = i;
            let start_line = line;
            out[start] = b'`';
            i += 1;
            let val_start = i;
            let mut val_end = len;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'`' {
                    val_end = i;
                    i += 1;
                    out[i - 1] = b'`';
                    break;
                } else {
                    i += 1;
                }
            }
            literals.push(StringLit {
                start,
                end: i,
                line: start_line,
                value: String::from_utf8_lossy(&bytes[val_start..val_end]).into_owned(),
            });
            prev_sig_byte = b'`';
            continue;
        }

        // JS/TS template literals: `` `...` `` (supporting `${...}` interpolation)
        if style == CommentStyle::JsTs && b == b'`' {
            let start = i;
            let start_line = line;
            out[start] = b'`';
            i += 1;
            let mut static_buf = Vec::new();
            let mut has_interpolation = false;
            while i < len {
                let c = bytes[i];
                if c == b'\n' {
                    line += 1;
                    static_buf.push(b'\n');
                    i += 1;
                    continue;
                }
                if c == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    } else {
                        static_buf.push(unescape_byte(bytes[i + 1]));
                    }
                    i += 2;
                    continue;
                }
                if c == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                    has_interpolation = true;
                    out[start] = b' ';
                    out[i] = b' ';
                    out[i + 1] = b'(';
                    js_tpl_brace_stack.push(0);
                    i += 2;
                    prev_sig_byte = b'(';
                    break;
                }
                if c == b'`' {
                    out[i] = b'`';
                    i += 1;
                    prev_sig_byte = b'`';
                    break;
                }
                static_buf.push(c);
                i += 1;
            }
            if !has_interpolation {
                literals.push(StringLit {
                    start,
                    end: i,
                    line: start_line,
                    value: String::from_utf8_lossy(&static_buf).into_owned(),
                });
            }
            continue;
        }

        // JS/TS single-line regex literal `/pattern/flags` so quotes inside `/["']/` never open fake strings.
        if style == CommentStyle::JsTs
            && b == b'/'
            && prev_sig_byte != b'<' // do not confuse JSX `</Tag>` with regex
            && js_can_start_regex(prev_sig_byte, &bytes[prev_word_start..prev_word_end])
        {
            out[i] = b'/';
            i += 1;
            let mut in_class = false;
            while i < len {
                let c = bytes[i];
                if c == b'\n' {
                    // Regex literals cannot cross newlines; bail out cleanly.
                    break;
                }
                if c == b'\\' && i + 1 < len && bytes[i + 1] != b'\n' {
                    i += 2;
                    continue;
                }
                if c == b'[' {
                    in_class = true;
                    i += 1;
                    continue;
                }
                if c == b']' && in_class {
                    in_class = false;
                    i += 1;
                    continue;
                }
                if c == b'/' && !in_class {
                    out[i] = b'/';
                    i += 1;
                    while i < len && bytes[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    break;
                }
                i += 1;
            }
            prev_sig_byte = b'/';
            continue;
        }

        // Rust single-quote disambiguation: lifetimes `'a`, `'static`, `'_` vs char literals `'x'`, `'\n'`.
        if style == CommentStyle::Rust && b == b'\'' {
            if let Some(end_char_lit) = match_rust_char_literal(bytes, i) {
                out[i] = b'\'';
                if end_char_lit > i + 1 {
                    out[end_char_lit - 1] = b'\'';
                }
                i = end_char_lit;
                prev_sig_byte = b'\'';
                continue;
            } else {
                // Lifetime token: copy `'` and let normal identifier scan continue.
                out[i] = b'\'';
                prev_sig_byte = b'\'';
                i += 1;
                continue;
            }
        }

        // Standard single- or double-quoted string literals (`'...'` or `"..."`).
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            let start_line = line;
            out[start] = quote;
            i += 1;
            let allow_multiline = matches!(
                style,
                CommentStyle::Rust
                    | CommentStyle::CAndHash
                    | CommentStyle::Hash
            );
            let mut val = Vec::new();
            while i < len {
                let c = bytes[i];
                if c == b'\n' {
                    if !allow_multiline {
                        // Single-line string terminated defensively at newline (protects JSX prose apostrophes).
                        break;
                    }
                    line += 1;
                    val.push(b'\n');
                    i += 1;
                    continue;
                }
                if c == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    } else {
                        val.push(unescape_byte(bytes[i + 1]));
                    }
                    i += 2;
                    continue;
                }
                if c == quote {
                    out[i] = quote;
                    i += 1;
                    break;
                }
                val.push(c);
                i += 1;
            }
            literals.push(StringLit {
                start,
                end: i,
                line: start_line,
                value: String::from_utf8_lossy(&val).into_owned(),
            });
            prev_sig_byte = quote;
            continue;
        }

        // Ordinary code byte: copy verbatim and track previous word/token for JS regex disambiguation.
        if is_ident_start_byte(b) {
            let w_start = i;
            while i < len && is_ident_continue_byte(bytes[i]) {
                out[i] = bytes[i];
                i += 1;
            }
            prev_word_start = w_start;
            prev_word_end = i;
            prev_sig_byte = bytes[i - 1];
            continue;
        }

        out[i] = b;
        if !b.is_ascii_whitespace() {
            prev_sig_byte = b;
            prev_word_start = 0;
            prev_word_end = 0;
        }
        i += 1;
    }

    let mut by_start = BTreeMap::new();
    for (idx, lit) in literals.iter().enumerate() {
        by_start.insert(lit.start, idx);
    }

    // Safety: `out` only retains original UTF-8 code bytes or replaces complete spans with ASCII `' '` / quotes.
    // Use `from_utf8_lossy` defensively in case a single-line bailout split a multi-byte char inside JSX prose.
    let masked = String::from_utf8(out)
        .unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned());

    StrippedSource {
        masked,
        literals,
        by_start,
    }
}

fn consume_js_template_continuation(
    bytes: &[u8],
    out: &mut [u8],
    mut i: usize,
    line: &mut usize,
    brace_stack: &mut Vec<usize>,
) -> usize {
    let len = bytes.len();
    while i < len {
        let c = bytes[i];
        if c == b'\n' {
            *line += 1;
            i += 1;
            continue;
        }
        if c == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'\n' {
                *line += 1;
            }
            i += 2;
            continue;
        }
        if c == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
            out[i] = b' ';
            out[i + 1] = b'(';
            brace_stack.push(0);
            return i + 2;
        }
        if c == b'`' {
            return i + 1;
        }
        i += 1;
    }
    i
}

fn detect_rust_raw_string(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let len = bytes.len();
    let mut p = i;
    if p < len && (bytes[p] == b'b' || bytes[p] == b'c') {
        p += 1;
    }
    if p >= len || bytes[p] != b'r' {
        return None;
    }
    // Must not be part of an existing identifier (e.g. `bar"..."` is not valid, check predecessor).
    if i > 0 && is_ident_continue_byte(bytes[i - 1]) {
        return None;
    }
    p += 1;
    let mut hashes = 0usize;
    while p < len && bytes[p] == b'#' {
        hashes += 1;
        p += 1;
    }
    if p < len && bytes[p] == b'"' {
        Some((p + 1 - i, hashes))
    } else {
        None
    }
}

fn has_n_hashes(bytes: &[u8], start: usize, hashes: usize) -> bool {
    if start + hashes > bytes.len() {
        return false;
    }
    bytes[start..start + hashes].iter().all(|&b| b == b'#')
}

fn match_rust_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i + 2 >= len || bytes[i] != b'\'' {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        // Escaped char literal: `'\n'`, `'\x7f'`, `'\u{10ffff}'`
        let mut p = i + 2;
        let limit = (i + 14).min(len);
        while p < limit && bytes[p] != b'\n' {
            if bytes[p] == b'\'' {
                return Some(p + 1);
            }
            p += 1;
        }
        None
    } else {
        // Single UTF-8 scalar followed immediately by `'`
        let tail = std::str::from_utf8(&bytes[i + 1..(i + 6).min(len)]).ok()?;
        let ch = tail.chars().next()?;
        if ch == '\n' || ch == '\'' {
            return None;
        }
        let after = i + 1 + ch.len_utf8();
        if after < len && bytes[after] == b'\'' {
            Some(after + 1)
        } else {
            None
        }
    }
}

fn js_can_start_regex(prev_sig: u8, prev_word: &[u8]) -> bool {
    if prev_sig == 0 {
        return true;
    }
    if !prev_word.is_empty() {
        return matches!(
            prev_word,
            b"return"
                | b"throw"
                | b"case"
                | b"in"
                | b"of"
                | b"typeof"
                | b"instanceof"
                | b"void"
                | b"delete"
                | b"await"
                | b"yield"
                | b"new"
        );
    }
    matches!(
        prev_sig,
        b'(' | b',' | b'=' | b':' | b'[' | b'!' | b'&' | b'|' | b'?' | b'{' | b'}' | b';'
            | b'~' | b'^' | b'%' | b'+' | b'-' | b'*' | b'>'
    )
}

fn unescape_byte(b: u8) -> u8 {
    match b {
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'0' => b'\0',
        other => other,
    }
}

#[inline]
pub fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
pub fn is_ident_continue_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Compute 1-based line number offsets for fast byte-offset -> line lookups.
pub fn build_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

/// Convert a byte offset into a 1-based line number using [`build_line_starts`].
pub fn line_for_offset(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

/// Extract deterministic sorted, deduplicated identifier references from `masked` code,
/// excluding `keywords` and symbols defined in `exclude`.
pub fn collect_identifier_references(
    masked: &str,
    keywords: &[&str],
    defined_names: &BTreeSet<String>,
) -> Vec<String> {
    let kw: BTreeSet<&str> = keywords.iter().copied().collect();
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut refs = BTreeSet::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            if let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                if tok.len() >= 2 && !kw.contains(tok) && !defined_names.contains(tok) {
                    refs.insert(tok.to_string());
                }
            }
        } else {
            i += 1;
        }
    }

    refs.into_iter().collect()
}

/// Lightweight token over comment- and string-masked source code.
#[derive(Debug, Clone, Copy)]
pub struct Token<'a> {
    pub text: &'a str,
    pub start: usize,
}

/// Tokenize a [`StrippedSource`] into identifiers, exact masked string spans, `\n` markers,
/// and single-character punctuation. Uses `stripped.literal_at` so multi-line strings never
/// desynchronize token boundaries.
pub fn lex_tokens<'a>(stripped: &'a StrippedSource) -> Vec<Token<'a>> {
    let masked = &stripped.masked;
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push(Token {
                text: &masked[i..i + 1],
                start: i,
            });
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(lit) = stripped.literal_at(i) {
            let end = lit.end.min(len);
            out.push(Token {
                text: &masked[i..end],
                start: i,
            });
            i = end.max(i + 1);
            continue;
        }
        if is_ident_start_byte(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue_byte(bytes[i]) {
                i += 1;
            }
            out.push(Token {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        let start = i;
        let ch_len = masked[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += ch_len;
        out.push(Token {
            text: &masked[start..i],
            start,
        });
    }

    out
}

/// Returns `true` if `s` is a valid ASCII identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn is_plain_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Returns `true` if a token represents a string literal placeholder (`"..."`, `'...'`, or `` `...` ``).
pub fn is_string_tok(s: &str) -> bool {
    s.starts_with('"') || s.starts_with('\'') || s.starts_with('`')
}
