// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::dataflow::{
    comment_style_for_language, extract_function_line_spans, mask_sfc_to_script_only,
    FunctionSummary,
};
use crate::graph::{resolve_worker_count, CodeGraph, GraphError};
use crate::lang::strip::{
    build_line_starts, is_ident_continue_byte, is_ident_start_byte, line_for_offset,
    strip_comments_and_strings, CommentStyle, StrippedSource,
};
use crate::walk::{
    analyze_and_strip_embedded_data, is_minified_source, max_embedded_probe_bytes,
    read_regular_file_bounded, Language, WalkError, WalkLimits,
};

/// Maximum tokens a single `$VAR` metavariable may span.
const MAX_SINGLE_CAPTURE_TOKENS: usize = 64;

/// Maximum tokens a variadic `$$$VAR` / `$$$` metavariable may span.
const MAX_VARIADIC_CAPTURE_TOKENS: usize = 256;

/// Backtracking step budget per candidate start token so pathological patterns stay bounded.
const MAX_MATCH_STEPS_PER_POS: usize = 4096;

/// Maximum characters stored in [`PatternMatch::snippet`] and capture values.
const MAX_SNIPPET_CHARS: usize = 160;

/// Maximum matches retained per single file to keep pathological wildcard queries bounded.
const MAX_MATCHES_PER_FILE: usize = 512;

/// Coarse token classification for structural pattern matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    Number,
    StringLit,
    Punct,
}

/// Normalized token extracted from comment- and string-masked source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchToken {
    pub kind: TokenKind,
    /// For `StringLit`: unescaped literal text. For all other kinds: exact token lexeme.
    pub text: String,
    /// Byte start offset in the original source slice.
    pub start: usize,
    /// Exclusive byte end offset in the original source slice.
    pub end: usize,
}

/// Element of a compiled structural token pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatToken {
    Literal {
        kind: TokenKind,
        text: String,
    },
    /// Balanced single-expression capture (`$NAME` or anonymous `$_`).
    Single(Option<String>),
    /// Balanced 0-or-more token capture (`$$$NAME` or anonymous `$$$`).
    Variadic(Option<String>),
}

/// Compiled structural token pattern ready for fast multi-file matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPattern {
    pub raw: String,
    pub tokens: Vec<PatToken>,
    /// Literal substrings that MUST appear in raw source text before lexing a file.
    pub required_substrings: Vec<String>,
}

/// Single structural pattern hit within a repository file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternMatch {
    pub file: String,
    pub language: Language,
    pub line: usize,
    pub end_line: usize,
    pub column: usize,
    pub function: Option<String>,
    pub snippet: String,
    pub captures: BTreeMap<String, String>,
}

/// Aggregate result of running [`match_pattern_in_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchReport {
    pub candidate_files: usize,
    pub scanned_files: usize,
    pub matched_files: usize,
    pub matches: Vec<PatternMatch>,
}

/// Error returned when compiling an invalid match pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError(pub String);

impl std::fmt::Display for PatternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PatternError {}

/// Compile a raw structural pattern string (e.g. `verifyToken($TOK)` or `Command::new($BIN).$$$.output()`).
pub fn compile_pattern(raw: &str) -> Result<CompiledPattern, PatternError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PatternError(
            "match pattern must not be empty".to_string(),
        ));
    }

    let stripped = strip_comments_and_strings(trimmed, CommentStyle::CStyle);
    let raw_tokens = lex_match_tokens(&stripped);
    if raw_tokens.is_empty() {
        return Err(PatternError(
            "match pattern contains no code tokens".to_string(),
        ));
    }

    let mut pat_tokens: Vec<PatToken> = Vec::with_capacity(raw_tokens.len());
    let mut literal_count = 0usize;
    let mut required_substrings: Vec<String> = Vec::new();

    for tok in raw_tokens {
        if tok.kind == TokenKind::Ident {
            if let Some(meta) = parse_variadic_meta(&tok.text) {
                pat_tokens.push(PatToken::Variadic(meta));
                continue;
            }
            if let Some(meta) = parse_single_meta(&tok.text) {
                pat_tokens.push(PatToken::Single(meta));
                continue;
            }
            if tok.text.len() >= 2 && !required_substrings.contains(&tok.text) {
                required_substrings.push(tok.text.clone());
            }
        } else if tok.kind == TokenKind::Punct && tok.text.len() >= 2 {
            // Multi-char operators (`::`, `->`, `&&`, `?.`, etc.) are safe raw prefilters.
            if !required_substrings.contains(&tok.text) {
                required_substrings.push(tok.text.clone());
            }
        }
        literal_count += 1;
        pat_tokens.push(PatToken::Literal {
            kind: tok.kind,
            text: tok.text,
        });
    }

    if literal_count == 0 {
        return Err(PatternError(
            "match pattern must contain at least one concrete code token alongside metavariables"
                .to_string(),
        ));
    }

    // Sort longest required substring first so pre-filtering rejects non-matching files immediately.
    required_substrings.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    Ok(CompiledPattern {
        raw: trimmed.to_string(),
        tokens: pat_tokens,
        required_substrings,
    })
}

/// Match `$$$` (anonymous) or `$$$NAME` where `NAME` matches `[A-Z_][A-Z0-9_]*`.
fn parse_variadic_meta(text: &str) -> Option<Option<String>> {
    let rest = text.strip_prefix("$$$")?;
    if rest.is_empty() {
        return Some(None);
    }
    if is_metavar_name(rest) {
        if rest.bytes().all(|b| b == b'_') {
            Some(None)
        } else {
            Some(Some(rest.to_string()))
        }
    } else {
        None
    }
}

/// Match `$_` (anonymous) or `$NAME` where `NAME` matches `[A-Z_][A-Z0-9_]*`.
/// Lowercase identifiers like `$foo` or `$el` are intentionally treated as literal code tokens.
fn parse_single_meta(text: &str) -> Option<Option<String>> {
    let rest = text.strip_prefix('$')?;
    if rest.is_empty() || rest.starts_with('$') {
        return None;
    }
    if is_metavar_name(rest) {
        if rest.bytes().all(|b| b == b'_') {
            Some(None)
        } else {
            Some(Some(rest.to_string()))
        }
    } else {
        None
    }
}

fn is_metavar_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Tokenize a [`StrippedSource`] into coarse code tokens (identifiers, numbers, string literals,
/// and grouped multi-char punctuation), ignoring comments and whitespace/newlines.
pub fn lex_match_tokens(stripped: &StrippedSource) -> Vec<MatchToken> {
    let masked = &stripped.masked;
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        if let Some(lit) = stripped.literal_at(i) {
            let end = lit.end.min(len);
            out.push(MatchToken {
                kind: TokenKind::StringLit,
                text: lit.value.clone(),
                start: i,
                end: end.max(i + 1),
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
            out.push(MatchToken {
                kind: TokenKind::Ident,
                text: masked[start..i].to_string(),
                start,
                end: i,
            });
            continue;
        }

        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len {
                let c = bytes[i];
                if c.is_ascii_alphanumeric() || c == b'_' {
                    i += 1;
                } else if c == b'.' && i + 1 < len && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(MatchToken {
                kind: TokenKind::Number,
                text: masked[start..i].to_string(),
                start,
                end: i,
            });
            continue;
        }

        // Group common 3-char and 2-char operators so `$VAR` never splits an operator.
        if let Some(op_len) = match_multi_char_punct(&bytes[i..]) {
            let start = i;
            i += op_len;
            out.push(MatchToken {
                kind: TokenKind::Punct,
                text: masked[start..i].to_string(),
                start,
                end: i,
            });
            continue;
        }

        let start = i;
        let ch_len = masked[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += ch_len;
        out.push(MatchToken {
            kind: TokenKind::Punct,
            text: masked[start..i].to_string(),
            start,
            end: i,
        });
    }

    out
}

fn match_multi_char_punct(slice: &[u8]) -> Option<usize> {
    if slice.len() >= 3 {
        match &slice[..3] {
            b"===" | b"!==" | b"..." | b"..=" | b"<<=" | b">>=" | b"??=" => return Some(3),
            _ => {}
        }
    }
    if slice.len() >= 2 {
        match &slice[..2] {
            b"::" | b"->" | b"=>" | b"&&" | b"||" | b"==" | b"!=" | b"<=" | b">=" | b"?."
            | b"??" | b"+=" | b"-=" | b"*=" | b"/=" | b"%=" | b"&=" | b"|=" | b"^=" | b"<<"
            | b">>" | b".." | b":=" | b"|>" | b"**" => return Some(2),
            _ => {}
        }
    }
    None
}

fn is_open_delim(tok: &MatchToken) -> bool {
    tok.kind == TokenKind::Punct && matches!(tok.text.as_str(), "(" | "[" | "{")
}

fn is_close_delim(tok: &MatchToken) -> bool {
    tok.kind == TokenKind::Punct && matches!(tok.text.as_str(), ")" | "]" | "}")
}

fn matching_close(open: &str) -> Option<&'static str> {
    match open {
        "(" => Some(")"),
        "[" => Some("]"),
        "{" => Some("}"),
        _ => None,
    }
}

/// If `tokens[pos]` is `(`, `[`, or `{`, advance past its matching closing delimiter.
/// Returns `None` if delimiters are unbalanced or exceed `max_end`.
fn advance_balanced_one(tokens: &[MatchToken], pos: usize, max_end: usize) -> Option<usize> {
    let tok = tokens.get(pos)?;
    if !is_open_delim(tok) {
        return (pos + 1 <= max_end).then_some(pos + 1);
    }
    let mut stack: Vec<&'static str> = vec![matching_close(&tok.text)?];
    let mut cur = pos + 1;
    let limit = max_end.min(tokens.len());
    while cur < limit {
        let t = &tokens[cur];
        if t.kind == TokenKind::Punct {
            if let Some(close) = matching_close(&t.text) {
                stack.push(close);
            } else if is_close_delim(t) {
                let expected = stack.pop()?;
                if t.text != expected {
                    return None;
                }
                if stack.is_empty() {
                    return Some(cur + 1);
                }
            }
        }
        cur += 1;
    }
    None
}

/// Compare two token slices semantically (kind + normalized text).
fn token_slices_equal(a: &[MatchToken], b: &[MatchToken]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.kind == y.kind && x.text == y.text)
}

#[derive(Clone)]
struct MatchState<'a> {
    tokens: &'a [MatchToken],
    pattern: &'a [PatToken],
    steps: usize,
}

/// Attempt to match `pattern[pat_idx..]` starting at `tokens[tok_idx..]`.
/// Returns `Some(end_tok_idx)` on match and populates `bindings` with `(start_idx, end_idx)` ranges.
fn match_from(
    state: &mut MatchState<'_>,
    pat_idx: usize,
    tok_idx: usize,
    bindings: &mut BTreeMap<String, (usize, usize)>,
) -> Option<usize> {
    state.steps += 1;
    if state.steps > MAX_MATCH_STEPS_PER_POS {
        return None;
    }
    if pat_idx == state.pattern.len() {
        return Some(tok_idx);
    }

    // Optional comma-elision for `foo($A, $$$)` matching `foo(x)` when next token closes the list.
    if pat_idx + 2 <= state.pattern.len() {
        if let (
            PatToken::Literal {
                kind: TokenKind::Punct,
                text,
            },
            PatToken::Variadic(var_name),
        ) = (&state.pattern[pat_idx], &state.pattern[pat_idx + 1])
        {
            if text == "," {
                let tok_is_comma = state
                    .tokens
                    .get(tok_idx)
                    .is_some_and(|t| t.kind == TokenKind::Punct && t.text == ",");
                if !tok_is_comma {
                    let prev_binding = var_name
                        .as_ref()
                        .and_then(|n| bindings.get(n).copied());
                    let can_bind = match (var_name, prev_binding) {
                        (Some(_), Some((bs, be))) => bs == be,
                        _ => true,
                    };
                    if can_bind {
                        if let (Some(name), None) = (var_name, prev_binding) {
                            bindings.insert(name.clone(), (tok_idx, tok_idx));
                        }
                        if let Some(end) = match_from(state, pat_idx + 2, tok_idx, bindings) {
                            return Some(end);
                        }
                        if let (Some(name), None) = (var_name, prev_binding) {
                            bindings.remove(name);
                        }
                    }
                }
            }
        }
    }

    match &state.pattern[pat_idx] {
        PatToken::Literal { kind, text } => {
            let tok = state.tokens.get(tok_idx)?;
            if tok.kind == *kind && tok.text == *text {
                match_from(state, pat_idx + 1, tok_idx + 1, bindings)
            } else {
                None
            }
        }
        PatToken::Single(name_opt) => {
            // If already bound, verify exact token-sequence repetition.
            if let Some(name) = name_opt {
                if let Some(&(bs, be)) = bindings.get(name) {
                    let span_len = be - bs;
                    if tok_idx + span_len > state.tokens.len() {
                        return None;
                    }
                    if token_slices_equal(
                        &state.tokens[bs..be],
                        &state.tokens[tok_idx..tok_idx + span_len],
                    ) {
                        return match_from(state, pat_idx + 1, tok_idx + span_len, bindings);
                    }
                    return None;
                }
            }

            let max_end = (tok_idx + MAX_SINGLE_CAPTURE_TOKENS).min(state.tokens.len());
            let is_final = pat_idx + 1 == state.pattern.len();

            if is_final {
                // When `$VAR` is at the end of the pattern (e.g. `return $VAL`), capture a single
                // balanced primary + postfix chain (`a.b(1)[0]`) rather than stopping at just `a`.
                let end = consume_final_postfix_expr(state.tokens, tok_idx, max_end)?;
                if let Some(name) = name_opt {
                    bindings.insert(name.clone(), (tok_idx, end));
                }
                return Some(end);
            }

            // Collect candidate balanced spans (shortest first) that do not cross top-level `,` / `;`
            // or unmatched closing delimiters.
            let mut cur = tok_idx;
            while cur < max_end {
                let t = &state.tokens[cur];
                if t.kind == TokenKind::Punct
                    && matches!(t.text.as_str(), ")" | "]" | "}" | "," | ";")
                {
                    break;
                }
                let next_cur = if is_open_delim(t) {
                    match advance_balanced_one(state.tokens, cur, max_end) {
                        Some(after) => after,
                        None => break,
                    }
                } else {
                    cur + 1
                };
                cur = next_cur;

                if let Some(name) = name_opt {
                    bindings.insert(name.clone(), (tok_idx, cur));
                }
                if let Some(end) = match_from(state, pat_idx + 1, cur, bindings) {
                    return Some(end);
                }
                if let Some(name) = name_opt {
                    bindings.remove(name);
                }
            }
            None
        }
        PatToken::Variadic(name_opt) => {
            if let Some(name) = name_opt {
                if let Some(&(bs, be)) = bindings.get(name) {
                    let span_len = be - bs;
                    if tok_idx + span_len > state.tokens.len() {
                        return None;
                    }
                    if token_slices_equal(
                        &state.tokens[bs..be],
                        &state.tokens[tok_idx..tok_idx + span_len],
                    ) {
                        return match_from(state, pat_idx + 1, tok_idx + span_len, bindings);
                    }
                    return None;
                }
            }

            let max_end = (tok_idx + MAX_VARIADIC_CAPTURE_TOKENS).min(state.tokens.len());
            let mut cur = tok_idx;
            loop {
                if let Some(name) = name_opt {
                    bindings.insert(name.clone(), (tok_idx, cur));
                }
                if let Some(end) = match_from(state, pat_idx + 1, cur, bindings) {
                    return Some(end);
                }
                if let Some(name) = name_opt {
                    bindings.remove(name);
                }

                if cur >= max_end {
                    break;
                }
                let t = &state.tokens[cur];
                if is_close_delim(t) {
                    break;
                }
                cur = if is_open_delim(t) {
                    match advance_balanced_one(state.tokens, cur, max_end) {
                        Some(after) => after,
                        None => break,
                    }
                } else {
                    cur + 1
                };
            }
            None
        }
    }
}

/// Capture a balanced primary expression + postfix member/call/index chain for trailing `$VAR`.
fn consume_final_postfix_expr(
    tokens: &[MatchToken],
    tok_idx: usize,
    max_end: usize,
) -> Option<usize> {
    let first = tokens.get(tok_idx)?;
    if first.kind == TokenKind::Punct
        && matches!(first.text.as_str(), ")" | "]" | "}" | "," | ";")
    {
        return None;
    }
    let mut cur = if is_open_delim(first) {
        advance_balanced_one(tokens, tok_idx, max_end)?
    } else {
        tok_idx + 1
    };

    while cur < max_end {
        let t = &tokens[cur];
        if t.kind == TokenKind::Punct && matches!(t.text.as_str(), "." | "::" | "?." | "->") {
            if cur + 1 < max_end && tokens[cur + 1].kind == TokenKind::Ident {
                cur += 2;
                continue;
            }
            break;
        }
        if t.kind == TokenKind::Punct && matches!(t.text.as_str(), "(" | "[") {
            if let Some(after) = advance_balanced_one(tokens, cur, max_end) {
                cur = after;
                continue;
            }
            break;
        }
        break;
    }

    Some(cur)
}

/// Find the innermost enclosing function name for a 1-based `line` from cached [`FunctionSummary`] spans.
fn enclosing_function_for_line(functions: &[FunctionSummary], line: usize) -> Option<String> {
    let mut best: Option<&FunctionSummary> = None;
    for f in functions {
        if f.line <= line && line <= f.end_line {
            let replace = match best {
                None => true,
                Some(prev) => {
                    let span = f.end_line.saturating_sub(f.line);
                    let prev_span = prev.end_line.saturating_sub(prev.line);
                    span < prev_span || (span == prev_span && f.line > prev.line)
                }
            };
            if replace {
                best = Some(f);
            }
        }
    }
    best.map(|f| f.name.clone())
}

fn enclosing_function_from_spans(spans: &[(String, usize, usize)], line: usize) -> Option<String> {
    let mut best: Option<&(String, usize, usize)> = None;
    for s in spans {
        if s.1 <= line && line <= s.2 {
            let replace = match best {
                None => true,
                Some(prev) => {
                    let span = s.2.saturating_sub(s.1);
                    let prev_span = prev.2.saturating_sub(prev.1);
                    span < prev_span || (span == prev_span && s.1 > prev.1)
                }
            };
            if replace {
                best = Some(s);
            }
        }
    }
    best.map(|s| s.0.clone())
}

/// Normalize whitespace and cap length for compact JSON snippets and capture strings.
fn compact_snippet(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars + 4));
    let mut prev_ws = false;
    let mut chars = 0usize;
    let mut truncated = false;

    for ch in raw.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                if chars >= max_chars {
                    truncated = true;
                    break;
                }
                out.push(' ');
                chars += 1;
                prev_ws = true;
            }
        } else {
            if chars >= max_chars {
                truncated = true;
                break;
            }
            out.push(ch);
            chars += 1;
            prev_ws = false;
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Match `pattern` against a single source string in memory.
///
/// When `cached_functions` is `None`, enclosing function spans are extracted lazily only if at
/// least one match is found in this file (avoiding `.crew/graph-cache.json` hydration overhead).
pub fn match_pattern_in_source(
    rel_path: &str,
    language: Language,
    src: &str,
    pattern: &CompiledPattern,
    cached_functions: Option<&[FunctionSummary]>,
) -> Vec<PatternMatch> {
    // Fast raw-source prefilter: skip files that lack any required fixed token substring.
    for needle in &pattern.required_substrings {
        if !src.contains(needle.as_str()) {
            return Vec::new();
        }
    }

    let sfc_buf;
    let effective_src: &str = match language {
        Language::Vue | Language::Svelte => {
            sfc_buf = mask_sfc_to_script_only(src, false);
            &sfc_buf
        }
        Language::Astro => {
            sfc_buf = mask_sfc_to_script_only(src, true);
            &sfc_buf
        }
        _ => src,
    };

    let stripped = strip_comments_and_strings(effective_src, comment_style_for_language(language));
    let tokens = lex_match_tokens(&stripped);
    if tokens.is_empty() {
        return Vec::new();
    }

    let line_starts = build_line_starts(effective_src);
    let mut matches = Vec::new();
    let mut lazy_spans: Option<Vec<(String, usize, usize)>> = None;
    let mut i = 0usize;

    let first_pat_literal = match pattern.tokens.first() {
        Some(PatToken::Literal { kind, text }) => Some((*kind, text.as_str())),
        _ => None,
    };

    while i < tokens.len() && matches.len() < MAX_MATCHES_PER_FILE {
        if let Some((req_kind, req_text)) = first_pat_literal {
            if tokens[i].kind != req_kind || tokens[i].text != req_text {
                i += 1;
                continue;
            }
        }

        let mut bindings = BTreeMap::new();
        let mut state = MatchState {
            tokens: &tokens,
            pattern: &pattern.tokens,
            steps: 0,
        };

        if let Some(end_idx) = match_from(&mut state, 0, i, &mut bindings) {
            if end_idx > i {
                let start_byte = tokens[i].start;
                let end_byte = tokens[end_idx - 1].end.min(effective_src.len());
                let line = line_for_offset(&line_starts, start_byte);
                let end_line =
                    line_for_offset(&line_starts, end_byte.saturating_sub(1).max(start_byte));
                let line_start_byte = line_starts.get(line.saturating_sub(1)).copied().unwrap_or(0);
                let column = effective_src[line_start_byte..start_byte].chars().count() + 1;

                let raw_slice = effective_src.get(start_byte..end_byte).unwrap_or("");
                let snippet = compact_snippet(raw_slice, MAX_SNIPPET_CHARS);
                let function = match cached_functions {
                    Some(funcs) => enclosing_function_for_line(funcs, line),
                    None => {
                        let spans = lazy_spans.get_or_insert_with(|| {
                            extract_function_line_spans(
                                language,
                                effective_src,
                                &stripped,
                                &line_starts,
                            )
                        });
                        enclosing_function_from_spans(spans, line)
                    }
                };

                let mut captures = BTreeMap::new();
                for (name, (bs, be)) in bindings {
                    let cap_text = if bs < be {
                        let cb_start = tokens[bs].start;
                        let cb_end = tokens[be - 1].end.min(effective_src.len());
                        compact_snippet(
                            effective_src.get(cb_start..cb_end).unwrap_or(""),
                            MAX_SNIPPET_CHARS,
                        )
                    } else {
                        String::new()
                    };
                    captures.insert(name, cap_text);
                }

                matches.push(PatternMatch {
                    file: rel_path.to_string(),
                    language,
                    line,
                    end_line,
                    column,
                    function,
                    snippet,
                    captures,
                });

                i = end_idx;
                continue;
            }
        }
        i += 1;
    }

    matches
}

/// Match `pattern` across `candidate_files` within `resolved_root` using `std::thread::scope`
/// parallelism when `jobs` / core count allows, preserving deterministic `(file, line, column)` order.
pub fn match_pattern_in_files(
    resolved_root: &Path,
    graph: &CodeGraph,
    candidate_files: &[(String, Language)],
    pattern: &CompiledPattern,
    limits: WalkLimits,
    jobs: Option<usize>,
) -> Result<MatchReport, GraphError> {
    let probe_cap = max_embedded_probe_bytes(limits.max_file_bytes);
    let workers = resolve_worker_count(jobs, candidate_files.len());

    let scan_one = |rel_path: &str, language: Language| -> Result<(bool, Vec<PatternMatch>), GraphError> {
        let size_hint = graph
            .node(rel_path)
            .map(|n| n.size_bytes)
            .unwrap_or(0);
        let max_read = if size_hint > limits.max_file_bytes {
            probe_cap
        } else {
            limits.max_file_bytes
        };
        let bytes = match read_regular_file_bounded(resolved_root, rel_path, max_read) {
            Ok(b) => b,
            Err(WalkError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok((false, Vec::new()));
            }
            Err(WalkError::FileTooLarge { .. }) => {
                return Ok((false, Vec::new()));
            }
            Err(err) => return Err(GraphError::Walk(err)),
        };

        if bytes.iter().take(8192).any(|&b| b == 0) {
            return Ok((false, Vec::new()));
        }

        let src = String::from_utf8_lossy(&bytes);
        // Check raw prefilter before expensive embedded-data stripping when possible.
        for needle in &pattern.required_substrings {
            if !src.contains(needle.as_str()) {
                return Ok((true, Vec::new()));
            }
        }

        let strip = analyze_and_strip_embedded_data(&src, language);
        if is_minified_source(&strip.code) {
            return Ok((false, Vec::new()));
        }

        let cached_functions: Option<&[FunctionSummary]> = graph
            .file_cache
            .get(rel_path)
            .map(|entry| entry.functions.as_slice());

        let hits = match_pattern_in_source(
            rel_path,
            language,
            strip.code.as_ref(),
            pattern,
            cached_functions,
        );
        Ok((true, hits))
    };

    let mut per_file: Vec<(usize, bool, Vec<PatternMatch>)> =
        Vec::with_capacity(candidate_files.len());

    if workers <= 1 {
        for (idx, (rel_path, lang)) in candidate_files.iter().enumerate() {
            let (scanned, hits) = scan_one(rel_path, *lang)?;
            per_file.push((idx, scanned, hits));
        }
    } else {
        let next_pos = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let worker_results: Vec<
            Result<Vec<(usize, bool, Vec<PatternMatch>)>, (usize, GraphError)>,
        > = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_pos = &next_pos;
                let failed = &failed;
                let scan_ref = &scan_one;
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        if failed.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = next_pos.fetch_add(1, Ordering::Relaxed);
                        if idx >= candidate_files.len() {
                            break;
                        }
                        let (ref rel_path, lang) = candidate_files[idx];
                        match scan_ref(rel_path, lang) {
                            Ok((scanned, hits)) => local.push((idx, scanned, hits)),
                            Err(err) => {
                                failed.store(true, Ordering::Relaxed);
                                return Err((idx, err));
                            }
                        }
                    }
                    Ok(local)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("crew-graph match worker panicked"))
                .collect()
        });

        let mut first_err: Option<(usize, GraphError)> = None;
        for res in worker_results {
            match res {
                Ok(chunk) => per_file.extend(chunk),
                Err((idx, err)) => {
                    let replace = match &first_err {
                        None => true,
                        Some((best_idx, _)) => idx < *best_idx,
                    };
                    if replace {
                        first_err = Some((idx, err));
                    }
                }
            }
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        per_file.sort_unstable_by_key(|(idx, _, _)| *idx);
    }

    let mut report = MatchReport {
        candidate_files: candidate_files.len(),
        scanned_files: 0,
        matched_files: 0,
        matches: Vec::new(),
    };

    for (_, scanned, hits) in per_file {
        if scanned {
            report.scanned_files += 1;
        }
        if !hits.is_empty() {
            report.matched_files += 1;
            report.matches.extend(hits);
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_matches_metavariables_multiline_and_ignores_comments_and_strings() {
        let pat = compile_pattern("verifyToken($TOK)").expect("compile");
        let src = r#"
// verifyToken(fakeInComment)
const msg = "verifyToken(fakeInString)";
export function handleAuth(req: Request) {
    return verifyToken(
        req.headers["authorization"]
    );
}
"#;
        let funcs = vec![FunctionSummary {
            file: "src/auth.ts".to_string(),
            name: "handleAuth".to_string(),
            line: 4,
            end_line: 8,
            params: vec!["req".to_string()],
            calls: Vec::new(),
            sinks: Vec::new(),
            returns_params: Vec::new(),
            mutates_state: Vec::new(),
            exported: true,
            guard: None,
        }];
        let hits =
            match_pattern_in_source("src/auth.ts", Language::TypeScript, src, &pat, Some(&funcs));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 5);
        assert_eq!(hits[0].end_line, 7);
        assert_eq!(hits[0].function.as_deref(), Some("handleAuth"));
        assert_eq!(
            hits[0].captures.get("TOK").map(String::as_str),
            Some("req.headers[\"authorization\"]")
        );
    }

    #[test]
    fn repeated_metavariable_enforces_token_equality() {
        let pat = compile_pattern("$A && $A()").expect("compile");
        let src = r#"
if (cb && cb()) { ok(); }
if (foo && bar()) { nope(); }
if (obj.run && obj.run()) { ok2(); }
"#;
        let hits = match_pattern_in_source("src/a.js", Language::JavaScript, src, &pat, None);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].captures.get("A").map(String::as_str), Some("cb"));
        assert_eq!(
            hits[1].captures.get("A").map(String::as_str),
            Some("obj.run")
        );
    }

    #[test]
    fn variadic_and_optional_comma_elision_match_zero_or_more_args() {
        let pat = compile_pattern("fetch($URL, $$$OPTS)").expect("compile");
        let src = r#"
fetch(endpoint);
fetch(endpoint, { method: "POST" }, extra);
"#;
        let hits = match_pattern_in_source("src/api.ts", Language::TypeScript, src, &pat, None);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].captures.get("URL").map(String::as_str), Some("endpoint"));
        assert_eq!(hits[0].captures.get("OPTS").map(String::as_str), Some(""));
        assert_eq!(
            hits[1].captures.get("OPTS").map(String::as_str),
            Some("{ method: \"POST\" }, extra")
        );
    }

    #[test]
    fn rejects_empty_and_wildcard_only_patterns() {
        assert!(compile_pattern("   ").is_err());
        assert!(compile_pattern("$A").is_err());
        assert!(compile_pattern("$$$").is_err());
        assert!(compile_pattern("// just a comment").is_err());
    }

    #[test]
    fn lowercase_dollar_identifiers_are_treated_as_literals() {
        let pat = compile_pattern("$el.addEventListener($EVT, $$$)").expect("compile");
        let src = r#"
$el.addEventListener("click", onClick);
other.addEventListener("click", onClick);
"#;
        let hits = match_pattern_in_source("src/dom.js", Language::JavaScript, src, &pat, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 2);
        assert_eq!(hits[0].captures.get("EVT").map(String::as_str), Some("\"click\""));
    }
}
