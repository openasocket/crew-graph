// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    collect_identifier_references, is_ident_continue_byte, is_ident_start_byte,
    strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const PYTHON_KEYWORDS: &[&str] = &[
    "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if",
    "import", "in", "is", "lambda", "match", "case", "nonlocal", "not", "or", "pass", "raise",
    "return", "self", "cls", "try", "while", "with", "yield", "int", "str", "float", "bool",
    "bytes", "list", "dict", "set", "tuple", "object", "type", "Any", "Optional", "Union", "List",
    "Dict", "Set", "Tuple",
];

struct LogicalStmt {
    line: usize,
    indent: usize,
    start_byte: usize,
    end_byte: usize,
    text: String,
}

/// Scan Python (`.py`, `.pyi`) source code into a [`ScannedFile`].
pub fn scan_python(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Python);
    let stmts = split_python_logical_statements(&stripped.masked);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();
    let mut explicit_all: Option<BTreeSet<String>> = None;
    let mut public_top_level: BTreeSet<String> = BTreeSet::new();

    for stmt in &stmts {
        let trimmed = stmt.text.trim();
        if trimmed.is_empty() {
            continue;
        }

        // `__all__ = ["foo", "bar"]`
        if stmt.indent == 0 && trimmed.starts_with("__all__") {
            let after = trimmed["__all__".len()..].trim_start();
            if after.starts_with('=') && !after.starts_with("==") {
                let lits = stripped.literals_in(stmt.start_byte, stmt.end_byte);
                let set = explicit_all.get_or_insert_with(BTreeSet::new);
                for lit in lits {
                    if !lit.value.trim().is_empty() {
                        set.insert(lit.value.clone());
                    }
                }
                continue;
            }
        }

        // `import a.b, c.d as cd`
        if let Some(rest) = strip_keyword_prefix(trimmed, "import") {
            for item in rest.split(',') {
                let item_trim = item.trim();
                if item_trim.is_empty() {
                    continue;
                }
                let mod_path = split_as_clause(item_trim).trim();
                if is_valid_dotted_path(mod_path) {
                    imports.push(ImportSpec {
                        raw: mod_path.to_string(),
                        kind: ImportKind::PythonImport,
                        symbols: Vec::new(),
                        line: stmt.line,
                    });
                }
            }
            continue;
        }

        // `from .rel import sym1, sym2` / `from ..pkg import (a, b)` / `from pkg.mod import sym`
        if let Some(rest) = strip_keyword_prefix(trimmed, "from") {
            if let Some((from_target, import_rhs)) = split_python_from_import(rest) {
                let target_clean: String = from_target
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                let level = target_clean.chars().take_while(|&c| c == '.').count();
                let mod_part = &target_clean[level..];

                if (level > 0 && (mod_part.is_empty() || is_valid_dotted_path(mod_part)))
                    || (level == 0 && is_valid_dotted_path(mod_part))
                {
                    let symbols = parse_python_import_names(import_rhs);
                    imports.push(ImportSpec {
                        raw: mod_part.to_string(),
                        kind: ImportKind::PythonFrom { level },
                        symbols,
                        line: stmt.line,
                    });
                }
                continue;
            }
        }

        // `def foo(...)`, `async def foo(...)`, `class Bar(...)`
        if let Some((kind, name)) = parse_python_def_or_class(trimmed) {
            let is_top_public = stmt.indent == 0 && !name.starts_with('_');
            if is_top_public {
                public_top_level.insert(name.clone());
            }
            defined_names.insert(name.clone());
            definitions.push(SymbolDef {
                name,
                kind,
                line: stmt.line,
                exported: is_top_public,
            });
        }
    }

    let exports: Vec<String> = if let Some(all_set) = explicit_all {
        for def in &mut definitions {
            def.exported = all_set.contains(&def.name);
        }
        all_set.into_iter().collect()
    } else {
        public_top_level.into_iter().collect()
    };

    let references =
        collect_identifier_references(&stripped.masked, PYTHON_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports,
        definitions,
        references,
    }
}

/// Group physical lines in `masked` into Python logical statements (joining open `()`, `[]`, `{}`
/// and trailing `\` continuations, and splitting top-level `;`).
fn split_python_logical_statements(masked: &str) -> Vec<LogicalStmt> {
    let mut out = Vec::new();
    let mut cur_text = String::new();
    let mut cur_line = 1usize;
    let mut cur_indent = 0usize;
    let mut cur_start = 0usize;
    let mut in_stmt = false;
    let mut paren_depth = 0usize;

    let mut byte_cursor = 0usize;
    for (idx, raw_line) in masked.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let line_start = byte_cursor;
        byte_cursor += raw_line.len();
        let line_end = byte_cursor;

        let clean = raw_line.trim_end_matches(['\r', '\n']);
        if !in_stmt {
            if clean.trim().is_empty() {
                continue;
            }
            cur_indent = clean
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .map(|b| if b == b'\t' { 4 } else { 1 })
                .sum();
            cur_line = line_no;
            cur_start = line_start;
            cur_text.clear();
            in_stmt = true;
        } else {
            cur_text.push(' ');
        }

        for b in clean.bytes() {
            match b {
                b'(' | b'[' | b'{' => paren_depth += 1,
                b')' | b']' | b'}' => paren_depth = paren_depth.saturating_sub(1),
                _ => {}
            }
        }

        let trimmed_end = clean.trim_end();
        let backslash_cont = trimmed_end.ends_with('\\');
        if backslash_cont {
            cur_text.push_str(&trimmed_end[..trimmed_end.len() - 1]);
        } else {
            cur_text.push_str(clean);
        }

        if paren_depth == 0 && !backslash_cont {
            emit_semicolon_split_stmts(
                &cur_text,
                cur_line,
                cur_indent,
                cur_start,
                line_end,
                &mut out,
            );
            in_stmt = false;
        }
    }

    if in_stmt && !cur_text.trim().is_empty() {
        emit_semicolon_split_stmts(
            &cur_text,
            cur_line,
            cur_indent,
            cur_start,
            masked.len(),
            &mut out,
        );
    }

    out
}

fn emit_semicolon_split_stmts(
    text: &str,
    line: usize,
    indent: usize,
    start_byte: usize,
    end_byte: usize,
    out: &mut Vec<LogicalStmt>,
) {
    let mut depth = 0usize;
    let mut seg_start = 0usize;
    for (idx, b) in text.bytes().enumerate() {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b';' if depth == 0 => {
                let part = &text[seg_start..idx];
                if !part.trim().is_empty() {
                    out.push(LogicalStmt {
                        line,
                        indent,
                        start_byte,
                        end_byte,
                        text: part.to_string(),
                    });
                }
                seg_start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = &text[seg_start..];
    if !tail.trim().is_empty() {
        out.push(LogicalStmt {
            line,
            indent,
            start_byte,
            end_byte,
            text: tail.to_string(),
        });
    }
}

fn strip_keyword_prefix<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(kw)?;
    let first = rest.as_bytes().first().copied()?;
    if first.is_ascii_whitespace() {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn split_as_clause(s: &str) -> &str {
    // Split `pkg.mod as alias` on standalone `as` keyword.
    let toks: Vec<&str> = s.split_whitespace().collect();
    if toks.len() >= 3 && toks[1] == "as" {
        toks[0]
    } else {
        s
    }
}

fn is_valid_dotted_path(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.split('.').all(is_py_ident)
}

fn is_py_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn split_python_from_import(rest: &str) -> Option<(&str, &str)> {
    // Locate standalone `import` keyword after target module/dots.
    let bytes = rest.as_bytes();
    let kw = b"import";
    let mut i = 0usize;
    while i + kw.len() <= bytes.len() {
        if &bytes[i..i + kw.len()] == kw {
            let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'.';
            let after_ok =
                i + kw.len() < bytes.len() && (bytes[i + kw.len()].is_ascii_whitespace() || bytes[i + kw.len()] == b'(');
            if before_ok && after_ok && !is_ident_continue_byte(bytes.get(i.wrapping_sub(1)).copied().unwrap_or(b' ')) {
                return Some((rest[..i].trim(), rest[i + kw.len()..].trim()));
            }
        }
        i += 1;
    }
    None
}

fn parse_python_import_names(rhs: &str) -> Vec<String> {
    let inner = rhs
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(rhs);

    let mut syms = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p == "*" {
            syms.push("*".to_string());
            continue;
        }
        let orig = split_as_clause(p).trim();
        if is_py_ident(orig) {
            syms.push(orig.to_string());
        }
    }
    syms
}

fn parse_python_def_or_class(trimmed: &str) -> Option<(SymbolKind, String)> {
    if let Some(rest) = strip_keyword_prefix(trimmed, "async") {
        if let Some(after_def) = strip_keyword_prefix(rest, "def") {
            let name = take_leading_ident(after_def)?;
            return Some((SymbolKind::Function, name.to_string()));
        }
    }
    if let Some(after_def) = strip_keyword_prefix(trimmed, "def") {
        let name = take_leading_ident(after_def)?;
        return Some((SymbolKind::Function, name.to_string()));
    }
    if let Some(after_cls) = strip_keyword_prefix(trimmed, "class") {
        let name = take_leading_ident(after_cls)?;
        return Some((SymbolKind::Class, name.to_string()));
    }
    None
}

fn take_leading_ident(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !is_ident_start_byte(bytes[0]) || bytes[0] == b'$' {
        return None;
    }
    let mut end = 1usize;
    while end < bytes.len() && is_ident_continue_byte(bytes[end]) && bytes[end] != b'$' {
        end += 1;
    }
    Some(&s[..end])
}
