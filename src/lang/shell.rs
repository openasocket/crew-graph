// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    collect_identifier_references, is_plain_ident, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const SHELL_KEYWORDS: &[&str] = &[
    "case", "do", "done", "elif", "else", "esac", "export", "fi", "for", "function", "if", "in",
    "local", "readonly", "return", "select", "set", "shift", "source", "then", "time", "typeset",
    "unset", "until", "while", "echo", "printf", "exit", "true", "false", "cd", "pwd", "test",
];

/// Scan POSIX Shell / Bash / Zsh (`.sh`, `.bash`, `.zsh`) scripts.
pub fn scan_shell(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Hash);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut byte_cursor = 0usize;
    for (idx, raw_line) in stripped.masked.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let line_start = byte_cursor;
        byte_cursor += raw_line.len();
        let line_end = byte_cursor;

        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // `source path` or `. path`
        if let Some(after) = strip_shell_source_prefix(trimmed) {
            let path = extract_shell_source_arg(after, &stripped, line_start, line_end);
            if let Some(p) = path {
                imports.push(ImportSpec {
                    raw: p,
                    kind: ImportKind::RelativeOrPath,
                    symbols: Vec::new(),
                    line: line_no,
                });
            }
            continue;
        }

        // `function foo` / `function foo()` / `foo() {`
        if let Some(name) = parse_shell_func_def(trimmed) {
            let exported = !name.starts_with('_');
            if exported {
                export_set.insert(name.clone());
            }
            defined_names.insert(name.clone());
            definitions.push(SymbolDef {
                name,
                kind: SymbolKind::Function,
                line: line_no,
                exported,
            });
        }
    }

    let references = collect_identifier_references(&stripped.masked, SHELL_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn strip_shell_source_prefix(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("source") {
        if rest
            .as_bytes()
            .first()
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(false)
        {
            return Some(rest.trim_start());
        }
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        if rest
            .as_bytes()
            .first()
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(false)
        {
            return Some(rest.trim_start());
        }
    }
    None
}

fn extract_shell_source_arg(
    after: &str,
    stripped: &super::strip::StrippedSource,
    line_start: usize,
    line_end: usize,
) -> Option<String> {
    let first_tok = after.split_whitespace().next()?;
    let raw_path = if first_tok.starts_with('"') || first_tok.starts_with('\'') {
        stripped
            .first_literal_in(line_start, line_end)
            .map(|lit| lit.value.clone())?
    } else {
        first_tok.trim_end_matches(';').to_string()
    };

    let cleaned = normalize_shell_script_dir(&raw_path);
    if cleaned.is_empty() || cleaned.contains('$') || cleaned.contains('`') {
        None
    } else {
        Some(cleaned)
    }
}

/// Strip common `${SCRIPT_DIR}/`, `$SCRIPT_DIR/`, `${DIR}/`, `$DIR/`, `$(dirname "$0")/` prefixes
/// so local sourced scripts resolve cleanly relative to the sourcing file.
fn normalize_shell_script_dir(raw: &str) -> String {
    let trimmed = raw.trim();
    for prefix in &[
        "${SCRIPT_DIR}/",
        "$SCRIPT_DIR/",
        "${DIR}/",
        "$DIR/",
        "${BASE_DIR}/",
        "$BASE_DIR/",
        "$(dirname \"$0\")/",
        "$(dirname '$0')/",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return format!("./{rest}");
        }
    }
    trimmed.to_string()
}

fn parse_shell_func_def(trimmed: &str) -> Option<String> {
    // `function foo` or `function foo()`
    if let Some(rest) = trimmed.strip_prefix("function") {
        if rest
            .as_bytes()
            .first()
            .map(|b| b.is_ascii_whitespace())
            .unwrap_or(false)
        {
            let name_tok = rest.trim_start().split([' ', '\t', '(', '{']).next()?;
            if is_plain_ident(name_tok) {
                return Some(name_tok.to_string());
            }
        }
    }

    // `foo() {` or `foo () {`
    if let Some(paren_idx) = trimmed.find("()") {
        let name_part = trimmed[..paren_idx].trim();
        let after_paren = trimmed[paren_idx + 2..].trim_start();
        if is_plain_ident(name_part)
            && !SHELL_KEYWORDS.contains(&name_part)
            && (after_paren.is_empty() || after_paren.starts_with('{'))
        {
            return Some(name_part.to_string());
        }
    }

    None
}
