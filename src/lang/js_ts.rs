// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_ident_continue_byte, is_ident_start_byte,
    line_for_offset, strip_comments_and_strings, CommentStyle, StrippedSource,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const JS_TS_KEYWORDS: &[&str] = &[
    "abstract", "any", "as", "asserts", "async", "await", "bigint", "boolean", "break", "case",
    "catch", "class", "const", "constructor", "continue", "debugger", "declare", "default",
    "delete", "do", "else", "enum", "export", "extends", "false", "finally", "for", "from",
    "function", "get", "global", "if", "implements", "import", "in", "infer", "instanceof",
    "interface", "is", "keyof", "let", "module", "namespace", "never", "new", "null", "number",
    "object", "of", "override", "package", "private", "protected", "public", "readonly",
    "require", "return", "satisfies", "set", "static", "string", "super", "switch", "symbol",
    "this", "throw", "true", "try", "type", "typeof", "undefined", "unique", "unknown", "var",
    "void", "while", "with", "yield",
];

#[derive(Debug, Clone)]
struct JsTok<'a> {
    text: &'a str,
    start: usize,
}

/// Scan JavaScript or TypeScript source code into a [`ScannedFile`].
pub fn scan_js_ts(src: &str) -> ScannedFile {
    scan_js_ts_with_line_offset(src, 0)
}

/// Scan JavaScript or TypeScript snippet starting at `line_offset` (0-based lines before snippet).
pub fn scan_js_ts_with_line_offset(src: &str, line_offset: usize) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::JsTs);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_js_tokens(&stripped.masked);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while i < tokens.len() {
        let tok = &tokens[i];
        match tok.text {
            "{" => {
                brace_depth += 1;
                i += 1;
                continue;
            }
            "}" => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
                continue;
            }
            _ => {}
        }

        // Dynamic `import('...')` anywhere in code (not preceded by `.` property access).
        if tok.text == "import" && !is_preceded_by_dot(&tokens, i) {
            if i + 1 < tokens.len() && tokens[i + 1].text == "(" {
                if let Some(next_i) =
                    try_extract_call_import(&tokens, i + 1, &stripped, line_offset, &mut imports)
                {
                    i = next_i;
                    continue;
                }
            }

            // Static ESM `import ...`
            if let Some(next_i) =
                parse_static_import(&tokens, i, &stripped, &line_starts, line_offset, &mut imports)
            {
                i = next_i;
                continue;
            }
        }

        // CommonJS `require('...')` or `require.resolve('...')` anywhere in code
        // (not preceded by `.` or `function`).
        if tok.text == "require"
            && !is_preceded_by_dot(&tokens, i)
            && !is_preceded_by_word(&tokens, i, "function")
        {
            if i + 1 < tokens.len() && tokens[i + 1].text == "(" {
                if let Some(next_i) =
                    try_extract_call_import(&tokens, i + 1, &stripped, line_offset, &mut imports)
                {
                    i = next_i;
                    continue;
                }
            } else if i + 3 < tokens.len()
                && tokens[i + 1].text == "."
                && tokens[i + 2].text == "resolve"
                && tokens[i + 3].text == "("
            {
                if let Some(next_i) =
                    try_extract_call_import(&tokens, i + 3, &stripped, line_offset, &mut imports)
                {
                    i = next_i;
                    continue;
                }
            }
        }

        // CommonJS `exports.foo = ...` / `module.exports.foo = ...` / `module.exports = { a, b }`
        if tok.text == "exports"
            && !is_preceded_by_dot(&tokens, i)
            && i + 3 < tokens.len()
            && tokens[i + 1].text == "."
            && is_identifier(tokens[i + 2].text)
            && tokens[i + 3].text == "="
        {
            export_set.insert(tokens[i + 2].text.to_string());
        } else if tok.text == "module"
            && !is_preceded_by_dot(&tokens, i)
            && i + 3 < tokens.len()
            && tokens[i + 1].text == "."
            && tokens[i + 2].text == "exports"
        {
            if i + 5 < tokens.len()
                && tokens[i + 3].text == "."
                && is_identifier(tokens[i + 4].text)
                && tokens[i + 5].text == "="
            {
                export_set.insert(tokens[i + 4].text.to_string());
            } else if i + 4 < tokens.len()
                && tokens[i + 3].text == "="
                && tokens[i + 4].text == "{"
            {
                collect_object_shorthand_exports(&tokens, i + 4, &mut export_set);
            }
        }

        // Top-level `export` statements & top-level definitions.
        if brace_depth == 0 {
            if tok.text == "export" && !is_preceded_by_dot(&tokens, i) {
                if let Some(next_i) = parse_export_clause(
                    &tokens,
                    i,
                    &stripped,
                    &line_starts,
                    line_offset,
                    &mut imports,
                    &mut export_set,
                    &mut definitions,
                    &mut defined_names,
                    &mut brace_depth,
                ) {
                    i = next_i;
                    continue;
                }
            }

            if let Some(next_i) = parse_top_level_decl(
                &tokens,
                i,
                false,
                &line_starts,
                line_offset,
                &mut export_set,
                &mut definitions,
                &mut defined_names,
            ) {
                i = next_i;
                continue;
            }
        }

        i += 1;
    }

    let references =
        collect_identifier_references(&stripped.masked, JS_TS_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn lex_js_tokens(masked: &str) -> Vec<JsTok<'_>> {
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
        if is_ident_start_byte(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue_byte(bytes[i]) {
                i += 1;
            }
            out.push(JsTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        if b == b'\'' || b == b'"' || b == b'`' {
            let quote = b;
            let start = i;
            i += 1;
            if quote == b'`' {
                // Stop if template interpolation `${` was emitted into masked, otherwise consume to closing `` ` ``.
                while i < len {
                    if bytes[i] == b'$' && i + 1 < len && bytes[i + 1] == b'{' {
                        break;
                    }
                    if bytes[i] == b'`' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            } else {
                while i < len && bytes[i] != quote && bytes[i] != b'\n' {
                    i += 1;
                }
                if i < len && bytes[i] == quote {
                    i += 1;
                }
            }
            out.push(JsTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        // Single-character punctuation token.
        let start = i;
        let ch_len = masked[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += ch_len;
        out.push(JsTok {
            text: &masked[start..i],
            start,
        });
    }

    out
}

fn is_preceded_by_dot(tokens: &[JsTok<'_>], idx: usize) -> bool {
    idx > 0 && tokens[idx - 1].text == "."
}

fn is_preceded_by_word(tokens: &[JsTok<'_>], idx: usize, word: &str) -> bool {
    idx > 0 && tokens[idx - 1].text == word
}

fn is_identifier(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && is_ident_start_byte(bytes[0])
        && bytes[1..].iter().all(|&b| is_ident_continue_byte(b))
}

fn is_quote_token(tok: &JsTok<'_>) -> bool {
    tok.text.starts_with('\'') || tok.text.starts_with('"') || tok.text.starts_with('`')
}

fn try_extract_call_import(
    tokens: &[JsTok<'_>],
    open_paren_idx: usize,
    stripped: &StrippedSource,
    line_offset: usize,
    imports: &mut Vec<ImportSpec>,
) -> Option<usize> {
    if open_paren_idx + 1 >= tokens.len() {
        return None;
    }
    let arg_tok = &tokens[open_paren_idx + 1];
    if !is_quote_token(arg_tok) {
        return None;
    }
    // Ensure direct single-string argument (not concatenation like `require('./a' + x)`).
    if open_paren_idx + 2 < tokens.len() {
        let after = tokens[open_paren_idx + 2].text;
        if after != ")" && after != "," {
            return None;
        }
    }
    let lit = stripped.literal_at(arg_tok.start)?;
    if !lit.value.trim().is_empty() {
        imports.push(ImportSpec {
            raw: lit.value.clone(),
            kind: ImportKind::JsModule,
            symbols: Vec::new(),
            line: lit.line + line_offset,
        });
    }
    Some(open_paren_idx + 2)
}

fn parse_static_import(
    tokens: &[JsTok<'_>],
    import_idx: usize,
    stripped: &StrippedSource,
    line_starts: &[usize],
    line_offset: usize,
    imports: &mut Vec<ImportSpec>,
) -> Option<usize> {
    let mut j = import_idx + 1;
    if j >= tokens.len() {
        return None;
    }

    // `import './side-effect.js'`
    if is_quote_token(&tokens[j]) {
        if let Some(lit) = stripped.literal_at(tokens[j].start) {
            if !lit.value.trim().is_empty() {
                imports.push(ImportSpec {
                    raw: lit.value.clone(),
                    kind: ImportKind::JsModule,
                    symbols: Vec::new(),
                    line: lit.line + line_offset,
                });
            }
        }
        return Some(j + 1);
    }

    // Optional `import type ...`
    if tokens[j].text == "type"
        && j + 1 < tokens.len()
        && tokens[j + 1].text != "from"
        && tokens[j + 1].text != "="
    {
        j += 1;
    }

    // TypeScript `import foo = require('./bar')`
    if j + 4 < tokens.len()
        && is_identifier(tokens[j].text)
        && tokens[j + 1].text == "="
        && tokens[j + 2].text == "require"
        && tokens[j + 3].text == "("
    {
        if let Some(next_i) =
            try_extract_call_import(tokens, j + 3, stripped, line_offset, imports)
        {
            return Some(next_i);
        }
    }

    // Scan imported bindings up to `from '<specifier>'` before `;`
    let mut symbols = Vec::new();
    let mut brace_level = 0usize;
    let limit = (import_idx + 128).min(tokens.len());

    while j < limit {
        let t = &tokens[j];
        if t.text == "{" {
            brace_level += 1;
            j += 1;
            continue;
        }
        if t.text == "}" {
            brace_level = brace_level.saturating_sub(1);
            j += 1;
            continue;
        }
        if brace_level == 0 && t.text == ";" {
            break;
        }
        if brace_level == 0 && t.text == "from" && j + 1 < tokens.len() && is_quote_token(&tokens[j + 1])
        {
            if let Some(lit) = stripped.literal_at(tokens[j + 1].start) {
                if !lit.value.trim().is_empty() {
                    let stmt_line =
                        line_for_offset(line_starts, tokens[import_idx].start) + line_offset;
                    imports.push(ImportSpec {
                        raw: lit.value.clone(),
                        kind: ImportKind::JsModule,
                        symbols,
                        line: stmt_line,
                    });
                }
            }
            return Some(j + 2);
        }

        // Record original imported symbol names (skipping `as alias`, `*`, `type`, `,`).
        if is_identifier(t.text) && t.text != "type" && t.text != "as" {
            let prev_is_as = j > import_idx + 1 && tokens[j - 1].text == "as";
            if !prev_is_as {
                symbols.push(t.text.to_string());
            }
        }
        j += 1;
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn parse_export_clause(
    tokens: &[JsTok<'_>],
    export_idx: usize,
    stripped: &StrippedSource,
    line_starts: &[usize],
    line_offset: usize,
    imports: &mut Vec<ImportSpec>,
    export_set: &mut BTreeSet<String>,
    definitions: &mut Vec<SymbolDef>,
    defined_names: &mut BTreeSet<String>,
    brace_depth: &mut usize,
) -> Option<usize> {
    let mut j = export_idx + 1;
    if j >= tokens.len() {
        return None;
    }

    // `export type { ... } from '...'` or `export type Foo = ...`
    if tokens[j].text == "type" && j + 1 < tokens.len() && tokens[j + 1].text == "{" {
        j += 1;
    }

    // `export * from '...'` or `export * as ns from '...'`
    if tokens[j].text == "*" {
        j += 1;
        if j + 1 < tokens.len() && tokens[j].text == "as" && is_identifier(tokens[j + 1].text) {
            export_set.insert(tokens[j + 1].text.to_string());
            j += 2;
        }
        if j + 1 < tokens.len() && tokens[j].text == "from" && is_quote_token(&tokens[j + 1]) {
            if let Some(lit) = stripped.literal_at(tokens[j + 1].start) {
                if !lit.value.trim().is_empty() {
                    imports.push(ImportSpec {
                        raw: lit.value.clone(),
                        kind: ImportKind::JsModule,
                        symbols: vec!["*".to_string()],
                        line: line_for_offset(line_starts, tokens[export_idx].start) + line_offset,
                    });
                }
            }
            return Some(j + 2);
        }
        return Some(j);
    }

    // `export { a, b as c } [from '...']`
    if tokens[j].text == "{" {
        let mut k = j + 1;
        let mut orig_syms = Vec::new();
        while k < tokens.len() && tokens[k].text != "}" {
            if tokens[k].text == "," || tokens[k].text == "type" {
                k += 1;
                continue;
            }
            if is_identifier(tokens[k].text) {
                let orig = tokens[k].text;
                if k + 2 < tokens.len()
                    && tokens[k + 1].text == "as"
                    && is_identifier(tokens[k + 2].text)
                {
                    orig_syms.push(orig.to_string());
                    export_set.insert(tokens[k + 2].text.to_string());
                    k += 3;
                    continue;
                } else {
                    orig_syms.push(orig.to_string());
                    export_set.insert(orig.to_string());
                }
            }
            k += 1;
        }
        if k < tokens.len() && tokens[k].text == "}" {
            k += 1;
        }
        if k + 1 < tokens.len() && tokens[k].text == "from" && is_quote_token(&tokens[k + 1]) {
            if let Some(lit) = stripped.literal_at(tokens[k + 1].start) {
                if !lit.value.trim().is_empty() {
                    imports.push(ImportSpec {
                        raw: lit.value.clone(),
                        kind: ImportKind::JsModule,
                        symbols: orig_syms,
                        line: line_for_offset(line_starts, tokens[export_idx].start) + line_offset,
                    });
                }
            }
            return Some(k + 2);
        }
        return Some(k);
    }

    // `export default ...`
    if tokens[j].text == "default" {
        j += 1;
        export_set.insert("default".to_string());
        if j < tokens.len() {
            if let Some(next_i) = parse_top_level_decl(
                tokens,
                j,
                true,
                line_starts,
                line_offset,
                export_set,
                definitions,
                defined_names,
            ) {
                return Some(next_i);
            }
        }
        // Keep brace depth clean if `export default { ... }` follows; let main loop walk tokens from `j`.
        let _ = brace_depth;
        return Some(j);
    }

    // `export [declare] [async] function/class/const/type/interface/enum ...`
    if let Some(next_i) = parse_top_level_decl(
        tokens,
        j,
        true,
        line_starts,
        line_offset,
        export_set,
        definitions,
        defined_names,
    ) {
        return Some(next_i);
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn parse_top_level_decl(
    tokens: &[JsTok<'_>],
    start_idx: usize,
    exported: bool,
    line_starts: &[usize],
    line_offset: usize,
    export_set: &mut BTreeSet<String>,
    definitions: &mut Vec<SymbolDef>,
    defined_names: &mut BTreeSet<String>,
) -> Option<usize> {
    let mut j = start_idx;
    while j < tokens.len() && matches!(tokens[j].text, "declare" | "abstract") {
        j += 1;
    }
    if j >= tokens.len() {
        return None;
    }

    // `[async] function [*] Name`
    if tokens[j].text == "async" && j + 1 < tokens.len() && tokens[j + 1].text == "function" {
        j += 1;
    }
    if tokens[j].text == "function" {
        let kw_pos = tokens[j].start;
        j += 1;
        if j < tokens.len() && tokens[j].text == "*" {
            j += 1;
        }
        if j < tokens.len() && is_identifier(tokens[j].text) {
            let name = tokens[j].text.to_string();
            record_def(
                name,
                SymbolKind::Function,
                line_for_offset(line_starts, kw_pos) + line_offset,
                exported,
                export_set,
                definitions,
                defined_names,
            );
            return Some(j + 1);
        }
        return Some(j);
    }

    // `class Name`
    if tokens[j].text == "class" {
        let kw_pos = tokens[j].start;
        j += 1;
        if j < tokens.len() && is_identifier(tokens[j].text) && tokens[j].text != "extends" {
            let name = tokens[j].text.to_string();
            record_def(
                name,
                SymbolKind::Class,
                line_for_offset(line_starts, kw_pos) + line_offset,
                exported,
                export_set,
                definitions,
                defined_names,
            );
            return Some(j + 1);
        }
        return Some(j);
    }

    // `interface Name`
    if tokens[j].text == "interface" {
        let kw_pos = tokens[j].start;
        j += 1;
        if j < tokens.len() && is_identifier(tokens[j].text) {
            let name = tokens[j].text.to_string();
            record_def(
                name,
                SymbolKind::Interface,
                line_for_offset(line_starts, kw_pos) + line_offset,
                exported,
                export_set,
                definitions,
                defined_names,
            );
            return Some(j + 1);
        }
        return None;
    }

    // `type Name = ...` or `type Name<T> = ...`
    if tokens[j].text == "type" {
        let kw_pos = tokens[j].start;
        if j + 2 < tokens.len()
            && is_identifier(tokens[j + 1].text)
            && (tokens[j + 2].text == "=" || tokens[j + 2].text == "<")
        {
            let name = tokens[j + 1].text.to_string();
            record_def(
                name,
                SymbolKind::Type,
                line_for_offset(line_starts, kw_pos) + line_offset,
                exported,
                export_set,
                definitions,
                defined_names,
            );
            return Some(j + 2);
        }
        return None;
    }

    // `[const] enum Name`
    if tokens[j].text == "const" && j + 1 < tokens.len() && tokens[j + 1].text == "enum" {
        j += 1;
    }
    if tokens[j].text == "enum" {
        let kw_pos = tokens[j].start;
        j += 1;
        if j < tokens.len() && is_identifier(tokens[j].text) {
            let name = tokens[j].text.to_string();
            record_def(
                name,
                SymbolKind::Enum,
                line_for_offset(line_starts, kw_pos) + line_offset,
                exported,
                export_set,
                definitions,
                defined_names,
            );
            return Some(j + 1);
        }
        return None;
    }

    // `const` / `let` / `var` top-level binding
    if matches!(tokens[j].text, "const" | "let" | "var") {
        let kw_pos = tokens[j].start;
        j += 1;
        if j < tokens.len() && is_identifier(tokens[j].text) {
            let name = tokens[j].text.to_string();
            record_def(
                name,
                SymbolKind::Const,
                line_for_offset(line_starts, kw_pos) + line_offset,
                exported,
                export_set,
                definitions,
                defined_names,
            );
            // Do NOT skip past `= require('./foo')` on the RHS; stop right after the identifier!
            return Some(j + 1);
        }
    }

    None
}

fn record_def(
    name: String,
    kind: SymbolKind,
    line: usize,
    exported: bool,
    export_set: &mut BTreeSet<String>,
    definitions: &mut Vec<SymbolDef>,
    defined_names: &mut BTreeSet<String>,
) {
    if exported {
        export_set.insert(name.clone());
    }
    defined_names.insert(name.clone());
    definitions.push(SymbolDef {
        name,
        kind,
        line,
        exported,
    });
}

fn collect_object_shorthand_exports(
    tokens: &[JsTok<'_>],
    open_brace_idx: usize,
    export_set: &mut BTreeSet<String>,
) {
    let mut depth = 0usize;
    let mut k = open_brace_idx;
    let mut expect_key = true;
    while k < tokens.len() {
        let t = tokens[k].text;
        if t == "{" {
            depth += 1;
            k += 1;
            continue;
        }
        if t == "}" {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
            k += 1;
            continue;
        }
        if depth == 1 {
            if t == "," {
                expect_key = true;
            } else if expect_key && is_identifier(t) {
                export_set.insert(t.to_string());
                expect_key = false;
            } else if t == "." {
                expect_key = false;
            }
        }
        k += 1;
    }
}
