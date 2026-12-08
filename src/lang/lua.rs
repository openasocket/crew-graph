// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const LUA_KEYWORDS: &[&str] = &[
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in",
    "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while", "require",
    "dofile", "loadfile", "pairs", "ipairs", "print", "type", "tostring", "tonumber", "error",
    "assert", "pcall", "xpcall", "setmetatable", "getmetatable", "table", "string", "math", "io",
    "os",
];

/// Scan Lua (`.lua`) source code.
pub fn scan_lua(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Lua);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut is_local = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;
        if t == "\n" || t == ";" {
            is_local = false;
            i += 1;
            continue;
        }
        if t == "local" {
            is_local = true;
            i += 1;
            continue;
        }

        // `require("mod.path")` / `require 'mod.path'` / `dofile("path.lua")` / `loadfile("path.lua")`
        if matches!(t, "require" | "dofile" | "loadfile") {
            let mut j = i + 1;
            if j < tokens.len() && tokens[j].text == "(" {
                j += 1;
            }
            if j < tokens.len() && is_string_tok(tokens[j].text) {
                if let Some(lit) = stripped.literal_at(tokens[j].start) {
                    let raw = lit.value.trim();
                    if !raw.is_empty() {
                        imports.push(ImportSpec {
                            raw: raw.to_string(),
                            kind: ImportKind::RelativeOrPath,
                            symbols: Vec::new(),
                            line: lit.line,
                        });
                    }
                }
                i = j + 1;
                continue;
            }
        }

        // `[local] function name(...)` / `function M.name(...)` / `function M:name(...)`
        if t == "function" && i + 1 < tokens.len() && is_plain_ident(tokens[i + 1].text) {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            let mut name = tokens[j].text.to_string();
            while j + 2 < tokens.len()
                && (tokens[j + 1].text == "." || tokens[j + 1].text == ":")
                && is_plain_ident(tokens[j + 2].text)
            {
                name.push_str(tokens[j + 1].text);
                name.push_str(tokens[j + 2].text);
                j += 2;
            }
            let exported = !is_local;
            if exported {
                export_set.insert(name.clone());
            }
            defined_names.insert(name.clone());
            definitions.push(SymbolDef {
                name,
                kind: SymbolKind::Function,
                line,
                exported,
            });
            is_local = false;
            i = j + 1;
            continue;
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, LUA_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}
