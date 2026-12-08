// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const ZIG_KEYWORDS: &[&str] = &[
    "addrspace", "align", "allowzero", "and", "anyframe", "anytype", "asm", "async", "await",
    "break", "callconv", "catch", "comptime", "const", "continue", "defer", "else", "enum",
    "errdefer", "error", "export", "extern", "false", "fn", "for", "if", "inline", "linksection",
    "noalias", "noinline", "nosuspend", "null", "opaque", "or", "orelse", "packed", "pub",
    "resume", "return", "struct", "suspend", "switch", "test", "threadlocal", "true", "try",
    "undefined", "union", "unreachable", "var", "volatile", "while", "void", "bool", "usize",
    "isize", "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "f32", "f64", "import",
];

/// Scan Zig (`.zig`) source code.
pub fn scan_zig(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut is_pub = false;
    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;
        if t == "{" {
            brace_depth += 1;
            is_pub = false;
            i += 1;
            continue;
        }
        if t == "}" {
            brace_depth = brace_depth.saturating_sub(1);
            is_pub = false;
            i += 1;
            continue;
        }
        if t == ";" || t == "\n" {
            is_pub = false;
            i += 1;
            continue;
        }
        if t == "pub" {
            is_pub = true;
            i += 1;
            continue;
        }

        // `@import("...")`
        if t == "@"
            && i + 3 < tokens.len()
            && tokens[i + 1].text == "import"
            && tokens[i + 2].text == "("
            && is_string_tok(tokens[i + 3].text)
        {
            if let Some(lit) = stripped.literal_at(tokens[i + 3].start) {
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
            i += 4;
            continue;
        }

        // `[pub] fn name(...)`
        if t == "fn" && i + 1 < tokens.len() && is_plain_ident(tokens[i + 1].text) {
            let name = tokens[i + 1].text.to_string();
            let line = line_for_offset(&line_starts, tokens[i].start);
            let exported = is_pub;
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
            is_pub = false;
            i += 2;
            continue;
        }

        // Top-level `[pub] const Name = struct/enum/union/...`
        if brace_depth == 0
            && t == "const"
            && i + 1 < tokens.len()
            && is_plain_ident(tokens[i + 1].text)
        {
            let name = tokens[i + 1].text.to_string();
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut k = i + 2;
            while k < tokens.len() && tokens[k].text != "=" && tokens[k].text != ";" && tokens[k].text != "\n" {
                k += 1;
            }
            let kind = if k + 1 < tokens.len() && tokens[k].text == "=" {
                match tokens[k + 1].text {
                    "struct" | "packed" | "extern" => {
                        if tokens[k + 1].text == "struct"
                            || tokens.get(k + 2).map(|x| x.text) == Some("struct")
                        {
                            SymbolKind::Struct
                        } else if tokens.get(k + 2).map(|x| x.text) == Some("enum") {
                            SymbolKind::Enum
                        } else {
                            SymbolKind::Const
                        }
                    }
                    "enum" => SymbolKind::Enum,
                    "union" => SymbolKind::Struct,
                    _ => SymbolKind::Const,
                }
            } else {
                SymbolKind::Const
            };
            let exported = is_pub;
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
            is_pub = false;
            i += 2;
            continue;
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, ZIG_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}
