// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, lex_tokens, line_for_offset,
    strip_comments_and_strings, CommentStyle, Token,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const CSHARP_KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "base", "bool", "break", "byte", "case", "catch", "char",
    "checked", "class", "const", "continue", "decimal", "default", "delegate", "do", "double",
    "dynamic", "else", "enum", "event", "explicit", "extern", "false", "file", "finally", "fixed",
    "float", "for", "foreach", "get", "global", "goto", "if", "implicit", "in", "init", "int",
    "interface", "internal", "is", "lock", "long", "namespace", "new", "nint", "null", "nuint",
    "object", "operator", "out", "override", "params", "partial", "private", "protected", "public",
    "readonly", "record", "ref", "required", "return", "sbyte", "sealed", "set", "short", "sizeof",
    "stackalloc", "static", "string", "struct", "switch", "this", "throw", "true", "try", "typeof",
    "uint", "ulong", "unchecked", "unsafe", "ushort", "using", "value", "var", "virtual", "void",
    "volatile", "when", "where", "while", "with", "yield", "Task", "List", "Dictionary",
];

/// Scan C# (`.cs`) source code.
pub fn scan_csharp(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut is_private = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;
        if t == "\n" || t == ";" {
            is_private = false;
            i += 1;
            continue;
        }
        if t == "private" || t == "protected" {
            is_private = true;
            i += 1;
            continue;
        }
        if t == "public" || t == "internal" {
            is_private = false;
            i += 1;
            continue;
        }

        // `namespace Foo.Bar`
        if t == "namespace" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let (ns, next_i) = read_dotted_ns(&tokens, i + 1);
            if !ns.is_empty() {
                defined_names.insert(ns.clone());
                definitions.push(SymbolDef {
                    name: ns,
                    kind: SymbolKind::Package,
                    line,
                    exported: false,
                });
            }
            i = next_i;
            continue;
        }

        // `[global] using [static] [Alias =] Foo.Bar;` (ignore `using (...)` statements)
        if t == "using" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if j < tokens.len() && tokens[j].text == "(" {
                i += 1;
                continue;
            }
            if j < tokens.len() && tokens[j].text == "static" {
                j += 1;
            }
            if j + 1 < tokens.len() && is_plain_ident(tokens[j].text) && tokens[j + 1].text == "=" {
                j += 2;
            }
            let (ns, next_i) = read_dotted_ns(&tokens, j);
            if !ns.is_empty() {
                imports.push(ImportSpec {
                    raw: ns,
                    kind: ImportKind::Namespace,
                    symbols: Vec::new(),
                    line,
                });
            }
            i = next_i;
            continue;
        }

        // `class`, `interface`, `record [class|struct]`, `struct`, `enum`
        let kind = match t {
            "class" | "record" => Some(SymbolKind::Class),
            "interface" => Some(SymbolKind::Interface),
            "struct" => Some(SymbolKind::Struct),
            "enum" => Some(SymbolKind::Enum),
            _ => None,
        };
        if let Some(sym_kind) = kind {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if t == "record"
                && j < tokens.len()
                && (tokens[j].text == "struct" || tokens[j].text == "class")
            {
                j += 1;
            }
            if j < tokens.len() && is_plain_ident(tokens[j].text) {
                let name = tokens[j].text.to_string();
                let exported = !is_private;
                if exported {
                    export_set.insert(name.clone());
                }
                defined_names.insert(name.clone());
                definitions.push(SymbolDef {
                    name,
                    kind: sym_kind,
                    line,
                    exported,
                });
                is_private = false;
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    let references =
        collect_identifier_references(&stripped.masked, CSHARP_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn read_dotted_ns(tokens: &[Token<'_>], mut idx: usize) -> (String, usize) {
    let mut parts = Vec::new();
    while idx < tokens.len() {
        let t = tokens[idx].text;
        if is_plain_ident(t) {
            parts.push(t);
            idx += 1;
            if idx + 1 < tokens.len()
                && tokens[idx].text == "."
                && is_plain_ident(tokens[idx + 1].text)
            {
                idx += 1;
                continue;
            }
            break;
        } else {
            break;
        }
    }
    (parts.join("."), idx)
}
