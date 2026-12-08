// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, lex_tokens, line_for_offset,
    strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const SWIFT_KEYWORDS: &[&str] = &[
    "actor", "any", "as", "associatedtype", "async", "await", "break", "case", "catch", "class",
    "continue", "default", "defer", "deinit", "do", "else", "enum", "extension", "fallthrough",
    "false", "fileprivate", "for", "func", "guard", "if", "import", "in", "indirect", "infix",
    "init", "inout", "internal", "is", "isolated", "lazy", "let", "mutating", "nil", "nonisolated",
    "nonmutating", "open", "operator", "optional", "override", "postfix", "prefix", "private",
    "protocol", "public", "repeat", "required", "rethrows", "return", "self", "Self", "some",
    "static", "struct", "subscript", "super", "switch", "throw", "throws", "true", "try",
    "typealias", "unowned", "var", "weak", "where", "while", "String", "Int", "Double", "Float",
    "Bool", "Array", "Dictionary", "Set", "Optional", "Result", "Error", "Void",
];

const IMPORT_KINDS: &[&str] = &[
    "typealias",
    "struct",
    "class",
    "enum",
    "protocol",
    "let",
    "var",
    "func",
];

/// Scan Swift (`.swift`) source code.
pub fn scan_swift(src: &str) -> ScannedFile {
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
        if t == "private" || t == "fileprivate" {
            is_private = true;
            i += 1;
            continue;
        }
        if t == "public" || t == "open" || t == "internal" {
            is_private = false;
            i += 1;
            continue;
        }

        // `import [kind] Module[.Submodule]`
        if t == "import" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if j < tokens.len() && IMPORT_KINDS.contains(&tokens[j].text) {
                j += 1;
            }
            let mut parts = Vec::new();
            while j < tokens.len() && is_plain_ident(tokens[j].text) {
                parts.push(tokens[j].text);
                j += 1;
                if j + 1 < tokens.len()
                    && tokens[j].text == "."
                    && is_plain_ident(tokens[j + 1].text)
                {
                    j += 1;
                    continue;
                }
                break;
            }
            if !parts.is_empty() {
                imports.push(ImportSpec {
                    raw: parts.join("."),
                    kind: ImportKind::Namespace,
                    symbols: Vec::new(),
                    line,
                });
            }
            is_private = false;
            i = j;
            continue;
        }

        // `class`, `struct`, `enum`, `protocol`, `actor`, `func`, `typealias`
        let sym_kind = match t {
            "class" | "actor" => Some(SymbolKind::Class),
            "struct" => Some(SymbolKind::Struct),
            "enum" => Some(SymbolKind::Enum),
            "protocol" => Some(SymbolKind::Interface),
            "func" => Some(SymbolKind::Function),
            "typealias" => Some(SymbolKind::Type),
            _ => None,
        };
        if let Some(kind) = sym_kind {
            let line = line_for_offset(&line_starts, tokens[i].start);
            if i + 1 < tokens.len() && is_plain_ident(tokens[i + 1].text) {
                let name = tokens[i + 1].text.to_string();
                let exported = !is_private;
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
                is_private = false;
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, SWIFT_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}
