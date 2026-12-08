// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const DART_KEYWORDS: &[&str] = &[
    "abstract", "as", "assert", "async", "await", "base", "break", "case", "catch", "class",
    "const", "continue", "covariant", "default", "deferred", "do", "dynamic", "else", "enum",
    "export", "extends", "extension", "external", "factory", "false", "final", "finally", "for",
    "Function", "get", "hide", "if", "implements", "import", "in", "interface", "is", "late",
    "library", "mixin", "new", "null", "of", "on", "operator", "part", "required", "rethrow",
    "return", "sealed", "set", "show", "static", "super", "switch", "sync", "this", "throw",
    "true", "try", "typedef", "var", "void", "when", "while", "with", "yield", "String", "int",
    "double", "num", "bool", "List", "Map", "Set", "Future", "Stream", "Object", "Widget",
];

/// Scan Dart / Flutter (`.dart`) source code.
pub fn scan_dart(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;

        // `import '...'`, `export '...'`, `part '...'`, `part of '...'`
        if matches!(t, "import" | "export" | "part") && i + 1 < tokens.len() {
            let mut j = i + 1;
            if t == "part" && tokens[j].text == "of" {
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

        // `class`, `mixin`, `extension`, `enum`, `typedef`
        let sym_kind = match t {
            "class" => Some(SymbolKind::Class),
            "mixin" => Some(SymbolKind::Trait),
            "extension" => Some(SymbolKind::Impl),
            "enum" => Some(SymbolKind::Enum),
            "typedef" => Some(SymbolKind::Type),
            _ => None,
        };
        if let Some(kind) = sym_kind {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            // `extension type Foo(...)`
            if t == "extension" && j < tokens.len() && tokens[j].text == "type" {
                j += 1;
            }
            // Anonymous `extension on Foo` has `on` right after `extension`
            if j < tokens.len() && is_plain_ident(tokens[j].text) && tokens[j].text != "on" {
                let name = tokens[j].text.to_string();
                let exported = !name.starts_with('_');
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
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, DART_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}
