// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const RUBY_KEYWORDS: &[&str] = &[
    "BEGIN", "END", "alias", "and", "begin", "break", "case", "class", "def", "defined", "do",
    "else", "elsif", "end", "ensure", "false", "for", "if", "in", "module", "next", "nil", "not",
    "or", "private", "protected", "public", "raise", "redo", "require", "require_relative",
    "rescue", "retry", "return", "self", "super", "then", "true", "undef", "unless", "until",
    "when", "while", "yield", "attr_reader", "attr_writer", "attr_accessor", "include", "extend",
    "prepend",
];

/// Scan Ruby (`.rb`) source code.
pub fn scan_ruby(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Hash);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut in_private = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;
        if t == "private" && tokens.get(i + 1).map(|x| x.text) == Some("\n") {
            in_private = true;
            i += 1;
            continue;
        }
        if t == "public" && tokens.get(i + 1).map(|x| x.text) == Some("\n") {
            in_private = false;
            i += 1;
            continue;
        }

        // `require_relative 'foo'` / `require_relative("foo")` / `require 'foo'`
        if t == "require_relative" || t == "require" {
            let mut j = i + 1;
            if j < tokens.len() && tokens[j].text == "(" {
                j += 1;
            }
            if j < tokens.len() && is_string_tok(tokens[j].text) {
                if let Some(lit) = stripped.literal_at(tokens[j].start) {
                    let raw = lit.value.trim();
                    if !raw.is_empty() {
                        let normalized = if t == "require_relative"
                            && !raw.starts_with("./")
                            && !raw.starts_with("../")
                        {
                            format!("./{raw}")
                        } else {
                            raw.to_string()
                        };
                        imports.push(ImportSpec {
                            raw: normalized,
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

        // `class Foo` / `class Foo::Bar` / `module Baz`
        if (t == "class" || t == "module") && i + 1 < tokens.len() && is_plain_ident(tokens[i + 1].text)
        {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            let mut name = tokens[j].text.to_string();
            while j + 3 < tokens.len()
                && tokens[j + 1].text == ":"
                && tokens[j + 2].text == ":"
                && is_plain_ident(tokens[j + 3].text)
            {
                name.push_str("::");
                name.push_str(tokens[j + 3].text);
                j += 3;
            }
            let kind = if t == "class" {
                SymbolKind::Class
            } else {
                SymbolKind::Module
            };
            export_set.insert(name.clone());
            defined_names.insert(name.clone());
            definitions.push(SymbolDef {
                name,
                kind,
                line,
                exported: true,
            });
            in_private = false;
            i = j + 1;
            continue;
        }

        // `def method_name` or `def self.method_name`
        if t == "def" && i + 1 < tokens.len() {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if j + 2 < tokens.len()
                && tokens[j].text == "self"
                && tokens[j + 1].text == "."
                && is_plain_ident(tokens[j + 2].text)
            {
                j += 2;
            }
            if j < tokens.len() && is_plain_ident(tokens[j].text) {
                let name = tokens[j].text.to_string();
                let exported = !in_private && !name.starts_with('_');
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
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, RUBY_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}
