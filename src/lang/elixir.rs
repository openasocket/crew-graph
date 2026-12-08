// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, lex_tokens, line_for_offset,
    strip_comments_and_strings, CommentStyle, Token,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const ELIXIR_KEYWORDS: &[&str] = &[
    "after", "alias", "and", "case", "catch", "cond", "def", "defdelegate", "defexception",
    "defimpl", "defmacro", "defmacrop", "defmodule", "defp", "defprotocol", "defstruct", "do",
    "else", "end", "false", "fn", "for", "if", "import", "in", "nil", "not", "or", "quote",
    "raise", "receive", "require", "rescue", "true", "try", "unless", "unquote", "use", "when",
    "with",
];

/// Scan Elixir (`.ex`, `.exs`) source code.
pub fn scan_elixir(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Hash);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;

        // `defmodule MyApp.Accounts.User do` / `defprotocol MyApp.Proto do`
        if t == "defmodule" || t == "defprotocol" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let (mod_name, next_i) = read_elixir_module(&tokens, i + 1);
            if !mod_name.is_empty() {
                let kind = if t == "defmodule" {
                    SymbolKind::Module
                } else {
                    SymbolKind::Interface
                };
                export_set.insert(mod_name.clone());
                defined_names.insert(mod_name.clone());
                definitions.push(SymbolDef {
                    name: mod_name,
                    kind,
                    line,
                    exported: true,
                });
            }
            i = next_i;
            continue;
        }

        // `alias MyApp.Foo`, `alias MyApp.{Foo, Bar}`, `import ...`, `use ...`, `require ...`
        if matches!(t, "alias" | "import" | "use" | "require") {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let (base, mut k) = read_elixir_module(&tokens, i + 1);
            if k < tokens.len() && tokens[k].text == "." && k + 1 < tokens.len() && tokens[k + 1].text == "{" {
                k += 2;
                while k < tokens.len() && tokens[k].text != "}" {
                    let (sub, next_k) = read_elixir_module(&tokens, k);
                    if !sub.is_empty() {
                        let full = if base.is_empty() {
                            sub
                        } else {
                            format!("{base}.{sub}")
                        };
                        imports.push(ImportSpec {
                            raw: full,
                            kind: ImportKind::Namespace,
                            symbols: Vec::new(),
                            line,
                        });
                        k = next_k;
                    } else {
                        k += 1;
                    }
                }
                if k < tokens.len() && tokens[k].text == "}" {
                    k += 1;
                }
                i = k;
                continue;
            }
            if !base.is_empty() {
                imports.push(ImportSpec {
                    raw: base,
                    kind: ImportKind::Namespace,
                    symbols: Vec::new(),
                    line,
                });
            }
            i = k;
            continue;
        }

        // `def name`, `defp name`, `defmacro name`, `defmacrop name`
        if matches!(t, "def" | "defp" | "defmacro" | "defmacrop") {
            let line = line_for_offset(&line_starts, tokens[i].start);
            if i + 1 < tokens.len() && is_plain_ident(tokens[i + 1].text) {
                let name = tokens[i + 1].text.to_string();
                let exported = matches!(t, "def" | "defmacro");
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
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    let references =
        collect_identifier_references(&stripped.masked, ELIXIR_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn read_elixir_module(tokens: &[Token<'_>], mut idx: usize) -> (String, usize) {
    let mut parts = Vec::new();
    while idx < tokens.len() {
        let t = tokens[idx].text;
        if is_plain_ident(t)
            && t.as_bytes()
                .first()
                .map(|b| b.is_ascii_uppercase())
                .unwrap_or(false)
        {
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
