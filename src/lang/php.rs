// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle, Token,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const PHP_KEYWORDS: &[&str] = &[
    "abstract", "and", "array", "as", "break", "callable", "case", "catch", "class", "clone",
    "const", "continue", "declare", "default", "die", "do", "echo", "else", "elseif", "empty",
    "enddeclare", "endfor", "endforeach", "endif", "endswitch", "endwhile", "enum", "eval", "exit",
    "extends", "false", "final", "finally", "fn", "for", "foreach", "function", "global", "goto",
    "if", "implements", "include", "include_once", "instanceof", "insteadof", "interface", "isset",
    "list", "match", "mixed", "namespace", "new", "null", "object", "or", "parent", "php", "print",
    "private", "protected", "public", "readonly", "require", "require_once", "return", "self",
    "static", "string", "switch", "this", "throw", "trait", "true", "try", "unset", "use", "var",
    "void", "while", "xor", "yield", "__DIR__", "__FILE__",
];

/// Scan PHP (`.php`) source code.
pub fn scan_php(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CAndHash);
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
        if t == ";" || t == "\n" {
            is_private = false;
            i += 1;
            continue;
        }
        if t == "private" || t == "protected" {
            is_private = true;
            i += 1;
            continue;
        }
        if t == "public" {
            is_private = false;
            i += 1;
            continue;
        }

        // `namespace App\Services;`
        if t == "namespace" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let (ns, next_i) = read_php_ns(&tokens, i + 1);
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

        // `use App\Models\User;` or `use App\Models\{User, Post};`
        if t == "use" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if j < tokens.len() && (tokens[j].text == "function" || tokens[j].text == "const") {
                j += 1;
            }
            // Ignore closure `use ($var)`
            if j < tokens.len() && tokens[j].text == "(" {
                i += 1;
                continue;
            }
            let (base, mut k) = read_php_ns(&tokens, j);
            if k < tokens.len() && tokens[k].text == "{" {
                k += 1;
                while k < tokens.len() && tokens[k].text != "}" && tokens[k].text != ";" {
                    let (sub, next_k) = read_php_ns(&tokens, k);
                    if !sub.is_empty() {
                        let full = if base.is_empty() {
                            sub
                        } else {
                            format!("{base}\\{sub}")
                        };
                        imports.push(ImportSpec {
                            raw: full,
                            kind: ImportKind::Namespace,
                            symbols: Vec::new(),
                            line,
                        });
                        k = next_k;
                        if k + 1 < tokens.len() && tokens[k].text == "as" {
                            k += 2;
                        }
                    } else {
                        k += 1;
                    }
                }
                i = k + 1;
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

        // `require`, `require_once`, `include`, `include_once`
        if matches!(t, "require" | "require_once" | "include" | "include_once") {
            let mut j = i + 1;
            let mut saw_dir_const = false;
            while j < tokens.len() && tokens[j].text != ";" && tokens[j].text != "\n" {
                if tokens[j].text == "__DIR__" {
                    saw_dir_const = true;
                } else if is_string_tok(tokens[j].text) {
                    if let Some(lit) = stripped.literal_at(tokens[j].start) {
                        let raw = lit.value.trim();
                        if !raw.is_empty() {
                            let path = if saw_dir_const {
                                format!("./{}", raw.trim_start_matches('/'))
                            } else {
                                raw.to_string()
                            };
                            imports.push(ImportSpec {
                                raw: path,
                                kind: ImportKind::RelativeOrPath,
                                symbols: Vec::new(),
                                line: lit.line,
                            });
                        }
                    }
                    break;
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }

        // `class`, `interface`, `trait`, `enum`, `function`
        let sym_kind = match t {
            "class" => Some(SymbolKind::Class),
            "interface" => Some(SymbolKind::Interface),
            "trait" => Some(SymbolKind::Trait),
            "enum" => Some(SymbolKind::Enum),
            "function" => Some(SymbolKind::Function),
            _ => None,
        };
        if let Some(kind) = sym_kind {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if kind == SymbolKind::Function && j < tokens.len() && tokens[j].text == "&" {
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
                    kind,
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

    let references = collect_identifier_references(&stripped.masked, PHP_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn read_php_ns(tokens: &[Token<'_>], mut idx: usize) -> (String, usize) {
    let mut parts = Vec::new();
    if idx < tokens.len() && tokens[idx].text == "\\" {
        idx += 1;
    }
    while idx < tokens.len() {
        let t = tokens[idx].text;
        if is_plain_ident(t) {
            parts.push(t);
            idx += 1;
            if idx < tokens.len() && tokens[idx].text == "\\" {
                idx += 1;
                if idx < tokens.len() && tokens[idx].text == "{" {
                    break;
                }
                continue;
            }
            break;
        } else {
            break;
        }
    }
    (parts.join("\\"), idx)
}
