// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use crate::walk::Language;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, lex_tokens, line_for_offset,
    strip_comments_and_strings, CommentStyle, Token,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const JVM_KEYWORDS: &[&str] = &[
    "abstract", "as", "assert", "boolean", "break", "by", "byte", "case", "catch", "char", "class",
    "companion", "const", "constructor", "continue", "data", "def", "default", "do", "double",
    "else", "enum", "extends", "false", "final", "finally", "float", "for", "fun", "given", "if",
    "implements", "implicit", "import", "in", "inline", "inner", "int", "interface", "internal",
    "is", "lateinit", "lazy", "long", "match", "native", "new", "null", "object", "open",
    "operator", "out", "override", "package", "private", "protected", "public", "record", "return",
    "sealed", "short", "static", "strictfp", "super", "suspend", "switch", "synchronized", "this",
    "throw", "throws", "trait", "transient", "true", "try", "type", "typealias", "using", "val",
    "var", "vararg", "void", "volatile", "when", "where", "while", "with", "yield", "String",
    "Int", "Long", "Double", "Float", "Boolean", "Unit", "Any", "Object", "List", "Map", "Set",
];

/// Scan Java (`.java`), Kotlin (`.kt`, `.kts`), or Scala (`.scala`, `.sc`) source code.
pub fn scan_jvm(src: &str, language: Language) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut i = 0usize;
    let mut visibility_private = false;

    while i < tokens.len() {
        let t = tokens[i].text;
        if t == "\n" || t == ";" {
            visibility_private = false;
            i += 1;
            continue;
        }

        if t == "private" || t == "protected" {
            visibility_private = true;
            i += 1;
            continue;
        }
        if t == "public" || t == "internal" {
            visibility_private = false;
            i += 1;
            continue;
        }

        // `package com.example.core`
        if t == "package" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let (path, next_i) = read_dotted_path(&tokens, i + 1);
            if !path.is_empty() {
                defined_names.insert(path.clone());
                definitions.push(SymbolDef {
                    name: path,
                    kind: SymbolKind::Package,
                    line,
                    exported: false,
                });
            }
            visibility_private = false;
            i = next_i;
            continue;
        }

        // `import [static] com.example.Foo` or Scala `import com.example.{Foo, Bar => B}`
        if t == "import" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if j < tokens.len() && tokens[j].text == "static" {
                j += 1;
            }
            let (prefix, mut k) = read_dotted_path(&tokens, j);
            if k < tokens.len() && tokens[k].text == "." && k + 1 < tokens.len() {
                if tokens[k + 1].text == "{" {
                    // Scala grouped import: `import com.example.{Foo, Bar}`
                    k += 2;
                    let mut group_items = Vec::new();
                    while k < tokens.len() && tokens[k].text != "}" && tokens[k].text != "\n" {
                        if is_plain_ident(tokens[k].text) {
                            let sym = tokens[k].text.to_string();
                            k += 1;
                            // Skip optional `=> Alias` or `as Alias`
                            if k + 1 < tokens.len()
                                && ((tokens[k].text == "="
                                    && k + 2 < tokens.len()
                                    && tokens[k + 1].text == ">")
                                    || tokens[k].text == "as")
                            {
                                if tokens[k].text == "=" {
                                    k += 3;
                                } else {
                                    k += 2;
                                }
                            }
                            if sym != "_" {
                                group_items.push(sym);
                            }
                            continue;
                        }
                        if tokens[k].text == "_" || tokens[k].text == "*" {
                            group_items.push("*".to_string());
                        }
                        k += 1;
                    }
                    if k < tokens.len() && tokens[k].text == "}" {
                        k += 1;
                    }
                    if !prefix.is_empty() {
                        if group_items.is_empty() {
                            imports.push(ImportSpec {
                                raw: prefix,
                                kind: ImportKind::Namespace,
                                symbols: Vec::new(),
                                line,
                            });
                        } else {
                            for item in group_items {
                                let raw = if item == "*" {
                                    format!("{prefix}.*")
                                } else {
                                    format!("{prefix}.{item}")
                                };
                                imports.push(ImportSpec {
                                    raw,
                                    kind: ImportKind::Namespace,
                                    symbols: if item == "*" { Vec::new() } else { vec![item] },
                                    line,
                                });
                            }
                        }
                    }
                    visibility_private = false;
                    i = k;
                    continue;
                } else if tokens[k + 1].text == "*" || tokens[k + 1].text == "_" {
                    k += 2;
                    if !prefix.is_empty() {
                        imports.push(ImportSpec {
                            raw: format!("{prefix}.*"),
                            kind: ImportKind::Namespace,
                            symbols: Vec::new(),
                            line,
                        });
                    }
                    visibility_private = false;
                    i = k;
                    continue;
                }
            }

            if !prefix.is_empty() {
                let sym = prefix
                    .rsplit('.')
                    .next()
                    .filter(|s| *s != "*" && *s != "_")
                    .map(|s| vec![s.to_string()])
                    .unwrap_or_default();
                imports.push(ImportSpec {
                    raw: prefix,
                    kind: ImportKind::Namespace,
                    symbols: sym,
                    line,
                });
            }
            visibility_private = false;
            i = k;
            continue;
        }

        // Declarations: class, interface, enum, record, object, trait, fun, def, typealias/type
        let decl_kind = match t {
            "class" | "record" => Some(SymbolKind::Class),
            "interface" => Some(SymbolKind::Interface),
            "trait" => Some(SymbolKind::Trait),
            "enum" => Some(SymbolKind::Enum),
            "object" => Some(SymbolKind::Module),
            "fun" if language == Language::Kotlin => Some(SymbolKind::Function),
            "def" if language == Language::Scala => Some(SymbolKind::Function),
            "typealias" => Some(SymbolKind::Type),
            "type" if language == Language::Scala => Some(SymbolKind::Type),
            _ => None,
        };

        if let Some(kind) = decl_kind {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            // Skip Kotlin `fun <T> Receiver.name(` generic prefix if present
            if kind == SymbolKind::Function && j < tokens.len() && tokens[j].text == "<" {
                j = skip_angle_group(&tokens, j);
            }
            // Kotlin `enum class Foo` or `companion object Foo`
            if t == "enum" && j < tokens.len() && tokens[j].text == "class" {
                j += 1;
            }
            if j < tokens.len() && is_plain_ident(tokens[j].text) {
                let mut name = tokens[j].text.to_string();
                // Handle Kotlin extension functions `fun String.myHelper(...)`
                if kind == SymbolKind::Function
                    && j + 2 < tokens.len()
                    && tokens[j + 1].text == "."
                    && is_plain_ident(tokens[j + 2].text)
                {
                    name = tokens[j + 2].text.to_string();
                    j += 2;
                }
                let exported = !visibility_private;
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
                visibility_private = false;
                i = j + 1;
                continue;
            }
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, JVM_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn read_dotted_path(tokens: &[Token<'_>], mut idx: usize) -> (String, usize) {
    let mut parts: Vec<&str> = Vec::new();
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

fn skip_angle_group(tokens: &[Token<'_>], mut idx: usize) -> usize {
    if idx >= tokens.len() || tokens[idx].text != "<" {
        return idx;
    }
    let mut depth = 1usize;
    idx += 1;
    while idx < tokens.len() && depth > 0 {
        match tokens[idx].text {
            "<" => depth += 1,
            ">" => depth -= 1,
            "\n" | ";" => break,
            _ => {}
        }
        idx += 1;
    }
    idx
}
