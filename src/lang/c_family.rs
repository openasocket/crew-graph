// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const C_FAMILY_KEYWORDS: &[&str] = &[
    "alignas", "alignof", "and", "asm", "auto", "bool", "break", "case", "catch", "char",
    "char16_t", "char32_t", "char8_t", "class", "co_await", "co_return", "co_yield", "concept",
    "const", "const_cast", "consteval", "constexpr", "constinit", "continue", "decltype",
    "default", "delete", "do", "double", "dynamic_cast", "else", "enum", "explicit", "export",
    "extern", "false", "float", "for", "friend", "goto", "if", "inline", "int", "int16_t",
    "int32_t", "int64_t", "int8_t", "interface", "long", "mutable", "namespace", "new", "noexcept",
    "nil", "nullptr", "NULL", "operator", "or", "override", "private", "protected", "protocol",
    "public", "register", "reinterpret_cast", "requires", "restrict", "return", "self", "short",
    "signed", "size_t", "sizeof", "static", "static_assert", "static_cast", "struct", "super",
    "switch", "template", "this", "thread_local", "throw", "true", "try", "typedef", "typeid",
    "typename", "uint16_t", "uint32_t", "uint64_t", "uint8_t", "union", "unsigned", "using",
    "virtual", "void", "volatile", "wchar_t", "while", "YES", "NO", "id", "instancetype",
];

const NON_FUNC_NAMES: &[&str] = &[
    "if", "for", "while", "switch", "catch", "return", "sizeof", "alignof", "decltype",
    "static_assert", "defined", "else", "do",
];

/// Scan C, C++, and Objective-C/C++ source and header files.
pub fn scan_c_family(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut brace_depth = 0usize;
    let mut is_static = false;
    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;

        if t == "{" {
            brace_depth += 1;
            is_static = false;
            i += 1;
            continue;
        }
        if t == "}" {
            brace_depth = brace_depth.saturating_sub(1);
            is_static = false;
            i += 1;
            continue;
        }
        if t == ";" {
            is_static = false;
            i += 1;
            continue;
        }
        if t == "\n" {
            i += 1;
            continue;
        }

        // Preprocessor `#include "local.h"` / `#import "local.h"` (skip `<system.h>`)
        if t == "#" && i + 1 < tokens.len() {
            let dir = tokens[i + 1].text;
            if (dir == "include" || dir == "import") && i + 2 < tokens.len() {
                if is_string_tok(tokens[i + 2].text) {
                    if let Some(lit) = stripped.literal_at(tokens[i + 2].start) {
                        let path = lit.value.trim();
                        if !path.is_empty() {
                            imports.push(ImportSpec {
                                raw: path.to_string(),
                                kind: ImportKind::RelativeOrPath,
                                symbols: Vec::new(),
                                line: lit.line,
                            });
                        }
                    }
                    i += 3;
                    continue;
                }
            }
            // Skip entire `#define` directive line (including backslash continuations) so
            // macro definitions are not mistaken for C function definitions.
            if dir == "define" {
                let mut k = i + 2;
                while k < tokens.len() {
                    if tokens[k].text == "\n" {
                        let prev_backslash = k > 0 && tokens[k - 1].text == "\\";
                        k += 1;
                        if !prev_backslash {
                            break;
                        }
                        continue;
                    }
                    k += 1;
                }
                i = k;
                continue;
            }
            // Skip other single-line preprocessor directives (`#if`, `#ifdef`, `#else`, `#endif`, `#pragma`, etc.).
            let mut k = i + 1;
            while k < tokens.len() && tokens[k].text != "\n" {
                k += 1;
            }
            i = k;
            continue;
        }

        if t == "static" {
            is_static = true;
            i += 1;
            continue;
        }

        // Objective-C `@interface Name`, `@protocol Name`, `@implementation Name`
        if t == "@" && i + 2 < tokens.len() && is_plain_ident(tokens[i + 2].text) {
            let objc_kind = match tokens[i + 1].text {
                "interface" => Some(SymbolKind::Class),
                "protocol" => Some(SymbolKind::Interface),
                "implementation" => Some(SymbolKind::Impl),
                _ => None,
            };
            if let Some(kind) = objc_kind {
                let name = tokens[i + 2].text.to_string();
                let line = line_for_offset(&line_starts, tokens[i].start);
                let exported = kind != SymbolKind::Impl;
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
                i += 3;
                continue;
            }
        }

        // `struct Name`, `class Name`, `enum [class|struct] Name`, `union Name`, `namespace Name`
        if matches!(t, "struct" | "class" | "enum" | "union" | "namespace") {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            if t == "enum" && j < tokens.len() && (tokens[j].text == "class" || tokens[j].text == "struct") {
                j += 1;
            }
            if j < tokens.len() && is_plain_ident(tokens[j].text) {
                // Only record definition if followed by `{`, `:`, `final`, or `;` (forward decl / body)
                let after = tokens.get(j + 1).map(|tok| tok.text).unwrap_or("");
                if matches!(after, "{" | ":" | "final" | "\n") {
                    let kind = match t {
                        "struct" | "union" => SymbolKind::Struct,
                        "class" => SymbolKind::Class,
                        "enum" => SymbolKind::Enum,
                        "namespace" => SymbolKind::Module,
                        _ => SymbolKind::Type,
                    };
                    let name = tokens[j].text.to_string();
                    let exported = !is_static && brace_depth == 0;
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
        }

        // Top-level function definition: `... ident ( ... ) [const|noexcept|override|__attribute__((...))|#endif]* {`
        if brace_depth == 0
            && is_plain_ident(t)
            && !NON_FUNC_NAMES.contains(&t)
            && i + 1 < tokens.len()
            && tokens[i + 1].text == "("
        {
            if let Some(after_paren) = skip_balanced_parens(&tokens, i + 1) {
                let mut k = after_paren;
                let mut alt_header: Option<(String, usize, bool)> = None;
                let mut saw_else_branch = false;
                while k < tokens.len() {
                    let kt = tokens[k].text;
                    if matches!(kt, "const" | "noexcept" | "override" | "final" | "\n") {
                        k += 1;
                        continue;
                    }
                    if kt == "__attribute__" && k + 1 < tokens.len() && tokens[k + 1].text == "(" {
                        if let Some(after_attr) = skip_balanced_parens(&tokens, k + 1) {
                            k = after_attr;
                            continue;
                        }
                    }
                    if kt == "#" && k + 1 < tokens.len() {
                        let pdir = tokens[k + 1].text;
                        if matches!(pdir, "else" | "elif" | "endif" | "if" | "ifdef" | "ifndef") {
                            if matches!(pdir, "else" | "elif") {
                                saw_else_branch = true;
                            }
                            while k < tokens.len() && tokens[k].text != "\n" {
                                k += 1;
                            }
                            continue;
                        }
                    }
                    // Handle `#if ... int alt_fn(...) #else int main(...) #endif {`
                    if saw_else_branch && is_plain_ident(kt) && !NON_FUNC_NAMES.contains(&kt) {
                        if k + 1 < tokens.len() && tokens[k + 1].text == "(" {
                            if let Some(after_alt) = skip_balanced_parens(&tokens, k + 1) {
                                let alt_line = line_for_offset(&line_starts, tokens[k].start);
                                alt_header = Some((kt.to_string(), alt_line, !is_static));
                                k = after_alt;
                                continue;
                            }
                        } else if !matches!(kt, "{" | ";" | "}") {
                            k += 1;
                            continue;
                        }
                    }
                    if saw_else_branch && matches!(kt, "*" | "&") {
                        k += 1;
                        continue;
                    }
                    break;
                }
                if k < tokens.len() && tokens[k].text == "{" {
                    let name = t.to_string();
                    let line = line_for_offset(&line_starts, tokens[i].start);
                    let exported = !is_static;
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
                    if let Some((alt_name, alt_line, alt_exp)) = alt_header {
                        if alt_exp {
                            export_set.insert(alt_name.clone());
                        }
                        defined_names.insert(alt_name.clone());
                        definitions.push(SymbolDef {
                            name: alt_name,
                            kind: SymbolKind::Function,
                            line: alt_line,
                            exported: alt_exp,
                        });
                    }
                    is_static = false;
                    i = k;
                    continue;
                }
            }
        }

        i += 1;
    }

    let references =
        collect_identifier_references(&stripped.masked, C_FAMILY_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn skip_balanced_parens(tokens: &[super::strip::Token<'_>], open_idx: usize) -> Option<usize> {
    if tokens.get(open_idx)?.text != "(" {
        return None;
    }
    let mut depth = 1usize;
    let mut j = open_idx + 1;
    while j < tokens.len() && depth > 0 {
        match tokens[j].text {
            "(" => depth += 1,
            ")" => depth -= 1,
            "{" | "}" | ";" => return None,
            _ => {}
        }
        j += 1;
    }
    if depth == 0 {
        Some(j)
    } else {
        None
    }
}
