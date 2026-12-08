// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_ident_continue_byte, is_ident_start_byte,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const GO_KEYWORDS: &[&str] = &[
    "any", "bool", "break", "byte", "cap", "case", "chan", "close", " comparable", "complex128",
    "complex64", "const", "continue", "copy", "default", "defer", "delete", "else", "error",
    "fallthrough", "false", "float32", "float64", "for", "func", "go", "goto", "if", "imag",
    "import", "int", "int16", "int32", "int64", "int8", "interface", "iota", "len", "make", "map",
    "new", "nil", "package", "panic", "print", "println", "range", "real", "recover", "return",
    "rune", "select", "string", "struct", "switch", "true", "type", "uint", "uint16", "uint32",
    "uint64", "uint8", "uintptr", "var",
];

#[derive(Debug, Clone)]
struct GoTok<'a> {
    text: &'a str,
    start: usize,
}

/// Scan Go (`.go`) source code into a [`ScannedFile`].
pub fn scan_go(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Go);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_go_tokens(&stripped.masked);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while i < tokens.len() {
        let t = tokens[i].text;
        if t == "{" {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if t == "}" {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }

        if brace_depth > 0 {
            i += 1;
            continue;
        }

        // `package foo`
        if t == "package" && i + 1 < tokens.len() && is_go_ident(tokens[i + 1].text) {
            let pkg_name = tokens[i + 1].text.to_string();
            let line = line_for_offset(&line_starts, tokens[i].start);
            defined_names.insert(pkg_name.clone());
            definitions.push(SymbolDef {
                name: pkg_name,
                kind: SymbolKind::Package,
                line,
                exported: false,
            });
            i += 2;
            continue;
        }

        // `import "pkg"` / `import alias "pkg"` / `import ( ... )`
        if t == "import" && i + 1 < tokens.len() {
            if tokens[i + 1].text == "(" {
                let mut j = i + 2;
                let mut paren = 1usize;
                while j < tokens.len() && paren > 0 {
                    if tokens[j].text == "(" {
                        paren += 1;
                    } else if tokens[j].text == ")" {
                        paren -= 1;
                    } else if is_go_string_tok(tokens[j].text) {
                        if let Some(lit) = stripped.literal_at(tokens[j].start) {
                            if !lit.value.trim().is_empty() {
                                imports.push(ImportSpec {
                                    raw: lit.value.clone(),
                                    kind: ImportKind::GoImport,
                                    symbols: Vec::new(),
                                    line: lit.line,
                                });
                            }
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            } else {
                let mut j = i + 1;
                if j < tokens.len() && (tokens[j].text == "." || is_go_ident(tokens[j].text)) {
                    j += 1;
                }
                if j < tokens.len() && is_go_string_tok(tokens[j].text) {
                    if let Some(lit) = stripped.literal_at(tokens[j].start) {
                        if !lit.value.trim().is_empty() {
                            imports.push(ImportSpec {
                                raw: lit.value.clone(),
                                kind: ImportKind::GoImport,
                                symbols: Vec::new(),
                                line: lit.line,
                            });
                        }
                    }
                    i = j + 1;
                    continue;
                }
            }
        }

        // `func Name(...)` or `func (r *Recv) Method(...)`
        if t == "func" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
            // Skip optional receiver `(r *Recv)`
            if j < tokens.len() && tokens[j].text == "(" {
                let mut paren = 1usize;
                j += 1;
                while j < tokens.len() && paren > 0 {
                    if tokens[j].text == "(" {
                        paren += 1;
                    } else if tokens[j].text == ")" {
                        paren -= 1;
                    }
                    j += 1;
                }
            }
            if j < tokens.len() && is_go_ident(tokens[j].text) {
                let name = tokens[j].text.to_string();
                record_go_def(
                    name,
                    SymbolKind::Function,
                    line,
                    &mut export_set,
                    &mut definitions,
                    &mut defined_names,
                );
                i = j + 1;
                continue;
            }
        }

        // `type Name struct/interface/...` or `type ( ... )`
        if t == "type" && i + 1 < tokens.len() {
            if tokens[i + 1].text == "(" {
                let mut j = i + 2;
                let mut paren = 1usize;
                let mut inner_brace = 0usize;
                let mut expect_type_name = true;
                while j < tokens.len() && paren > 0 {
                    let jt = tokens[j].text;
                    if jt == "{" {
                        inner_brace += 1;
                    } else if jt == "}" {
                        inner_brace = inner_brace.saturating_sub(1);
                    } else if inner_brace == 0 {
                        if jt == "(" {
                            paren += 1;
                        } else if jt == ")" {
                            paren -= 1;
                        } else if jt == "\n" || jt == ";" {
                            expect_type_name = true;
                        } else if expect_type_name && is_go_ident(jt) {
                            let name = jt.to_string();
                            let line = line_for_offset(&line_starts, tokens[j].start);
                            let kind = classify_go_type_rhs(&tokens, j + 1);
                            record_go_def(
                                name,
                                kind,
                                line,
                                &mut export_set,
                                &mut definitions,
                                &mut defined_names,
                            );
                            expect_type_name = false;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            } else if is_go_ident(tokens[i + 1].text) {
                let name = tokens[i + 1].text.to_string();
                let line = line_for_offset(&line_starts, tokens[i].start);
                let kind = classify_go_type_rhs(&tokens, i + 2);
                record_go_def(
                    name,
                    kind,
                    line,
                    &mut export_set,
                    &mut definitions,
                    &mut defined_names,
                );
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, GO_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn lex_go_tokens(masked: &str) -> Vec<GoTok<'_>> {
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            out.push(GoTok {
                text: &masked[i..i + 1],
                start: i,
            });
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if is_ident_start_byte(b) && b != b'$' {
            let start = i;
            i += 1;
            while i < len && is_ident_continue_byte(bytes[i]) && bytes[i] != b'$' {
                i += 1;
            }
            out.push(GoTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        if b == b'"' || b == b'`' || b == b'\'' {
            let q = b;
            let start = i;
            i += 1;
            while i < len && bytes[i] != q {
                if q != b'`' && bytes[i] == b'\n' {
                    break;
                }
                i += 1;
            }
            if i < len && bytes[i] == q {
                i += 1;
            }
            out.push(GoTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        let start = i;
        let ch_len = masked[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += ch_len;
        out.push(GoTok {
            text: &masked[start..i],
            start,
        });
    }

    out
}

fn is_go_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_go_string_tok(s: &str) -> bool {
    s.starts_with('"') || s.starts_with('`')
}

fn classify_go_type_rhs(tokens: &[GoTok<'_>], mut k: usize) -> SymbolKind {
    // Skip optional generic type parameters `type Box[T any] struct`
    while k < tokens.len() && tokens[k].text == "\n" {
        break;
    }
    if k < tokens.len() && tokens[k].text == "[" {
        let mut bracket = 1usize;
        k += 1;
        while k < tokens.len() && bracket > 0 {
            if tokens[k].text == "[" {
                bracket += 1;
            } else if tokens[k].text == "]" {
                bracket -= 1;
            }
            k += 1;
        }
    }
    if k < tokens.len() && tokens[k].text == "=" {
        k += 1;
    }
    if k < tokens.len() {
        match tokens[k].text {
            "struct" => return SymbolKind::Struct,
            "interface" => return SymbolKind::Interface,
            _ => {}
        }
    }
    SymbolKind::Type
}

fn record_go_def(
    name: String,
    kind: SymbolKind,
    line: usize,
    export_set: &mut BTreeSet<String>,
    definitions: &mut Vec<SymbolDef>,
    defined_names: &mut BTreeSet<String>,
) {
    if name == "_" {
        return;
    }
    let exported = name
        .as_bytes()
        .first()
        .map(|b| b.is_ascii_uppercase())
        .unwrap_or(false);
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
}
