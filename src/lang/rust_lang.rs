// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_ident_continue_byte, is_ident_start_byte,
    line_for_offset, strip_comments_and_strings, CommentStyle, StrippedSource,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const RUST_KEYWORDS: &[&str] = &[
    "Self", "as", "async", "await", "box", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "macro_rules",
    "match", "mod", "move", "mut", "pub", "ref", "return", "self", "static", "struct", "super",
    "trait", "true", "type", "unsafe", "use", "where", "while", "yield", "u8", "u16", "u32",
    "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize", "f32", "f64", "bool",
    "char", "str", "String", "Vec", "Option", "Result", "Some", "None", "Ok", "Err", "Box",
];

#[derive(Debug, Clone)]
struct RsTok<'a> {
    text: &'a str,
    start: usize,
}

/// Scan Rust (`.rs`) source code into a [`ScannedFile`].
pub fn scan_rust(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::Rust);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_rust_tokens(&stripped.masked);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();
    let mut imported_leaf_syms: BTreeSet<String> = BTreeSet::new();

    let mut pending_mod_path_attr: Option<String> = None;
    let mut i = 0usize;

    while i < tokens.len() {
        // Track `#[path = "custom.rs"]` before `mod foo;`
        if tokens[i].text == "#" && i + 1 < tokens.len() && tokens[i + 1].text == "[" {
            let (attr_path, next_i) = parse_rust_attribute(&tokens, i, &stripped);
            if let Some(p) = attr_path {
                pending_mod_path_attr = Some(p);
            }
            i = next_i;
            continue;
        }

        let (is_pub, after_vis) = parse_visibility(&tokens, i);
        let vis_start = tokens[i].start;
        let mut j = after_vis;

        // Skip function/item qualifiers (`default`, `const`, `async`, `unsafe`, `extern "..."`)
        while j < tokens.len() {
            match tokens[j].text {
                "async" | "unsafe" | "default" => j += 1,
                "const"
                    if j + 1 < tokens.len()
                        && matches!(tokens[j + 1].text, "fn" | "unsafe" | "extern") =>
                {
                    j += 1;
                }
                "extern" => {
                    j += 1;
                    if j < tokens.len() && tokens[j].text.starts_with('"') {
                        j += 1;
                    }
                }
                _ => break,
            }
        }

        if j >= tokens.len() {
            break;
        }

        let kw = tokens[j].text;
        let stmt_line = line_for_offset(&line_starts, if is_pub { vis_start } else { tokens[j].start });

        // `mod foo;` vs `mod foo { ... }`
        if kw == "mod" && j + 2 < tokens.len() && is_rust_ident(tokens[j + 1].text) {
            let name = clean_raw_ident(tokens[j + 1].text);
            let delim = tokens[j + 2].text;
            let custom_path = pending_mod_path_attr.take();
            if delim == ";" {
                if is_pub {
                    export_set.insert(name.clone());
                }
                imports.push(ImportSpec {
                    raw: name.clone(),
                    kind: ImportKind::RustMod { custom_path },
                    symbols: vec![name],
                    line: stmt_line,
                });
                i = j + 3;
                continue;
            } else if delim == "{" {
                record_rust_def(
                    name,
                    SymbolKind::Module,
                    stmt_line,
                    is_pub,
                    &mut export_set,
                    &mut definitions,
                    &mut defined_names,
                );
                i = j + 2;
                continue;
            }
        }

        // `use crate::...;`, `use super::...;`, `use self::...;`, `use other_crate::...;`
        // (guard `tokens[j + 1].text != "<"` against Rust 2024 `+ use<'a, T>` precise-capturing bounds)
        if kw == "use" && j + 1 < tokens.len() && tokens[j + 1].text != "<" {
            pending_mod_path_attr = None;
            let (end_idx, use_tokens) = collect_until_semicolon(&tokens, j + 1);
            let expanded = expand_rust_use_tree(&use_tokens);
            for (path_str, leaf_sym) in expanded {
                if is_pub {
                    if let Some(ref sym) = leaf_sym {
                        if sym != "*" && sym != "self" {
                            export_set.insert(sym.clone());
                        }
                    }
                }
                let first_seg = path_str.split("::").next().unwrap_or("");
                if first_seg.is_empty() || first_seg == "Self" {
                    continue;
                }
                let is_rel_kw = matches!(first_seg, "crate" | "super" | "self");
                if !is_rel_kw && imported_leaf_syms.contains(first_seg) {
                    continue;
                }
                let mut syms = Vec::new();
                if let Some(sym) = leaf_sym {
                    if sym != "self" {
                        if sym != "*" {
                            imported_leaf_syms.insert(sym.clone());
                        }
                        syms.push(sym);
                    }
                }
                imports.push(ImportSpec {
                    raw: path_str,
                    kind: ImportKind::RustUse,
                    symbols: syms,
                    line: stmt_line,
                });
            }
            i = end_idx;
            continue;
        }

        // `fn`, `struct`, `enum`, `trait`, `type`, `const`, `static`
        let def_kind = match kw {
            "fn" => Some(SymbolKind::Function),
            "struct" => Some(SymbolKind::Struct),
            "enum" => Some(SymbolKind::Enum),
            "trait" => Some(SymbolKind::Trait),
            "type" => Some(SymbolKind::Type),
            "const" | "static" => Some(SymbolKind::Const),
            _ => None,
        };
        if let Some(kind) = def_kind {
            pending_mod_path_attr = None;
            if j + 1 < tokens.len() && is_rust_ident(tokens[j + 1].text) && tokens[j + 1].text != "_"
            {
                let name = clean_raw_ident(tokens[j + 1].text);
                record_rust_def(
                    name,
                    kind,
                    stmt_line,
                    is_pub,
                    &mut export_set,
                    &mut definitions,
                    &mut defined_names,
                );
                i = j + 2;
                continue;
            }
        }

        // `impl<...> [Trait for] TargetType { ... }`
        if kw == "impl" {
            pending_mod_path_attr = None;
            let (impl_target, next_i) = parse_impl_header(&tokens, j + 1);
            if let Some(target_name) = impl_target {
                definitions.push(SymbolDef {
                    name: target_name,
                    kind: SymbolKind::Impl,
                    line: stmt_line,
                    exported: false,
                });
            }
            i = next_i;
            continue;
        }

        if !matches!(tokens[i].text, "#" | "[") {
            pending_mod_path_attr = None;
        }
        i += 1;
    }

    // Drop intra-file `use LocalEnum::*;` / `use inline_mod::item;` referencing items declared
    // in the same file so they are not mistaken for external crate imports.
    imports.retain(|imp| {
        if imp.kind == ImportKind::RustUse {
            let first_seg = imp.raw.split("::").next().unwrap_or("");
            if !matches!(first_seg, "crate" | "super" | "self") && defined_names.contains(first_seg)
            {
                return false;
            }
        }
        true
    });

    let references =
        collect_identifier_references(&stripped.masked, RUST_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

fn lex_rust_tokens(masked: &str) -> Vec<RsTok<'_>> {
    let bytes = masked.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Raw identifier `r#ident`
        if b == b'r'
            && i + 2 < len
            && bytes[i + 1] == b'#'
            && is_ident_start_byte(bytes[i + 2])
        {
            let start = i;
            i += 3;
            while i < len && is_ident_continue_byte(bytes[i]) {
                i += 1;
            }
            out.push(RsTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        // Lifetime `'a` — consume together so `'a` isn't mistaken for an item identifier
        if b == b'\''
            && i + 1 < len
            && is_ident_start_byte(bytes[i + 1])
            && (i + 2 >= len || bytes[i + 2] != b'\'')
        {
            let start = i;
            i += 2;
            while i < len && is_ident_continue_byte(bytes[i]) {
                i += 1;
            }
            out.push(RsTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        if is_ident_start_byte(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue_byte(bytes[i]) {
                i += 1;
            }
            out.push(RsTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            let start = i;
            i += 1;
            while i < len && bytes[i] != quote {
                i += 1;
            }
            if i < len && bytes[i] == quote {
                i += 1;
            }
            out.push(RsTok {
                text: &masked[start..i],
                start,
            });
            continue;
        }
        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            out.push(RsTok {
                text: &masked[i..i + 2],
                start: i,
            });
            i += 2;
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'>' {
            out.push(RsTok {
                text: &masked[i..i + 2],
                start: i,
            });
            i += 2;
            continue;
        }
        let start = i;
        let ch_len = masked[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        i += ch_len;
        out.push(RsTok {
            text: &masked[start..i],
            start,
        });
    }

    out
}

fn is_rust_ident(s: &str) -> bool {
    let clean = s.strip_prefix("r#").unwrap_or(s);
    let bytes = clean.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

fn clean_raw_ident(s: &str) -> String {
    s.strip_prefix("r#").unwrap_or(s).to_string()
}

fn parse_visibility(tokens: &[RsTok<'_>], idx: usize) -> (bool, usize) {
    if idx >= tokens.len() || tokens[idx].text != "pub" {
        return (false, idx);
    }
    let mut j = idx + 1;
    let mut is_exported = true;
    if j < tokens.len() && tokens[j].text == "(" {
        let start_vis = j + 1;
        let mut depth = 1usize;
        j += 1;
        while j < tokens.len() && depth > 0 {
            if tokens[j].text == "(" {
                depth += 1;
            } else if tokens[j].text == ")" {
                depth -= 1;
            }
            j += 1;
        }
        if start_vis < tokens.len() && tokens[start_vis].text == "self" {
            is_exported = false;
        }
    }
    (is_exported, j)
}

fn parse_rust_attribute(
    tokens: &[RsTok<'_>],
    hash_idx: usize,
    stripped: &StrippedSource,
) -> (Option<String>, usize) {
    let mut j = hash_idx + 2; // after `#` `[`
    let mut depth = 1usize;
    let mut path_val = None;

    while j < tokens.len() && depth > 0 {
        let t = tokens[j].text;
        if t == "[" {
            depth += 1;
        } else if t == "]" {
            depth -= 1;
        } else if depth == 1
            && t == "path"
            && j + 2 < tokens.len()
            && tokens[j + 1].text == "="
            && tokens[j + 2].text.starts_with('"')
        {
            if let Some(lit) = stripped.literal_at(tokens[j + 2].start) {
                if !lit.value.trim().is_empty() {
                    path_val = Some(lit.value.clone());
                }
            }
        }
        j += 1;
    }

    (path_val, j)
}

fn collect_until_semicolon<'a>(tokens: &'a [RsTok<'a>], start: usize) -> (usize, Vec<&'a str>) {
    let mut out = Vec::new();
    let mut j = start;
    let mut brace_depth = 0usize;
    while j < tokens.len() {
        let t = tokens[j].text;
        if t == "{" {
            brace_depth += 1;
        } else if t == "}" {
            if brace_depth == 0 {
                break;
            }
            brace_depth -= 1;
        } else if t == ";" && brace_depth == 0 {
            return (j + 1, out);
        }
        out.push(t);
        j += 1;
    }
    (j, out)
}

/// Expand a Rust `use` token slice (e.g. `crate::{walk::WalkResult, lang::{self, js_ts as js}}`)
/// into `(full_path_without_alias, exported_or_leaf_symbol)` pairs.
fn expand_rust_use_tree(tokens: &[&str]) -> Vec<(String, Option<String>)> {
    let mut results = Vec::new();
    expand_use_slice(tokens, "", &mut results);
    results
}

fn expand_use_slice(
    tokens: &[&str],
    prefix: &str,
    out: &mut Vec<(String, Option<String>)>,
) {
    // Split at top-level commas (outside `{ ... }`).
    let mut depth = 0usize;
    let mut seg_start = 0usize;
    let mut items: Vec<&[&str]> = Vec::new();

    for (idx, &tok) in tokens.iter().enumerate() {
        if tok == "{" {
            depth += 1;
        } else if tok == "}" {
            depth = depth.saturating_sub(1);
        } else if tok == "," && depth == 0 {
            if seg_start < idx {
                items.push(&tokens[seg_start..idx]);
            }
            seg_start = idx + 1;
        }
    }
    if seg_start < tokens.len() {
        items.push(&tokens[seg_start..]);
    }

    for item in items {
        if item.is_empty() {
            continue;
        }
        // Check if item contains a `{ ... }` group.
        if let Some(open_pos) = item.iter().position(|&t| t == "{") {
            if let Some(close_rel) = item.iter().rposition(|&t| t == "}") {
                let head = &item[..open_pos];
                let inner = &item[open_pos + 1..close_rel];
                let head_path = join_use_prefix(prefix, head);
                expand_use_slice(inner, &head_path, out);
                continue;
            }
        }

        // Leaf item: optional `as Alias`
        let (path_toks, alias) = if let Some(as_pos) = item.iter().position(|&t| t == "as") {
            let al = item.get(as_pos + 1).copied().map(clean_raw_ident);
            (&item[..as_pos], al)
        } else {
            (item, None)
        };

        // Strip leading `::`
        let path_toks = if path_toks.first() == Some(&"::") {
            &path_toks[1..]
        } else {
            path_toks
        };

        if path_toks.is_empty() {
            continue;
        }

        if path_toks == ["self"] {
            if !prefix.is_empty() {
                let leaf = alias.or_else(|| prefix.rsplit("::").next().map(|s| s.to_string()));
                out.push((prefix.to_string(), leaf));
            }
            continue;
        }

        let full = join_use_prefix(prefix, path_toks);
        if !full.is_empty() {
            let leaf = alias.or_else(|| full.rsplit("::").next().map(|s| s.to_string()));
            out.push((full, leaf));
        }
    }
}

fn join_use_prefix(prefix: &str, toks: &[&str]) -> String {
    let mut segs: Vec<String> = if prefix.is_empty() {
        Vec::new()
    } else {
        prefix.split("::").map(|s| s.to_string()).collect()
    };

    for &t in toks {
        if t == "::" {
            continue;
        }
        if t == "*" || is_rust_ident(t) {
            segs.push(clean_raw_ident(t));
        }
    }
    segs.join("::")
}

fn parse_impl_header(tokens: &[RsTok<'_>], mut j: usize) -> (Option<String>, usize) {
    // Skip leading generic params `impl<T, 'a>`
    if j < tokens.len() && tokens[j].text == "<" {
        let mut angle = 1usize;
        j += 1;
        while j < tokens.len() && angle > 0 {
            if tokens[j].text == "<" {
                angle += 1;
            } else if tokens[j].text == ">" {
                angle -= 1;
            }
            j += 1;
        }
    }

    // Collect tokens until `{`, `;`, or `where` at angle-bracket depth 0.
    let start = j;
    let mut angle = 0usize;
    let mut for_idx = None;
    while j < tokens.len() {
        let t = tokens[j].text;
        if t == "<" {
            angle += 1;
        } else if t == ">" {
            angle = angle.saturating_sub(1);
        } else if angle == 0 {
            if t == "{" || t == ";" || t == "where" {
                break;
            }
            if t == "for" {
                for_idx = Some(j);
            }
        }
        j += 1;
    }

    let type_slice = if let Some(fi) = for_idx {
        &tokens[fi + 1..j]
    } else {
        &tokens[start..j]
    };

    // Extract the primary target type identifier (last identifier before `<` in the target path).
    let mut target_ident = None;
    let mut inner_angle = 0usize;
    for tok in type_slice {
        if tok.text == "<" {
            inner_angle += 1;
        } else if tok.text == ">" {
            inner_angle = inner_angle.saturating_sub(1);
        } else if inner_angle == 0 && is_rust_ident(tok.text) && !matches!(tok.text, "dyn" | "mut" | "const")
        {
            target_ident = Some(clean_raw_ident(tok.text));
        }
    }

    (target_ident, j)
}

fn record_rust_def(
    name: String,
    kind: SymbolKind,
    line: usize,
    exported: bool,
    export_set: &mut BTreeSet<String>,
    definitions: &mut Vec<SymbolDef>,
    defined_names: &mut BTreeSet<String>,
) {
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
