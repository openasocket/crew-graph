// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::strip::{
    build_line_starts, collect_identifier_references, is_plain_ident, is_string_tok, lex_tokens,
    line_for_offset, strip_comments_and_strings, CommentStyle,
};
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef, SymbolKind};

const PROTO_KEYWORDS: &[&str] = &[
    "bool", "bytes", "double", "edition", "enum", "extend", "extensions", "false", "fixed32",
    "fixed64", "float", "group", "import", "int32", "int64", "map", "max", "message", "oneof",
    "option", "optional", "package", "public", "repeated", "required", "reserved", "returns",
    "rpc", "service", "sfixed32", "sfixed64", "sint32", "sint64", "stream", "string", "syntax",
    "to", "true", "uint32", "uint64", "weak",
];

const TERRAFORM_KEYWORDS: &[&str] = &[
    "data", "dynamic", "each", "else", "false", "for", "for_each", "if", "in", "lifecycle",
    "locals", "module", "null", "output", "provider", "resource", "source", "terraform", "true",
    "var", "variable", "local", "count", "depends_on", "version", "string", "number", "bool",
    "list", "map", "object", "any", "set",
];

/// Scan Protocol Buffers (`.proto`) interface definitions.
pub fn scan_protobuf(src: &str) -> ScannedFile {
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

        // `package foo.bar;`
        if t == "package" {
            let line = line_for_offset(&line_starts, tokens[i].start);
            let mut j = i + 1;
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
                let pkg = parts.join(".");
                defined_names.insert(pkg.clone());
                definitions.push(SymbolDef {
                    name: pkg,
                    kind: SymbolKind::Package,
                    line,
                    exported: false,
                });
            }
            i = j;
            continue;
        }

        // `import [public|weak] "path/to/file.proto";`
        if t == "import" {
            let mut j = i + 1;
            if j < tokens.len() && (tokens[j].text == "public" || tokens[j].text == "weak") {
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

        // `message Name`, `service Name`, `rpc Name`, `enum Name`
        let sym_kind = match t {
            "message" => Some(SymbolKind::Message),
            "service" => Some(SymbolKind::Service),
            "rpc" => Some(SymbolKind::Function),
            "enum" => Some(SymbolKind::Enum),
            _ => None,
        };
        if let Some(kind) = sym_kind {
            if i + 1 < tokens.len() && is_plain_ident(tokens[i + 1].text) {
                let name = tokens[i + 1].text.to_string();
                let line = line_for_offset(&line_starts, tokens[i].start);
                export_set.insert(name.clone());
                defined_names.insert(name.clone());
                definitions.push(SymbolDef {
                    name,
                    kind,
                    line,
                    exported: true,
                });
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    let references = collect_identifier_references(&stripped.masked, PROTO_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}

/// Scan Terraform / HCL (`.tf`) infrastructure specifications.
pub fn scan_terraform(src: &str) -> ScannedFile {
    let stripped = strip_comments_and_strings(src, CommentStyle::CAndHash);
    let line_starts = build_line_starts(&stripped.masked);
    let tokens = lex_tokens(&stripped);

    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut export_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();

    let mut brace_depth = 0usize;
    let mut in_module_block = false;
    let mut module_brace_depth = 0usize;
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
            if in_module_block && brace_depth < module_brace_depth {
                in_module_block = false;
            }
            i += 1;
            continue;
        }

        // Inside `module "name" { ... }`: capture `source = "./..."`
        if in_module_block && brace_depth == module_brace_depth && t == "source" {
            if i + 2 < tokens.len()
                && tokens[i + 1].text == "="
                && is_string_tok(tokens[i + 2].text)
            {
                if let Some(lit) = stripped.literal_at(tokens[i + 2].start) {
                    let raw = lit.value.trim();
                    if raw.starts_with("./") || raw.starts_with("../") {
                        imports.push(ImportSpec {
                            raw: raw.to_string(),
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

        if brace_depth == 0 {
            // `module "name" {`
            if t == "module" && i + 1 < tokens.len() && is_string_tok(tokens[i + 1].text) {
                if let Some(lit) = stripped.literal_at(tokens[i + 1].start) {
                    let name = lit.value.trim().to_string();
                    if !name.is_empty() {
                        let line = line_for_offset(&line_starts, tokens[i].start);
                        defined_names.insert(name.clone());
                        definitions.push(SymbolDef {
                            name,
                            kind: SymbolKind::Module,
                            line,
                            exported: false,
                        });
                    }
                }
                in_module_block = true;
                module_brace_depth = 1;
                i += 2;
                continue;
            }

            // `resource "type" "name" {` or `data "type" "name" {`
            if (t == "resource" || t == "data")
                && i + 2 < tokens.len()
                && is_string_tok(tokens[i + 1].text)
                && is_string_tok(tokens[i + 2].text)
            {
                if let (Some(type_lit), Some(name_lit)) = (
                    stripped.literal_at(tokens[i + 1].start),
                    stripped.literal_at(tokens[i + 2].start),
                ) {
                    let full_name = if t == "data" {
                        format!("data.{}.{}", type_lit.value.trim(), name_lit.value.trim())
                    } else {
                        format!("{}.{}", type_lit.value.trim(), name_lit.value.trim())
                    };
                    let line = line_for_offset(&line_starts, tokens[i].start);
                    defined_names.insert(full_name.clone());
                    definitions.push(SymbolDef {
                        name: full_name,
                        kind: SymbolKind::Resource,
                        line,
                        exported: false,
                    });
                }
                i += 3;
                continue;
            }

            // `output "name" {` or `variable "name" {`
            if (t == "output" || t == "variable")
                && i + 1 < tokens.len()
                && is_string_tok(tokens[i + 1].text)
            {
                if let Some(lit) = stripped.literal_at(tokens[i + 1].start) {
                    let name = lit.value.trim().to_string();
                    if !name.is_empty() {
                        let line = line_for_offset(&line_starts, tokens[i].start);
                        let exported = t == "output";
                        if exported {
                            export_set.insert(name.clone());
                        }
                        defined_names.insert(name.clone());
                        definitions.push(SymbolDef {
                            name,
                            kind: SymbolKind::Const,
                            line,
                            exported,
                        });
                    }
                }
                i += 2;
                continue;
            }
        }

        i += 1;
    }

    let references =
        collect_identifier_references(&stripped.masked, TERRAFORM_KEYWORDS, &defined_names);

    ScannedFile {
        imports,
        exports: export_set.into_iter().collect(),
        definitions,
        references,
    }
}
