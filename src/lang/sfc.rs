// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeSet;

use super::js_ts::scan_js_ts_with_line_offset;
use super::{ImportKind, ImportSpec, ScannedFile, SymbolDef};

/// Scan a Vue (`.vue`) or Svelte (`.svelte`) single-file component.
pub fn scan_vue_or_svelte(src: &str) -> ScannedFile {
    scan_sfc_internal(src, false)
}

/// Scan an Astro (`.astro`) component (frontmatter `--- ... ---` plus `<script>` blocks).
pub fn scan_astro(src: &str) -> ScannedFile {
    scan_sfc_internal(src, true)
}

struct ScriptBlock<'a> {
    code: &'a str,
    line_offset: usize,
}

fn scan_sfc_internal(src: &str, allow_frontmatter: bool) -> ScannedFile {
    let mut blocks: Vec<ScriptBlock<'_>> = Vec::new();
    let mut external_src_imports: Vec<ImportSpec> = Vec::new();

    let mut body_start = 0usize;
    if allow_frontmatter {
        if let Some((fm_code, fm_line_offset, after_fm)) = extract_astro_frontmatter(src) {
            blocks.push(ScriptBlock {
                code: fm_code,
                line_offset: fm_line_offset,
            });
            body_start = after_fm;
        }
    }

    extract_script_tags(src, body_start, &mut blocks, &mut external_src_imports);

    let mut imports: Vec<ImportSpec> = external_src_imports;
    let mut exports_set: BTreeSet<String> = BTreeSet::new();
    let mut definitions: Vec<SymbolDef> = Vec::new();
    let mut defined_names: BTreeSet<String> = BTreeSet::new();
    let mut refs_set: BTreeSet<String> = BTreeSet::new();

    for blk in blocks {
        let part = scan_js_ts_with_line_offset(blk.code, blk.line_offset);
        imports.extend(part.imports);
        for exp in part.exports {
            exports_set.insert(exp);
        }
        for def in part.definitions {
            defined_names.insert(def.name.clone());
            definitions.push(def);
        }
        for r in part.references {
            refs_set.insert(r);
        }
    }

    for name in &defined_names {
        refs_set.remove(name);
    }

    ScannedFile {
        imports,
        exports: exports_set.into_iter().collect(),
        definitions,
        references: refs_set.into_iter().collect(),
    }
}

fn extract_astro_frontmatter(src: &str) -> Option<(&str, usize, usize)> {
    let stripped_bom = src.strip_prefix('\u{feff}').unwrap_or(src);
    let bom_len = src.len() - stripped_bom.len();

    let mut offset = bom_len;
    let mut line_offset = 0usize;

    // Skip leading blank lines before opening `---`.
    for raw_line in src[bom_len..].split_inclusive('\n') {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']).trim();
        if trimmed.is_empty() {
            offset += raw_line.len();
            line_offset += 1;
            continue;
        }
        if trimmed == "---" {
            let code_start = offset + raw_line.len();
            let code_line_offset = line_offset + 1;
            let mut cursor = code_start;
            for inner_line in src[code_start..].split_inclusive('\n') {
                let inner_trimmed = inner_line.trim_end_matches(['\r', '\n']).trim();
                if inner_trimmed == "---" {
                    let code_end = cursor;
                    let after_close = cursor + inner_line.len();
                    return Some((&src[code_start..code_end], code_line_offset, after_close));
                }
                cursor += inner_line.len();
            }
        }
        break;
    }

    None
}

fn extract_script_tags<'a>(
    src: &'a str,
    start_byte: usize,
    blocks: &mut Vec<ScriptBlock<'a>>,
    external_src_imports: &mut Vec<ImportSpec>,
) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start_byte;

    while i < len {
        // Skip HTML comments `<!-- ... -->` so commented-out `<script>` blocks are ignored.
        if i + 4 <= len && &bytes[i..i + 4] == b"<!--" {
            i += 4;
            while i + 3 <= len && &bytes[i..i + 3] != b"-->" {
                i += 1;
            }
            i = (i + 3).min(len);
            continue;
        }

        if bytes[i] == b'<'
            && i + 7 <= len
            && bytes[i + 1..i + 7].eq_ignore_ascii_case(b"script")
            && (i + 7 == len
                || bytes[i + 7].is_ascii_whitespace()
                || bytes[i + 7] == b'>'
                || bytes[i + 7] == b'/')
        {
            let open_tag_start = i;
            let mut tag_end = i + 7;
            let mut quote: u8 = 0;
            while tag_end < len {
                let c = bytes[tag_end];
                if quote != 0 {
                    if c == quote {
                        quote = 0;
                    }
                } else if c == b'"' || c == b'\'' {
                    quote = c;
                } else if c == b'>' {
                    break;
                }
                tag_end += 1;
            }
            if tag_end >= len {
                break;
            }

            let open_tag_str = &src[open_tag_start..=tag_end];
            if let Some(src_attr) = extract_tag_src_attr(open_tag_str) {
                let tag_line = count_newlines(&src[..open_tag_start]) + 1;
                external_src_imports.push(ImportSpec {
                    raw: src_attr,
                    kind: ImportKind::JsModule,
                    symbols: Vec::new(),
                    line: tag_line,
                });
            }

            // Self-closing `<script src="..." />`
            if open_tag_str.trim_end_matches('>').trim_end().ends_with('/') {
                i = tag_end + 1;
                continue;
            }

            let content_start = tag_end + 1;
            let mut close_pos = content_start;
            let mut found_close = None;
            while close_pos + 9 <= len {
                if bytes[close_pos] == b'<'
                    && bytes[close_pos + 1] == b'/'
                    && bytes[close_pos + 2..close_pos + 8].eq_ignore_ascii_case(b"script")
                    && (bytes[close_pos + 8] == b'>' || bytes[close_pos + 8].is_ascii_whitespace())
                {
                    found_close = Some(close_pos);
                    break;
                }
                close_pos += 1;
            }

            if let Some(content_end) = found_close {
                let line_offset = count_newlines(&src[..content_start]);
                blocks.push(ScriptBlock {
                    code: &src[content_start..content_end],
                    line_offset,
                });
                let mut after_close = content_end + 8;
                while after_close < len && bytes[after_close] != b'>' {
                    after_close += 1;
                }
                i = (after_close + 1).min(len);
                continue;
            } else {
                break;
            }
        }

        i += 1;
    }
}

fn extract_tag_src_attr(open_tag: &str) -> Option<String> {
    let bytes = open_tag.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i + 4 < len {
        if bytes[i].is_ascii_whitespace() && bytes[i + 1..i + 4].eq_ignore_ascii_case(b"src") {
            let mut j = i + 4;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'=' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    let start = j + 1;
                    let mut end = start;
                    while end < len && bytes[end] != q {
                        end += 1;
                    }
                    let val = open_tag[start..end].trim();
                    if !val.is_empty() && !val.starts_with("http://") && !val.starts_with("https://")
                    {
                        return Some(val.to_string());
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn count_newlines(s: &str) -> usize {
    s.bytes().filter(|&b| b == b'\n').count()
}
