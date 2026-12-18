// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use crate::c_analysis::{compute_preprocessor_guards, PreprocessorGuards};
use crate::lang::strip::{
    build_line_starts, is_ident_continue_byte, is_ident_start_byte, is_plain_ident, is_string_tok,
    lex_tokens, line_for_offset, strip_comments_and_strings, CommentStyle, StrippedSource, Token,
};
use crate::rust_js_analysis::{compute_js_env_guards, compute_rust_cfg_guards, RustCfgGuards};
use crate::walk::Language;

/// Maximum characters stored in [`SinkSite::detail`] so cached graphs and JSON responses stay compact.
const MAX_DETAIL_CHARS: usize = 96;

/// Classification of a concrete storage, state, network, process, memory, allocation, format, unsafe, eval, XSS, or environment boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SinkKind {
    DiskWrite,
    DiskRead,
    DbWrite,
    DbRead,
    MemoryStore,
    MemoryCopy,
    Allocation,
    FormatString,
    UnsafeOp,
    CodeEval,
    DomXss,
    NetworkWrite,
    NetworkRead,
    ProcessExec,
    EnvRead,
}

impl SinkKind {
    /// Canonical ordered list of all [`SinkKind`] variants.
    pub const ALL: &'static [SinkKind] = &[
        SinkKind::DiskWrite,
        SinkKind::DiskRead,
        SinkKind::DbWrite,
        SinkKind::DbRead,
        SinkKind::MemoryStore,
        SinkKind::MemoryCopy,
        SinkKind::Allocation,
        SinkKind::FormatString,
        SinkKind::UnsafeOp,
        SinkKind::CodeEval,
        SinkKind::DomXss,
        SinkKind::NetworkWrite,
        SinkKind::NetworkRead,
        SinkKind::ProcessExec,
        SinkKind::EnvRead,
    ];

    /// Canonical kebab-case identifier used in `.crew/graph.json` and `--json` output.
    pub fn as_str(self) -> &'static str {
        match self {
            SinkKind::DiskWrite => "disk-write",
            SinkKind::DiskRead => "disk-read",
            SinkKind::DbWrite => "db-write",
            SinkKind::DbRead => "db-read",
            SinkKind::MemoryStore => "memory-store",
            SinkKind::MemoryCopy => "memory-copy",
            SinkKind::Allocation => "allocation",
            SinkKind::FormatString => "format-string",
            SinkKind::UnsafeOp => "unsafe-op",
            SinkKind::CodeEval => "code-eval",
            SinkKind::DomXss => "dom-xss",
            SinkKind::NetworkWrite => "network-write",
            SinkKind::NetworkRead => "network-read",
            SinkKind::ProcessExec => "process-exec",
            SinkKind::EnvRead => "env-read",
        }
    }

    /// Parse a kebab-case or snake_case identifier into [`SinkKind`].
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disk-write" | "disk_write" | "diskwrite" => Some(SinkKind::DiskWrite),
            "disk-read" | "disk_read" | "diskread" => Some(SinkKind::DiskRead),
            "db-write" | "db_write" | "dbwrite" => Some(SinkKind::DbWrite),
            "db-read" | "db_read" | "dbread" => Some(SinkKind::DbRead),
            "memory-store" | "memory_store" | "memorystore" => Some(SinkKind::MemoryStore),
            "memory-copy" | "memory_copy" | "memorycopy" | "memory-write" | "memory_write"
            | "memcopy" | "memcpy" => Some(SinkKind::MemoryCopy),
            "allocation" | "alloc" | "memory-alloc" | "memory_alloc" | "heap-alloc" => {
                Some(SinkKind::Allocation)
            }
            "format-string" | "format_string" | "formatstring" | "format" | "fmt" => {
                Some(SinkKind::FormatString)
            }
            "unsafe-op" | "unsafe_op" | "unsafeop" | "unsafe" | "ffi" => Some(SinkKind::UnsafeOp),
            "code-eval" | "code_eval" | "codeeval" | "eval" | "code-exec" => {
                Some(SinkKind::CodeEval)
            }
            "dom-xss" | "dom_xss" | "domxss" | "xss" | "html-sink" | "dom-sink" => {
                Some(SinkKind::DomXss)
            }
            "network-write" | "network_write" | "networkwrite" => Some(SinkKind::NetworkWrite),
            "network-read" | "network_read" | "networkread" => Some(SinkKind::NetworkRead),
            "process-exec" | "process_exec" | "processexec" => Some(SinkKind::ProcessExec),
            "env-read" | "env_read" | "envread" => Some(SinkKind::EnvRead),
            _ => None,
        }
    }

    /// Parse a persisted schema identifier into [`SinkKind`].
    pub fn from_id(id: &str) -> Option<Self> {
        Self::parse(id)
    }

    /// Returns `true` when this boundary acts as an external data source (`env-read`, `disk-read`, `db-read`, `network-read`).
    pub fn is_source(self) -> bool {
        matches!(
            self,
            SinkKind::EnvRead | SinkKind::DiskRead | SinkKind::DbRead | SinkKind::NetworkRead
        )
    }

    /// Returns `true` when this boundary mutates state, storage, memory, allocations, format strings, unsafe/eval/DOM, network, or spawns a process.
    pub fn is_effect_sink(self) -> bool {
        matches!(
            self,
            SinkKind::DiskWrite
                | SinkKind::DbWrite
                | SinkKind::MemoryStore
                | SinkKind::MemoryCopy
                | SinkKind::Allocation
                | SinkKind::FormatString
                | SinkKind::UnsafeOp
                | SinkKind::CodeEval
                | SinkKind::DomXss
                | SinkKind::NetworkWrite
                | SinkKind::ProcessExec
        )
    }

    /// Returns `true` for high-priority security audit sinks across C/C++, Rust, and JS/TS.
    pub fn is_security_sink(self) -> bool {
        matches!(
            self,
            SinkKind::MemoryCopy
                | SinkKind::Allocation
                | SinkKind::FormatString
                | SinkKind::UnsafeOp
                | SinkKind::CodeEval
                | SinkKind::DomXss
                | SinkKind::ProcessExec
                | SinkKind::DiskWrite
                | SinkKind::DbWrite
        )
    }
}

/// Precision tag attached to detected sinks and cross-function flow edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FlowConfidence {
    /// Explicit local call or state mutation directly inside the function/file.
    Direct,
    /// Composed via cross-function parameter/call/return summary propagation.
    Summary,
    /// Pattern or lexical match (such as an SQL string literal or heuristic ORM/collection mutation).
    Heuristic,
}

impl FlowConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            FlowConfidence::Direct => "direct",
            FlowConfidence::Summary => "summary",
            FlowConfidence::Heuristic => "heuristic",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct" => Some(FlowConfidence::Direct),
            "summary" => Some(FlowConfidence::Summary),
            "heuristic" => Some(FlowConfidence::Heuristic),
            _ => None,
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Self::parse(id)
    }

    /// Combine two flow confidences along a multi-hop edge (`Heuristic` weakens `Summary`, which weakens `Direct`).
    pub fn compose(self, other: Self) -> Self {
        match (self, other) {
            (FlowConfidence::Heuristic, _) | (_, FlowConfidence::Heuristic) => {
                FlowConfidence::Heuristic
            }
            (FlowConfidence::Summary, _) | (_, FlowConfidence::Summary) => FlowConfidence::Summary,
            (FlowConfidence::Direct, FlowConfidence::Direct) => FlowConfidence::Direct,
        }
    }
}

/// Direction of cross-function dataflow traversal (`in`, `out`, or `both`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowDirection {
    /// Backward (`in`): upstream callers and data sources feeding into the symbol.
    In,
    /// Forward (`out`): downstream callees and terminal storage/network/process sinks reached from the symbol.
    Out,
    /// Both backward (`in`) and forward (`out`).
    #[default]
    Both,
}

impl FlowDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            FlowDirection::In => "in",
            FlowDirection::Out => "out",
            FlowDirection::Both => "both",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "in" | "backward" | "upstream" => Some(FlowDirection::In),
            "out" | "forward" | "downstream" => Some(FlowDirection::Out),
            "both" => Some(FlowDirection::Both),
            _ => None,
        }
    }
}

/// Concrete storage, in-memory state, memory-copy, allocation, format-string, network, process, or environment site in a source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkSite {
    pub file: String,
    pub function: Option<String>,
    pub line: usize,
    pub kind: SinkKind,
    pub api: String,
    pub confidence: FlowConfidence,
    pub detail: String,
    /// Active C/C++ `#ifdef`/`#ifndef`/`#if` guard condition at this sink line, if any.
    pub guard: Option<String>,
    /// True when a length/size/dest/format argument of this sink derives from an enclosing function parameter.
    pub length_from_param: bool,
    /// True when a dangerous argument of this sink derives from a local `network-read` source in the same function.
    pub source_tainted: bool,
    /// `(sink_arg_index, caller_param_index)` pairs showing which caller parameters flow into sink arguments.
    pub tainted_args: Vec<(usize, usize)>,
}

/// Outgoing call inside a [`FunctionSummary`] body with parameter-to-argument flow mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallFlow {
    pub callee: String,
    pub line: usize,
    /// Sorted `(callee_arg_index, caller_param_index)` pairs showing which caller parameter indices
    /// (or local variables derived from them via `1..N` local assignments) flow into `callee` arguments.
    pub arg_param_indices: Vec<(usize, usize)>,
    /// Sorted callee argument indices that directly carry inbound network/source taint from this function.
    pub source_tainted_args: Vec<usize>,
}

/// Lightweight lexical summary of a named function or method definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionSummary {
    pub file: String,
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    pub params: Vec<String>,
    pub calls: Vec<CallFlow>,
    pub sinks: Vec<SinkSite>,
    pub returns_params: Vec<usize>,
    pub mutates_state: Vec<String>,
    /// False for file-local / `static` C/C++ functions (cannot be called directly across TUs).
    pub exported: bool,
    /// Active C/C++ `#ifdef`/`#ifndef`/`#if` guard condition wrapping this function, if any.
    pub guard: Option<String>,
}

/// Extracted per-file function summaries and concrete sink/source sites.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDataflow {
    pub functions: Vec<FunctionSummary>,
    pub sinks: Vec<SinkSite>,
}

#[derive(Debug, Clone)]
struct RawFuncSpan {
    name: String,
    line: usize,
    end_line: usize,
    params: Vec<String>,
    body_start_byte: usize,
    body_end_byte: usize,
    body_tok_start: usize,
    body_tok_end: usize,
    is_expr_body: bool,
    exported: bool,
}

#[derive(Debug, Default)]
struct ModuleStateInfo {
    /// Definitely stateful module/package-level globals (`static mut`, `LazyLock`, `Mutex`, `new Map`, `let`, module dicts/maps).
    globals: BTreeSet<String>,
    /// Module-level object/array literals (`const CACHE = {}`) that only count as `MemoryStore` when mutated.
    candidate_collections: BTreeSet<String>,
    /// Top-level declaration sink sites (`function: None`).
    decl_sinks: Vec<SinkSite>,
}

enum LineGuards {
    C(PreprocessorGuards),
    RustJs(RustCfgGuards),
}

impl LineGuards {
    fn for_line(&self, line: usize) -> Option<&str> {
        match self {
            LineGuards::C(g) => g.for_line(line),
            LineGuards::RustJs(g) => g.for_line(line),
        }
    }
}

/// Extract [`FunctionSummary`] and [`SinkSite`] records from `src` for `language` without comment false positives.
pub fn analyze_file_dataflow(rel_path: &str, language: Language, src: &str) -> FileDataflow {
    let sfc_buf;
    let effective_src: &str = match language {
        Language::Vue | Language::Svelte => {
            sfc_buf = mask_sfc_to_script_only(src, false);
            &sfc_buf
        }
        Language::Astro => {
            sfc_buf = mask_sfc_to_script_only(src, true);
            &sfc_buf
        }
        _ => src,
    };

    let comment_style = comment_style_for_language(language);
    let stripped = strip_comments_and_strings(effective_src, comment_style);
    let line_starts = build_line_starts(&stripped.masked);
    let all_tokens = lex_tokens(&stripped);

    let code_tokens: Vec<Token<'_>> = all_tokens
        .iter()
        .copied()
        .filter(|t| t.text != "\n")
        .collect();

    let is_c_family = matches!(language, Language::C | Language::Cpp | Language::ObjC);
    let line_guards = if is_c_family {
        Some(LineGuards::C(compute_preprocessor_guards(
            rel_path,
            effective_src,
        )))
    } else if language == Language::Rust {
        Some(LineGuards::RustJs(compute_rust_cfg_guards(effective_src)))
    } else if is_js_like(language) {
        Some(LineGuards::RustJs(compute_js_env_guards(effective_src)))
    } else {
        None
    };

    let raw_funcs = if is_brace_scoped_language(language) {
        extract_brace_functions(&code_tokens, &line_starts, language)
    } else if language == Language::Python {
        extract_python_functions(&all_tokens, &code_tokens, effective_src, &line_starts)
    } else {
        Vec::new()
    };

    let func_index = FuncSpanIndex::new(&raw_funcs);

    let mod_state = detect_module_state(
        rel_path,
        language,
        &all_tokens,
        &code_tokens,
        effective_src,
        &line_starts,
        &func_index,
    );

    let mut all_sinks: Vec<SinkSite> = mod_state.decl_sinks;

    // 1. Concrete API call & environment sinks across non-comment tokens.
    let api_sinks = detect_api_sinks(
        rel_path,
        language,
        &code_tokens,
        &stripped,
        &line_starts,
        &func_index,
    );
    all_sinks.extend(api_sinks);

    // 2. SQL DML/DDL string literals from `stripped.literals` (never matches inside comments).
    let sql_sinks = detect_sql_literal_sinks(rel_path, &stripped, &func_index, &all_sinks);
    all_sinks.extend(sql_sinks);

    // Attach C `#ifdef`, Rust `#[cfg]`, or JS/TS env branch guards to all top-level/API/SQL sinks.
    if let Some(ref guards) = line_guards {
        for sink in &mut all_sinks {
            if sink.guard.is_none() {
                sink.guard = guards.for_line(sink.line).map(str::to_string);
            }
        }
    }

    // Pre-bucket module/API/SQL sinks by their innermost enclosing function index (`O(S log F)`).
    let mut sinks_by_fn: BTreeMap<usize, Vec<SinkSite>> = BTreeMap::new();
    for sink in &all_sinks {
        if let Some(enclosing_idx) = func_index.innermost_index_for_line(sink.line) {
            if sink.function.as_deref() == Some(raw_funcs[enclosing_idx].name.as_str()) {
                sinks_by_fn
                    .entry(enclosing_idx)
                    .or_default()
                    .push(sink.clone());
            }
        }
    }

    // 3. Build per-function summaries (intra-function taint, CallFlow, returns_params, mutates_state,
    //    VLA sinks, and taint annotation of security sinks across C, Rust, and JS/TS).
    let mut functions: Vec<FunctionSummary> = Vec::with_capacity(raw_funcs.len());
    let mut annotated_sinks_by_fn: Vec<SinkSite> = Vec::new();
    for (fn_idx, rf) in raw_funcs.iter().enumerate() {
        let mut fn_api_sinks = sinks_by_fn.remove(&fn_idx).unwrap_or_default();
        let mut summary = build_function_summary(
            rel_path,
            language,
            rf,
            fn_idx,
            &func_index,
            &code_tokens,
            &line_starts,
            &mod_state.globals,
            &mod_state.candidate_collections,
            &mut fn_api_sinks,
            line_guards.as_ref(),
        );
        for sink in &summary.sinks {
            all_sinks.push(sink.clone());
        }
        for sink in fn_api_sinks {
            annotated_sinks_by_fn.push(sink.clone());
            if !summary.sinks.iter().any(|s| {
                s.line == sink.line && s.kind == sink.kind && s.api == sink.api
            }) {
                summary.sinks.push(sink);
            }
        }
        normalize_sinks(&mut summary.sinks);
        functions.push(summary);
    }

    // Propagate taint annotations from `annotated_sinks_by_fn` back into `all_sinks`.
    if !annotated_sinks_by_fn.is_empty() {
        let mut ann_map: BTreeMap<(usize, SinkKind, String), (bool, bool, Vec<(usize, usize)>)> =
            BTreeMap::new();
        for s in annotated_sinks_by_fn {
            if s.length_from_param || s.source_tainted || !s.tainted_args.is_empty() {
                ann_map.insert(
                    (s.line, s.kind, s.api),
                    (s.length_from_param, s.source_tainted, s.tainted_args),
                );
            }
        }
        if !ann_map.is_empty() {
            for s in &mut all_sinks {
                if let Some((lfp, st, ta)) = ann_map.get(&(s.line, s.kind, s.api.clone())) {
                    s.length_from_param |= *lfp;
                    s.source_tainted |= *st;
                    for pair in ta {
                        if !s.tainted_args.contains(pair) {
                            s.tainted_args.push(*pair);
                        }
                    }
                    s.tainted_args.sort();
                }
            }
        }
    }

    functions.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.end_line.cmp(&b.end_line))
            .then_with(|| a.name.cmp(&b.name))
    });
    normalize_sinks(&mut all_sinks);

    FileDataflow {
        functions,
        sinks: all_sinks,
    }
}

/// Lightweight on-demand extraction of `(name, start_line, end_line)` function spans for a
/// pre-stripped source buffer (used by `match` when `graph-cache.json` is not hydrated).
pub(crate) fn extract_function_line_spans(
    language: Language,
    effective_src: &str,
    stripped: &StrippedSource,
    line_starts: &[usize],
) -> Vec<(String, usize, usize)> {
    let all_tokens = lex_tokens(stripped);
    let code_tokens: Vec<Token<'_>> = all_tokens
        .iter()
        .copied()
        .filter(|t| t.text != "\n")
        .collect();

    let raw_funcs = if is_brace_scoped_language(language) {
        extract_brace_functions(&code_tokens, line_starts, language)
    } else if language == Language::Python {
        extract_python_functions(&all_tokens, &code_tokens, effective_src, line_starts)
    } else {
        Vec::new()
    };

    raw_funcs
        .into_iter()
        .map(|f| (f.name, f.line, f.end_line))
        .collect()
}

pub(crate) fn comment_style_for_language(language: Language) -> CommentStyle {
    match language {
        Language::JavaScript
        | Language::TypeScript
        | Language::Vue
        | Language::Svelte
        | Language::Astro => CommentStyle::JsTs,
        Language::Rust => CommentStyle::Rust,
        Language::Python => CommentStyle::Python,
        Language::Go => CommentStyle::Go,
        Language::Java
        | Language::Kotlin
        | Language::Scala
        | Language::C
        | Language::Cpp
        | Language::ObjC
        | Language::CSharp
        | Language::Swift
        | Language::Dart
        | Language::Zig
        | Language::Protobuf => CommentStyle::CStyle,
        Language::Php | Language::Terraform => CommentStyle::CAndHash,
        Language::Ruby | Language::Elixir | Language::Shell => CommentStyle::Hash,
        Language::Lua => CommentStyle::Lua,
    }
}

fn is_brace_scoped_language(language: Language) -> bool {
    matches!(
        language,
        Language::Rust
            | Language::JavaScript
            | Language::TypeScript
            | Language::Vue
            | Language::Svelte
            | Language::Astro
            | Language::Go
            | Language::Java
            | Language::Kotlin
            | Language::Scala
            | Language::C
            | Language::Cpp
            | Language::ObjC
            | Language::CSharp
            | Language::Swift
            | Language::Dart
            | Language::Php
            | Language::Zig
    )
}

fn is_js_like(language: Language) -> bool {
    matches!(
        language,
        Language::JavaScript
            | Language::TypeScript
            | Language::Vue
            | Language::Svelte
            | Language::Astro
    )
}

/// Preserve exact byte offsets and `\n` positions for Vue/Svelte/Astro while masking template/HTML
/// bytes outside frontmatter and `<script>` blocks to `' '`.
pub(crate) fn mask_sfc_to_script_only(src: &str, allow_frontmatter: bool) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = vec![b' '; len];
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            out[idx] = b'\n';
        }
    }

    let mut cursor = 0usize;
    if allow_frontmatter {
        let stripped_bom = src.strip_prefix('\u{feff}').unwrap_or(src);
        let bom_len = len - stripped_bom.len();
        let mut off = bom_len;
        for raw_line in src[bom_len..].split_inclusive('\n') {
            let trimmed = raw_line.trim_end_matches(['\r', '\n']).trim();
            if trimmed.is_empty() {
                off += raw_line.len();
                continue;
            }
            if trimmed == "---" {
                let code_start = off + raw_line.len();
                let mut inner_off = code_start;
                for inner_line in src[code_start..].split_inclusive('\n') {
                    let inner_trim = inner_line.trim_end_matches(['\r', '\n']).trim();
                    if inner_trim == "---" {
                        out[code_start..inner_off].copy_from_slice(&bytes[code_start..inner_off]);
                        cursor = inner_off + inner_line.len();
                        break;
                    }
                    inner_off += inner_line.len();
                }
            }
            break;
        }
    }

    let mut i = cursor;
    while i < len {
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
            let open_start = i;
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
            let open_tag = &src[open_start..=tag_end];
            if open_tag.trim_end_matches('>').trim_end().ends_with('/') {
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
                out[content_start..content_end]
                    .copy_from_slice(&bytes[content_start..content_end]);
                let mut after_close = content_end + 8;
                while after_close < len && bytes[after_close] != b'>' {
                    after_close += 1;
                }
                i = (after_close + 1).min(len);
                continue;
            }
            break;
        }
        i += 1;
    }

    String::from_utf8(out)
        .unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned())
}

fn is_var_ident(s: &str, language: Language) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if language == Language::Php {
        if bytes[0] == b'$' {
            return bytes.len() > 1 && is_plain_ident(&s[1..]);
        }
        return is_plain_ident(s);
    }
    if is_js_like(language) {
        return is_ident_start_byte(bytes[0])
            && bytes[1..].iter().all(|&b| is_ident_continue_byte(b));
    }
    is_plain_ident(s)
}

fn is_control_or_non_fn_keyword(s: &str) -> bool {
    matches!(
        s,
        "if"
            | "else"
            | "elif"
            | "elsif"
            | "for"
            | "foreach"
            | "while"
            | "loop"
            | "match"
            | "switch"
            | "case"
            | "catch"
            | "except"
            | "try"
            | "finally"
            | "return"
            | "throw"
            | "raise"
            | "yield"
            | "await"
            | "async"
            | "typeof"
            | "instanceof"
            | "sizeof"
            | "alignof"
            | "_Alignof"
            | "decltype"
            | "defined"
            | "offsetof"
            | "_Static_assert"
            | "__attribute__"
            | "__typeof__"
            | "__has_builtin"
            | "__has_attribute"
            | "__has_feature"
            | "__has_include"
            | "nameof"
            | "delete"
            | "void"
            | "new"
            | "super"
            | "this"
            | "self"
            | "Self"
            | "fn"
            | "func"
            | "function"
            | "fun"
            | "def"
            | "class"
            | "struct"
            | "enum"
            | "trait"
            | "interface"
            | "impl"
            | "type"
            | "mod"
            | "module"
            | "namespace"
            | "package"
            | "use"
            | "import"
            | "export"
            | "from"
            | "where"
            | "with"
            | "using"
            | "lock"
            | "synchronized"
            | "fixed"
            | "checked"
            | "unchecked"
            | "unsafe"
            | "const"
            | "static"
            | "let"
            | "var"
            | "val"
            | "mut"
            | "pub"
            | "public"
            | "private"
            | "protected"
            | "internal"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
    )
}

struct DelimMaps {
    close_paren: Vec<Option<usize>>,
    close_brace: Vec<Option<usize>>,
    close_bracket: Vec<Option<usize>>,
    brace_depth: Vec<usize>,
}

fn build_delim_maps(toks: &[Token<'_>]) -> DelimMaps {
    let n = toks.len();
    let mut close_paren = vec![None; n];
    let mut close_brace = vec![None; n];
    let mut close_bracket = vec![None; n];
    let mut brace_depth = vec![0usize; n];

    let mut p_stack = Vec::new();
    let mut b_stack = Vec::new();
    let mut k_stack = Vec::new();

    for (idx, tok) in toks.iter().enumerate() {
        brace_depth[idx] = b_stack.len();
        match tok.text {
            "(" => p_stack.push(idx),
            ")" => {
                if let Some(open) = p_stack.pop() {
                    close_paren[open] = Some(idx);
                }
            }
            "{" => b_stack.push(idx),
            "}" => {
                if let Some(open) = b_stack.pop() {
                    close_brace[open] = Some(idx);
                }
            }
            "[" => k_stack.push(idx),
            "]" => {
                if let Some(open) = k_stack.pop() {
                    close_bracket[open] = Some(idx);
                }
            }
            _ => {}
        }
    }

    DelimMaps {
        close_paren,
        close_brace,
        close_bracket,
        brace_depth,
    }
}

/// Skip balanced `< ... >` generic parameter lists, ignoring `->` and `=>` arrows.
fn skip_angle_generics(toks: &[Token<'_>], start: usize) -> Option<usize> {
    if start >= toks.len() || toks[start].text != "<" {
        return Some(start);
    }
    let mut depth = 1usize;
    let mut j = start + 1;
    let limit = (start + 128).min(toks.len());
    while j < limit && depth > 0 {
        let t = toks[j].text;
        let prev = toks[j - 1].text;
        if t == "<" {
            depth += 1;
        } else if t == ">" && prev != "-" && prev != "=" {
            depth -= 1;
        } else if t == ";" || t == "{" || t == "}" {
            return None;
        }
        j += 1;
    }
    if depth == 0 {
        Some(j)
    } else {
        None
    }
}

/// Locate the opening `{` of a function body starting at `after_params`, failing if `;` appears first.
fn find_body_open_brace(
    toks: &[Token<'_>],
    delims: &DelimMaps,
    mut j: usize,
) -> Option<usize> {
    let limit = (j + 128).min(toks.len());
    while j < limit {
        match toks[j].text {
            "{" => return Some(j),
            ";" | "}" => return None,
            "(" => {
                j = delims.close_paren[j]? + 1;
            }
            "[" => {
                j = delims.close_bracket[j]? + 1;
            }
            "<" => {
                if let Some(next_j) = skip_angle_generics(toks, j) {
                    j = next_j;
                } else {
                    j += 1;
                }
            }
            _ => j += 1,
        }
    }
    None
}

fn find_expr_body_end(toks: &[Token<'_>], delims: &DelimMaps, mut j: usize) -> usize {
    while j < toks.len() {
        match toks[j].text {
            ";" | "}" => return j,
            "(" => {
                if let Some(c) = delims.close_paren[j] {
                    j = c + 1;
                } else {
                    j += 1;
                }
            }
            "[" => {
                if let Some(c) = delims.close_bracket[j] {
                    j = c + 1;
                } else {
                    j += 1;
                }
            }
            "{" => {
                if let Some(c) = delims.close_brace[j] {
                    j = c + 1;
                } else {
                    j += 1;
                }
            }
            _ => j += 1,
        }
    }
    toks.len()
}

fn extract_brace_functions(
    toks: &[Token<'_>],
    line_starts: &[usize],
    language: Language,
) -> Vec<RawFuncSpan> {
    let delims = build_delim_maps(toks);
    let mut out: Vec<RawFuncSpan> = Vec::new();
    let mut class_body_braces: BTreeSet<usize> = BTreeSet::new();
    let mut trait_impl_braces: BTreeSet<usize> = BTreeSet::new();
    let mut exported_class_braces: BTreeSet<usize> = BTreeSet::new();
    let mut active_fn_ends: Vec<usize> = Vec::new();

    for (idx, tok) in toks.iter().enumerate() {
        if matches!(
            tok.text,
            "class" | "struct" | "impl" | "trait" | "interface" | "object" | "extension"
        ) {
            let mut k = idx + 1;
            let limit = (idx + 48).min(toks.len());
            let mut saw_for = false;
            let mut angle_depth = 0usize;
            while k < limit {
                if toks[k].text == "<" {
                    angle_depth += 1;
                } else if toks[k].text == ">" {
                    angle_depth = angle_depth.saturating_sub(1);
                } else if tok.text == "impl" && angle_depth == 0 && toks[k].text == "for" {
                    saw_for = true;
                }
                if toks[k].text == "{" {
                    class_body_braces.insert(k);
                    if saw_for {
                        trait_impl_braces.insert(k);
                    }
                    if is_js_like(language)
                        && tok.text == "class"
                        && decl_has_js_export_before(toks, idx)
                    {
                        exported_class_braces.insert(k);
                    }
                    break;
                }
                if toks[k].text == ";" {
                    break;
                }
                k += 1;
            }
        }
    }

    let mut enclosing_brace_open = vec![None; toks.len()];
    let mut b_stack: Vec<usize> = Vec::new();
    for (idx, tok) in toks.iter().enumerate() {
        enclosing_brace_open[idx] = b_stack.last().copied();
        if tok.text == "{" {
            b_stack.push(idx);
        } else if tok.text == "}" {
            b_stack.pop();
        }
    }

    let mut i = 0usize;
    while i < toks.len() {
        while let Some(&end_idx) = active_fn_ends.last() {
            if i > end_idx {
                active_fn_ends.pop();
            } else {
                break;
            }
        }
        let inside_fn_body = !active_fn_ends.is_empty();
        let t = toks[i].text;

        // 1. Rust & Zig `fn <name>`
        if t == "fn" && matches!(language, Language::Rust | Language::Zig) {
            let mut name_idx = i + 1;
            // Handle Rust raw identifier `r#foo` tokenized as `r`, `#`, `foo`.
            if language == Language::Rust
                && name_idx + 2 < toks.len()
                && toks[name_idx].text == "r"
                && toks[name_idx + 1].text == "#"
                && is_plain_ident(toks[name_idx + 2].text)
            {
                name_idx += 2;
            }
            if name_idx < toks.len() && is_plain_ident(toks[name_idx].text) {
                let name = toks[name_idx].text.to_string();
                if let Some(p_idx) = skip_angle_generics(toks, name_idx + 1) {
                    if p_idx < toks.len() && toks[p_idx].text == "(" {
                        if let Some(close_p) = delims.close_paren[p_idx] {
                            if let Some(open_b) =
                                find_body_open_brace(toks, &delims, close_p + 1)
                            {
                                if let Some(close_b) = delims.close_brace[open_b] {
                                    let params =
                                        extract_param_names(&toks[p_idx + 1..close_p], language);
                                    let exported = if language == Language::Rust {
                                        decl_has_rust_pub_or_export_before(toks, i)
                                            || enclosing_brace_open[i]
                                                .is_some_and(|b| trait_impl_braces.contains(&b))
                                    } else {
                                        true
                                    };
                                    let pushed_idx = out.len();
                                    push_brace_func(
                                        &mut out,
                                        &mut active_fn_ends,
                                        toks,
                                        line_starts,
                                        name,
                                        i,
                                        params,
                                        open_b,
                                        close_b,
                                    );
                                    out[pushed_idx].exported = exported;
                                    i = open_b + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Go & Swift `func`
        if t == "func" && matches!(language, Language::Go | Language::Swift) {
            let mut j = i + 1;
            if language == Language::Go && j < toks.len() && toks[j].text == "(" {
                if let Some(after_recv) = delims.close_paren[j] {
                    j = after_recv + 1;
                }
            }
            if j < toks.len()
                && is_plain_ident(toks[j].text)
                && !is_control_or_non_fn_keyword(toks[j].text)
            {
                let name = toks[j].text.to_string();
                let mut p_idx = j + 1;
                if language == Language::Go && p_idx < toks.len() && toks[p_idx].text == "[" {
                    if let Some(close_k) = delims.close_bracket[p_idx] {
                        p_idx = close_k + 1;
                    }
                } else if language == Language::Swift {
                    if let Some(after_g) = skip_angle_generics(toks, p_idx) {
                        p_idx = after_g;
                    }
                }
                if p_idx < toks.len() && toks[p_idx].text == "(" {
                    if let Some(close_p) = delims.close_paren[p_idx] {
                        if let Some(open_b) = find_body_open_brace(toks, &delims, close_p + 1) {
                            if let Some(close_b) = delims.close_brace[open_b] {
                                let params =
                                    extract_param_names(&toks[p_idx + 1..close_p], language);
                                push_brace_func(
                                    &mut out,
                                    &mut active_fn_ends,
                                    toks,
                                    line_starts,
                                    name,
                                    i,
                                    params,
                                    open_b,
                                    close_b,
                                );
                                i = open_b + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 3. JS/TS/SFC & PHP `function`
        if t == "function" && (is_js_like(language) || language == Language::Php) {
            let mut j = i + 1;
            if j < toks.len() && (toks[j].text == "*" || toks[j].text == "&") {
                j += 1;
            }
            if j < toks.len()
                && is_var_ident(toks[j].text, language)
                && !is_control_or_non_fn_keyword(toks[j].text)
            {
                let name = toks[j].text.to_string();
                let p_opt = skip_angle_generics(toks, j + 1);
                if let Some(p_idx) = p_opt {
                    if p_idx < toks.len() && toks[p_idx].text == "(" {
                        if let Some(close_p) = delims.close_paren[p_idx] {
                            if let Some(open_b) =
                                find_body_open_brace(toks, &delims, close_p + 1)
                            {
                                if let Some(close_b) = delims.close_brace[open_b] {
                                    let params =
                                        extract_param_names(&toks[p_idx + 1..close_p], language);
                                    let exported = if is_js_like(language) {
                                        decl_has_js_export_before(toks, i)
                                    } else {
                                        true
                                    };
                                    let pushed_idx = out.len();
                                    push_brace_func(
                                        &mut out,
                                        &mut active_fn_ends,
                                        toks,
                                        line_starts,
                                        name,
                                        i,
                                        params,
                                        open_b,
                                        close_b,
                                    );
                                    out[pushed_idx].exported = exported;
                                    i = open_b + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Kotlin `fun` & Scala `def`
        if (t == "fun" && language == Language::Kotlin)
            || (t == "def" && language == Language::Scala)
        {
            let mut j = i + 1;
            if let Some(after_g) = skip_angle_generics(toks, j) {
                j = after_g;
            }
            if j + 2 < toks.len()
                && is_plain_ident(toks[j].text)
                && toks[j + 1].text == "."
                && is_plain_ident(toks[j + 2].text)
            {
                j += 2;
            }
            if j < toks.len() && is_plain_ident(toks[j].text) {
                let name = toks[j].text.to_string();
                let mut p_idx = j + 1;
                if p_idx < toks.len() && toks[p_idx].text == "[" {
                    if let Some(ck) = delims.close_bracket[p_idx] {
                        p_idx = ck + 1;
                    }
                } else if let Some(after_g) = skip_angle_generics(toks, p_idx) {
                    p_idx = after_g;
                }
                let (params, after_params) = if p_idx < toks.len() && toks[p_idx].text == "(" {
                    if let Some(close_p) = delims.close_paren[p_idx] {
                        (
                            extract_param_names(&toks[p_idx + 1..close_p], language),
                            close_p + 1,
                        )
                    } else {
                        (Vec::new(), p_idx + 1)
                    }
                } else {
                    (Vec::new(), p_idx)
                };
                if let Some(open_b) = find_body_open_brace(toks, &delims, after_params) {
                    if let Some(close_b) = delims.close_brace[open_b] {
                        push_brace_func(
                            &mut out,
                            &mut active_fn_ends,
                            toks,
                            line_starts,
                            name,
                            i,
                            params,
                            open_b,
                            close_b,
                        );
                        i = open_b + 1;
                        continue;
                    }
                }
            }
        }

        // 5. JS/TS arrow functions & assigned function expressions:
        //    `const|let|var name [: Type] = [async] (...) => ...` or `exports.name = (...) => ...`
        if is_js_like(language) {
            if let Some((decl_idx, name, rhs_idx)) = match_js_assigned_fn_lhs(toks, &delims, i) {
                if let Some((params, body_start, body_end, is_expr, next_cursor)) =
                    match_js_assigned_fn_rhs(toks, &delims, rhs_idx, language)
                {
                    if body_start <= body_end && body_start < toks.len() {
                        let start_line = line_for_offset(line_starts, toks[decl_idx].start);
                        let end_tok = body_end.min(toks.len() - 1);
                        let end_line =
                            line_for_offset(line_starts, toks[end_tok].start).max(start_line);
                        let body_start_byte = toks[body_start].start;
                        let body_end_byte = toks[end_tok].start + toks[end_tok].text.len();
                        let exported = decl_has_js_export_before(toks, decl_idx)
                            || (decl_idx >= 2
                                && toks[decl_idx - 1].text == "."
                                && matches!(toks[decl_idx - 2].text, "exports" | "module"));
                        out.push(RawFuncSpan {
                            name,
                            line: start_line,
                            end_line,
                            params,
                            body_start_byte,
                            body_end_byte,
                            body_tok_start: body_start,
                            body_tok_end: body_end,
                            is_expr_body: is_expr,
                            exported,
                        });
                        active_fn_ends.push(body_end);
                        i = next_cursor;
                        continue;
                    }
                }
            }
        }

        // 6. JS/TS class methods (`class Foo { async save(x) { ... } }`)
        if is_js_like(language)
            && !inside_fn_body
            && enclosing_brace_open[i].is_some_and(|b| class_body_braces.contains(&b))
            && is_var_ident(t, language)
            && !is_control_or_non_fn_keyword(t)
            && !matches!(t, "readonly" | "declare" | "abstract" | "override" | "get" | "set")
        {
            let prev = if i > 0 { toks[i - 1].text } else { "" };
            if !matches!(prev, "." | "=" | ":") {
                if let Some(p_idx) = skip_angle_generics(toks, i + 1) {
                    if p_idx < toks.len() && toks[p_idx].text == "(" {
                        if let Some(close_p) = delims.close_paren[p_idx] {
                            if let Some(open_b) =
                                find_body_open_brace(toks, &delims, close_p + 1)
                            {
                                if let Some(close_b) = delims.close_brace[open_b] {
                                    let params =
                                        extract_param_names(&toks[p_idx + 1..close_p], language);
                                    let exported = enclosing_brace_open[i]
                                        .is_some_and(|b| exported_class_braces.contains(&b));
                                    let pushed_idx = out.len();
                                    push_brace_func(
                                        &mut out,
                                        &mut active_fn_ends,
                                        toks,
                                        line_starts,
                                        t.to_string(),
                                        i,
                                        params,
                                        open_b,
                                        close_b,
                                    );
                                    out[pushed_idx].exported = exported;
                                    i = open_b + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 7. C / C++ / ObjC / Java / C# / Dart typed function & method declarations
        if !inside_fn_body
            && matches!(
                language,
                Language::Java
                    | Language::CSharp
                    | Language::C
                    | Language::Cpp
                    | Language::ObjC
                    | Language::Dart
            )
            && is_plain_ident(t)
            && !is_control_or_non_fn_keyword(t)
            && i > 0
        {
            let is_c_like = matches!(language, Language::C | Language::Cpp | Language::ObjC);
            if is_c_like && is_on_preprocessor_directive_line(toks, line_starts, i) {
                i += 1;
                continue;
            }
            let prev = toks[i - 1].text;
            let looks_like_decl_prefix = is_plain_ident(prev)
                || matches!(prev, ">" | "]" | "*" | "&" | "?" | ":");
            if looks_like_decl_prefix {
                if let Some(p_idx) = skip_angle_generics(toks, i + 1) {
                    if p_idx < toks.len() && toks[p_idx].text == "(" {
                        if let Some(close_p) = delims.close_paren[p_idx] {
                            if let Some(open_b) =
                                find_body_open_brace(toks, &delims, close_p + 1)
                            {
                                if let Some(close_b) = delims.close_brace[open_b] {
                                    let params =
                                        extract_param_names(&toks[p_idx + 1..close_p], language);
                                    let exported = if is_c_like {
                                        !decl_has_static_before(toks, i)
                                    } else {
                                        true
                                    };
                                    let pushed_idx = out.len();
                                    push_brace_func(
                                        &mut out,
                                        &mut active_fn_ends,
                                        toks,
                                        line_starts,
                                        t.to_string(),
                                        i,
                                        params,
                                        open_b,
                                        close_b,
                                    );
                                    out[pushed_idx].exported = exported;

                                    // Handle `#if ... int alt_main(...) #else int main(...) #endif {`
                                    if is_c_like && open_b > close_p + 2 {
                                        let between = &toks[close_p + 1..open_b];
                                        if between.iter().any(|bt| bt.text == "#") {
                                            let mut alt = close_p + 1;
                                            while alt + 2 < open_b {
                                                let at = toks[alt].text;
                                                if is_plain_ident(at)
                                                    && !is_control_or_non_fn_keyword(at)
                                                    && !matches!(
                                                        at,
                                                        "if" | "ifdef"
                                                            | "ifndef"
                                                            | "elif"
                                                            | "else"
                                                            | "endif"
                                                            | "defined"
                                                            | "__attribute__"
                                                    )
                                                    && toks[alt + 1].text == "("
                                                {
                                                    if let Some(alt_close_p) =
                                                        delims.close_paren[alt + 1]
                                                    {
                                                        if alt_close_p < open_b && at != t {
                                                            let alt_params = extract_param_names(
                                                                &toks[alt + 2..alt_close_p],
                                                                language,
                                                            );
                                                            let alt_exp =
                                                                !decl_has_static_before(toks, alt);
                                                            let alt_idx = out.len();
                                                            push_brace_func(
                                                                &mut out,
                                                                &mut active_fn_ends,
                                                                toks,
                                                                line_starts,
                                                                at.to_string(),
                                                                alt,
                                                                alt_params,
                                                                open_b,
                                                                close_b,
                                                            );
                                                            out[alt_idx].exported = alt_exp;
                                                            break;
                                                        }
                                                    }
                                                }
                                                alt += 1;
                                            }
                                        }
                                    }

                                    i = open_b + 1;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
        }

        i += 1;
    }

    // Reconcile JS/TS bottom-of-file exports (`export { foo, bar }`, `export default foo`,
    // `module.exports = { foo }`, `module.exports = foo`, `exports.foo = bar`).
    if is_js_like(language) && !out.is_empty() {
        let mut exported_names: BTreeSet<&str> = BTreeSet::new();
        let mut j = 0usize;
        while j < toks.len() {
            if toks[j].text == "export" {
                if toks.get(j + 1).map(|t| t.text) == Some("{") {
                    if let Some(cb) = delims.close_brace[j + 1] {
                        for tok in &toks[j + 2..cb] {
                            if is_var_ident(tok.text, language)
                                && tok.text != "as"
                                && tok.text != "default"
                            {
                                exported_names.insert(tok.text);
                            }
                        }
                        j = cb + 1;
                        continue;
                    }
                } else if toks.get(j + 1).map(|t| t.text) == Some("default") {
                    if let Some(nt) = toks.get(j + 2) {
                        if is_var_ident(nt.text, language) && !is_control_or_non_fn_keyword(nt.text)
                        {
                            exported_names.insert(nt.text);
                        }
                    }
                }
            } else if toks[j].text == "exports"
                && toks.get(j + 1).map(|t| t.text) == Some("=")
            {
                if toks.get(j + 2).map(|t| t.text) == Some("{") {
                    if let Some(cb) = delims.close_brace[j + 2] {
                        for tok in &toks[j + 3..cb] {
                            if is_var_ident(tok.text, language) {
                                exported_names.insert(tok.text);
                            }
                        }
                        j = cb + 1;
                        continue;
                    }
                } else if let Some(nt) = toks.get(j + 2) {
                    if is_var_ident(nt.text, language) && !is_control_or_non_fn_keyword(nt.text) {
                        exported_names.insert(nt.text);
                    }
                }
            } else if toks[j].text == "exports"
                && toks.get(j + 1).map(|t| t.text) == Some(".")
                && toks.get(j + 3).map(|t| t.text) == Some("=")
            {
                if let Some(nt) = toks.get(j + 4) {
                    if is_var_ident(nt.text, language) && !is_control_or_non_fn_keyword(nt.text) {
                        exported_names.insert(nt.text);
                    }
                }
            }
            j += 1;
        }
        if !exported_names.is_empty() {
            for f in &mut out {
                if exported_names.contains(f.name.as_str()) {
                    f.exported = true;
                }
            }
        }
    }

    let _ = delims.brace_depth;
    out
}

fn decl_has_rust_pub_or_export_before(toks: &[Token<'_>], fn_idx: usize) -> bool {
    let mut k = fn_idx;
    let floor = fn_idx.saturating_sub(14);
    let mut paren_depth = 0usize;
    while k > floor {
        k -= 1;
        let t = toks[k].text;
        match t {
            ")" => {
                paren_depth += 1;
                continue;
            }
            "(" => {
                paren_depth = paren_depth.saturating_sub(1);
                continue;
            }
            _ if paren_depth > 0 => continue,
            ";" | "{" | "}" => break,
            "pub" => return true,
            "async" | "unsafe" | "const" | "extern" => continue,
            s if is_string_tok(s) => continue,
            "]" => {
                let mut attr_k = k;
                let attr_floor = k.saturating_sub(10);
                while attr_k > attr_floor {
                    attr_k -= 1;
                    if matches!(
                        toks[attr_k].text,
                        "no_mangle" | "export_name" | "wasm_bindgen" | "pyfunction" | "napi"
                    ) {
                        return true;
                    }
                    if toks[attr_k].text == "[" {
                        k = attr_k;
                        break;
                    }
                }
            }
            "#" => continue,
            _ => break,
        }
    }
    false
}

fn decl_has_js_export_before(toks: &[Token<'_>], decl_idx: usize) -> bool {
    let mut k = decl_idx;
    let floor = decl_idx.saturating_sub(6);
    while k > floor {
        k -= 1;
        match toks[k].text {
            "export" => return true,
            "default" | "async" | "declare" | "abstract" | "const" | "let" | "var" => continue,
            _ => break,
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn push_brace_func(
    out: &mut Vec<RawFuncSpan>,
    active_fn_ends: &mut Vec<usize>,
    toks: &[Token<'_>],
    line_starts: &[usize],
    name: String,
    decl_idx: usize,
    params: Vec<String>,
    open_b: usize,
    close_b: usize,
) {
    let line = line_for_offset(line_starts, toks[decl_idx].start);
    let end_line = line_for_offset(line_starts, toks[close_b].start).max(line);
    let body_start_byte = toks[open_b].start;
    let body_end_byte = toks[close_b].start + toks[close_b].text.len();
    out.push(RawFuncSpan {
        name,
        line,
        end_line,
        params,
        body_start_byte,
        body_end_byte,
        body_tok_start: open_b + 1,
        body_tok_end: close_b,
        is_expr_body: false,
        exported: true,
    });
    active_fn_ends.push(close_b);
}

fn is_on_preprocessor_directive_line(toks: &[Token<'_>], line_starts: &[usize], idx: usize) -> bool {
    let cur_line = line_for_offset(line_starts, toks[idx].start);
    let mut k = idx;
    while k > 0 {
        k -= 1;
        let ln = line_for_offset(line_starts, toks[k].start);
        if ln < cur_line {
            break;
        }
        if toks[k].text == "#" {
            return true;
        }
    }
    false
}

fn decl_has_static_before(toks: &[Token<'_>], ident_idx: usize) -> bool {
    let mut k = ident_idx;
    let floor = ident_idx.saturating_sub(12);
    while k > floor {
        k -= 1;
        let t = toks[k].text;
        if matches!(t, ";" | "{" | "}" | "#") {
            break;
        }
        if t == "static" {
            return true;
        }
    }
    false
}

fn match_js_assigned_fn_lhs(
    toks: &[Token<'_>],
    delims: &DelimMaps,
    i: usize,
) -> Option<(usize, String, usize)> {
    // `(const|let|var) <name> [: Type] =`
    if matches!(toks[i].text, "const" | "let" | "var")
        && i + 2 < toks.len()
        && is_var_ident(toks[i + 1].text, Language::TypeScript)
        && !is_control_or_non_fn_keyword(toks[i + 1].text)
    {
        let name = toks[i + 1].text.to_string();
        let mut j = i + 2;
        if j < toks.len() && toks[j].text == ":" {
            j += 1;
            let limit = (j + 48).min(toks.len());
            while j < limit && toks[j].text != "=" && toks[j].text != ";" {
                match toks[j].text {
                    "(" => j = delims.close_paren[j]? + 1,
                    "[" => j = delims.close_bracket[j]? + 1,
                    "{" => j = delims.close_brace[j]? + 1,
                    "<" => j = skip_angle_generics(toks, j).unwrap_or(j + 1),
                    _ => j += 1,
                }
            }
        }
        if j < toks.len()
            && toks[j].text == "="
            && (j + 1 >= toks.len() || (toks[j + 1].text != "=" && toks[j + 1].text != ">"))
        {
            return Some((i, name, j + 1));
        }
    }

    // `exports.<name> =` or `module.exports.<name> =`
    if toks[i].text == "exports"
        && i + 3 < toks.len()
        && toks[i + 1].text == "."
        && is_var_ident(toks[i + 2].text, Language::JavaScript)
        && toks[i + 3].text == "="
        && (i + 4 >= toks.len() || toks[i + 4].text != "=")
    {
        return Some((i, toks[i + 2].text.to_string(), i + 4));
    }

    None
}

fn match_js_assigned_fn_rhs(
    toks: &[Token<'_>],
    delims: &DelimMaps,
    mut j: usize,
    language: Language,
) -> Option<(Vec<String>, usize, usize, bool, usize)> {
    if j >= toks.len() {
        return None;
    }
    if toks[j].text == "async" {
        j += 1;
    }
    if j >= toks.len() {
        return None;
    }

    // `function [*] [optName] [<...>] ( <params> ) [: Ret] { <body> }`
    if toks[j].text == "function" {
        j += 1;
        if j < toks.len() && toks[j].text == "*" {
            j += 1;
        }
        if j < toks.len() && is_var_ident(toks[j].text, language) {
            j += 1;
        }
        j = skip_angle_generics(toks, j)?;
        if j < toks.len() && toks[j].text == "(" {
            let close_p = delims.close_paren[j]?;
            let open_b = find_body_open_brace(toks, delims, close_p + 1)?;
            let close_b = delims.close_brace[open_b]?;
            let params = extract_param_names(&toks[j + 1..close_p], language);
            return Some((params, open_b + 1, close_b, false, open_b + 1));
        }
        return None;
    }

    // `[<...>] ( <params> ) [: Ret] => ( { <body> } | <expr> )`
    let after_gen = skip_angle_generics(toks, j).unwrap_or(j);
    if after_gen < toks.len() && toks[after_gen].text == "(" {
        let close_p = delims.close_paren[after_gen]?;
        let params = extract_param_names(&toks[after_gen + 1..close_p], language);
        let mut k = close_p + 1;
        if k < toks.len() && toks[k].text == ":" {
            k += 1;
            let limit = (k + 48).min(toks.len());
            while k < limit {
                if k + 1 < toks.len() && toks[k].text == "=" && toks[k + 1].text == ">" {
                    break;
                }
                if toks[k].text == ";" {
                    return None;
                }
                match toks[k].text {
                    "(" => k = delims.close_paren[k]? + 1,
                    "[" => k = delims.close_bracket[k]? + 1,
                    "{" => k = delims.close_brace[k]? + 1,
                    _ => k += 1,
                }
            }
        }
        if k + 1 < toks.len() && toks[k].text == "=" && toks[k + 1].text == ">" {
            let body_head = k + 2;
            if body_head < toks.len() && toks[body_head].text == "{" {
                let close_b = delims.close_brace[body_head]?;
                return Some((params, body_head + 1, close_b, false, body_head + 1));
            } else if body_head < toks.len() {
                let expr_end = find_expr_body_end(toks, delims, body_head);
                if expr_end > body_head {
                    return Some((params, body_head, expr_end, true, body_head));
                }
            }
        }
        return None;
    }

    // `<param> => ( { <body> } | <expr> )`
    if j + 2 < toks.len()
        && is_var_ident(toks[j].text, language)
        && !is_control_or_non_fn_keyword(toks[j].text)
        && toks[j + 1].text == "="
        && toks[j + 2].text == ">"
    {
        let params = vec![toks[j].text.to_string()];
        let body_head = j + 3;
        if body_head < toks.len() && toks[body_head].text == "{" {
            let close_b = delims.close_brace[body_head]?;
            return Some((params, body_head + 1, close_b, false, body_head + 1));
        } else if body_head < toks.len() {
            let expr_end = find_expr_body_end(toks, delims, body_head);
            if expr_end > body_head {
                return Some((params, body_head, expr_end, true, body_head));
            }
        }
    }

    None
}

/// Split parameter tokens on top-level `,` and extract positional parameter identifiers
/// (omitting leading receiver `self` / `cls` / TS `this` so `params[0]` aligns with `call(arg0)`).
fn extract_param_names(param_toks: &[Token<'_>], language: Language) -> Vec<String> {
    if param_toks.is_empty() {
        return Vec::new();
    }

    let segments = split_top_level_commas(param_toks);
    if language == Language::Go {
        return extract_go_params(&segments);
    }

    let mut params = Vec::with_capacity(segments.len());
    for (seg_idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        // Python `*` or `/` positional/keyword separator markers
        if language == Language::Python && seg.len() == 1 && matches!(seg[0].text, "*" | "/") {
            continue;
        }

        let extracted = extract_single_param_name(seg, language);
        if seg_idx == 0 {
            if let Some(ref name) = extracted {
                if matches!(name.as_str(), "self" | "cls" | "this") {
                    continue;
                }
            } else if seg.iter().any(|t| t.text == "self") {
                continue;
            }
        }
        params.push(extracted.unwrap_or_else(|| "_".to_string()));
    }
    params
}

fn extract_go_params(segments: &[&[Token<'_>]]) -> Vec<String> {
    let has_named = segments.iter().any(|seg| {
        seg.len() >= 2
            && is_plain_ident(seg[0].text)
            && !matches!(seg[0].text, "map" | "chan" | "func" | "struct" | "interface")
    });
    if !has_named {
        return segments
            .iter()
            .filter(|s| !s.is_empty())
            .map(|_| "_".to_string())
            .collect();
    }
    let mut out = Vec::with_capacity(segments.len());
    for seg in segments {
        if seg.is_empty() {
            continue;
        }
        if is_plain_ident(seg[0].text) {
            out.push(seg[0].text.to_string());
        } else {
            out.push("_".to_string());
        }
    }
    out
}

fn extract_single_param_name(seg: &[Token<'_>], language: Language) -> Option<String> {
    match language {
        Language::Rust | Language::Zig | Language::Kotlin | Language::Scala | Language::Swift => {
            // Pattern/name precedes top-level `:`
            let colon_pos = find_top_level_token(seg, ":");
            let lhs = match colon_pos {
                Some(idx) => &seg[..idx],
                None => seg,
            };
            if lhs.iter().any(|t| t.text == "self") {
                return Some("self".to_string());
            }
            // Handle Rust web-framework / tuple-struct extractor patterns like `Json(payload): Json<T>`
            if language == Language::Rust && lhs.len() >= 4 {
                if let Some(open_pos) = lhs.iter().position(|t| t.text == "(") {
                    if open_pos > 0
                        && lhs[open_pos - 1]
                            .text
                            .as_bytes()
                            .first()
                            .is_some_and(|b| b.is_ascii_uppercase())
                    {
                        for inner in &lhs[open_pos + 1..] {
                            if inner.text == ")" {
                                break;
                            }
                            if is_plain_ident(inner.text)
                                && !matches!(inner.text, "mut" | "ref" | "_")
                                && inner
                                    .text
                                    .as_bytes()
                                    .first()
                                    .is_some_and(|b| b.is_ascii_lowercase())
                            {
                                return Some(inner.text.to_string());
                            }
                        }
                    }
                }
            }
            let mut depth = 0usize;
            let mut candidate: Option<&str> = None;
            for tok in lhs {
                match tok.text {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    t if depth == 0
                        && is_plain_ident(t)
                        && !matches!(
                            t,
                            "mut"
                                | "ref"
                                | "comptime"
                                | "noalias"
                                | "val"
                                | "var"
                                | "vararg"
                                | "crossinline"
                                | "noinline"
                                | "inout"
                                | "borrowing"
                                | "consuming"
                                | "_"
                        ) =>
                    {
                        candidate = Some(t);
                    }
                    _ => {}
                }
            }
            candidate.map(str::to_string)
        }
        Language::Python => {
            let end = find_top_level_token(seg, ":")
                .or_else(|| find_top_level_token(seg, "="))
                .unwrap_or(seg.len());
            for tok in &seg[..end] {
                if is_plain_ident(tok.text) {
                    return Some(tok.text.to_string());
                }
            }
            None
        }
        Language::JavaScript
        | Language::TypeScript
        | Language::Vue
        | Language::Svelte
        | Language::Astro => {
            let end = find_top_level_token(seg, ":")
                .or_else(|| find_top_level_token(seg, "="))
                .unwrap_or(seg.len());
            let mut depth = 0usize;
            for tok in &seg[..end] {
                match tok.text {
                    "(" | "[" | "{" => depth += 1,
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    t if depth == 0
                        && is_var_ident(t, language)
                        && !matches!(
                            t,
                            "public" | "private" | "protected" | "readonly" | "override"
                        ) =>
                    {
                        return Some(t.to_string());
                    }
                    _ => {}
                }
            }
            None
        }
        Language::Php => {
            let end = find_top_level_token(seg, "=").unwrap_or(seg.len());
            for tok in &seg[..end] {
                if tok.text.starts_with('$') && tok.text.len() > 1 {
                    return Some(tok.text.to_string());
                }
            }
            None
        }
        _ => {
            // C/C++ function-pointer parameter: `ret_type (*fn_name)(args...)`
            if matches!(language, Language::C | Language::Cpp | Language::ObjC) {
                for idx in 0..seg.len() {
                    if seg[idx].text == "("
                        && idx + 2 < seg.len()
                        && seg[idx + 1].text == "*"
                        && is_plain_ident(seg[idx + 2].text)
                    {
                        return Some(seg[idx + 2].text.to_string());
                    }
                }
            }
            // C, C++, ObjC, Java, C#, Dart: `<Modifiers/Type> [*|&]* <name> [ [] ] [= default]`
            let end = find_top_level_token(seg, "=").unwrap_or(seg.len());
            let mut depth = 0usize;
            let mut last_ident: Option<&str> = None;
            for tok in &seg[..end] {
                match tok.text {
                    "(" | "[" | "{" | "<" => depth += 1,
                    ")" | "]" | "}" | ">" => depth = depth.saturating_sub(1),
                    t if depth == 0
                        && is_plain_ident(t)
                        && !matches!(
                            t,
                            "const"
                                | "final"
                                | "volatile"
                                | "restrict"
                                | "in"
                                | "out"
                                | "ref"
                                | "params"
                                | "required"
                                | "covariant"
                        ) =>
                    {
                        last_ident = Some(t);
                    }
                    _ => {}
                }
            }
            last_ident.map(str::to_string)
        }
    }
}

fn split_top_level_commas<'a>(toks: &'a [Token<'a>]) -> Vec<&'a [Token<'a>]> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, tok) in toks.iter().enumerate() {
        let prev = if idx > 0 { toks[idx - 1].text } else { "" };
        match tok.text {
            "(" | "[" | "{" | "<" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            ">" if prev != "-" && prev != "=" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                out.push(&toks[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= toks.len() {
        let tail = &toks[start..];
        if !tail.is_empty() {
            out.push(tail);
        }
    }
    out
}

fn find_top_level_token(toks: &[Token<'_>], target: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate() {
        let prev = if idx > 0 { toks[idx - 1].text } else { "" };
        match tok.text {
            "(" | "[" | "{" | "<" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            ">" if prev != "-" && prev != "=" => depth = depth.saturating_sub(1),
            t if depth == 0 && t == target => return Some(idx),
            _ => {}
        }
    }
    None
}

#[derive(Debug)]
struct PyStmt {
    indent: usize,
    start_line: usize,
    end_line: usize,
    code_start: usize,
    code_end: usize,
}

fn compute_indent_at(src: &str, line_starts: &[usize], byte_offset: usize) -> usize {
    let line = line_for_offset(line_starts, byte_offset);
    let line_start = line_starts
        .get(line.saturating_sub(1))
        .copied()
        .unwrap_or(0);
    let bytes = src.as_bytes();
    let mut col = 0usize;
    let mut i = line_start;
    let end = byte_offset.min(bytes.len());
    while i < end {
        match bytes[i] {
            b' ' => col += 1,
            b'\t' => col += 4,
            _ => break,
        }
        i += 1;
    }
    col
}

fn group_python_statements(
    all_tokens: &[Token<'_>],
    code_tokens: &[Token<'_>],
    src: &str,
    line_starts: &[usize],
) -> Vec<PyStmt> {
    let mut byte_to_code_idx = BTreeMap::new();
    for (c_idx, tok) in code_tokens.iter().enumerate() {
        byte_to_code_idx.insert(tok.start, c_idx);
    }

    let mut stmts = Vec::new();
    let mut paren_depth = 0usize;
    let mut cur_first_byte: Option<usize> = None;
    let mut cur_last_byte: usize = 0;
    let mut cur_indent = 0usize;
    let mut prev_non_nl = "";

    for tok in all_tokens {
        if tok.text == "\n" {
            if paren_depth == 0 && prev_non_nl != "\\" {
                if let Some(first_b) = cur_first_byte.take() {
                    if let (Some(&cs), Some(&ce_inc)) = (
                        byte_to_code_idx.get(&first_b),
                        byte_to_code_idx.get(&cur_last_byte),
                    ) {
                        stmts.push(PyStmt {
                            indent: cur_indent,
                            start_line: line_for_offset(line_starts, first_b),
                            end_line: line_for_offset(line_starts, cur_last_byte),
                            code_start: cs,
                            code_end: ce_inc + 1,
                        });
                    }
                }
            }
            continue;
        }

        if cur_first_byte.is_none() {
            cur_first_byte = Some(tok.start);
            cur_indent = compute_indent_at(src, line_starts, tok.start);
        }
        if tok.text != "\\" {
            cur_last_byte = tok.start;
        }
        match tok.text {
            "(" | "[" | "{" => paren_depth += 1,
            ")" | "]" | "}" => paren_depth = paren_depth.saturating_sub(1),
            _ => {}
        }
        prev_non_nl = tok.text;
    }

    if let Some(first_b) = cur_first_byte.take() {
        if let (Some(&cs), Some(&ce_inc)) = (
            byte_to_code_idx.get(&first_b),
            byte_to_code_idx.get(&cur_last_byte),
        ) {
            stmts.push(PyStmt {
                indent: cur_indent,
                start_line: line_for_offset(line_starts, first_b),
                end_line: line_for_offset(line_starts, cur_last_byte),
                code_start: cs,
                code_end: ce_inc + 1,
            });
        }
    }

    stmts
}

fn extract_python_functions(
    all_tokens: &[Token<'_>],
    code_tokens: &[Token<'_>],
    src: &str,
    line_starts: &[usize],
) -> Vec<RawFuncSpan> {
    let stmts = group_python_statements(all_tokens, code_tokens, src, line_starts);
    let delims = build_delim_maps(code_tokens);
    let mut out = Vec::new();

    for (s_idx, stmt) in stmts.iter().enumerate() {
        let mut head = stmt.code_start;
        if head < stmt.code_end && code_tokens[head].text == "async" {
            head += 1;
        }
        if head + 2 >= stmt.code_end || code_tokens[head].text != "def" {
            continue;
        }
        let name_tok = code_tokens[head + 1];
        if !is_plain_ident(name_tok.text) {
            continue;
        }
        let p_idx = head + 2;
        if code_tokens[p_idx].text != "(" {
            continue;
        }
        let Some(close_p) = delims.close_paren[p_idx] else {
            continue;
        };
        if close_p >= stmt.code_end {
            continue;
        }

        // Find header `:` after `)` inside `stmt`.
        let mut colon_idx = None;
        let mut k = close_p + 1;
        while k < stmt.code_end {
            match code_tokens[k].text {
                ":" => {
                    colon_idx = Some(k);
                    break;
                }
                "(" => {
                    if let Some(c) = delims.close_paren[k] {
                        k = c + 1;
                    } else {
                        k += 1;
                    }
                }
                "[" => {
                    if let Some(c) = delims.close_bracket[k] {
                        k = c + 1;
                    } else {
                        k += 1;
                    }
                }
                _ => k += 1,
            }
        }
        let Some(c_idx) = colon_idx else {
            continue;
        };

        let params = extract_param_names(&code_tokens[p_idx + 1..close_p], Language::Python);
        let body_tok_start = c_idx + 1;

        // Single-line `def foo(x): return bar(x)` vs indented block body.
        if body_tok_start < stmt.code_end {
            let body_tok_end = stmt.code_end;
            let end_tok = code_tokens[body_tok_end - 1];
            out.push(RawFuncSpan {
                name: name_tok.text.to_string(),
                line: stmt.start_line,
                end_line: stmt.end_line.max(stmt.start_line),
                params,
                body_start_byte: code_tokens[body_tok_start].start,
                body_end_byte: end_tok.start + end_tok.text.len(),
                body_tok_start,
                body_tok_end,
                is_expr_body: false,
                exported: true,
            });
            continue;
        }

        let mut last_body_stmt = s_idx;
        let mut next_s = s_idx + 1;
        while next_s < stmts.len() {
            if stmts[next_s].indent > stmt.indent {
                last_body_stmt = next_s;
                next_s += 1;
            } else {
                break;
            }
        }

        let body_tok_end = stmts[last_body_stmt].code_end;
        let end_line = stmts[last_body_stmt].end_line.max(stmt.start_line);
        let (body_start_byte, body_end_byte) = if body_tok_start < body_tok_end {
            let first_t = code_tokens[body_tok_start];
            let last_t = code_tokens[body_tok_end - 1];
            (first_t.start, last_t.start + last_t.text.len())
        } else {
            let col_t = code_tokens[c_idx];
            (col_t.start, col_t.start + 1)
        };

        out.push(RawFuncSpan {
            name: name_tok.text.to_string(),
            line: stmt.start_line,
            end_line,
            params,
            body_start_byte,
            body_end_byte,
            body_tok_start,
            body_tok_end,
            is_expr_body: false,
            exported: true,
        });
    }

    out
}

/// Indexed view over [`RawFuncSpan`] supporting `O(log F)` point-in-span lookups and nested
/// function discovery so large (1–2 MiB) files with thousands of functions avoid `O(N * F)` scans.
struct FuncSpanIndex<'a> {
    funcs: &'a [RawFuncSpan],
    by_byte_start: Vec<usize>,
    prefix_max_byte_end: Vec<usize>,
    by_line_start: Vec<usize>,
    prefix_max_line_end: Vec<usize>,
}

impl<'a> FuncSpanIndex<'a> {
    fn new(funcs: &'a [RawFuncSpan]) -> Self {
        let n = funcs.len();
        let mut by_byte_start: Vec<usize> = (0..n).collect();
        by_byte_start.sort_by(|&a, &b| {
            funcs[a]
                .body_start_byte
                .cmp(&funcs[b].body_start_byte)
                .then_with(|| a.cmp(&b))
        });
        let mut prefix_max_byte_end = Vec::with_capacity(n);
        let mut cur_max_byte = 0usize;
        for &idx in &by_byte_start {
            cur_max_byte = cur_max_byte.max(funcs[idx].body_end_byte);
            prefix_max_byte_end.push(cur_max_byte);
        }

        let mut by_line_start: Vec<usize> = (0..n).collect();
        by_line_start.sort_by(|&a, &b| {
            funcs[a]
                .line
                .cmp(&funcs[b].line)
                .then_with(|| a.cmp(&b))
        });
        let mut prefix_max_line_end = Vec::with_capacity(n);
        let mut cur_max_line = 0usize;
        for &idx in &by_line_start {
            cur_max_line = cur_max_line.max(funcs[idx].end_line);
            prefix_max_line_end.push(cur_max_line);
        }

        Self {
            funcs,
            by_byte_start,
            prefix_max_byte_end,
            by_line_start,
            prefix_max_line_end,
        }
    }

    fn innermost_for_offset(&self, offset: usize) -> Option<&'a RawFuncSpan> {
        let hi = self
            .by_byte_start
            .partition_point(|&i| self.funcs[i].body_start_byte <= offset);
        let mut best: Option<(usize, usize)> = None; // (orig_idx, span_len)
        let mut pos = hi;
        while pos > 0 {
            pos -= 1;
            if self.prefix_max_byte_end[pos] < offset {
                break;
            }
            let idx = self.by_byte_start[pos];
            let f = &self.funcs[idx];
            if offset >= f.body_start_byte && offset <= f.body_end_byte {
                let span = f.body_end_byte.saturating_sub(f.body_start_byte);
                match best {
                    None => best = Some((idx, span)),
                    Some((prev_idx, prev_span))
                        if span < prev_span || (span == prev_span && idx > prev_idx) =>
                    {
                        best = Some((idx, span));
                    }
                    _ => {}
                }
            }
        }
        best.map(|(idx, _)| &self.funcs[idx])
    }

    fn innermost_index_for_line(&self, line: usize) -> Option<usize> {
        let hi = self
            .by_line_start
            .partition_point(|&i| self.funcs[i].line <= line);
        let mut best: Option<(usize, usize)> = None;
        let mut pos = hi;
        while pos > 0 {
            pos -= 1;
            if self.prefix_max_line_end[pos] < line {
                break;
            }
            let idx = self.by_line_start[pos];
            let f = &self.funcs[idx];
            if line >= f.line && line <= f.end_line {
                let span = f.end_line.saturating_sub(f.line);
                match best {
                    None => best = Some((idx, span)),
                    Some((prev_idx, prev_span))
                        if span < prev_span || (span == prev_span && idx > prev_idx) =>
                    {
                        best = Some((idx, span));
                    }
                    _ => {}
                }
            }
        }
        best.map(|(idx, _)| idx)
    }

    fn has_func_at_line(&self, name: &str, line: usize) -> bool {
        let start = self
            .by_line_start
            .partition_point(|&i| self.funcs[i].line < line);
        for &idx in &self.by_line_start[start..] {
            let f = &self.funcs[idx];
            if f.line > line {
                break;
            }
            if f.name == name {
                return true;
            }
        }
        false
    }

    fn nested_byte_spans_for(&self, fn_idx: usize) -> Vec<(usize, usize)> {
        let rf = &self.funcs[fn_idx];
        let start = self
            .by_byte_start
            .partition_point(|&i| self.funcs[i].body_start_byte < rf.body_start_byte);
        let mut nested = Vec::new();
        for &other_idx in &self.by_byte_start[start..] {
            let other = &self.funcs[other_idx];
            if other.body_start_byte > rf.body_end_byte {
                break;
            }
            if other_idx != fn_idx
                && other.body_end_byte <= rf.body_end_byte
                && (other.body_start_byte, other.body_end_byte)
                    != (rf.body_start_byte, rf.body_end_byte)
            {
                nested.push((other.body_start_byte, other.body_end_byte));
            }
        }
        nested
    }
}

fn detect_module_state(
    rel_path: &str,
    language: Language,
    all_tokens: &[Token<'_>],
    code_tokens: &[Token<'_>],
    src: &str,
    line_starts: &[usize],
    funcs: &FuncSpanIndex<'_>,
) -> ModuleStateInfo {
    let mut info = ModuleStateInfo::default();
    let delims = build_delim_maps(code_tokens);

    match language {
        Language::Rust => {
            let mut i = 0usize;
            while i < code_tokens.len() {
                if funcs.innermost_for_offset(code_tokens[i].start).is_some() {
                    i += 1;
                    continue;
                }
                if code_tokens[i].text == "static" && i + 1 < code_tokens.len() {
                    let line = line_for_offset(line_starts, code_tokens[i].start);
                    let (is_mut, name_idx) = if code_tokens[i + 1].text == "mut" {
                        (true, i + 2)
                    } else {
                        (false, i + 1)
                    };
                    if name_idx < code_tokens.len() && is_plain_ident(code_tokens[name_idx].text) {
                        let name = code_tokens[name_idx].text.to_string();
                        let mut end = name_idx + 1;
                        while end < code_tokens.len() && code_tokens[end].text != ";" {
                            end += 1;
                        }
                        let mut container_api: Option<&str> = if is_mut {
                            Some("static mut")
                        } else {
                            None
                        };
                        for tok in &code_tokens[name_idx + 1..end] {
                            match tok.text {
                                "LazyLock" => {
                                    container_api = Some("LazyLock");
                                    break;
                                }
                                "OnceLock" | "OnceCell" => {
                                    container_api = Some("OnceLock");
                                    break;
                                }
                                "Mutex" => {
                                    container_api = Some("Mutex");
                                    break;
                                }
                                "RwLock" => {
                                    container_api = Some("RwLock");
                                    break;
                                }
                                "DashMap" => {
                                    container_api = Some("DashMap");
                                    break;
                                }
                                t if t.starts_with("Atomic") => {
                                    container_api = Some(t);
                                    break;
                                }
                                _ => {}
                            }
                        }
                        if let Some(api) = container_api {
                            info.globals.insert(name.clone());
                            info.decl_sinks.push(SinkSite {
                                file: rel_path.to_string(),
                                function: None,
                                line,
                                kind: SinkKind::MemoryStore,
                                api: api.to_string(),
                                confidence: FlowConfidence::Direct,
                                detail: clamp_detail(&format!("static {name} ({api})")),
                                guard: None,
                                length_from_param: false,
                                source_tainted: false,
                                tainted_args: Vec::new(),
                            });
                        }
                        i = end + 1;
                        continue;
                    }
                }
                i += 1;
            }
        }
        lang if is_js_like(lang) => {
            let mut i = 0usize;
            while i < code_tokens.len() {
                if delims.brace_depth[i] == 0
                    && funcs.innermost_for_offset(code_tokens[i].start).is_none()
                    && matches!(code_tokens[i].text, "const" | "let" | "var")
                    && i + 1 < code_tokens.len()
                    && is_var_ident(code_tokens[i + 1].text, lang)
                {
                    let kw = code_tokens[i].text;
                    let name = code_tokens[i + 1].text.to_string();
                    let line = line_for_offset(line_starts, code_tokens[i].start);
                    // Skip if this `const/let/var` is itself a function declaration.
                    if funcs.has_func_at_line(&name, line) {
                        i += 2;
                        continue;
                    }
                    let mut eq_idx = None;
                    let mut j = i + 2;
                    let limit = (i + 40).min(code_tokens.len());
                    while j < limit && code_tokens[j].text != ";" {
                        if code_tokens[j].text == "="
                            && (j + 1 >= code_tokens.len()
                                || (code_tokens[j + 1].text != "=" && code_tokens[j + 1].text != ">"))
                        {
                            eq_idx = Some(j);
                            break;
                        }
                        j += 1;
                    }
                    if let Some(eq) = eq_idx {
                        if eq + 2 < code_tokens.len()
                            && code_tokens[eq + 1].text == "new"
                            && matches!(
                                code_tokens[eq + 2].text,
                                "Map" | "Set" | "WeakMap" | "WeakSet" | "LRUCache"
                            )
                        {
                            let ctor = code_tokens[eq + 2].text;
                            info.globals.insert(name.clone());
                            info.decl_sinks.push(SinkSite {
                                file: rel_path.to_string(),
                                function: None,
                                line,
                                kind: SinkKind::MemoryStore,
                                api: format!("new {ctor}"),
                                confidence: FlowConfidence::Direct,
                                detail: clamp_detail(&format!("{kw} {name} = new {ctor}()")),
                                guard: None,
                                length_from_param: false,
                                source_tainted: false,
                                tainted_args: Vec::new(),
                            });
                        } else if matches!(kw, "let" | "var") {
                            info.globals.insert(name.clone());
                            info.decl_sinks.push(SinkSite {
                                file: rel_path.to_string(),
                                function: None,
                                line,
                                kind: SinkKind::MemoryStore,
                                api: format!("module {kw}"),
                                confidence: FlowConfidence::Heuristic,
                                detail: clamp_detail(&format!("module-level mutable {kw} {name}")),
                                guard: None,
                                length_from_param: false,
                                source_tainted: false,
                                tainted_args: Vec::new(),
                            });
                        } else if eq + 1 < code_tokens.len()
                            && matches!(code_tokens[eq + 1].text, "{" | "[")
                        {
                            info.candidate_collections.insert(name);
                        }
                    } else if matches!(kw, "let" | "var") {
                        info.globals.insert(name.clone());
                        info.decl_sinks.push(SinkSite {
                            file: rel_path.to_string(),
                            function: None,
                            line,
                            kind: SinkKind::MemoryStore,
                            api: format!("module {kw}"),
                            confidence: FlowConfidence::Heuristic,
                            detail: clamp_detail(&format!("module-level mutable {kw} {name}")),
                            guard: None,
                            length_from_param: false,
                            source_tainted: false,
                            tainted_args: Vec::new(),
                        });
                    }
                }
                i += 1;
            }
        }
        Language::Python => {
            let stmts = group_python_statements(all_tokens, code_tokens, src, line_starts);
            for stmt in &stmts {
                if stmt.indent != 0 || stmt.code_start + 2 > stmt.code_end {
                    continue;
                }
                let first = code_tokens[stmt.code_start].text;
                if !is_plain_ident(first) || first == "__all__" {
                    continue;
                }
                let slice = &code_tokens[stmt.code_start..stmt.code_end];
                let Some(eq_rel) = find_top_level_token(slice, "=") else {
                    continue;
                };
                if eq_rel + 1 >= slice.len() {
                    continue;
                }
                let rhs0 = slice[eq_rel + 1].text;
                let rhs1 = slice.get(eq_rel + 2).map(|t| t.text).unwrap_or("");
                let container_label = if rhs0 == "{" {
                    Some("module dict")
                } else if rhs0 == "[" {
                    Some("module list")
                } else if matches!(
                    rhs0,
                    "dict" | "list" | "set" | "defaultdict" | "OrderedDict" | "Counter" | "deque"
                ) && rhs1 == "("
                {
                    Some(rhs0)
                } else {
                    None
                };
                if let Some(api) = container_label {
                    info.globals.insert(first.to_string());
                    info.decl_sinks.push(SinkSite {
                        file: rel_path.to_string(),
                        function: None,
                        line: stmt.start_line,
                        kind: SinkKind::MemoryStore,
                        api: api.to_string(),
                        confidence: FlowConfidence::Direct,
                        detail: clamp_detail(&format!("module-level {first} ({api})")),
                        guard: None,
                        length_from_param: false,
                        source_tainted: false,
                        tainted_args: Vec::new(),
                    });
                }
            }
        }
        Language::Go => {
            let mut i = 0usize;
            while i < code_tokens.len() {
                if delims.brace_depth[i] == 0
                    && funcs.innermost_for_offset(code_tokens[i].start).is_none()
                    && code_tokens[i].text == "var"
                    && i + 1 < code_tokens.len()
                {
                    if code_tokens[i + 1].text == "(" {
                        if let Some(close_p) = delims.close_paren[i + 1] {
                            scan_go_var_spec(
                                rel_path,
                                &code_tokens[i + 2..close_p],
                                line_starts,
                                &mut info,
                            );
                            i = close_p + 1;
                            continue;
                        }
                    } else {
                        let end = (i + 20).min(code_tokens.len());
                        scan_go_var_spec(rel_path, &code_tokens[i + 1..end], line_starts, &mut info);
                    }
                }
                i += 1;
            }
        }
        Language::C | Language::Cpp | Language::ObjC => {
            let mut stmt_start = 0usize;
            for i in 0..code_tokens.len() {
                if delims.brace_depth[i] != 0 {
                    continue;
                }
                if code_tokens[i].text == "}" {
                    stmt_start = i + 1;
                    continue;
                }
                if code_tokens[i].text == ";" {
                    let slice = &code_tokens[stmt_start..i];
                    stmt_start = i + 1;
                    if slice.len() < 2 || slice[0].text == "#" {
                        continue;
                    }
                    if funcs.innermost_for_offset(slice[0].start).is_some() {
                        continue;
                    }
                    if slice
                        .iter()
                        .any(|t| matches!(t.text, "typedef" | "const" | "constexpr"))
                    {
                        continue;
                    }
                    let is_extern = slice.first().map(|t| t.text) == Some("extern");
                    let mut decl_end = slice.len();
                    let mut p_depth = 0usize;
                    let mut saw_fn_paren = false;
                    for (k, tok) in slice.iter().enumerate() {
                        match tok.text {
                            "(" => {
                                if p_depth == 0 {
                                    saw_fn_paren = true;
                                }
                                p_depth += 1;
                            }
                            ")" => p_depth = p_depth.saturating_sub(1),
                            "=" | "[" if p_depth == 0 => {
                                decl_end = k;
                                break;
                            }
                            _ => {}
                        }
                    }
                    if saw_fn_paren || decl_end < 2 {
                        continue;
                    }
                    if let Some(name_tok) = slice[..decl_end].last() {
                        let name = name_tok.text;
                        if is_plain_ident(name)
                            && !is_control_or_non_fn_keyword(name)
                            && !matches!(
                                name,
                                "int"
                                    | "char"
                                    | "void"
                                    | "long"
                                    | "short"
                                    | "unsigned"
                                    | "signed"
                                    | "struct"
                                    | "union"
                                    | "enum"
                                    | "static"
                                    | "extern"
                            )
                        {
                            info.globals.insert(name.to_string());
                            if !is_extern {
                                let line = line_for_offset(line_starts, name_tok.start);
                                info.decl_sinks.push(SinkSite {
                                    file: rel_path.to_string(),
                                    function: None,
                                    line,
                                    kind: SinkKind::MemoryStore,
                                    api: "global".to_string(),
                                    confidence: FlowConfidence::Heuristic,
                                    detail: clamp_detail(&format!("global {name}")),
                                    guard: None,
                                    length_from_param: false,
                                    source_tainted: false,
                                    tainted_args: Vec::new(),
                                });
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    info
}

fn scan_go_var_spec(
    rel_path: &str,
    slice: &[Token<'_>],
    line_starts: &[usize],
    info: &mut ModuleStateInfo,
) {
    let mut j = 0usize;
    while j < slice.len() {
        if is_plain_ident(slice[j].text) {
            let name = slice[j].text;
            let line = line_for_offset(line_starts, slice[j].start);
            // Check same-line or immediate type/initializer tokens for `map[...]`, `sync.Map`, `sync.Mutex`, `sync.RWMutex`.
            let mut k = j + 1;
            let mut found_api: Option<&str> = None;
            while k < slice.len() && line_for_offset(line_starts, slice[k].start) == line {
                if slice[k].text == "map" && slice.get(k + 1).map(|t| t.text) == Some("[") {
                    found_api = Some("package map");
                    break;
                }
                if slice[k].text == "sync"
                    && slice.get(k + 1).map(|t| t.text) == Some(".")
                    && matches!(
                        slice.get(k + 2).map(|t| t.text),
                        Some("Map" | "Mutex" | "RWMutex")
                    )
                {
                    found_api = match slice[k + 2].text {
                        "Map" => Some("sync.Map"),
                        "RWMutex" => Some("sync.RWMutex"),
                        _ => Some("sync.Mutex"),
                    };
                    break;
                }
                k += 1;
            }
            if let Some(api) = found_api {
                info.globals.insert(name.to_string());
                info.decl_sinks.push(SinkSite {
                    file: rel_path.to_string(),
                    function: None,
                    line,
                    kind: SinkKind::MemoryStore,
                    api: api.to_string(),
                    confidence: FlowConfidence::Direct,
                    detail: clamp_detail(&format!("var {name} ({api})")),
                    guard: None,
                    length_from_param: false,
                    source_tainted: false,
                    tainted_args: Vec::new(),
                });
                j = k + 1;
                continue;
            }
        }
        j += 1;
    }
}

fn detect_api_sinks(
    rel_path: &str,
    language: Language,
    toks: &[Token<'_>],
    stripped: &StrippedSource,
    line_starts: &[usize],
    funcs: &FuncSpanIndex<'_>,
) -> Vec<SinkSite> {
    let delims = build_delim_maps(toks);
    let mut sinks = Vec::new();

    let file_mentions_child_process = is_js_like(language)
        && stripped
            .literals
            .iter()
            .any(|l| l.value == "child_process" || l.value == "node:child_process");
    let file_mentions_reqwest =
        language == Language::Rust && toks.iter().any(|t| t.text == "reqwest");
    let file_mentions_rust_net = language == Language::Rust
        && toks.iter().any(|t| {
            matches!(
                t.text,
                "TcpStream"
                    | "TcpListener"
                    | "UdpSocket"
                    | "UnixStream"
                    | "hyper"
                    | "reqwest"
                    | "axum"
                    | "actix_web"
                    | "tungstenite"
                    | "rustls"
            )
        });
    let file_mentions_command_ext =
        language == Language::Rust && toks.iter().any(|t| t.text == "CommandExt");
    let file_has_c_sockets = matches!(language, Language::C | Language::Cpp | Language::ObjC)
        && (toks.iter().any(|t| {
            matches!(
                t.text,
                "socket" | "accept" | "accept4" | "connect" | "recv" | "recvfrom" | "recvmsg"
                    | "send" | "sendto" | "SSL_read" | "BIO_read" | "sockaddr" | "sock_in"
            )
        }) || stripped.literals.iter().any(|l| {
            l.value.contains("socket") || l.value.contains("netdb") || l.value.contains("inet")
        }));

    for i in 0..toks.len() {
        let t = toks[i].text;
        let prev1 = if i >= 1 { toks[i - 1].text } else { "" };
        let prev2 = if i >= 2 { toks[i - 2].text } else { "" };
        let next1 = toks.get(i + 1).map(|x| x.text).unwrap_or("");
        let next2 = toks.get(i + 2).map(|x| x.text).unwrap_or("");

        // Non-call property access sinks (`process.env`, `os.environ`, `$_ENV`, `ENV[...]`, `import.meta.env`)
        if is_js_like(language)
            && t == "env"
            && prev1 == "."
            && (prev2 == "process" || prev2 == "Bun" || prev2 == "meta")
        {
            let api = if prev2 == "meta" {
                "import.meta.env"
            } else if prev2 == "Bun" {
                "Bun.env"
            } else {
                "process.env"
            };
            push_sink_at(
                &mut sinks,
                rel_path,
                funcs,
                line_starts,
                toks[i].start,
                SinkKind::EnvRead,
                api,
                FlowConfidence::Direct,
                api,
            );
            continue;
        }
        if language == Language::Python && t == "environ" && prev1 == "." && prev2 == "os" {
            push_sink_at(
                &mut sinks,
                rel_path,
                funcs,
                line_starts,
                toks[i].start,
                SinkKind::EnvRead,
                "os.environ",
                FlowConfidence::Direct,
                "os.environ",
            );
            continue;
        }
        if language == Language::Php && t == "$_ENV" {
            push_sink_at(
                &mut sinks,
                rel_path,
                funcs,
                line_starts,
                toks[i].start,
                SinkKind::EnvRead,
                "$_ENV",
                FlowConfidence::Direct,
                "$_ENV",
            );
            continue;
        }
        if language == Language::Ruby && t == "ENV" && (next1 == "[" || (next1 == "." && next2 == "fetch")) {
            push_sink_at(
                &mut sinks,
                rel_path,
                funcs,
                line_starts,
                toks[i].start,
                SinkKind::EnvRead,
                "ENV",
                FlowConfidence::Direct,
                "ENV",
            );
            continue;
        }
        if is_js_like(language) && t == "indexedDB" && next1 == "." {
            let method = next2;
            let kind = if method == "deleteDatabase" {
                SinkKind::DbWrite
            } else {
                SinkKind::DbRead
            };
            let api = if !method.is_empty() && is_plain_ident(method) {
                format!("indexedDB.{method}")
            } else {
                "indexedDB".to_string()
            };
            push_sink_at(
                &mut sinks,
                rel_path,
                funcs,
                line_starts,
                toks[i].start,
                kind,
                &api,
                FlowConfidence::Direct,
                &api,
            );
            continue;
        }

        // Rust non-call unsafe boundaries (`unsafe { ... }`, `unsafe fn ...`, `extern "C" { ... }`)
        if language == Language::Rust {
            if t == "unsafe" {
                if next1 == "{" {
                    push_sink_at(
                        &mut sinks,
                        rel_path,
                        funcs,
                        line_starts,
                        toks[i].start,
                        SinkKind::UnsafeOp,
                        "unsafe",
                        FlowConfidence::Direct,
                        "unsafe { ... }",
                    );
                    continue;
                }
                if next1 == "fn" || (next1 == "extern" && toks.get(i + 2).is_some()) {
                    let fn_name = if next1 == "fn" && is_plain_ident(next2) {
                        next2
                    } else {
                        "fn"
                    };
                    push_sink_at(
                        &mut sinks,
                        rel_path,
                        funcs,
                        line_starts,
                        toks[i].start,
                        SinkKind::UnsafeOp,
                        "unsafe fn",
                        FlowConfidence::Direct,
                        &format!("unsafe fn {fn_name}"),
                    );
                    continue;
                }
            }
            if t == "extern" && prev1 != "crate" {
                let is_extern_block = next1 == "{"
                    || (is_string_tok(next1) && next2 == "{");
                if is_extern_block {
                    push_sink_at(
                        &mut sinks,
                        rel_path,
                        funcs,
                        line_starts,
                        toks[i].start,
                        SinkKind::UnsafeOp,
                        "extern-ffi",
                        FlowConfidence::Direct,
                        "extern \"C\" { ... }",
                    );
                    continue;
                }
            }
        }

        // JS/TS non-call DOM XSS sinks & HTTP request attacker-data sources
        if is_js_like(language) {
            if prev1 == "."
                && matches!(t, "innerHTML" | "outerHTML" | "srcdoc")
                && ((next1 == "=" && next2 != "=")
                    || (next1 == "+" && next2 == "="))
            {
                let api = format!(".{t}=");
                push_sink_at(
                    &mut sinks,
                    rel_path,
                    funcs,
                    line_starts,
                    toks[i].start,
                    SinkKind::DomXss,
                    &api,
                    FlowConfidence::Direct,
                    &format!(".{t} = ..."),
                );
                continue;
            }
            if t == "dangerouslySetInnerHTML" && (next1 == "=" || next1 == ":") {
                push_sink_at(
                    &mut sinks,
                    rel_path,
                    funcs,
                    line_starts,
                    toks[i].start,
                    SinkKind::DomXss,
                    "dangerouslySetInnerHTML",
                    FlowConfidence::Direct,
                    "dangerouslySetInnerHTML",
                );
                continue;
            }
            if prev1 == "."
                && matches!(t, "body" | "query" | "params" | "headers" | "cookies")
                && matches!(prev2, "req" | "request" | "event")
                && next1 != "("
            {
                let api = format!("{prev2}.{t}");
                push_sink_at(
                    &mut sinks,
                    rel_path,
                    funcs,
                    line_starts,
                    toks[i].start,
                    SinkKind::NetworkRead,
                    &api,
                    FlowConfidence::Direct,
                    &api,
                );
                continue;
            }
        }

        // Constructor sinks without `(` directly on `t`: `new FileWriter(...)`, `new ProcessBuilder(...)`
        if prev1 == "new"
            && matches!(
                language,
                Language::Java | Language::Kotlin | Language::Scala | Language::CSharp
            )
        {
            let ctor_match = match t {
                "FileWriter" | "FileOutputStream" | "StreamWriter" => {
                    Some((SinkKind::DiskWrite, format!("new {t}")))
                }
                "FileReader" | "FileInputStream" | "StreamReader" => {
                    Some((SinkKind::DiskRead, format!("new {t}")))
                }
                "ProcessBuilder" => Some((SinkKind::ProcessExec, "new ProcessBuilder".to_string())),
                _ => None,
            };
            if let Some((kind, api)) = ctor_match {
                push_sink_at(
                    &mut sinks,
                    rel_path,
                    funcs,
                    line_starts,
                    toks[i].start,
                    kind,
                    &api,
                    FlowConfidence::Direct,
                    &api,
                );
                continue;
            }
        }

        // Call-based sinks: `t` (optionally followed by turbofish `::<...>`) followed by `(`
        let Some(open_p) = find_call_open_paren(toks, i) else {
            continue;
        };
        let close_p = delims
            .close_paren
            .get(open_p)
            .and_then(|&c| c)
            .unwrap_or_else(|| (open_p + 16).min(toks.len()));
        let arg_toks = if open_p + 1 <= close_p && close_p <= toks.len() {
            &toks[open_p + 1..close_p]
        } else {
            &[]
        };

        // Determine receiver / namespace qualifier immediately before `toks[i]`.
        let qual = extract_call_qualifier(toks, i);
        let is_new_call = prev1 == "new";

        if let Some((kind, api, conf)) = classify_call_sink(
            language,
            qual.as_deref(),
            t,
            is_new_call,
            arg_toks,
            stripped,
            toks,
            close_p,
            file_mentions_child_process,
            file_mentions_reqwest,
            file_mentions_rust_net,
            file_mentions_command_ext,
            file_has_c_sockets,
        ) {
            let detail = format_call_detail(&api, arg_toks, stripped);
            push_sink_at(
                &mut sinks,
                rel_path,
                funcs,
                line_starts,
                toks[i].start,
                kind,
                &api,
                conf,
                &detail,
            );
            // For C/C++ formatting memory-copy APIs (`sprintf`, `vsprintf`, `snprintf`, `vsnprintf`),
            // ALSO emit a `FormatString` sink if the format argument is NOT a string literal!
            if matches!(language, Language::C | Language::Cpp | Language::ObjC)
                && kind == SinkKind::MemoryCopy
                && is_c_non_literal_format_call(t, arg_toks)
            {
                push_sink_at(
                    &mut sinks,
                    rel_path,
                    funcs,
                    line_starts,
                    toks[i].start,
                    SinkKind::FormatString,
                    &api,
                    FlowConfidence::Direct,
                    &detail,
                );
            }
        }
    }

    sinks
}

fn find_call_open_paren(toks: &[Token<'_>], ident_idx: usize) -> Option<usize> {
    let next = ident_idx + 1;
    if next >= toks.len() {
        return None;
    }
    if toks[next].text == "(" {
        return Some(next);
    }
    // Rust turbofish `foo::<T>(...)` or TS/Java `foo<T>(...)`
    if toks[next].text == ":"
        && next + 2 < toks.len()
        && toks[next + 1].text == ":"
        && toks[next + 2].text == "<"
    {
        let after = skip_angle_generics(toks, next + 2)?;
        if after < toks.len() && toks[after].text == "(" {
            return Some(after);
        }
    }
    None
}

fn is_dot_or_arrow_before(toks: &[Token<'_>], idx: usize) -> Option<usize> {
    if idx >= 1 && toks[idx - 1].text == "." {
        Some(idx - 1)
    } else if idx >= 2 && toks[idx - 2].text == "-" && toks[idx - 1].text == ">" {
        Some(idx - 2)
    } else {
        None
    }
}

/// Extract up to 2 preceding namespace/member segments (`fs::write` -> `Some("fs")`,
/// `fs.promises.writeFile` -> `Some("fs.promises")`, `Path("x").write_text` -> `Some("Path")`).
fn extract_call_qualifier(toks: &[Token<'_>], idx: usize) -> Option<String> {
    if idx == 0 {
        return None;
    }
    // `.method` or `->method` (including chained calls `Path("a").write_text(...)`)
    if let Some(op_idx) = is_dot_or_arrow_before(toks, idx) {
        if op_idx == 0 {
            return Some("<expr>".to_string());
        }
        let mut target_idx = op_idx - 1;
        if toks[target_idx].text == ")" {
            let mut depth = 1usize;
            while target_idx > 0 && depth > 0 {
                target_idx -= 1;
                if toks[target_idx].text == ")" {
                    depth += 1;
                } else if toks[target_idx].text == "(" {
                    depth -= 1;
                }
            }
            if depth == 0 && target_idx > 0 {
                target_idx -= 1;
            }
        }
        let tok_text = toks[target_idx].text;
        if is_plain_ident(tok_text) || tok_text.starts_with('$') {
            if let Some(prev_op) = is_dot_or_arrow_before(toks, target_idx) {
                if prev_op >= 1
                    && (is_plain_ident(toks[prev_op - 1].text)
                        || toks[prev_op - 1].text.starts_with('$'))
                {
                    return Some(format!("{}.{tok_text}", toks[prev_op - 1].text));
                }
            }
            return Some(tok_text.to_string());
        }
        return Some("<expr>".to_string());
    }
    // `::func` (note `lex_tokens` emits `:` and `:` as two adjacent tokens)
    if idx >= 3
        && toks[idx - 1].text == ":"
        && toks[idx - 2].text == ":"
        && is_plain_ident(toks[idx - 3].text)
    {
        let seg1 = toks[idx - 3].text;
        if idx >= 6
            && toks[idx - 4].text == ":"
            && toks[idx - 5].text == ":"
            && is_plain_ident(toks[idx - 6].text)
        {
            return Some(format!("{}::{seg1}", toks[idx - 6].text));
        }
        return Some(seg1.to_string());
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn classify_call_sink(
    language: Language,
    qual: Option<&str>,
    func: &str,
    is_new_call: bool,
    arg_toks: &[Token<'_>],
    stripped: &StrippedSource,
    all_toks: &[Token<'_>],
    close_p: usize,
    file_mentions_child_process: bool,
    file_mentions_reqwest: bool,
    file_mentions_rust_net: bool,
    file_mentions_command_ext: bool,
    file_has_c_sockets: bool,
) -> Option<(SinkKind, String, FlowConfidence)> {
    let q_leaf = qual
        .and_then(|q| q.rsplit(['.', ':']).next())
        .unwrap_or("");

    // 1. Language-specific filesystem, network, process, and env APIs
    match language {
        Language::Rust => {
            if matches!(q_leaf, "fs") {
                match func {
                    "write"
                    | "rename"
                    | "remove_file"
                    | "remove_dir"
                    | "remove_dir_all"
                    | "copy"
                    | "create_dir"
                    | "create_dir_all"
                    | "hard_link"
                    | "set_permissions" => {
                        return Some((
                            SinkKind::DiskWrite,
                            format!("fs::{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "read" | "read_to_string" | "read_dir" | "metadata" | "symlink_metadata"
                    | "read_link" => {
                        return Some((
                            SinkKind::DiskRead,
                            format!("fs::{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    _ => {}
                }
            }
            if q_leaf == "File" {
                match func {
                    "create" | "create_new" => {
                        return Some((
                            SinkKind::DiskWrite,
                            format!("File::{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "open" => {
                        return Some((
                            SinkKind::DiskRead,
                            "File::open".to_string(),
                            FlowConfidence::Direct,
                        ));
                    }
                    _ => {}
                }
            }
            if q_leaf == "OpenOptions" && func == "new" {
                // Check nearby chained methods (`.write(true)`, `.create`, `.append`, `.truncate`, `.create_new`) vs read-only.
                let tail_end = (close_p + 32).min(all_toks.len());
                let tail = &all_toks[close_p..tail_end];
                let has_read = tail.iter().any(|t| t.text == "read");
                let has_write = tail.iter().any(|t| {
                    matches!(
                        t.text,
                        "write" | "append" | "create" | "create_new" | "truncate"
                    )
                });
                let kind = if has_read && !has_write {
                    SinkKind::DiskRead
                } else {
                    SinkKind::DiskWrite
                };
                return Some((kind, "OpenOptions::new".to_string(), FlowConfidence::Direct));
            }
            if q_leaf == "Command" && func == "new" {
                return Some((
                    SinkKind::ProcessExec,
                    "Command::new".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if (q_leaf == "CommandExt" || file_mentions_command_ext) && func == "exec" {
                return Some((
                    SinkKind::ProcessExec,
                    "CommandExt::exec".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "NamedTempFile" && func == "new" {
                return Some((
                    SinkKind::DiskWrite,
                    "NamedTempFile::new".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            // Rust unsafe / raw-pointer / unchecked memory operations
            if matches!(
                func,
                "transmute"
                    | "transmute_copy"
                    | "from_raw_parts"
                    | "from_raw_parts_mut"
                    | "from_utf8_unchecked"
                    | "from_utf8_unchecked_mut"
                    | "get_unchecked"
                    | "get_unchecked_mut"
                    | "set_len"
                    | "assume_init"
                    | "assume_init_ref"
                    | "assume_init_mut"
                    | "assume_init_read"
                    | "read_unaligned"
                    | "read_volatile"
                    | "drop_in_place"
            ) {
                let api = match qual {
                    Some(q) if q != "<expr>" => format!("{q}::{func}"),
                    _ => func.to_string(),
                };
                return Some((SinkKind::UnsafeOp, api, FlowConfidence::Direct));
            }
            if matches!(
                (q_leaf, func),
                ("CStr", "from_ptr")
                    | ("CString", "from_raw")
                    | ("Box", "from_raw")
                    | ("Arc", "from_raw")
                    | ("Rc", "from_raw")
                    | ("ptr", "read")
            ) {
                return Some((
                    SinkKind::UnsafeOp,
                    format!("{q_leaf}::{func}"),
                    FlowConfidence::Direct,
                ));
            }
            // Rust memory-copy / raw write operations
            if q_leaf == "ptr"
                && matches!(
                    func,
                    "copy"
                        | "copy_nonoverlapping"
                        | "write"
                        | "write_bytes"
                        | "write_unaligned"
                        | "write_volatile"
                        | "replace"
                        | "swap"
                        | "swap_nonoverlapping"
                )
            {
                return Some((
                    SinkKind::MemoryCopy,
                    format!("ptr::{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(
                func,
                "copy_nonoverlapping"
                    | "write_bytes"
                    | "write_unaligned"
                    | "write_volatile"
                    | "copy_from_slice"
                    | "copy_within"
                    | "clone_from_slice"
            ) {
                return Some((
                    SinkKind::MemoryCopy,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            // Rust allocation / length-driven capacity reservations
            if matches!(q_leaf, "alloc" | "Global" | "System")
                && matches!(
                    func,
                    "alloc" | "alloc_zeroed" | "realloc" | "allocate" | "allocate_zeroed"
                )
            {
                return Some((
                    SinkKind::Allocation,
                    format!("{q_leaf}::{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(
                q_leaf,
                "Vec"
                    | "String"
                    | "HashMap"
                    | "BTreeMap"
                    | "HashSet"
                    | "VecDeque"
                    | "BytesMut"
                    | "Box"
            ) && matches!(
                func,
                "with_capacity" | "try_with_capacity" | "new_uninit_slice" | "new_zeroed_slice"
            ) {
                return Some((
                    SinkKind::Allocation,
                    format!("{q_leaf}::{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if qual.is_some()
                && matches!(
                    func,
                    "reserve" | "reserve_exact" | "try_reserve" | "try_reserve_exact"
                )
            {
                return Some((
                    SinkKind::Allocation,
                    format!(".{func}"),
                    FlowConfidence::Heuristic,
                ));
            }
            // Rust socket / network read & write sinks
            if matches!(q_leaf, "UdpSocket" | "TcpStream" | "TcpListener" | "UnixStream") {
                match func {
                    "recv" | "recv_from" | "peek" | "peek_from" | "accept" => {
                        return Some((
                            SinkKind::NetworkRead,
                            format!("{q_leaf}::{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "send" | "send_to" => {
                        return Some((
                            SinkKind::NetworkWrite,
                            format!("{q_leaf}::{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    _ => {}
                }
            }
            if matches!(func, "recv_from" | "peek_from") {
                return Some((
                    SinkKind::NetworkRead,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(func, "send_to") {
                return Some((
                    SinkKind::NetworkWrite,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if (file_mentions_rust_net || rust_qual_looks_network(qual))
                && matches!(
                    func,
                    "read" | "read_exact" | "read_to_end" | "read_buf" | "recv" | "into_body"
                        | "to_bytes"
                )
                && rust_qual_looks_network(qual)
            {
                let api = match qual {
                    Some(q) if q != "<expr>" => format!("{q}.{func}"),
                    _ => func.to_string(),
                };
                return Some((SinkKind::NetworkRead, api, FlowConfidence::Direct));
            }
            if (file_mentions_rust_net || rust_qual_looks_network(qual))
                && matches!(func, "write_all" | "send")
                && rust_qual_looks_network(qual)
            {
                let api = match qual {
                    Some(q) if q != "<expr>" => format!("{q}.{func}"),
                    _ => func.to_string(),
                };
                return Some((SinkKind::NetworkWrite, api, FlowConfidence::Direct));
            }
            if q_leaf == "env" && matches!(func, "var" | "var_os" | "vars" | "vars_os" | "args" | "args_os")
            {
                return Some((
                    SinkKind::EnvRead,
                    format!("env::{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "reqwest" && func == "get" {
                return Some((
                    SinkKind::NetworkRead,
                    "reqwest::get".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if file_mentions_reqwest && qual.is_some() {
                if matches!(func, "post" | "put" | "patch" | "delete") {
                    return Some((
                        SinkKind::NetworkWrite,
                        format!("reqwest::{func}"),
                        FlowConfidence::Direct,
                    ));
                }
                if func == "get" {
                    return Some((
                        SinkKind::NetworkRead,
                        "reqwest::get".to_string(),
                        FlowConfidence::Direct,
                    ));
                }
            }
        }
        lang if is_js_like(lang) => {
            if matches!(
                func,
                "writeFile"
                    | "writeFileSync"
                    | "appendFile"
                    | "appendFileSync"
                    | "createWriteStream"
            ) {
                let api = match qual {
                    Some(q) => format!("{q}.{func}"),
                    None => func.to_string(),
                };
                return Some((SinkKind::DiskWrite, api, FlowConfidence::Direct));
            }
            if matches!(
                func,
                "unlink"
                    | "unlinkSync"
                    | "rm"
                    | "rmSync"
                    | "rmdir"
                    | "rmdirSync"
                    | "mkdir"
                    | "mkdirSync"
                    | "rename"
                    | "renameSync"
                    | "copyFile"
                    | "copyFileSync"
            ) && (qual.is_none() || matches!(q_leaf, "fs" | "promises" | "fsPromises"))
            {
                let api = match qual {
                    Some(q) => format!("{q}.{func}"),
                    None => func.to_string(),
                };
                return Some((SinkKind::DiskWrite, api, FlowConfidence::Direct));
            }
            if matches!(
                func,
                "readFile" | "readFileSync" | "createReadStream" | "readdir" | "readdirSync"
            ) {
                let api = match qual {
                    Some(q) => format!("{q}.{func}"),
                    None => func.to_string(),
                };
                return Some((SinkKind::DiskRead, api, FlowConfidence::Direct));
            }
            if q_leaf == "Bun" && func == "write" {
                return Some((
                    SinkKind::DiskWrite,
                    "Bun.write".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "Deno" && matches!(func, "writeTextFile" | "writeFile") {
                return Some((
                    SinkKind::DiskWrite,
                    format!("Deno.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "Deno" && matches!(func, "readTextFile" | "readFile") {
                return Some((
                    SinkKind::DiskRead,
                    format!("Deno.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if qual == Some("Deno.env") && func == "get" {
                return Some((
                    SinkKind::EnvRead,
                    "Deno.env.get".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if func == "fetch" && qual.is_none() {
                let is_write = args_indicate_http_write(arg_toks, stripped);
                let kind = if is_write {
                    SinkKind::NetworkWrite
                } else {
                    SinkKind::NetworkRead
                };
                return Some((kind, "fetch".to_string(), FlowConfidence::Direct));
            }
            if q_leaf == "axios" {
                let kind = if matches!(func, "post" | "put" | "patch" | "delete") {
                    SinkKind::NetworkWrite
                } else {
                    SinkKind::NetworkRead
                };
                return Some((kind, format!("axios.{func}"), FlowConfidence::Direct));
            }
            if func == "axios" && qual.is_none() {
                let kind = if args_indicate_http_write(arg_toks, stripped) {
                    SinkKind::NetworkWrite
                } else {
                    SinkKind::NetworkRead
                };
                return Some((kind, "axios".to_string(), FlowConfidence::Direct));
            }
            if matches!(q_leaf, "http" | "https") && matches!(func, "get" | "request") {
                let kind = if func == "request" && args_indicate_http_write(arg_toks, stripped) {
                    SinkKind::NetworkWrite
                } else {
                    SinkKind::NetworkRead
                };
                return Some((
                    kind,
                    format!("{q_leaf}.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(q_leaf, "child_process" | "cp")
                && matches!(
                    func,
                    "exec"
                        | "execSync"
                        | "execFile"
                        | "execFileSync"
                        | "spawn"
                        | "spawnSync"
                        | "fork"
                )
            {
                return Some((
                    SinkKind::ProcessExec,
                    format!("{q_leaf}.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if qual.is_none()
                && (matches!(func, "execSync" | "execFile" | "execFileSync" | "spawnSync")
                    || (file_mentions_child_process && matches!(func, "exec" | "spawn" | "fork")))
            {
                return Some((
                    SinkKind::ProcessExec,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            // JS/TS modern runtime & library process execution
            if q_leaf == "Bun" && matches!(func, "spawn" | "spawnSync") {
                return Some((
                    SinkKind::ProcessExec,
                    format!("Bun.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "Deno" && func == "Command" {
                return Some((
                    SinkKind::ProcessExec,
                    "Deno.Command".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(
                func,
                "execa" | "execaSync" | "execaCommand" | "execaCommandSync"
            ) {
                return Some((
                    SinkKind::ProcessExec,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(q_leaf, "shell" | "shelljs") && func == "exec" {
                return Some((
                    SinkKind::ProcessExec,
                    format!("{q_leaf}.exec"),
                    FlowConfidence::Direct,
                ));
            }
            // JS/TS dynamic code evaluation (`eval`, `new Function`, `vm.runIn*`, string-arg `setTimeout`)
            if func == "eval"
                && (qual.is_none() || matches!(q_leaf, "window" | "global" | "globalThis"))
            {
                return Some((
                    SinkKind::CodeEval,
                    "eval".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if is_new_call && func == "Function" && qual.is_none() {
                return Some((
                    SinkKind::CodeEval,
                    "new Function".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "vm"
                && matches!(
                    func,
                    "runInContext"
                        | "runInNewContext"
                        | "runInThisContext"
                        | "compileFunction"
                        | "Script"
                )
            {
                return Some((
                    SinkKind::CodeEval,
                    format!("vm.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(func, "setTimeout" | "setInterval")
                && (qual.is_none() || matches!(q_leaf, "window" | "global" | "globalThis"))
            {
                let args = split_top_level_commas(arg_toks);
                if let Some(first) = args.first() {
                    let is_callback_fn = first
                        .iter()
                        .any(|tk| tk.text == "function")
                        || first
                            .windows(2)
                            .any(|w| w[0].text == "=" && w[1].text == ">");
                    let is_string_eval = !is_callback_fn
                        && first
                            .iter()
                            .any(|tk| is_string_tok(tk.text) || tk.text == "+");
                    if is_string_eval {
                        return Some((
                            SinkKind::CodeEval,
                            func.to_string(),
                            FlowConfidence::Heuristic,
                        ));
                    }
                }
            }
            // JS/TS DOM XSS call sinks
            if q_leaf == "document" && matches!(func, "write" | "writeln") {
                return Some((
                    SinkKind::DomXss,
                    format!("document.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(
                func,
                "insertAdjacentHTML" | "createContextualFragment" | "parseFromString"
            ) {
                let api = match qual {
                    Some(q) if q != "<expr>" => format!("{q}.{func}"),
                    _ => func.to_string(),
                };
                return Some((SinkKind::DomXss, api, FlowConfidence::Direct));
            }
            // JS/TS Buffer / TypedArray allocation & copy sinks
            if q_leaf == "Buffer"
                && matches!(func, "alloc" | "allocUnsafe" | "allocUnsafeSlow")
            {
                return Some((
                    SinkKind::Allocation,
                    format!("Buffer.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if is_new_call
                && qual.is_none()
                && matches!(
                    func,
                    "Uint8Array"
                        | "Int8Array"
                        | "Uint16Array"
                        | "Int16Array"
                        | "Uint32Array"
                        | "Int32Array"
                        | "Float32Array"
                        | "Float64Array"
                        | "BigInt64Array"
                        | "BigUint64Array"
                        | "ArrayBuffer"
                        | "SharedArrayBuffer"
                        | "Buffer"
                )
            {
                return Some((
                    SinkKind::Allocation,
                    format!("new {func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(
                func,
                "setUint8"
                    | "setUint16"
                    | "setUint32"
                    | "setInt8"
                    | "setInt16"
                    | "setInt32"
                    | "setFloat32"
                    | "setFloat64"
                    | "setBigInt64"
                    | "setBigUint64"
            ) && qual.is_some()
            {
                return Some((
                    SinkKind::MemoryCopy,
                    format!("DataView.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if func == "copy" && js_qual_looks_buffer(qual) {
                return Some((
                    SinkKind::MemoryCopy,
                    "Buffer.copy".to_string(),
                    FlowConfidence::Heuristic,
                ));
            }
            // JS/TS Fetch/Request/Response body reader sources
            if matches!(q_leaf, "req" | "request" | "res" | "response")
                && matches!(func, "json" | "text" | "formData" | "arrayBuffer" | "blob")
            {
                return Some((
                    SinkKind::NetworkRead,
                    format!("{q_leaf}.{func}"),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::Python => {
            if func == "open" && (qual.is_none() || matches!(q_leaf, "io" | "codecs")) {
                let kind = classify_open_mode(arg_toks, stripped);
                return Some((kind, "open".to_string(), FlowConfidence::Direct));
            }
            if qual.is_some() && matches!(func, "write_text" | "write_bytes") {
                return Some((
                    SinkKind::DiskWrite,
                    format!("Path.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if qual.is_some() && matches!(func, "read_text" | "read_bytes") {
                return Some((
                    SinkKind::DiskRead,
                    format!("Path.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "os"
                && matches!(
                    func,
                    "remove" | "unlink" | "rename" | "replace" | "mkdir" | "makedirs"
                )
            {
                return Some((
                    SinkKind::DiskWrite,
                    format!("os.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "shutil"
                && matches!(func, "copy" | "copy2" | "copytree" | "move" | "rmtree")
            {
                return Some((
                    SinkKind::DiskWrite,
                    format!("shutil.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "os" && func == "getenv" {
                return Some((
                    SinkKind::EnvRead,
                    "os.getenv".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "subprocess"
                && matches!(
                    func,
                    "run" | "Popen" | "call" | "check_call" | "check_output"
                )
            {
                return Some((
                    SinkKind::ProcessExec,
                    format!("subprocess.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if qual.is_none() && func == "Popen" {
                return Some((
                    SinkKind::ProcessExec,
                    "Popen".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "os" && matches!(func, "system" | "popen" | "execv" | "execvp" | "execve")
            {
                return Some((
                    SinkKind::ProcessExec,
                    format!("os.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(q_leaf, "requests" | "httpx") {
                if matches!(func, "post" | "put" | "patch" | "delete") {
                    return Some((
                        SinkKind::NetworkWrite,
                        format!("{q_leaf}.{func}"),
                        FlowConfidence::Direct,
                    ));
                }
                if matches!(func, "get" | "head") {
                    return Some((
                        SinkKind::NetworkRead,
                        format!("{q_leaf}.{func}"),
                        FlowConfidence::Direct,
                    ));
                }
            }
            if q_leaf == "request" && func == "urlopen" {
                return Some((
                    SinkKind::NetworkRead,
                    "urllib.request.urlopen".to_string(),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::Go => {
            if matches!(q_leaf, "os" | "ioutil") {
                match func {
                    "WriteFile" | "Create" | "CreateTemp" | "Remove" | "RemoveAll" | "Rename"
                    | "Mkdir" | "MkdirAll" => {
                        return Some((
                            SinkKind::DiskWrite,
                            format!("{q_leaf}.{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "OpenFile" => {
                        let only_rdonly = arg_toks.iter().any(|t| t.text == "O_RDONLY")
                            && !arg_toks.iter().any(|t| {
                                matches!(
                                    t.text,
                                    "O_WRONLY" | "O_RDWR" | "O_CREATE" | "O_APPEND" | "O_TRUNC"
                                )
                            });
                        let kind = if only_rdonly {
                            SinkKind::DiskRead
                        } else {
                            SinkKind::DiskWrite
                        };
                        return Some((
                            kind,
                            "os.OpenFile".to_string(),
                            FlowConfidence::Direct,
                        ));
                    }
                    "ReadFile" | "Open" | "ReadDir" => {
                        return Some((
                            SinkKind::DiskRead,
                            format!("{q_leaf}.{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "Getenv" | "LookupEnv" | "Environ" => {
                        return Some((
                            SinkKind::EnvRead,
                            format!("os.{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "StartProcess" => {
                        return Some((
                            SinkKind::ProcessExec,
                            "os.StartProcess".to_string(),
                            FlowConfidence::Direct,
                        ));
                    }
                    _ => {}
                }
            }
            if q_leaf == "http" {
                match func {
                    "Post" | "PostForm" => {
                        return Some((
                            SinkKind::NetworkWrite,
                            format!("http.{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "Get" | "Head" => {
                        return Some((
                            SinkKind::NetworkRead,
                            format!("http.{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    "NewRequest" | "NewRequestWithContext" => {
                        let kind = if args_indicate_http_write(arg_toks, stripped) {
                            SinkKind::NetworkWrite
                        } else {
                            SinkKind::NetworkRead
                        };
                        return Some((
                            kind,
                            format!("http.{func}"),
                            FlowConfidence::Direct,
                        ));
                    }
                    _ => {}
                }
            }
            if q_leaf == "exec" && matches!(func, "Command" | "CommandContext") {
                return Some((
                    SinkKind::ProcessExec,
                    format!("exec.{func}"),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::Java | Language::Kotlin | Language::Scala => {
            if q_leaf == "Files" {
                if matches!(
                    func,
                    "write"
                        | "writeString"
                        | "copy"
                        | "move"
                        | "delete"
                        | "deleteIfExists"
                        | "createFile"
                        | "createDirectories"
                ) {
                    return Some((
                        SinkKind::DiskWrite,
                        format!("Files.{func}"),
                        FlowConfidence::Direct,
                    ));
                }
                if matches!(func, "readString" | "readAllBytes" | "readAllLines" | "lines") {
                    return Some((
                        SinkKind::DiskRead,
                        format!("Files.{func}"),
                        FlowConfidence::Direct,
                    ));
                }
            }
            if q_leaf == "System" && matches!(func, "getenv" | "getProperty") {
                return Some((
                    SinkKind::EnvRead,
                    format!("System.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if func == "exec" && qual.is_some() {
                return Some((
                    SinkKind::ProcessExec,
                    "Runtime.exec".to_string(),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::CSharp => {
            if q_leaf == "File" {
                if matches!(
                    func,
                    "WriteAllText"
                        | "WriteAllBytes"
                        | "WriteAllLines"
                        | "AppendAllText"
                        | "AppendAllLines"
                        | "Create"
                        | "Delete"
                        | "Move"
                        | "Copy"
                        | "WriteAllTextAsync"
                ) {
                    return Some((
                        SinkKind::DiskWrite,
                        format!("File.{func}"),
                        FlowConfidence::Direct,
                    ));
                }
                if matches!(
                    func,
                    "ReadAllText"
                        | "ReadAllBytes"
                        | "ReadAllLines"
                        | "OpenRead"
                        | "ReadAllTextAsync"
                ) {
                    return Some((
                        SinkKind::DiskRead,
                        format!("File.{func}"),
                        FlowConfidence::Direct,
                    ));
                }
            }
            if q_leaf == "Environment"
                && matches!(func, "GetEnvironmentVariable" | "GetEnvironmentVariables")
            {
                return Some((
                    SinkKind::EnvRead,
                    format!("Environment.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "Process" && func == "Start" {
                return Some((
                    SinkKind::ProcessExec,
                    "Process.Start".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if qual.is_some() && matches!(func, "PostAsync" | "PutAsync" | "DeleteAsync") {
                return Some((
                    SinkKind::NetworkWrite,
                    format!("HttpClient.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if qual.is_some() && matches!(func, "GetAsync" | "GetStringAsync") {
                return Some((
                    SinkKind::NetworkRead,
                    format!("HttpClient.{func}"),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::Ruby => {
            if matches!(q_leaf, "File" | "IO") && matches!(func, "write" | "binwrite") {
                return Some((
                    SinkKind::DiskWrite,
                    format!("{q_leaf}.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(q_leaf, "File" | "IO") && matches!(func, "read" | "binread" | "readlines")
            {
                return Some((
                    SinkKind::DiskRead,
                    format!("{q_leaf}.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "File" && func == "open" {
                let kind = classify_open_mode(arg_toks, stripped);
                return Some((kind, "File.open".to_string(), FlowConfidence::Direct));
            }
            if q_leaf == "HTTP" && matches!(func, "post" | "post_form") {
                return Some((
                    SinkKind::NetworkWrite,
                    format!("Net::HTTP.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "HTTP" && matches!(func, "get" | "get_response") {
                return Some((
                    SinkKind::NetworkRead,
                    format!("Net::HTTP.{func}"),
                    FlowConfidence::Direct,
                ));
            }
            if q_leaf == "Open3" || (qual.is_none() && func == "system") {
                return Some((
                    SinkKind::ProcessExec,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::Php => {
            if matches!(
                func,
                "file_put_contents" | "fwrite" | "fputs" | "unlink" | "move_uploaded_file"
            ) {
                return Some((
                    SinkKind::DiskWrite,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if func == "file_get_contents" {
                let is_http = first_arg_literal(arg_toks, stripped)
                    .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://"));
                let kind = if is_http {
                    SinkKind::NetworkRead
                } else {
                    SinkKind::DiskRead
                };
                return Some((kind, "file_get_contents".to_string(), FlowConfidence::Direct));
            }
            if func == "fopen" {
                let kind = classify_open_mode(arg_toks, stripped);
                return Some((kind, "fopen".to_string(), FlowConfidence::Direct));
            }
            if func == "getenv" {
                return Some((
                    SinkKind::EnvRead,
                    "getenv".to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if matches!(func, "shell_exec" | "proc_open" | "passthru" | "popen" | "system") {
                return Some((
                    SinkKind::ProcessExec,
                    func.to_string(),
                    FlowConfidence::Direct,
                ));
            }
            if func == "curl_exec" {
                return Some((
                    SinkKind::NetworkRead,
                    "curl_exec".to_string(),
                    FlowConfidence::Direct,
                ));
            }
        }
        Language::C | Language::Cpp | Language::ObjC => {
            if qual.is_none() || matches!(q_leaf, "std") {
                // 1. Memory-copy / buffer write sinks
                if matches!(
                    func,
                    "memcpy"
                        | "memmove"
                        | "memset"
                        | "bcopy"
                        | "bzero"
                        | "explicit_bzero"
                        | "strcpy"
                        | "strncpy"
                        | "strcat"
                        | "strncat"
                        | "stpcpy"
                        | "stpncpy"
                        | "strlcpy"
                        | "strlcat"
                        | "sprintf"
                        | "vsprintf"
                        | "snprintf"
                        | "vsnprintf"
                        | "wcscpy"
                        | "wcsncpy"
                        | "wcscat"
                        | "wcsncat"
                        | "swprintf"
                        | "gets"
                ) {
                    return Some((
                        SinkKind::MemoryCopy,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 2. Allocation (length-driven) sinks
                if matches!(
                    func,
                    "malloc"
                        | "calloc"
                        | "realloc"
                        | "reallocarray"
                        | "alloca"
                        | "__builtin_alloca"
                        | "aligned_alloc"
                        | "posix_memalign"
                        | "valloc"
                        | "pvalloc"
                        | "strdup"
                        | "strndup"
                        | "asprintf"
                        | "vasprintf"
                ) {
                    return Some((
                        SinkKind::Allocation,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 3. Network-read (attacker data sources)
                if matches!(
                    func,
                    "recv"
                        | "recvfrom"
                        | "recvmsg"
                        | "recvmmsg"
                        | "SSL_read"
                        | "SSL_read_ex"
                        | "BIO_read"
                        | "BIO_read_ex"
                        | "gnutls_record_recv"
                        | "wolfSSL_read"
                        | "mbedtls_ssl_read"
                ) {
                    return Some((
                        SinkKind::NetworkRead,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 4. Network-write
                if matches!(
                    func,
                    "send"
                        | "sendto"
                        | "sendmsg"
                        | "sendmmsg"
                        | "SSL_write"
                        | "SSL_write_ex"
                        | "BIO_write"
                        | "BIO_write_ex"
                        | "gnutls_record_send"
                        | "wolfSSL_write"
                        | "mbedtls_ssl_write"
                ) {
                    return Some((
                        SinkKind::NetworkWrite,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 5. Format-string sinks (non-literal format argument)
                if is_c_non_literal_format_call(func, arg_toks) {
                    return Some((
                        SinkKind::FormatString,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 6. Process execution sinks
                if matches!(
                    func,
                    "system"
                        | "popen"
                        | "execl"
                        | "execle"
                        | "execlp"
                        | "execv"
                        | "execve"
                        | "execvp"
                        | "execvpe"
                        | "fexecve"
                        | "posix_spawn"
                        | "posix_spawnp"
                ) {
                    return Some((
                        SinkKind::ProcessExec,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 7. Disk & FD I/O (including socket-fd `read()` detection)
                if matches!(func, "fopen" | "freopen" | "fdopen") {
                    let kind = classify_open_mode(arg_toks, stripped);
                    return Some((kind, func.to_string(), FlowConfidence::Direct));
                }
                if matches!(func, "open" | "openat") {
                    let kind = classify_posix_open_flags(arg_toks);
                    return Some((kind, func.to_string(), FlowConfidence::Direct));
                }
                if matches!(func, "read" | "pread" | "readv") {
                    if c_fd_arg_looks_like_socket(arg_toks) {
                        return Some((
                            SinkKind::NetworkRead,
                            func.to_string(),
                            FlowConfidence::Direct,
                        ));
                    } else if file_has_c_sockets {
                        return Some((
                            SinkKind::NetworkRead,
                            func.to_string(),
                            FlowConfidence::Heuristic,
                        ));
                    } else {
                        return Some((
                            SinkKind::DiskRead,
                            func.to_string(),
                            FlowConfidence::Direct,
                        ));
                    }
                }
                if matches!(
                    func,
                    "creat"
                        | "fwrite"
                        | "fputs"
                        | "fputc"
                        | "write"
                        | "pwrite"
                        | "writev"
                        | "unlink"
                        | "unlinkat"
                        | "rename"
                        | "renameat"
                        | "mkstemp"
                        | "mkostemp"
                        | "tmpfile"
                        | "remove"
                        | "chmod"
                        | "chown"
                        | "mkdir"
                        | "rmdir"
                ) {
                    return Some((
                        SinkKind::DiskWrite,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }
                if matches!(func, "fread" | "fgets" | "fgetc" | "fscanf") {
                    return Some((
                        SinkKind::DiskRead,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }

                // 8. Environment reads
                if matches!(func, "getenv" | "secure_getenv") {
                    return Some((
                        SinkKind::EnvRead,
                        func.to_string(),
                        FlowConfidence::Direct,
                    ));
                }
            }
        }
        _ => {}
    }

    // 2. Cross-language Database / KV / Browser Storage / ORM driver methods
    if matches!(q_leaf, "localStorage" | "sessionStorage") {
        if matches!(func, "setItem" | "removeItem" | "clear") {
            return Some((
                SinkKind::DbWrite,
                format!("{q_leaf}.{func}"),
                FlowConfidence::Direct,
            ));
        }
        if matches!(func, "getItem" | "key") {
            return Some((
                SinkKind::DbRead,
                format!("{q_leaf}.{func}"),
                FlowConfidence::Direct,
            ));
        }
    }

    if q_leaf.to_ascii_lowercase().contains("redis") {
        if matches!(
            func,
            "set" | "setex" | "hset" | "mset" | "del" | "lpush" | "rpush" | "sadd" | "zadd"
        ) {
            return Some((
                SinkKind::DbWrite,
                format!("{q_leaf}.{func}"),
                FlowConfidence::Direct,
            ));
        }
        if matches!(func, "get" | "hget" | "hgetall" | "mget" | "lrange" | "smembers") {
            return Some((
                SinkKind::DbRead,
                format!("{q_leaf}.{func}"),
                FlowConfidence::Direct,
            ));
        }
    }

    if qual.is_some() {
        match func {
            "put_item" | "putItem" | "delete_item" | "deleteItem" | "update_item"
            | "updateItem" | "batch_write_item" | "insert_one" | "insert_many" | "insertOne"
            | "insertMany" | "update_one" | "update_many" | "updateOne" | "updateMany"
            | "delete_one" | "delete_many" | "deleteOne" | "deleteMany" | "replace_one"
            | "replaceOne" | "bulk_write" | "bulkWrite" | "upsert" | "executemany"
            | "execute_batch" => {
                return Some((
                    SinkKind::DbWrite,
                    format!(".{func}"),
                    FlowConfidence::Direct,
                ));
            }
            "get_item" | "getItem" | "find_one" | "find_many" | "findOne" | "findMany"
            | "findUnique" | "findFirst" | "fetchone" | "fetchall" | "fetch_one" | "fetch_all"
            | "fetch_optional" => {
                return Some((
                    SinkKind::DbRead,
                    format!(".{func}"),
                    FlowConfidence::Direct,
                ));
            }
            "execute" | "Execute" | "Exec" | "ExecContext"
                if !matches!(q_leaf, "re" | "regex" | "RegExp") =>
            {
                let arg_sql = first_arg_literal(arg_toks, stripped).and_then(classify_sql_statement);
                let kind = match arg_sql {
                    Some((SinkKind::DbRead, _)) => SinkKind::DbRead,
                    _ => SinkKind::DbWrite,
                };
                return Some((kind, format!(".{func}"), FlowConfidence::Direct));
            }
            "query" | "query_row" | "query_map" | "queryRow" | "Query" | "QueryRow"
            | "QueryContext" => {
                let arg_sql = first_arg_literal(arg_toks, stripped).and_then(classify_sql_statement);
                let kind = match arg_sql {
                    Some((SinkKind::DbWrite, _)) => SinkKind::DbWrite,
                    _ => SinkKind::DbRead,
                };
                return Some((kind, format!(".{func}"), FlowConfidence::Direct));
            }
            "save" => {
                return Some((
                    SinkKind::DbWrite,
                    ".save".to_string(),
                    FlowConfidence::Heuristic,
                ));
            }
            _ => {}
        }
    }

    None
}

fn first_arg_literal<'a>(arg_toks: &[Token<'_>], stripped: &'a StrippedSource) -> Option<&'a str> {
    for tok in arg_toks {
        if is_string_tok(tok.text) {
            if let Some(lit) = stripped.literal_at(tok.start) {
                return Some(lit.value.as_str());
            }
        }
    }
    None
}

fn classify_open_mode(arg_toks: &[Token<'_>], stripped: &StrippedSource) -> SinkKind {
    let mut lit_idx = 0usize;
    for tok in arg_toks {
        if is_string_tok(tok.text) {
            if let Some(lit) = stripped.literal_at(tok.start) {
                if lit_idx >= 1 {
                    let m = lit.value.trim();
                    if m.starts_with('w')
                        || m.starts_with('a')
                        || m.starts_with('x')
                        || m.contains('+')
                    {
                        return SinkKind::DiskWrite;
                    }
                }
                lit_idx += 1;
            }
        }
    }
    SinkKind::DiskRead
}

fn args_indicate_http_write(arg_toks: &[Token<'_>], stripped: &StrippedSource) -> bool {
    for (idx, tok) in arg_toks.iter().enumerate() {
        if tok.text == "body" && arg_toks.get(idx + 1).map(|t| t.text) == Some(":") {
            return true;
        }
        if is_string_tok(tok.text) {
            if let Some(lit) = stripped.literal_at(tok.start) {
                let up = lit.value.trim().to_ascii_uppercase();
                if matches!(up.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                    return true;
                }
            }
        }
    }
    false
}

fn detect_sql_literal_sinks(
    rel_path: &str,
    stripped: &StrippedSource,
    funcs: &FuncSpanIndex<'_>,
    existing_sinks: &[SinkSite],
) -> Vec<SinkSite> {
    let mut out = Vec::new();
    for lit in &stripped.literals {
        let Some((kind, sql_api)) = classify_sql_statement(&lit.value) else {
            continue;
        };
        // Avoid duplicate emission on the exact same line when an explicit `.execute(...)` or `.query(...)`
        // call already recorded a Direct DB sink on that line.
        if existing_sinks
            .iter()
            .any(|s| s.line == lit.line && matches!(s.kind, SinkKind::DbWrite | SinkKind::DbRead))
        {
            continue;
        }
        let fn_name = funcs
            .innermost_for_offset(lit.start)
            .map(|f| f.name.clone());
        out.push(SinkSite {
            file: rel_path.to_string(),
            function: fn_name,
            line: lit.line,
            kind,
            api: sql_api.to_string(),
            confidence: FlowConfidence::Heuristic,
            detail: clamp_detail(lit.value.trim()),
            guard: None,
            length_from_param: false,
            source_tainted: false,
            tainted_args: Vec::new(),
        });
    }
    out
}

fn is_sql_table_token(tok: &str) -> bool {
    let clean = tok.trim_matches(|c: char| matches!(c, '`' | '"' | '[' | ']' | '(' | ')' | ';'));
    if clean.is_empty() {
        return false;
    }
    let upper = clean.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "A" | "AN" | "THE" | "THIS" | "THAT" | "YOUR" | "ALL" | "ANY" | "ONE" | "SOME"
    ) {
        return false;
    }
    clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
        && clean
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
}

/// Detect SQL DML/DDL statements inside string literals while rejecting ordinary English prose.
fn classify_sql_statement(raw: &str) -> Option<(SinkKind, &'static str)> {
    let trimmed = raw.trim();
    if trimmed.len() < 10 {
        return None;
    }
    let words: Vec<&str> = trimmed.split_whitespace().take(24).collect();
    if words.len() < 3 {
        return None;
    }
    let w0 = words[0].to_ascii_uppercase();
    let w1 = words[1].to_ascii_uppercase();

    match w0.as_str() {
        "INSERT" => {
            if w1 == "INTO" && is_sql_table_token(words[2]) {
                return Some((SinkKind::DbWrite, "SQL INSERT"));
            }
            if w1 == "OR"
                && words.len() >= 5
                && words[3].eq_ignore_ascii_case("INTO")
                && is_sql_table_token(words[4])
            {
                return Some((SinkKind::DbWrite, "SQL INSERT"));
            }
            if w1 == "IGNORE"
                && words.len() >= 4
                && words[2].eq_ignore_ascii_case("INTO")
                && is_sql_table_token(words[3])
            {
                return Some((SinkKind::DbWrite, "SQL INSERT"));
            }
        }
        "REPLACE" if w1 == "INTO" && is_sql_table_token(words[2]) => {
            return Some((SinkKind::DbWrite, "SQL REPLACE"));
        }
        "UPDATE" => {
            if words.len() >= 4
                && is_sql_table_token(words[1])
                && words[2].eq_ignore_ascii_case("SET")
                && trimmed.contains('=')
            {
                return Some((SinkKind::DbWrite, "SQL UPDATE"));
            }
        }
        "DELETE" => {
            if w1 == "FROM" && is_sql_table_token(words[2]) {
                return Some((SinkKind::DbWrite, "SQL DELETE"));
            }
        }
        "CREATE" => {
            if w1 == "TABLE" {
                let tbl_idx = if words.len() >= 6
                    && words[2].eq_ignore_ascii_case("IF")
                    && words[3].eq_ignore_ascii_case("NOT")
                    && words[4].eq_ignore_ascii_case("EXISTS")
                {
                    5
                } else {
                    2
                };
                if words.get(tbl_idx).is_some_and(|w| is_sql_table_token(w)) {
                    return Some((SinkKind::DbWrite, "SQL CREATE TABLE"));
                }
            }
        }
        "SELECT" => {
            let mut from_pos = None;
            for (idx, &w) in words.iter().enumerate().skip(2) {
                if w.eq_ignore_ascii_case("FROM") {
                    from_pos = Some(idx);
                    break;
                }
                let up = w.trim_matches(',').to_ascii_uppercase();
                if matches!(up.as_str(), "A" | "AN" | "THE" | "ANY" | "ONE") {
                    return None;
                }
            }
            if let Some(fp) = from_pos {
                if words.get(fp + 1).is_some_and(|w| is_sql_table_token(w)) {
                    return Some((SinkKind::DbRead, "SQL SELECT"));
                }
            }
        }
        _ => {}
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn push_sink_at(
    sinks: &mut Vec<SinkSite>,
    rel_path: &str,
    funcs: &FuncSpanIndex<'_>,
    line_starts: &[usize],
    offset: usize,
    kind: SinkKind,
    api: &str,
    confidence: FlowConfidence,
    detail: &str,
) {
    let line = line_for_offset(line_starts, offset);
    let function = funcs.innermost_for_offset(offset).map(|f| f.name.clone());
    sinks.push(SinkSite {
        file: rel_path.to_string(),
        function,
        line,
        kind,
        api: api.to_string(),
        confidence,
        detail: clamp_detail(detail),
        guard: None,
        length_from_param: false,
        source_tainted: false,
        tainted_args: Vec::new(),
    });
}

fn classify_posix_open_flags(arg_toks: &[Token<'_>]) -> SinkKind {
    let has_write = arg_toks.iter().any(|t| {
        matches!(
            t.text,
            "O_WRONLY" | "O_RDWR" | "O_CREAT" | "O_TRUNC" | "O_APPEND" | "O_TMPFILE"
        )
    });
    if has_write {
        SinkKind::DiskWrite
    } else {
        SinkKind::DiskRead
    }
}

fn c_fd_arg_looks_like_socket(arg_toks: &[Token<'_>]) -> bool {
    let args = split_top_level_commas(arg_toks);
    let Some(first) = args.first() else {
        return false;
    };
    first.iter().any(|tok| {
        let lower = tok.text.to_ascii_lowercase();
        lower.contains("sock")
            || lower.contains("conn")
            || lower.contains("peer")
            || lower.contains("client")
            || lower.contains("net")
            || lower.contains("ssl")
            || lower.contains("tls")
            || lower.contains("chan")
    })
}

/// Format-string parameter index for C printf-family functions (`None` if not a printf-family sink).
fn c_format_arg_index(func: &str) -> Option<usize> {
    match func {
        "printf" | "vprintf" => Some(0),
        "fprintf" | "dprintf" | "sprintf" | "vsprintf" | "vfprintf" | "vdprintf" | "asprintf"
        | "vasprintf" | "syslog" | "err" | "errx" | "warn" | "warnx" => Some(1),
        "snprintf" | "vsnprintf" | "swprintf" => Some(2),
        _ => None,
    }
}

/// Returns `true` when `func` is a C printf-family function AND its format argument is NOT a string literal.
fn is_c_non_literal_format_call(func: &str, arg_toks: &[Token<'_>]) -> bool {
    let Some(fmt_idx) = c_format_arg_index(func) else {
        return false;
    };
    let args = split_top_level_commas(arg_toks);
    let Some(fmt_arg) = args.get(fmt_idx) else {
        return false;
    };
    if fmt_arg.is_empty() {
        return false;
    }
    // Safe if every token in the format arg is a string literal (handles adjacent `"a" "b"` concatenation)
    // or a `gettext("...")` / `_("...")` wrapping a literal.
    if fmt_arg.iter().all(|t| is_string_tok(t.text)) {
        return false;
    }
    if fmt_arg.iter().any(|t| is_string_tok(t.text))
        && fmt_arg.len() <= 5
        && fmt_arg.first().is_some_and(|t| matches!(t.text, "_" | "gettext" | "N_" | "T_"))
    {
        return false;
    }
    // Safe if ternary choosing between string literals: `cond ? "a" : "b"`
    if fmt_arg.iter().any(|t| t.text == "?")
        && fmt_arg.iter().any(|t| t.text == ":")
        && fmt_arg.iter().filter(|t| is_string_tok(t.text)).count() >= 2
    {
        return false;
    }
    true
}

/// Length/size/format/command/eval/DOM argument indices that are security-critical for C, Rust, and JS/TS sinks.
fn sink_critical_arg_indices(language: Language, api: &str, kind: SinkKind) -> &'static [usize] {
    if matches!(language, Language::C | Language::Cpp | Language::ObjC) {
        return match kind {
            SinkKind::MemoryCopy => match api {
                "memcpy" | "memmove" | "memset" | "bcopy" | "strncpy" | "strncat" | "stpncpy"
                | "strlcpy" | "strlcat" | "wcsncpy" | "wcsncat" => &[2],
                "bzero" | "explicit_bzero" | "snprintf" | "vsnprintf" | "swprintf" => &[1],
                "strcpy" | "strcat" | "stpcpy" | "wcscpy" | "wcscat" | "sprintf" | "vsprintf" => {
                    &[1]
                }
                "gets" => &[0],
                _ => &[],
            },
            SinkKind::Allocation => match api {
                "malloc" | "alloca" | "__builtin_alloca" | "valloc" | "pvalloc" | "strdup"
                | "vla" => &[0],
                "calloc" => &[0, 1],
                "realloc" | "strndup" | "aligned_alloc" => &[1],
                "reallocarray" => &[1, 2],
                "posix_memalign" => &[2],
                _ => &[],
            },
            SinkKind::FormatString => match c_format_arg_index(api) {
                Some(0) => &[0],
                Some(1) => &[1],
                Some(2) => &[2],
                _ => &[],
            },
            SinkKind::ProcessExec => &[0, 1],
            _ => &[],
        };
    }
    if language == Language::Rust {
        return match kind {
            SinkKind::UnsafeOp => &[0, 1],
            SinkKind::MemoryCopy => {
                if api.contains("copy_nonoverlapping") || api.ends_with("::copy") {
                    &[1, 2]
                } else if api.contains("write_bytes") {
                    &[1, 2]
                } else {
                    &[0, 1]
                }
            }
            SinkKind::Allocation => &[0, 1],
            SinkKind::ProcessExec | SinkKind::DiskWrite => &[0],
            SinkKind::DbWrite => &[0],
            _ => &[],
        };
    }
    if is_js_like(language) {
        return match kind {
            SinkKind::CodeEval => &[0],
            SinkKind::DomXss => {
                if api.contains("insertAdjacentHTML") {
                    &[1]
                } else {
                    &[0]
                }
            }
            SinkKind::ProcessExec => &[0, 1],
            SinkKind::Allocation | SinkKind::DiskWrite | SinkKind::DbWrite => &[0],
            SinkKind::MemoryCopy => &[0, 1],
            _ => &[],
        };
    }
    &[]
}

fn rust_qual_looks_network(qual: Option<&str>) -> bool {
    let Some(q) = qual else {
        return false;
    };
    let lower = q.to_ascii_lowercase();
    lower.contains("sock")
        || lower.contains("stream")
        || lower.contains("conn")
        || lower.contains("tcp")
        || lower.contains("udp")
        || lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("http")
        || lower.contains("req")
        || lower.contains("body")
        || lower.contains("client")
        || lower.contains("peer")
        || lower.contains("net")
        || lower.contains("ws")
        || lower.contains("hyper")
}

fn js_qual_looks_buffer(qual: Option<&str>) -> bool {
    let Some(q) = qual else {
        return false;
    };
    let lower = q.to_ascii_lowercase();
    lower == "buffer"
        || lower.contains("buf")
        || lower.contains("bytes")
        || lower.contains("chunk")
        || lower.contains("packet")
        || lower.contains("frame")
        || lower.contains("payload")
}

fn is_std_rust_macro(name: &str) -> bool {
    matches!(
        name,
        "println"
            | "eprintln"
            | "print"
            | "eprint"
            | "format"
            | "format_args"
            | "write"
            | "writeln"
            | "vec"
            | "panic"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "todo"
            | "unimplemented"
            | "unreachable"
            | "cfg"
            | "matches"
            | "include_str"
            | "include_bytes"
            | "env"
            | "option_env"
            | "concat"
            | "stringify"
            | "file"
            | "line"
            | "column"
            | "module_path"
            | "compile_error"
            | "dbg"
            | "info"
            | "warn"
            | "error"
            | "debug"
            | "trace"
            | "macro_rules"
    )
}

fn format_call_detail(api: &str, arg_toks: &[Token<'_>], stripped: &StrippedSource) -> String {
    if let Some(lit) = first_arg_literal(arg_toks, stripped) {
        let clean = lit.trim();
        if !clean.is_empty() {
            return clamp_detail(&format!("{api}(\"{clean}\")"));
        }
    }
    let preview: Vec<&str> = arg_toks
        .iter()
        .take(6)
        .map(|t| if is_string_tok(t.text) { "\"...\"" } else { t.text })
        .collect();
    clamp_detail(&format!("{api}({})", preview.join(" ")))
}

fn clamp_detail(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = collapsed.chars().count();
    if count <= MAX_DETAIL_CHARS {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(MAX_DETAIL_CHARS).collect();
        format!("{prefix}...")
    }
}

fn is_trivial_method_call(name: &str) -> bool {
    matches!(
        name,
        "clone"
            | "to_string"
            | "to_owned"
            | "as_str"
            | "as_bytes"
            | "as_ref"
            | "as_mut"
            | "as_deref"
            | "unwrap"
            | "unwrap_or"
            | "unwrap_or_default"
            | "unwrap_or_else"
            | "expect"
            | "ok"
            | "err"
            | "is_some"
            | "is_none"
            | "is_ok"
            | "is_err"
            | "is_empty"
            | "len"
            | "iter"
            | "iter_mut"
            | "into_iter"
            | "collect"
            | "into"
            | "from"
            | "trim"
            | "trim_start"
            | "trim_end"
            | "toString"
            | "valueOf"
    )
}

fn is_collection_mutator_method(name: &str) -> bool {
    matches!(
        name,
        "insert"
            | "push"
            | "push_back"
            | "push_front"
            | "set"
            | "put"
            | "delete"
            | "remove"
            | "clear"
            | "extend"
            | "append"
            | "add"
            | "update"
            | "setdefault"
            | "pop"
            | "Store"
            | "Delete"
            | "LoadOrStore"
            | "Swap"
            | "fetch_add"
            | "fetch_sub"
            | "store"
            | "swap"
    )
}

#[allow(clippy::too_many_arguments)]
fn build_function_summary(
    rel_path: &str,
    language: Language,
    rf: &RawFuncSpan,
    fn_idx: usize,
    func_index: &FuncSpanIndex<'_>,
    toks: &[Token<'_>],
    line_starts: &[usize],
    module_globals: &BTreeSet<String>,
    module_candidates: &BTreeSet<String>,
    fn_api_sinks: &mut [SinkSite],
    line_guards: Option<&LineGuards>,
) -> FunctionSummary {
    let body_start = rf.body_tok_start.min(toks.len());
    let body_end = rf.body_tok_end.min(toks.len()).max(body_start);
    let body = &toks[body_start..body_end];
    let body_delims = build_delim_maps(body);
    let is_c_family = matches!(language, Language::C | Language::Cpp | Language::ObjC);
    let is_taint_lang = is_c_family || language == Language::Rust || is_js_like(language);

    // Exclude tokens belonging to nested named functions so inner functions don't pollute outer summaries.
    let nested_spans = func_index.nested_byte_spans_for(fn_idx);
    let is_in_nested_fn = |tok_offset: usize| -> bool {
        !nested_spans.is_empty()
            && nested_spans
                .iter()
                .any(|&(s, e)| tok_offset >= s && tok_offset <= e)
    };

    // Initialize taint map: param_name -> {param_idx}.
    let mut taint: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut param_set: BTreeSet<&str> = BTreeSet::new();
    for (idx, p) in rf.params.iter().enumerate() {
        if p != "_" && !p.is_empty() {
            taint.entry(p.clone()).or_default().insert(idx);
            param_set.insert(p.as_str());
        }
    }

    let mut source_tainted_vars: BTreeSet<String> = BTreeSet::new();
    let mut local_vars: BTreeSet<String> = BTreeSet::new();

    // Seed local `source_tainted_vars` from direct network-read buffer arguments:
    // - C/C++: `recv(sock, buf, len, 0)` / `read(sock_fd, buf, len)` -> `buf`
    // - Rust: `stream.read(&mut buf)` / `socket.recv(&mut buf)` / `socket.recv_from(&mut buf)` -> `buf`
    if is_c_family {
        for i in 0..body.len() {
            if is_in_nested_fn(body[i].start) {
                continue;
            }
            let t = body[i].text;
            if is_c_network_read_fn(t) {
                if let Some(open_p) = find_call_open_paren(body, i) {
                    if let Some(close_p) = body_delims.close_paren[open_p] {
                        let args = split_top_level_commas(&body[open_p + 1..close_p]);
                        // Buffer argument is arg 1 for recv/recvfrom/read/pread/SSL_read/BIO_read/gnutls_record_recv/wolfSSL_read/mbedtls_ssl_read
                        if let Some(buf_arg) = args.get(1) {
                            for tok in *buf_arg {
                                if is_plain_ident(tok.text) && !is_control_or_non_fn_keyword(tok.text) {
                                    source_tainted_vars.insert(tok.text.to_string());
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    } else if language == Language::Rust {
        for i in 0..body.len() {
            if is_in_nested_fn(body[i].start) {
                continue;
            }
            let t = body[i].text;
            if matches!(
                t,
                "read" | "read_exact" | "read_to_end" | "read_to_string" | "read_buf" | "recv"
                    | "recv_from"
            ) {
                let qual = extract_call_qualifier(body, i);
                if matches!(t, "recv_from") || rust_qual_looks_network(qual.as_deref()) {
                    if let Some(open_p) = find_call_open_paren(body, i) {
                        if let Some(close_p) = body_delims.close_paren[open_p] {
                            let args = split_top_level_commas(&body[open_p + 1..close_p]);
                            if let Some(buf_arg) = args.first() {
                                for tok in *buf_arg {
                                    if is_plain_ident(tok.text)
                                        && !matches!(tok.text, "mut" | "ref")
                                        && !is_control_or_non_fn_keyword(tok.text)
                                    {
                                        source_tainted_vars.insert(tok.text.to_string());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2 fixed-point passes over local assignments (`let x = ...`, `const x = ...`, `x := ...`, `x = ...`)
    // so `1..N` local assignment chains propagate parameter and network-source taint deterministically.
    for pass in 0..2 {
        let mut idx = 0usize;
        while idx < body.len() {
            if is_in_nested_fn(body[idx].start) {
                idx += 1;
                continue;
            }

            // Rust `if let <pat> = <rhs> {` / `match <scrutinee> {`
            if language == Language::Rust && body[idx].text == "match" {
                let mut k = idx + 1;
                while k < body.len() && body[k].text != "{" {
                    k += 1;
                }
                if k < body.len() {
                    let scrut_taint = collect_taint_in_slice(&body[idx + 1..k], &taint);
                    if !scrut_taint.is_empty() {
                        if let Some(close_b) = body_delims.close_brace[k] {
                            propagate_rust_match_arms(&body[k + 1..close_b], &scrut_taint, &mut taint, &mut local_vars);
                        }
                    }
                }
            }

            if let Some((lhs_vars, is_decl, rhs_start, rhs_end)) =
                match_local_assignment(body, &body_delims, idx, language, line_starts)
            {
                if pass == 0 && is_decl {
                    for v in &lhs_vars {
                        if !param_set.contains(v.as_str()) && !module_globals.contains(v) {
                            local_vars.insert(v.clone());
                        }
                    }
                } else if pass == 0 && language == Language::Python {
                    for v in &lhs_vars {
                        if !param_set.contains(v.as_str()) && !module_globals.contains(v) {
                            local_vars.insert(v.clone());
                        }
                    }
                }
                let rhs_slice = &body[rhs_start..rhs_end];
                let rhs_taint = collect_taint_in_slice(rhs_slice, &taint);
                let rhs_source_tainted = is_taint_lang
                    && slice_has_source_taint_for_lang(language, rhs_slice, &source_tainted_vars);
                if !rhs_taint.is_empty() {
                    for v in &lhs_vars {
                        taint
                            .entry(v.clone())
                            .or_default()
                            .extend(rhs_taint.iter().copied());
                    }
                }
                if rhs_source_tainted {
                    for v in &lhs_vars {
                        source_tainted_vars.insert(v.clone());
                    }
                }
                idx = rhs_start;
                continue;
            }

            idx += 1;
        }
    }

    // Extract outgoing `CallFlow` entries and in-memory state mutations.
    let mut call_map: BTreeMap<(usize, String), (BTreeSet<(usize, usize)>, BTreeSet<usize>)> =
        BTreeMap::new();
    let mut mutates_set: BTreeSet<String> = BTreeSet::new();
    let mut mem_sinks: Vec<SinkSite> = Vec::new();

    for i in 0..body.len() {
        if is_in_nested_fn(body[i].start) {
            continue;
        }
        let t = body[i].text;
        let line = line_for_offset(line_starts, body[i].start);

        // Index assignment mutation: `CACHE[k] = v` or `self.cache[k] = v` or `this.cache[k] = v`
        if t == "[" {
            if let Some(close_k) = body_delims.close_bracket[i] {
                if close_k + 1 < body.len()
                    && body[close_k + 1].text == "="
                    && body.get(close_k + 2).map(|x| x.text) != Some("=")
                {
                    if let Some((state_target, conf)) = classify_state_chain_before(
                        body,
                        i,
                        module_globals,
                        module_candidates,
                        &local_vars,
                    ) {
                        mutates_set.insert(state_target.clone());
                        mem_sinks.push(SinkSite {
                            file: rel_path.to_string(),
                            function: Some(rf.name.clone()),
                            line,
                            kind: SinkKind::MemoryStore,
                            api: format!("{state_target}[]="),
                            confidence: conf,
                            detail: clamp_detail(&format!("{state_target}[...] = ...")),
                            guard: line_guards.and_then(|g| g.for_line(line)).map(str::to_string),
                            length_from_param: false,
                            source_tainted: false,
                            tainted_args: Vec::new(),
                        });
                    }
                }
            }
        }

        // C99 VLA detection: `<type> <ident>[<non-constant expr>];` at statement start
        if is_c_family && t == "[" && i >= 2 {
            if let Some(close_k) = body_delims.close_bracket[i] {
                if close_k > i + 1
                    && body.get(close_k + 1).map(|x| x.text) == Some(";")
                    && is_plain_ident(body[i - 1].text)
                    && !is_control_or_non_fn_keyword(body[i - 1].text)
                    && is_c_vla_decl_prefix(body, i)
                {
                    let size_slice = &body[i + 1..close_k];
                    if is_c_vla_size_expr(size_slice) {
                        let size_taint = collect_taint_in_slice(size_slice, &taint);
                        let size_src = slice_has_source_taint(size_slice, &source_tainted_vars);
                        let tainted_args: Vec<(usize, usize)> =
                            size_taint.iter().map(|&p| (0, p)).collect();
                        let preview: String = size_slice
                            .iter()
                            .take(6)
                            .map(|x| x.text)
                            .collect::<Vec<_>>()
                            .join(" ");
                        mem_sinks.push(SinkSite {
                            file: rel_path.to_string(),
                            function: Some(rf.name.clone()),
                            line,
                            kind: SinkKind::Allocation,
                            api: "vla".to_string(),
                            confidence: FlowConfidence::Direct,
                            detail: clamp_detail(&format!("{}[{}]", body[i - 1].text, preview)),
                            guard: line_guards.and_then(|g| g.for_line(line)).map(str::to_string),
                            length_from_param: !size_taint.is_empty(),
                            source_tainted: size_src,
                            tainted_args,
                        });
                    }
                }
            }
        }

        // C/C++ global struct field assignment (`svr_ses.childpipe = ...`, `ses.packettypes = ...`)
        if is_c_family
            && t == "="
            && i >= 3
            && body.get(i + 1).map(|x| x.text) != Some("=")
            && !matches!(body[i - 1].text, "!" | "<" | ">" | "=" | "+" | "-" | "*" | "/" | "|" | "&" | "^")
            && is_plain_ident(body[i - 1].text)
            && ((body[i - 2].text == "." && i >= 3 && module_globals.contains(body[i - 3].text))
                || (body[i - 2].text == ">"
                    && i >= 4
                    && body[i - 3].text == "-"
                    && module_globals.contains(body[i - 4].text)))
        {
            let root = if body[i - 2].text == "." {
                body[i - 3].text
            } else {
                body[i - 4].text
            };
            let field = body[i - 1].text;
            let state_target = format!("{root}.{field}");
            mutates_set.insert(state_target.clone());
            mem_sinks.push(SinkSite {
                file: rel_path.to_string(),
                function: Some(rf.name.clone()),
                line,
                kind: SinkKind::MemoryStore,
                api: format!("{state_target}="),
                confidence: FlowConfidence::Direct,
                detail: clamp_detail(&format!("{state_target} = ...")),
                guard: line_guards.and_then(|g| g.for_line(line)).map(str::to_string),
                length_from_param: false,
                source_tainted: false,
                tainted_args: Vec::new(),
            });
        }

        // Direct global variable reassignment (`cache = ...` where `cache` is in `module_globals`)
        if is_var_ident(t, language)
            && module_globals.contains(t)
            && (i == 0 || body[i - 1].text != ".")
            && body.get(i + 1).map(|x| x.text) == Some("=")
            && body.get(i + 2).map(|x| x.text) != Some("=")
            && body.get(i + 2).map(|x| x.text) != Some(">")
        {
            mutates_set.insert(t.to_string());
            mem_sinks.push(SinkSite {
                file: rel_path.to_string(),
                function: Some(rf.name.clone()),
                line,
                kind: SinkKind::MemoryStore,
                api: format!("{t}="),
                confidence: FlowConfidence::Direct,
                detail: clamp_detail(&format!("{t} = ...")),
                guard: line_guards.and_then(|g| g.for_line(line)).map(str::to_string),
                length_from_param: false,
                source_tainted: false,
                tainted_args: Vec::new(),
            });
        }

        // JS/TS DOM XSS property assignment taint annotation (`.innerHTML = rhs`, `dangerouslySetInnerHTML`)
        if is_js_like(language) && !fn_api_sinks.is_empty() {
            if matches!(t, "innerHTML" | "outerHTML" | "srcdoc")
                && i > 0
                && body[i - 1].text == "."
                && (body.get(i + 1).map(|x| x.text) == Some("=")
                    || (body.get(i + 1).map(|x| x.text) == Some("+")
                        && body.get(i + 2).map(|x| x.text) == Some("=")))
            {
                let rhs_start = if body.get(i + 1).map(|x| x.text) == Some("=") {
                    i + 2
                } else {
                    i + 3
                };
                if rhs_start < body.len() {
                    let rhs_end = find_rhs_bound(body, &body_delims, rhs_start, language, line_starts);
                    let rhs_slice = &body[rhs_start..rhs_end];
                    let rhs_taint = collect_taint_in_slice(rhs_slice, &taint);
                    let rhs_src =
                        slice_has_source_taint_for_lang(language, rhs_slice, &source_tainted_vars);
                    let api_name = format!(".{t}=");
                    for sink in fn_api_sinks.iter_mut() {
                        if sink.line == line && sink.api == api_name {
                            for &p_idx in &rhs_taint {
                                if !sink.tainted_args.contains(&(0, p_idx)) {
                                    sink.tainted_args.push((0, p_idx));
                                }
                                sink.length_from_param = true;
                            }
                            sink.tainted_args.sort();
                            if rhs_src {
                                sink.source_tainted = true;
                            }
                        }
                    }
                }
            } else if t == "dangerouslySetInnerHTML" && i + 2 < body.len() {
                let rhs_end = (i + 16).min(body.len());
                let rhs_slice = &body[i + 1..rhs_end];
                let rhs_taint = collect_taint_in_slice(rhs_slice, &taint);
                let rhs_src =
                    slice_has_source_taint_for_lang(language, rhs_slice, &source_tainted_vars);
                for sink in fn_api_sinks.iter_mut() {
                    if sink.line == line && sink.api == "dangerouslySetInnerHTML" {
                        for &p_idx in &rhs_taint {
                            if !sink.tainted_args.contains(&(0, p_idx)) {
                                sink.tainted_args.push((0, p_idx));
                            }
                            sink.length_from_param = true;
                        }
                        sink.tainted_args.sort();
                        if rhs_src {
                            sink.source_tainted = true;
                        }
                    }
                }
            }
        }

        if !is_var_ident(t, language) || is_control_or_non_fn_keyword(t) {
            continue;
        }
        // Record Rust user `macro_rules!` invocations (`my_macro!(a, b)`) for macro call expansion.
        if language == Language::Rust
            && !is_std_rust_macro(t)
            && body.get(i + 1).map(|x| x.text) == Some("!")
            && matches!(body.get(i + 2).map(|x| x.text), Some("(" | "[" | "{"))
        {
            let delim_idx = i + 2;
            let close_opt = match body[delim_idx].text {
                "(" => body_delims.close_paren[delim_idx],
                "[" => body_delims.close_bracket[delim_idx],
                "{" => body_delims.close_brace[delim_idx],
                _ => None,
            };
            let mut pairs = BTreeSet::new();
            let mut src_args = BTreeSet::new();
            if let Some(close_idx) = close_opt {
                if close_idx > delim_idx + 1 {
                    let arg_segments = split_top_level_commas(&body[delim_idx + 1..close_idx]);
                    for (arg_idx, seg) in arg_segments.iter().enumerate() {
                        for p_idx in collect_taint_in_slice(seg, &taint) {
                            pairs.insert((arg_idx, p_idx));
                        }
                        if slice_has_source_taint_for_lang(language, seg, &source_tainted_vars) {
                            src_args.insert(arg_idx);
                        }
                    }
                }
            }
            let entry = call_map.entry((line, t.to_string())).or_default();
            entry.0.extend(pairs);
            entry.1.extend(src_args);
            continue;
        }
        let Some(open_p) = find_call_open_paren(body, i) else {
            continue;
        };
        let Some(close_p) = body_delims.close_paren[open_p] else {
            continue;
        };

        // Check in-memory collection/global/field mutation (`CACHE.set(...)`, `CACHE.lock().unwrap().insert(...)`, `self.items.insert(...)`)
        if is_collection_mutator_method(t) && i > 0 && (body[i - 1].text == "." || body[i - 1].text == ":")
        {
            if let Some((state_target, conf)) = classify_state_chain_before(
                body,
                i - 1,
                module_globals,
                module_candidates,
                &local_vars,
            ) {
                let api = format!("{state_target}.{t}");
                mutates_set.insert(state_target);
                mem_sinks.push(SinkSite {
                    file: rel_path.to_string(),
                    function: Some(rf.name.clone()),
                    line,
                    kind: SinkKind::MemoryStore,
                    api: api.clone(),
                    confidence: conf,
                    detail: clamp_detail(&format!("{api}(...)")),
                    guard: line_guards.and_then(|g| g.for_line(line)).map(str::to_string),
                    length_from_param: false,
                    source_tainted: false,
                    tainted_args: Vec::new(),
                });
            }
        }

        let is_member = i > 0 && body[i - 1].text == ".";
        if is_member && is_trivial_method_call(t) {
            continue;
        }

        let qual = extract_call_qualifier(body, i);
        let callee_name = match qual.as_deref() {
            Some("self" | "this" | "super" | "cls" | "<expr>") | None => t.to_string(),
            Some(q) => {
                let q_last = q.rsplit(['.', ':']).next().unwrap_or(q);
                if matches!(q_last, "self" | "this" | "super" | "crate" | "<expr>") {
                    t.to_string()
                } else if body[i - 1].text == ":" {
                    format!("{q_last}::{t}")
                } else {
                    format!("{q_last}.{t}")
                }
            }
        };

        let arg_slice = &body[open_p + 1..close_p];
        let arg_segments = split_top_level_commas(arg_slice);
        let mut pairs = BTreeSet::new();
        let mut src_args = BTreeSet::new();
        for (arg_idx, seg) in arg_segments.iter().enumerate() {
            for p_idx in collect_taint_in_slice(seg, &taint) {
                pairs.insert((arg_idx, p_idx));
            }
            if is_taint_lang
                && slice_has_source_taint_for_lang(language, seg, &source_tainted_vars)
            {
                src_args.insert(arg_idx);
            }
        }
        // Annotate matching C/C++, Rust, and JS/TS security sinks at this call site with parameter/source taint metadata.
        if is_taint_lang && !fn_api_sinks.is_empty() {
            let dot_suffix = format!(".{t}");
            let colon_suffix = format!("::{t}");
            let new_name = format!("new {t}");
            for sink in fn_api_sinks.iter_mut() {
                if sink.line == line
                    && (sink.api == t
                        || sink.api.ends_with(&dot_suffix)
                        || sink.api.ends_with(&colon_suffix)
                        || sink.api == new_name)
                {
                    // Skip parameter/source taint on defensive constant-size zeroing (`memset(x, 0, sizeof x)`, `bzero(x, sizeof x)`).
                    if is_c_family && is_c_const_zero_fill(&sink.api, &arg_segments) {
                        continue;
                    }
                    let crit = sink_critical_arg_indices(language, &sink.api, sink.kind);
                    let is_fill_only = matches!(
                        sink.api.as_str(),
                        "memset" | "bzero" | "explicit_bzero" | "OPENSSL_cleanse"
                    );
                    for &(arg_idx, p_idx) in &pairs {
                        // For `memset`/`bzero`/`explicit_bzero`, only the length argument is security-critical (not the destination pointer).
                        if is_fill_only && !crit.contains(&arg_idx) {
                            continue;
                        }
                        if !sink.tainted_args.contains(&(arg_idx, p_idx)) {
                            sink.tainted_args.push((arg_idx, p_idx));
                        }
                        if crit.contains(&arg_idx) {
                            sink.length_from_param = true;
                        }
                    }
                    sink.tainted_args.sort();
                    for &crit_idx in crit {
                        if let Some(seg) = arg_segments.get(crit_idx) {
                            if slice_has_source_taint_for_lang(
                                language,
                                seg,
                                &source_tainted_vars,
                            ) {
                                sink.source_tainted = true;
                            }
                        }
                    }
                    if !sink.source_tainted
                        && !is_fill_only
                        && matches!(
                            sink.kind,
                            SinkKind::MemoryCopy
                                | SinkKind::FormatString
                                | SinkKind::CodeEval
                                | SinkKind::DomXss
                                | SinkKind::ProcessExec
                                | SinkKind::UnsafeOp
                                | SinkKind::DbWrite
                                | SinkKind::DiskWrite
                        )
                    {
                        // For C memory-copy sinks (`memcpy(dst, src, n)`), skip arg 0 (`dst`) so clearing/writing into
                        // a previously-read buffer with constant length isn't mistaken for an inbound-tainted copy.
                        let start_idx = if is_c_family
                            && sink.kind == SinkKind::MemoryCopy
                            && matches!(
                                sink.api.as_str(),
                                "memcpy"
                                    | "memmove"
                                    | "strcpy"
                                    | "strncpy"
                                    | "strcat"
                                    | "strncat"
                                    | "stpcpy"
                                    | "stpncpy"
                                    | "strlcpy"
                                    | "strlcat"
                                    | "sprintf"
                                    | "vsprintf"
                                    | "snprintf"
                                    | "vsnprintf"
                            ) {
                            1
                        } else {
                            0
                        };
                        if arg_segments.iter().skip(start_idx).any(|seg| {
                            slice_has_source_taint_for_lang(language, seg, &source_tainted_vars)
                        }) {
                            sink.source_tainted = true;
                        }
                    }
                }
            }
        }
        // If `x.method(y)` is called on a tainted receiver `x`, also propagate receiver taint to arg 0 when method is user-defined.
        if is_member && i >= 2 && is_var_ident(body[i - 2].text, language) {
            if let Some(recv_taint) = taint.get(body[i - 2].text) {
                for &p_idx in recv_taint {
                    pairs.insert((0, p_idx));
                }
            }
            if is_taint_lang && source_tainted_vars.contains(body[i - 2].text) {
                src_args.insert(0);
            }
        }

        let entry = call_map.entry((line, callee_name)).or_default();
        entry.0.extend(pairs);
        entry.1.extend(src_args);
    }

    // Compute `returns_params`: explicit `return <expr>`, expression-body arrows, and Rust implicit tail expressions.
    let mut returns_set: BTreeSet<usize> = BTreeSet::new();
    if rf.is_expr_body {
        returns_set.extend(collect_taint_in_slice(body, &taint));
    } else {
        let mut i = 0usize;
        while i < body.len() {
            if is_in_nested_fn(body[i].start) {
                i += 1;
                continue;
            }
            if body[i].text == "return" {
                let stmt_line = line_for_offset(line_starts, body[i].start);
                let mut end = i + 1;
                let mut depth = 0usize;
                while end < body.len() {
                    let cur_t = body[end].text;
                    match cur_t {
                        "(" | "[" | "{" => depth += 1,
                        ")" | "]" | "}" => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        ";" if depth == 0 => break,
                        _ => {}
                    }
                    if language == Language::Python
                        && depth == 0
                        && line_for_offset(line_starts, body[end].start) > stmt_line
                    {
                        break;
                    }
                    end += 1;
                }
                returns_set.extend(collect_taint_in_slice(&body[i + 1..end], &taint));
                i = end;
                continue;
            }
            i += 1;
        }

        // Rust implicit tail expression (tokens after the last top-level `;` or `}` at body brace depth 0).
        if language == Language::Rust && !body.is_empty() && body.last().map(|t| t.text) != Some(";")
        {
            let mut tail_start = 0usize;
            for (idx, tok) in body.iter().enumerate() {
                if body_delims.brace_depth[idx] == 0 && (tok.text == ";" || tok.text == "}") {
                    tail_start = idx + 1;
                }
            }
            if tail_start < body.len() {
                returns_set.extend(collect_taint_in_slice(&body[tail_start..], &taint));
            }
        }
    }

    let calls: Vec<CallFlow> = call_map
        .into_iter()
        .map(|((line, callee), (pairs, src_args))| CallFlow {
            callee,
            line,
            arg_param_indices: pairs.into_iter().collect(),
            source_tainted_args: src_args.into_iter().collect(),
        })
        .collect();

    normalize_sinks(&mut mem_sinks);

    FunctionSummary {
        file: rel_path.to_string(),
        name: rf.name.clone(),
        line: rf.line,
        end_line: rf.end_line,
        params: rf.params.clone(),
        calls,
        sinks: mem_sinks,
        returns_params: returns_set.into_iter().collect(),
        mutates_state: mutates_set.into_iter().collect(),
        exported: rf.exported,
        guard: line_guards
            .and_then(|g| g.for_line(rf.line))
            .map(str::to_string),
    }
}

fn is_c_network_read_fn(name: &str) -> bool {
    matches!(
        name,
        "recv"
            | "recvfrom"
            | "recvmsg"
            | "recvmmsg"
            | "read"
            | "pread"
            | "readv"
            | "SSL_read"
            | "SSL_read_ex"
            | "BIO_read"
            | "BIO_read_ex"
            | "gnutls_record_recv"
            | "wolfSSL_read"
            | "mbedtls_ssl_read"
    )
}

/// If `slice[idx]` begins a compile-time size/alignment query (`sizeof(...)`, `sizeof x`,
/// `sizeof *p`, `_Alignof(...)`, `offsetof(...)`), return the index immediately past it so
/// taint analysis never mistakes `sizeof(param)` for a runtime parameter-controlled length.
fn skip_compile_time_size_expr(slice: &[Token<'_>], idx: usize) -> Option<usize> {
    if !matches!(
        slice.get(idx).map(|t| t.text),
        Some("sizeof" | "_Alignof" | "alignof" | "offsetof")
    ) {
        return None;
    }
    let mut k = idx + 1;
    if k >= slice.len() {
        return Some(k);
    }
    if slice[k].text == "(" {
        let mut depth = 1usize;
        k += 1;
        while k < slice.len() && depth > 0 {
            if slice[k].text == "(" {
                depth += 1;
            } else if slice[k].text == ")" {
                depth -= 1;
            }
            k += 1;
        }
        return Some(k);
    }
    // Unparenthesized `sizeof x`, `sizeof *ptr`, `sizeof a->b[0]`
    while k < slice.len() && matches!(slice[k].text, "*" | "&") {
        k += 1;
    }
    if k < slice.len() && is_plain_ident(slice[k].text) {
        k += 1;
        while k < slice.len() {
            if slice[k].text == "." && k + 1 < slice.len() {
                k += 2;
            } else if slice[k].text == "-"
                && slice.get(k + 1).map(|t| t.text) == Some(">")
                && k + 2 < slice.len()
            {
                k += 3;
            } else if slice[k].text == "[" {
                let mut depth = 1usize;
                k += 1;
                while k < slice.len() && depth > 0 {
                    if slice[k].text == "[" {
                        depth += 1;
                    } else if slice[k].text == "]" {
                        depth -= 1;
                    }
                    k += 1;
                }
            } else {
                break;
            }
        }
    }
    Some(k)
}

/// Returns `true` when `api` is a defensive constant-length zero-fill (`memset(p, 0, sizeof ...)`,
/// `bzero(p, sizeof ...)`, `explicit_bzero(p, const_len)`).
fn is_c_const_zero_fill(api: &str, arg_segments: &[&[Token<'_>]]) -> bool {
    match api {
        "memset" => {
            let Some(val_arg) = arg_segments.get(1) else {
                return false;
            };
            let Some(len_arg) = arg_segments.get(2) else {
                return false;
            };
            let is_zero = val_arg.len() == 1
                && matches!(val_arg[0].text, "0" | "'\\0'" | "0x0" | "0x00");
            is_zero && !is_c_vla_size_expr(len_arg)
        }
        "bzero" | "explicit_bzero" | "OPENSSL_cleanse" => {
            let Some(len_arg) = arg_segments.get(1) else {
                return false;
            };
            !is_c_vla_size_expr(len_arg)
        }
        _ => false,
    }
}

fn slice_has_source_taint(slice: &[Token<'_>], source_vars: &BTreeSet<String>) -> bool {
    let mut idx = 0usize;
    while idx < slice.len() {
        if let Some(next_idx) = skip_compile_time_size_expr(slice, idx) {
            idx = next_idx;
            continue;
        }
        let tok = slice[idx];
        if is_c_network_read_fn(tok.text)
            && slice.get(idx + 1).map(|t| t.text) == Some("(")
        {
            return true;
        }
        if idx > 0 && slice[idx - 1].text == "." {
            idx += 1;
            continue;
        }
        if source_vars.contains(tok.text) {
            return true;
        }
        idx += 1;
    }
    false
}

fn slice_has_source_taint_for_lang(
    language: Language,
    slice: &[Token<'_>],
    source_vars: &BTreeSet<String>,
) -> bool {
    if matches!(language, Language::C | Language::Cpp | Language::ObjC) {
        return slice_has_source_taint(slice, source_vars);
    }
    if is_js_like(language) {
        for (idx, tok) in slice.iter().enumerate() {
            // `req.body`, `req.query`, `req.params`, `req.headers`, `req.cookies`, `event.body`, `request.json()`
            if idx >= 2
                && slice[idx - 1].text == "."
                && matches!(slice[idx - 2].text, "req" | "request" | "event")
                && matches!(
                    tok.text,
                    "body"
                        | "query"
                        | "params"
                        | "headers"
                        | "cookies"
                        | "url"
                        | "json"
                        | "text"
                        | "formData"
                        | "arrayBuffer"
                )
            {
                return true;
            }
            if tok.text == "fetch" && slice.get(idx + 1).map(|t| t.text) == Some("(") {
                return true;
            }
            if idx > 0 && slice[idx - 1].text == "." {
                continue;
            }
            if source_vars.contains(tok.text) {
                return true;
            }
        }
        return false;
    }
    if language == Language::Rust {
        for (idx, tok) in slice.iter().enumerate() {
            if matches!(tok.text, "recv_from" | "into_body" | "to_bytes")
                && slice.get(idx + 1).map(|t| t.text) == Some("(")
            {
                return true;
            }
            if idx >= 2
                && slice[idx - 1].text == "."
                && matches!(
                    tok.text,
                    "read" | "recv" | "read_exact" | "read_to_end" | "read_buf"
                )
                && rust_qual_looks_network(Some(slice[idx - 2].text))
            {
                return true;
            }
            if idx > 0 && slice[idx - 1].text == "." {
                continue;
            }
            if source_vars.contains(tok.text) {
                return true;
            }
        }
        return false;
    }
    false
}

/// Returns `true` if tokens immediately before `body[bracket_idx]` form a C variable declaration
/// (`<type-specifiers> [*] <ident> [`) starting at a statement boundary (`;`, `{`, `}`, `:`, or body start).
fn is_c_vla_decl_prefix(body: &[Token<'_>], bracket_idx: usize) -> bool {
    if bracket_idx < 2 {
        return false;
    }
    // `bracket_idx - 1` is the array identifier; walk backward across `*` and type identifiers.
    let mut k = bracket_idx - 1;
    let mut saw_type_ident = false;
    let floor = bracket_idx.saturating_sub(10);
    while k > floor {
        k -= 1;
        let t = body[k].text;
        if matches!(t, ";" | "{" | "}" | ":") {
            return saw_type_ident;
        }
        if t == "*" {
            continue;
        }
        if is_plain_ident(t)
            && !matches!(
                t,
                "return" | "case" | "else" | "do" | "goto" | "sizeof" | "if" | "for" | "while"
                    | "switch"
            )
        {
            saw_type_ident = true;
            continue;
        }
        return false;
    }
    k == 0 && saw_type_ident
}

/// Returns `true` if `size_slice` inside `type name[size_slice];` contains a non-constant runtime variable
/// (ignoring pure numeric literals, `sizeof(...)`, and ALL_CAPS constant macros).
fn is_c_vla_size_expr(size_slice: &[Token<'_>]) -> bool {
    let mut i = 0usize;
    let mut has_runtime_var = false;
    while i < size_slice.len() {
        if let Some(next_i) = skip_compile_time_size_expr(size_slice, i) {
            i = next_i;
            continue;
        }
        let t = size_slice[i].text;
        if is_plain_ident(t) && !is_control_or_non_fn_keyword(t) {
            let is_all_caps_const = t.len() >= 2
                && t.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if !is_all_caps_const {
                has_runtime_var = true;
            }
        }
        i += 1;
    }
    has_runtime_var
}

fn collect_taint_in_slice(
    slice: &[Token<'_>],
    taint: &BTreeMap<String, BTreeSet<usize>>,
) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let mut idx = 0usize;
    while idx < slice.len() {
        if let Some(next_idx) = skip_compile_time_size_expr(slice, idx) {
            idx = next_idx;
            continue;
        }
        let tok = slice[idx];
        // Do not mistake field access `.prop` for local variable `prop`, except at chain root.
        if idx > 0 && slice[idx - 1].text == "." {
            idx += 1;
            continue;
        }
        if let Some(indices) = taint.get(tok.text) {
            out.extend(indices.iter().copied());
        }
        idx += 1;
    }
    out
}

fn propagate_rust_match_arms(
    arms: &[Token<'_>],
    scrut_taint: &BTreeSet<usize>,
    taint: &mut BTreeMap<String, BTreeSet<usize>>,
    local_vars: &mut BTreeSet<String>,
) {
    let mut seg_start = 0usize;
    let mut brace_depth = 0usize;
    let mut idx = 0usize;
    while idx + 1 < arms.len() {
        match arms[idx].text {
            "{" => brace_depth += 1,
            "}" => {
                brace_depth = brace_depth.saturating_sub(1);
                if brace_depth == 0 {
                    seg_start = idx + 1;
                }
            }
            "," if brace_depth == 0 => {
                seg_start = idx + 1;
            }
            "=" if brace_depth == 0 && arms[idx + 1].text == ">" => {
                for pat_tok in &arms[seg_start..idx] {
                    let pt = pat_tok.text;
                    if is_plain_ident(pt)
                        && !is_control_or_non_fn_keyword(pt)
                        && pt != "_"
                        && pt.as_bytes()[0].is_ascii_lowercase()
                    {
                        local_vars.insert(pt.to_string());
                        taint
                            .entry(pt.to_string())
                            .or_default()
                            .extend(scrut_taint.iter().copied());
                    }
                }
                idx += 2;
                continue;
            }
            _ => {}
        }
        idx += 1;
    }
}

fn match_local_assignment(
    body: &[Token<'_>],
    delims: &DelimMaps,
    idx: usize,
    language: Language,
    line_starts: &[usize],
) -> Option<(Vec<String>, bool, usize, usize)> {
    let t = body[idx].text;

    // 1. Explicit declaration keywords (`let`, `const`, `var`, `val`, `final`, `auto`)
    if matches!(t, "let" | "const" | "var" | "val") {
        let mut j = idx + 1;
        if j < body.len() && body[j].text == "mut" {
            j += 1;
        }
        let mut lhs_vars = Vec::new();
        let mut eq_idx = None;
        let limit = (idx + 32).min(body.len());
        let mut saw_colon = false;
        let mut brace_depth = 0usize;
        while j < limit {
            let cur = body[j].text;
            if cur == ";" {
                return None;
            }
            if cur == "{" {
                brace_depth += 1;
                j += 1;
                continue;
            }
            if cur == "}" {
                brace_depth = brace_depth.saturating_sub(1);
                j += 1;
                continue;
            }
            if cur == ":" && brace_depth == 0 {
                saw_colon = true;
                j += 1;
                continue;
            }
            if cur == "="
                && body.get(j + 1).map(|x| x.text) != Some("=")
                && body.get(j + 1).map(|x| x.text) != Some(">")
            {
                eq_idx = Some(j);
                break;
            }
            if !saw_colon
                && is_var_ident(cur, language)
                && !is_control_or_non_fn_keyword(cur)
                && cur != "_"
                && (!cur.as_bytes()[0].is_ascii_uppercase() || language != Language::Rust)
            {
                lhs_vars.push(cur.to_string());
            }
            j += 1;
        }
        let eq = eq_idx?;
        if lhs_vars.is_empty() || eq + 1 >= body.len() {
            return None;
        }
        let rhs_end = find_rhs_bound(body, delims, eq + 1, language, line_starts);
        return Some((lhs_vars, true, eq + 1, rhs_end));
    }

    // 2. Go short variable declaration `a, b := expr`
    if language == Language::Go && is_plain_ident(t) && (idx == 0 || body[idx - 1].text != ".") {
        let line = line_for_offset(line_starts, body[idx].start);
        let mut j = idx;
        let mut lhs_vars = Vec::new();
        while j + 1 < body.len() && line_for_offset(line_starts, body[j].start) == line {
            if body[j].text == ":" && body[j + 1].text == "=" {
                if !lhs_vars.is_empty() && j + 2 < body.len() {
                    let rhs_end = find_rhs_bound(body, delims, j + 2, language, line_starts);
                    return Some((lhs_vars, true, j + 2, rhs_end));
                }
                break;
            }
            if is_plain_ident(body[j].text) && body[j].text != "_" {
                lhs_vars.push(body[j].text.to_string());
            } else if body[j].text != "," {
                break;
            }
            j += 1;
        }
    }

    // 3. Plain assignment `<ident> = <rhs>` (Python, PHP, JS, Rust, Go, Java, C#, C/C++)
    if is_var_ident(t, language)
        && !is_control_or_non_fn_keyword(t)
        && (idx == 0 || !matches!(body[idx - 1].text, "." | "=" | "!" | "<" | ">"))
    {
        let mut eq_pos = idx + 1;
        // Python optional type annotation `x: str = rhs`
        if language == Language::Python && eq_pos < body.len() && body[eq_pos].text == ":" {
            let line = line_for_offset(line_starts, body[idx].start);
            eq_pos += 1;
            while eq_pos < body.len()
                && line_for_offset(line_starts, body[eq_pos].start) == line
                && body[eq_pos].text != "="
            {
                eq_pos += 1;
            }
        }
        if eq_pos < body.len()
            && body[eq_pos].text == "="
            && body.get(eq_pos + 1).map(|x| x.text) != Some("=")
            && body.get(eq_pos + 1).map(|x| x.text) != Some(">")
            && eq_pos + 1 < body.len()
        {
            let is_typed_decl =
                idx > 0 && (is_plain_ident(body[idx - 1].text) || body[idx - 1].text == "*");
            let rhs_end = find_rhs_bound(body, delims, eq_pos + 1, language, line_starts);
            return Some((vec![t.to_string()], is_typed_decl, eq_pos + 1, rhs_end));
        }
    }

    None
}

fn find_rhs_bound(
    body: &[Token<'_>],
    delims: &DelimMaps,
    start: usize,
    language: Language,
    line_starts: &[usize],
) -> usize {
    let start_line = line_for_offset(line_starts, body[start].start);
    let mut j = start;
    let limit = (start + 64).min(body.len());
    while j < limit {
        let cur = body[j].text;
        if cur == ";" {
            return j;
        }
        if matches!(language, Language::Python | Language::Go)
            && line_for_offset(line_starts, body[j].start) > start_line
        {
            return j;
        }
        match cur {
            "(" => {
                if let Some(c) = delims.close_paren[j] {
                    j = c + 1;
                } else {
                    j += 1;
                }
            }
            "[" => {
                if let Some(c) = delims.close_bracket[j] {
                    j = c + 1;
                } else {
                    j += 1;
                }
            }
            "{" => {
                // Stop before block `{` of `if let x = rhs { ... }` in Rust, except struct literals.
                if language == Language::Rust {
                    return j;
                }
                if let Some(c) = delims.close_brace[j] {
                    j = c + 1;
                } else {
                    j += 1;
                }
            }
            _ => j += 1,
        }
    }
    j
}

/// Inspect receiver chain ending at `dot_or_bracket_idx` (e.g. `CACHE.lock().unwrap().insert` or `self.items.push`)
/// and return `(state_label, confidence)` if it targets a module global or struct/object field rather than a local scratch variable.
fn classify_state_chain_before(
    body: &[Token<'_>],
    dot_or_bracket_idx: usize,
    module_globals: &BTreeSet<String>,
    module_candidates: &BTreeSet<String>,
    local_vars: &BTreeSet<String>,
) -> Option<(String, FlowConfidence)> {
    if dot_or_bracket_idx == 0 {
        return None;
    }

    // Walk backward across `.ident`, `()`, `[]`, `?`, `!` to find the root receiver and first field.
    let mut k = dot_or_bracket_idx;
    let mut idents_rev: Vec<&str> = Vec::new();
    let mut steps = 0usize;

    while steps < 16 {
        steps += 1;
        if body[k].text == "."
            || body[k].text == ":"
            || (k == dot_or_bracket_idx && body[k].text == "[")
        {
            if k == 0 {
                break;
            }
            k -= 1;
            continue;
        }
        if body[k].text == ">" && k > 0 && body[k - 1].text == "-" {
            if k < 2 {
                break;
            }
            k -= 2;
            continue;
        }
        if matches!(body[k].text, "?" | "!") {
            if k == 0 {
                break;
            }
            k -= 1;
            continue;
        }
        if body[k].text == ")" {
            let mut depth = 1usize;
            while k > 0 && depth > 0 {
                k -= 1;
                if body[k].text == ")" {
                    depth += 1;
                } else if body[k].text == "(" {
                    depth -= 1;
                }
            }
            if k == 0 {
                break;
            }
            k -= 1;
            continue;
        }
        if body[k].text == "]" && k < dot_or_bracket_idx {
            let mut depth = 1usize;
            while k > 0 && depth > 0 {
                k -= 1;
                if body[k].text == "]" {
                    depth += 1;
                } else if body[k].text == "[" {
                    depth -= 1;
                }
            }
            if k == 0 {
                break;
            }
            k -= 1;
            continue;
        }
        if is_plain_ident(body[k].text) || body[k].text.starts_with('$') {
            idents_rev.push(body[k].text);
            if k > 0 && (body[k - 1].text == "." || body[k - 1].text == ":") {
                k -= 1;
                continue;
            }
        }
        break;
    }

    idents_rev.reverse();
    let root = *idents_rev.first()?;

    if module_globals.contains(root) {
        return Some((root.to_string(), FlowConfidence::Direct));
    }
    if module_candidates.contains(root) {
        return Some((root.to_string(), FlowConfidence::Heuristic));
    }

    // `self.<field>` or `this.<field>` (skipping intermediate `.lock()` / `.write()` / `.unwrap()`)
    if matches!(root, "self" | "this" | "$this") && idents_rev.len() >= 2 {
        let field = idents_rev[1];
        if !matches!(field, "lock" | "write" | "read" | "unwrap" | "expect") {
            return Some((format!("{root}.{field}"), FlowConfidence::Direct));
        }
    }

    // Struct/object field on a non-local receiver (`store.items.insert(...)`, `s.cache.Store(...)`)
    if !local_vars.contains(root) && idents_rev.len() >= 2 {
        let second = idents_rev[1];
        if matches!(second, "lock" | "write") {
            return Some((root.to_string(), FlowConfidence::Heuristic));
        }
        if !matches!(
            second,
            "unwrap" | "expect" | "entry" | "or_default" | "or_insert"
        ) {
            return Some((format!("{root}.{second}"), FlowConfidence::Heuristic));
        }
    }

    None
}

fn confidence_rank(c: FlowConfidence) -> u8 {
    match c {
        FlowConfidence::Direct => 0,
        FlowConfidence::Summary => 1,
        FlowConfidence::Heuristic => 2,
    }
}

fn normalize_sinks(sinks: &mut Vec<SinkSite>) {
    sinks.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.api.cmp(&b.api))
            .then_with(|| a.function.cmp(&b.function))
            .then_with(|| confidence_rank(a.confidence).cmp(&confidence_rank(b.confidence)))
    });
    sinks.dedup_by(|a, b| {
        a.line == b.line
            && a.kind == b.kind
            && a.api == b.api
            && a.function == b.function
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_dataflow_extracts_sinks_ignores_comments_and_tracks_param_chains() {
        let src = r#"
// fs::write("commented_fake.txt", "nope");
/*
   Command::new("rm");
   "INSERT INTO commented_table VALUES (1)"
*/
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::process::Command;
use std::sync::{LazyLock, Mutex};

static CACHE: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn transform(raw: &str) -> String {
    let step1 = raw;
    let step2 = step1.to_string();
    step2
}

pub fn save_record(key: String, payload: &str) -> std::io::Result<()> {
    let note = "fs::write(\"string_literal_not_a_call\", payload)";
    let _ = note;
    let cleaned = transform(payload);
    CACHE.lock().unwrap().insert(key, cleaned.clone());
    let sql = "INSERT INTO audit_log (payload) VALUES ($1)";
    let _ = sql;
    let mut f = OpenOptions::new().write(true).create(true).open("audit.log")?;
    let _ = &mut f;
    fs::write("out.json", cleaned)?;
    Command::new("sync").status()?;
    Ok(())
}
"#;

        let df = analyze_file_dataflow("src/store.rs", Language::Rust, src);
        assert!(
            !df.sinks.iter().any(|s| s.detail.contains("commented")),
            "commented sinks must never match"
        );
        assert!(
            !df.sinks
                .iter()
                .any(|s| s.detail.contains("string_literal_not_a_call")),
            "code inside string literals must not trigger fs::write"
        );

        // Top-level LazyLock + in-function CACHE mutation + SQL + OpenOptions + fs::write + Command::new
        assert!(df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::MemoryStore && s.api == "LazyLock" && s.function.is_none()));
        assert!(df.sinks.iter().any(|s| {
            s.kind == SinkKind::MemoryStore
                && s.function.as_deref() == Some("save_record")
                && s.api == "CACHE.insert"
        }));
        assert!(df.sinks.iter().any(|s| {
            s.kind == SinkKind::DbWrite
                && s.api == "SQL INSERT"
                && s.confidence == FlowConfidence::Heuristic
        }));
        assert!(df.sinks.iter().any(|s| {
            s.kind == SinkKind::DiskWrite
                && s.api == "OpenOptions::new"
                && s.function.as_deref() == Some("save_record")
        }));
        assert!(df.sinks.iter().any(|s| {
            s.kind == SinkKind::DiskWrite
                && s.api == "fs::write"
                && s.function.as_deref() == Some("save_record")
        }));
        assert!(df.sinks.iter().any(|s| {
            s.kind == SinkKind::ProcessExec
                && s.api == "Command::new"
                && s.function.as_deref() == Some("save_record")
        }));

        let transform_fn = df
            .functions
            .iter()
            .find(|f| f.name == "transform")
            .expect("transform summary");
        assert_eq!(transform_fn.params, vec!["raw"]);
        assert_eq!(transform_fn.returns_params, vec![0]);

        let save_fn = df
            .functions
            .iter()
            .find(|f| f.name == "save_record")
            .expect("save_record summary");
        assert_eq!(save_fn.params, vec!["key", "payload"]);
        assert_eq!(save_fn.mutates_state, vec!["CACHE"]);
        let tr_call = save_fn
            .calls
            .iter()
            .find(|c| c.callee == "transform")
            .expect("call to transform");
        assert_eq!(tr_call.arg_param_indices, vec![(0, 1)]);
    }

    #[test]
    fn ts_python_and_go_extract_sinks_and_function_flows() {
        let ts_src = r#"
// fs.writeFileSync("fake.txt", "ignore");
import fs from 'node:fs';
const sessionCache = new Map<string, string>();

export const normalize = (input: string) => input;

export async function handleRequest(userId: string, body: string) {
    const token = process.env.API_TOKEN;
    const clean = normalize(body);
    sessionCache.set(userId, clean);
    localStorage.setItem("draft", clean);
    await fetch("https://api.example.com/items", { method: "POST", body: clean });
    fs.promises.writeFile("out.txt", clean);
    return token;
}
"#;
        let ts_df = analyze_file_dataflow("src/handler.ts", Language::TypeScript, ts_src);
        assert!(ts_df.sinks.iter().any(|s| s.kind == SinkKind::EnvRead && s.api == "process.env"));
        assert!(ts_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::MemoryStore && s.api == "new Map"));
        assert!(ts_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::MemoryStore && s.api == "sessionCache.set"));
        assert!(ts_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::DbWrite && s.api == "localStorage.setItem"));
        assert!(ts_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::NetworkWrite && s.api == "fetch"));
        assert!(ts_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::DiskWrite && s.api == "fs.promises.writeFile"));
        let norm_fn = ts_df.functions.iter().find(|f| f.name == "normalize").unwrap();
        assert_eq!(norm_fn.returns_params, vec![0]);

        let py_src = r#"
# open("commented.txt", "w")
MEMO = {}

def persist_item(conn, payload):
    MEMO["last"] = payload
    conn.execute("UPDATE items SET body = ? WHERE id = 1", (payload,))
    with open("archive.bin", "wb") as fh:
        fh.write(payload)
    return payload
"#;
        let py_df = analyze_file_dataflow("app/repo.py", Language::Python, py_src);
        assert!(py_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::MemoryStore && s.api == "module dict"));
        assert!(py_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::DbWrite && s.api == ".execute"));
        assert!(py_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::DiskWrite && s.api == "open"));
        let py_fn = py_df
            .functions
            .iter()
            .find(|f| f.name == "persist_item")
            .unwrap();
        assert_eq!(py_fn.params, vec!["conn", "payload"]);
        assert_eq!(py_fn.returns_params, vec![1]);
        assert_eq!(py_fn.mutates_state, vec!["MEMO"]);

        let go_src = r#"
package store

import (
    "net/http"
    "os"
    "sync"
)

var cache sync.Map

func SaveAndNotify(key, data string) error {
    // os.WriteFile("comment.txt", nil, 0600)
    cache.Store(key, data)
    _ = os.WriteFile("state.dat", []byte(data), 0600)
    _, err := http.Post("https://example.com/hook", "text/plain", nil)
    return err
}
"#;
        let go_df = analyze_file_dataflow("store/save.go", Language::Go, go_src);
        assert_eq!(go_df.sinks.iter().filter(|s| s.kind == SinkKind::DiskWrite).count(), 1);
        assert!(go_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::MemoryStore && s.api == "sync.Map"));
        assert!(go_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::MemoryStore && s.api == "cache.Store"));
        assert!(go_df
            .sinks
            .iter()
            .any(|s| s.kind == SinkKind::NetworkWrite && s.api == "http.Post"));
        let go_fn = go_df
            .functions
            .iter()
            .find(|f| f.name == "SaveAndNotify")
            .unwrap();
        assert_eq!(go_fn.params, vec!["key", "data"]);
    }
}
