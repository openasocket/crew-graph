// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust static analysis helpers for **Rust** and **JavaScript / TypeScript**:
//! - Rust `#[cfg(...)]` / `#![cfg(...)]` conditional-compilation guard tracking
//! - Rust `macro_rules!` callee extraction
//! - Rust `impl Trait for Type` method table & router/fn-pointer indirect dispatch extraction
//! - Rust FFI (`#[no_mangle] extern "C"`), WASM (`#[wasm_bindgen]`), fuzz (`fuzz_target!`), and
//!   route-macro (`#[get]`, `#[post]`, ...) entrypoint detection
//! - JS/TS HTTP router / middleware / event-emitter / dispatch-object indirect call extraction
//! - JS/TS `NODE_ENV` / `__DEV__` / `import.meta.env` guard detection
//! - JS/TS `package.json` (`main`, `module`, `bin`, `exports`) & Next.js/server/serverless entrypoint discovery

use std::collections::BTreeSet;
use std::path::Path;

use crate::c_analysis::{FnPtrBinding, IndirectCallSite, MacroCallDef};
use crate::dataflow::FunctionSummary;
use crate::json::{parse_json, JsonVal};
use crate::lang::strip::{
    build_line_starts, is_plain_ident, is_string_tok, lex_tokens, line_for_offset,
    strip_comments_and_strings, CommentStyle, Token,
};
use crate::walk::{
    normalize_rel_path, read_regular_file_bounded, verify_no_symlink_from_root, Language,
};

const MAX_PACKAGE_JSON_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RUST_JS_ENTRIES_PER_FILE: usize = 512;

/// Common standard Rust trait methods that are too polymorphic/ubiquitous to emit indirect dispatch
/// edges for (avoiding noisy fan-out on `.clone()`, `.fmt()`, `.from()`, `.default()`, etc.).
const UBIQUITOUS_RUST_TRAIT_METHODS: &[&str] = &[
    "clone",
    "clone_from",
    "default",
    "drop",
    "eq",
    "ne",
    "partial_cmp",
    "cmp",
    "fmt",
    "hash",
    "from",
    "into",
    "try_from",
    "try_into",
    "as_ref",
    "as_mut",
    "deref",
    "deref_mut",
    "borrow",
    "borrow_mut",
    "index",
    "index_mut",
    "next",
    "into_iter",
    "from_iter",
    "extend",
    "serialize",
    "deserialize",
    "to_string",
    "from_str",
    "display",
    "debug",
    "add",
    "sub",
    "mul",
    "div",
    "rem",
    "neg",
    "not",
    "bitand",
    "bitor",
    "bitxor",
    "shl",
    "shr",
    "new",
    "len",
    "is_empty",
];

/// Workspace-level Rust & JS/TS manifest metadata (parsed fail-closed from `package.json` / `Cargo.toml`).
#[derive(Debug, Clone, Default)]
pub struct WorkspaceEntrypointConfig {
    /// Repo-relative paths declared as entrypoints in `package.json` (`main`, `module`, `bin`, `exports`).
    pub js_manifest_entrypoints: BTreeSet<String>,
    /// Repo-relative paths declared as `[[bin]]` or `[lib]` in `Cargo.toml`.
    pub rust_manifest_entrypoints: BTreeSet<String>,
}

impl WorkspaceEntrypointConfig {
    pub fn load_from_root(resolved_root: &Path) -> Self {
        let mut cfg = Self::default();
        load_package_json_entrypoints(resolved_root, "", &mut cfg.js_manifest_entrypoints);
        load_cargo_manifest_entrypoints(resolved_root, &mut cfg.rust_manifest_entrypoints);
        cfg
    }
}

fn load_package_json_entrypoints(
    resolved_root: &Path,
    dir_prefix: &str,
    out: &mut BTreeSet<String>,
) {
    let rel = if dir_prefix.is_empty() {
        "package.json".to_string()
    } else {
        format!("{dir_prefix}/package.json")
    };
    if verify_no_symlink_from_root(resolved_root, &rel).is_err() {
        return;
    }
    let Ok(bytes) = read_regular_file_bounded(resolved_root, &rel, MAX_PACKAGE_JSON_BYTES) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    let Ok(val) = parse_json(text) else {
        return;
    };
    let Some(obj) = val.as_obj() else {
        return;
    };

    let mut raw_paths: Vec<String> = Vec::new();
    for key in &["main", "module", "types", "source", "browser"] {
        if let Some(s) = obj.get(*key).and_then(JsonVal::as_str) {
            raw_paths.push(s.to_string());
        }
    }
    if let Some(bin) = obj.get("bin") {
        collect_json_string_leaves(bin, &mut raw_paths);
    }
    if let Some(exports) = obj.get("exports") {
        collect_json_string_leaves(exports, &mut raw_paths);
    }

    for raw in raw_paths {
        let trimmed = raw.trim().trim_start_matches("./");
        if trimmed.is_empty() || trimmed.contains('*') {
            continue;
        }
        let joined = if dir_prefix.is_empty() {
            trimmed.to_string()
        } else {
            format!("{dir_prefix}/{trimmed}")
        };
        if let Ok(norm) = normalize_rel_path(&joined) {
            out.insert(norm.clone());
            // Common TS projects point `package.json` `main` to `dist/foo.js` while source is `src/foo.ts`
            if let Some(rest) = norm.strip_prefix("dist/").or_else(|| norm.strip_prefix("build/")) {
                if let Some(stem) = rest.strip_suffix(".js").or_else(|| rest.strip_suffix(".mjs")).or_else(|| rest.strip_suffix(".cjs")) {
                    for ext in &["ts", "tsx", "js", "mjs", "cjs"] {
                        out.insert(format!("src/{stem}.{ext}"));
                    }
                }
            }
        }
    }
}

fn collect_json_string_leaves(val: &JsonVal, out: &mut Vec<String>) {
    match val {
        JsonVal::Str(s) => out.push(s.clone()),
        JsonVal::Arr(arr) => {
            for item in arr {
                collect_json_string_leaves(item, out);
            }
        }
        JsonVal::Obj(map) => {
            for v in map.values() {
                collect_json_string_leaves(v, out);
            }
        }
        _ => {}
    }
}

fn load_cargo_manifest_entrypoints(resolved_root: &Path, out: &mut BTreeSet<String>) {
    if verify_no_symlink_from_root(resolved_root, "Cargo.toml").is_err() {
        return;
    }
    let Ok(bytes) = read_regular_file_bounded(resolved_root, "Cargo.toml", MAX_PACKAGE_JSON_BYTES)
    else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    let mut in_target_section = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_target_section = trimmed == "[[bin]]" || trimmed == "[lib]";
            continue;
        }
        if in_target_section {
            if let Some(rest) = trimmed.strip_prefix("path") {
                let after = rest.trim_start();
                if let Some(val) = after.strip_prefix('=') {
                    let clean = val.trim().trim_matches('"').trim_matches('\'');
                    if let Ok(norm) = normalize_rel_path(clean) {
                        out.insert(norm);
                    }
                }
            }
        }
    }
}

/// Extracted Rust `impl Trait for Type` method implementation record for indirect trait dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustTraitImplMethod {
    pub trait_name: String,
    pub target_type: String,
    pub method_name: String,
    pub line: usize,
}

/// Semantic entrypoint kind discovered inside a Rust or JS/TS file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticEntrypointTag {
    pub reason: String,
    pub symbol: Option<String>,
    pub line: usize,
}

/// Per-file Rust `#[cfg(...)]` guard map (1-based line -> `Option<String>`).
#[derive(Debug, Clone, Default)]
pub struct RustCfgGuards {
    pub line_guards: Vec<Option<String>>,
    pub file_guard: Option<String>,
}

impl RustCfgGuards {
    pub fn for_line(&self, line: usize) -> Option<&str> {
        self.line_guards.get(line).and_then(|g| g.as_deref())
    }
}

/// Compute per-line `#[cfg(...)]` / `#![cfg(...)]` guard conditions across a Rust file.
pub fn compute_rust_cfg_guards(src: &str) -> RustCfgGuards {
    let stripped = strip_comments_and_strings(src, CommentStyle::Rust);
    let line_starts = build_line_starts(&stripped.masked);
    let total_lines = line_starts.len().max(1);
    let mut line_guards: Vec<Option<String>> = vec![None; total_lines + 2];
    let mut file_guard: Option<String> = None;

    let toks: Vec<Token<'_>> = lex_tokens(&stripped)
        .into_iter()
        .filter(|t| t.text != "\n")
        .collect();

    // Precompute matching `{` -> `}` and `[` -> `]` maps.
    let mut close_brace: Vec<Option<usize>> = vec![None; toks.len()];
    let mut close_bracket: Vec<Option<usize>> = vec![None; toks.len()];
    let mut b_stack: Vec<usize> = Vec::new();
    let mut k_stack: Vec<usize> = Vec::new();
    for (idx, tok) in toks.iter().enumerate() {
        match tok.text {
            "{" => b_stack.push(idx),
            "}" => {
                if let Some(o) = b_stack.pop() {
                    close_brace[o] = Some(idx);
                }
            }
            "[" => k_stack.push(idx),
            "]" => {
                if let Some(o) = k_stack.pop() {
                    close_bracket[o] = Some(idx);
                }
            }
            _ => {}
        }
    }

    let mut i = 0usize;
    while i + 2 < toks.len() {
        // Inner crate/file attribute `#![cfg(...)]`
        let is_inner = toks[i].text == "#"
            && toks[i + 1].text == "!"
            && toks.get(i + 2).map(|t| t.text) == Some("[");
        let is_outer = toks[i].text == "#" && toks[i + 1].text == "[";

        if !is_inner && !is_outer {
            i += 1;
            continue;
        }
        let open_k = if is_inner { i + 2 } else { i + 1 };
        let Some(close_k) = close_bracket[open_k] else {
            i += 1;
            continue;
        };

        let attr_inner = &toks[open_k + 1..close_k];
        if attr_inner.first().map(|t| t.text) == Some("cfg")
            && attr_inner.get(1).map(|t| t.text) == Some("(")
            && attr_inner.last().map(|t| t.text) == Some(")")
        {
            let cond_slice = &attr_inner[2..attr_inner.len() - 1];
            let cond_text = format_cfg_tokens(cond_slice, &stripped);
            if !cond_text.is_empty() {
                let guard_str = format!("cfg({cond_text})");
                if is_inner {
                    file_guard = Some(guard_str.clone());
                    for slot in line_guards.iter_mut().skip(1) {
                        *slot = merge_guard(slot.take(), &guard_str);
                    }
                } else {
                    // Find the item span immediately following this attribute (skipping chained `#[...]`).
                    let mut item_pos = close_k + 1;
                    while item_pos + 1 < toks.len()
                        && toks[item_pos].text == "#"
                        && toks[item_pos + 1].text == "["
                    {
                        if let Some(ck) = close_bracket[item_pos + 1] {
                            item_pos = ck + 1;
                        } else {
                            break;
                        }
                    }
                    if item_pos < toks.len() {
                        let start_line = line_for_offset(&line_starts, toks[item_pos].start);
                        // Advance to first `{` or `;` at item header level
                        let mut scan = item_pos;
                        let limit = (item_pos + 128).min(toks.len());
                        let mut end_line = start_line;
                        while scan < limit {
                            if toks[scan].text == "{" {
                                if let Some(cb) = close_brace[scan] {
                                    end_line = line_for_offset(&line_starts, toks[cb].start);
                                }
                                break;
                            }
                            if toks[scan].text == ";" {
                                end_line = line_for_offset(&line_starts, toks[scan].start);
                                break;
                            }
                            scan += 1;
                        }
                        let hi = end_line.min(line_guards.len().saturating_sub(1));
                        for ln in start_line..=hi {
                            line_guards[ln] = merge_guard(line_guards[ln].take(), &guard_str);
                        }
                    }
                }
            }
        }
        i = close_k + 1;
    }

    RustCfgGuards {
        line_guards,
        file_guard,
    }
}

fn merge_guard(existing: Option<String>, next: &str) -> Option<String> {
    match existing {
        None => Some(next.to_string()),
        Some(prev) if prev.contains(next) => Some(prev),
        Some(prev) => {
            let combined = format!("{prev} && {next}");
            if combined.len() <= 96 {
                Some(combined)
            } else {
                Some(prev)
            }
        }
    }
}

fn format_cfg_tokens(
    toks: &[Token<'_>],
    stripped: &crate::lang::strip::StrippedSource,
) -> String {
    let mut out = String::new();
    for (idx, tok) in toks.iter().enumerate() {
        let piece: String = if is_string_tok(tok.text) {
            if let Some(lit) = stripped.literal_at(tok.start) {
                format!("\"{}\"", lit.value)
            } else {
                tok.text.to_string()
            }
        } else {
            tok.text.to_string()
        };
        if idx > 0
            && !matches!(tok.text, "(" | ")" | ",")
            && !matches!(toks[idx - 1].text, "(")
        {
            if tok.text == "=" || toks[idx - 1].text == "=" || toks[idx - 1].text == "," {
                out.push(' ');
            }
        }
        out.push_str(&piece);
    }
    if out.len() > 72 {
        let mut end = 72;
        while end > 0 && !out.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &out[..end])
    } else {
        out
    }
}

/// Compute simple JS/TS environment branch guards (`if (process.env.NODE_ENV !== 'production')`,
/// `if (__DEV__)`, `if (import.meta.env.DEV)`).
pub fn compute_js_env_guards(src: &str) -> RustCfgGuards {
    let stripped = strip_comments_and_strings(src, CommentStyle::JsTs);
    let line_starts = build_line_starts(&stripped.masked);
    let total_lines = line_starts.len().max(1);
    let mut line_guards: Vec<Option<String>> = vec![None; total_lines + 2];

    let toks: Vec<Token<'_>> = lex_tokens(&stripped)
        .into_iter()
        .filter(|t| t.text != "\n")
        .collect();

    let mut close_paren: Vec<Option<usize>> = vec![None; toks.len()];
    let mut close_brace: Vec<Option<usize>> = vec![None; toks.len()];
    let mut p_stack = Vec::new();
    let mut b_stack = Vec::new();
    for (idx, tok) in toks.iter().enumerate() {
        match tok.text {
            "(" => p_stack.push(idx),
            ")" => {
                if let Some(o) = p_stack.pop() {
                    close_paren[o] = Some(idx);
                }
            }
            "{" => b_stack.push(idx),
            "}" => {
                if let Some(o) = b_stack.pop() {
                    close_brace[o] = Some(idx);
                }
            }
            _ => {}
        }
    }

    for i in 0..toks.len() {
        if toks[i].text == "if" && toks.get(i + 1).map(|t| t.text) == Some("(") {
            let Some(cp) = close_paren[i + 1] else {
                continue;
            };
            if toks.get(cp + 1).map(|t| t.text) != Some("{") {
                continue;
            }
            let Some(cb) = close_brace[cp + 1] else {
                continue;
            };
            let cond = &toks[i + 2..cp];
            let has_env_guard = cond.iter().any(|t| {
                matches!(t.text, "NODE_ENV" | "__DEV__" | "__PROD__" | "DEV" | "PROD")
            }) || cond
                .windows(3)
                .any(|w| w[0].text == "typeof" && w[1].text == "window");
            if !has_env_guard {
                continue;
            }
            let guard_str = format_cfg_tokens(cond, &stripped);
            if guard_str.is_empty() {
                continue;
            }
            let start_ln = line_for_offset(&line_starts, toks[cp + 1].start);
            let end_ln = line_for_offset(&line_starts, toks[cb].start)
                .min(line_guards.len().saturating_sub(1));
            for ln in start_ln..=end_ln {
                line_guards[ln] = merge_guard(line_guards[ln].take(), &guard_str);
            }
        }
    }

    RustCfgGuards {
        line_guards,
        file_guard: None,
    }
}

/// Extra Rust / JS / TS static-analysis metadata cached in `CachedFileEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RustJsMetadata {
    pub file_guard: Option<String>,
    /// Rust `macro_rules!` call definitions (`macro_name -> callees`).
    pub macros: Vec<MacroCallDef>,
    /// Rust `impl Trait for Type` method definitions for indirect dynamic dispatch.
    pub trait_impls: Vec<RustTraitImplMethod>,
    /// Indirect handler bindings (Rust `Router::route`, fn-ptr tables; JS/TS `app.get/post/use`, `.on`, dispatch objects).
    pub indirect_bindings: Vec<FnPtrBinding>,
    /// Indirect call / dispatch sites (Rust dynamic trait/fn-ptr calls; JS/TS router/emitter/dispatch-table invocations).
    pub indirect_calls: Vec<IndirectCallSite>,
    /// Registered HTTP/event/FFI handler functions that should be seeded as taint/dispatch sources.
    pub dispatch_handlers: Vec<String>,
    /// Semantic entrypoint tags detected in this file (`ffi`, `wasm`, `fuzzer`, `route`, `server`, `serverless`, `main`).
    pub entrypoints: Vec<SemanticEntrypointTag>,
}

impl RustJsMetadata {
    pub fn is_empty(&self) -> bool {
        self.file_guard.is_none()
            && self.macros.is_empty()
            && self.trait_impls.is_empty()
            && self.indirect_bindings.is_empty()
            && self.indirect_calls.is_empty()
            && self.dispatch_handlers.is_empty()
            && self.entrypoints.is_empty()
    }
}

/// Analyze a Rust source file for `#[cfg(...)]` guards, `macro_rules!` callees, `impl Trait for Type`
/// methods, router/fn-ptr dispatch tables, and semantic entrypoints (FFI/WASM/fuzzer/route/main).
pub fn analyze_rust_file_metadata(src: &str, functions: &[FunctionSummary]) -> RustJsMetadata {
    let cfg_guards = compute_rust_cfg_guards(src);
    let stripped = strip_comments_and_strings(src, CommentStyle::Rust);
    let line_starts = build_line_starts(&stripped.masked);
    let toks: Vec<Token<'_>> = lex_tokens(&stripped)
        .into_iter()
        .filter(|t| t.text != "\n")
        .collect();

    let mut close_brace: Vec<Option<usize>> = vec![None; toks.len()];
    let mut close_paren: Vec<Option<usize>> = vec![None; toks.len()];
    let mut close_bracket: Vec<Option<usize>> = vec![None; toks.len()];
    let mut b_stack = Vec::new();
    let mut p_stack = Vec::new();
    let mut k_stack = Vec::new();
    for (idx, tok) in toks.iter().enumerate() {
        match tok.text {
            "{" => b_stack.push(idx),
            "}" => {
                if let Some(o) = b_stack.pop() {
                    close_brace[o] = Some(idx);
                }
            }
            "(" => p_stack.push(idx),
            ")" => {
                if let Some(o) = p_stack.pop() {
                    close_paren[o] = Some(idx);
                }
            }
            "[" => k_stack.push(idx),
            "]" => {
                if let Some(o) = k_stack.pop() {
                    close_bracket[o] = Some(idx);
                }
            }
            _ => {}
        }
    }

    let mut macros: Vec<MacroCallDef> = Vec::new();
    let mut trait_impls: Vec<RustTraitImplMethod> = Vec::new();
    let mut indirect_bindings: Vec<FnPtrBinding> = Vec::new();
    let mut indirect_calls: Vec<IndirectCallSite> = Vec::new();
    let mut dispatch_handlers: BTreeSet<String> = BTreeSet::new();
    let mut entrypoints: Vec<SemanticEntrypointTag> = Vec::new();

    let find_fn_at_line = |line: usize| -> Option<&FunctionSummary> {
        let mut best: Option<&FunctionSummary> = None;
        for f in functions {
            if f.line <= line && line <= f.end_line {
                let replace = match best {
                    None => true,
                    Some(prev) => (f.end_line - f.line) < (prev.end_line - prev.line),
                };
                if replace {
                    best = Some(f);
                }
            }
        }
        best
    };

    let mut i = 0usize;
    while i < toks.len() {
        let t = toks[i].text;
        let line = line_for_offset(&line_starts, toks[i].start);

        // 1. Semantic entrypoint attributes: `#[no_mangle]`, `#[wasm_bindgen]`, `#[pyfunction]`, `#[napi]`,
        //    `#[tokio::main]`, `#[actix_web::main]`, `#[get("/...")]`, `#[post("/...")]`, etc.
        if t == "#" && toks.get(i + 1).map(|x| x.text) == Some("[") {
            if let Some(ck) = close_bracket[i + 1] {
                let attr_slice = &toks[i + 2..ck];
                let attr_first = attr_slice.first().map(|x| x.text).unwrap_or("");
                let attr_reason = match attr_first {
                    "no_mangle" | "export_name" => Some("ffi-export"),
                    "wasm_bindgen" => Some("wasm-export"),
                    "pyfunction" | "pymethods" | "napi" => Some("binding-export"),
                    "get" | "post" | "put" | "delete" | "patch" | "route" => Some("route"),
                    _ => {
                        let has_main_attr = attr_slice
                            .last()
                            .is_some_and(|x| x.text == "main")
                            && attr_slice.iter().any(|x| {
                                matches!(x.text, "tokio" | "async_std" | "actix_web" | "rocket")
                            });
                        if has_main_attr {
                            Some("async-main")
                        } else {
                            None
                        }
                    }
                };
                if let Some(reason) = attr_reason {
                    // Find next `fn <name>` within 24 tokens
                    let mut fn_name = None;
                    let limit = (ck + 24).min(toks.len());
                    for k in ck + 1..limit {
                        if toks[k].text == "fn" && k + 1 < toks.len() && is_plain_ident(toks[k + 1].text) {
                            fn_name = Some(toks[k + 1].text.to_string());
                            break;
                        }
                        if toks[k].text == "{" || toks[k].text == ";" {
                            break;
                        }
                    }
                    if let Some(ref sym) = fn_name {
                        if matches!(reason, "ffi-export" | "wasm-export" | "binding-export" | "route") {
                            dispatch_handlers.insert(sym.clone());
                        }
                    }
                    entrypoints.push(SemanticEntrypointTag {
                        reason: reason.to_string(),
                        symbol: fn_name,
                        line,
                    });
                }
                i = ck + 1;
                continue;
            }
        }

        // 2. `fuzz_target!(|data| { ... })` cargo-fuzz entrypoint
        if t == "fuzz_target" && toks.get(i + 1).map(|x| x.text) == Some("!") {
            entrypoints.push(SemanticEntrypointTag {
                reason: "fuzzer".to_string(),
                symbol: Some("fuzz_target".to_string()),
                line,
            });
            i += 2;
            continue;
        }

        // 3. `macro_rules! name { ... }` callee extraction
        if t == "macro_rules"
            && toks.get(i + 1).map(|x| x.text) == Some("!")
            && i + 3 < toks.len()
            && is_plain_ident(toks[i + 2].text)
            && toks[i + 3].text == "{"
        {
            let mname = toks[i + 2].text.to_string();
            if let Some(cb) = close_brace[i + 3] {
                let body = &toks[i + 4..cb];
                let mut callees = BTreeSet::new();
                for k in 0..body.len() {
                    let bt = body[k].text;
                    if is_plain_ident(bt)
                        && bt != mname
                        && !matches!(
                            bt,
                            "if" | "else"
                                | "match"
                                | "for"
                                | "while"
                                | "loop"
                                | "return"
                                | "Some"
                                | "None"
                                | "Ok"
                                | "Err"
                                | "vec"
                                | "format"
                                | "println"
                                | "eprintln"
                                | "write"
                                | "writeln"
                                | "panic"
                                | "assert"
                                | "assert_eq"
                                | "debug_assert"
                                | "expr"
                                | "ident"
                                | "ty"
                                | "tt"
                                | "stmt"
                                | "pat"
                                | "block"
                                | "path"
                                | "literal"
                        )
                        && body.get(k + 1).map(|x| x.text) == Some("(")
                        && (k == 0 || body[k - 1].text != "$")
                    {
                        callees.insert(bt.to_string());
                    }
                }
                if !callees.is_empty() {
                    macros.push(MacroCallDef {
                        name: mname,
                        line,
                        callees: callees.into_iter().collect(),
                    });
                }
                i = cb + 1;
                continue;
            }
        }

        // 4. `impl<...> TraitName for TargetType { fn method(...) { ... } }`
        if t == "impl" {
            let mut k = i + 1;
            let limit = (i + 48).min(toks.len());
            let mut for_pos = None;
            let mut open_b = None;
            let mut angle_depth = 0usize;
            while k < limit {
                match toks[k].text {
                    "<" => angle_depth += 1,
                    ">" => angle_depth = angle_depth.saturating_sub(1),
                    "for" if angle_depth == 0 => {
                        for_pos = Some(k);
                    }
                    "{" if angle_depth == 0 => {
                        open_b = Some(k);
                        break;
                    }
                    ";" if angle_depth == 0 => break,
                    _ => {}
                }
                k += 1;
            }
            if let (Some(fp), Some(ob)) = (for_pos, open_b) {
                if let Some(cb) = close_brace[ob] {
                    // Extract trait leaf name right before `for` (skipping `<...>`)
                    let trait_name = extract_last_type_ident(&toks[i + 1..fp]);
                    let target_type = extract_first_type_ident(&toks[fp + 1..ob]);
                    if let (Some(tr), Some(ty)) = (trait_name, target_type) {
                        // Scan methods inside `{ ... }` at impl brace depth
                        let mut m_idx = ob + 1;
                        let mut rel_depth = 0usize;
                        while m_idx < cb {
                            match toks[m_idx].text {
                                "{" => rel_depth += 1,
                                "}" => rel_depth = rel_depth.saturating_sub(1),
                                "fn" if rel_depth == 0
                                    && m_idx + 1 < cb
                                    && is_plain_ident(toks[m_idx + 1].text) =>
                                {
                                    let mname = toks[m_idx + 1].text;
                                    if !UBIQUITOUS_RUST_TRAIT_METHODS.contains(&mname) {
                                        let mline =
                                            line_for_offset(&line_starts, toks[m_idx].start);
                                        trait_impls.push(RustTraitImplMethod {
                                            trait_name: tr.clone(),
                                            target_type: ty.clone(),
                                            method_name: mname.to_string(),
                                            line: mline,
                                        });
                                    }
                                }
                                _ => {}
                            }
                            m_idx += 1;
                        }
                    }
                }
            }
        }

        // 5. Rust HTTP/RPC router handler registrations:
        //    `get(handler)`, `post(handler)`, `put(handler)`, `delete(handler)`, `patch(handler)`,
        //    `.route("/path", get(handler))`, `.to(handler)`, `.service(handler)`
        if matches!(t, "get" | "post" | "put" | "delete" | "patch" | "to" | "service")
            && toks.get(i + 1).map(|x| x.text) == Some("(")
        {
            if let Some(cp) = close_paren[i + 1] {
                let arg_slice = &toks[i + 2..cp];
                if let Some(handler_name) = extract_rust_handler_ident(arg_slice) {
                    dispatch_handlers.insert(handler_name.to_string());
                    indirect_bindings.push(FnPtrBinding {
                        target_fn: handler_name.to_string(),
                        field_or_table: format!("route:{t}"),
                        struct_type: Some("Router".to_string()),
                        field_index: None,
                        line,
                    });
                    if let Some(enclosing) = find_fn_at_line(line) {
                        indirect_calls.push(IndirectCallSite {
                            caller_fn: enclosing.name.clone(),
                            field_or_table: format!("route:{t}"),
                            line,
                        });
                    }
                }
            }
        }

        // 6. Rust static/const function-pointer tables: `static HANDLERS: &[...] = &[fn1, fn2];`
        if matches!(t, "static" | "const")
            && i + 1 < toks.len()
            && is_plain_ident(toks[i + 1].text)
        {
            let tbl_name = toks[i + 1].text;
            let mut k = i + 2;
            let limit = (i + 32).min(toks.len());
            while k < limit && toks[k].text != "=" && toks[k].text != ";" {
                k += 1;
            }
            if k < limit && toks[k].text == "=" {
                let mut arr_open = k + 1;
                if toks.get(arr_open).map(|x| x.text) == Some("&") {
                    arr_open += 1;
                }
                if toks.get(arr_open).map(|x| x.text) == Some("[") {
                    if let Some(ck) = close_bracket[arr_open] {
                        let inner = &toks[arr_open + 1..ck];
                        let mut elem_start = 0usize;
                        for pos in 0..=inner.len() {
                            if pos == inner.len() || inner[pos].text == "," {
                                let elem = &inner[elem_start..pos];
                                if let Some(fn_name) = extract_rust_handler_ident(elem) {
                                    indirect_bindings.push(FnPtrBinding {
                                        target_fn: fn_name.to_string(),
                                        field_or_table: tbl_name.to_string(),
                                        struct_type: None,
                                        field_index: None,
                                        line,
                                    });
                                }
                                elem_start = pos + 1;
                            }
                        }
                    }
                }
            }
        }

        // 7. Rust indirect calls via fn-pointer table or struct callback field:
        //    `HANDLERS[idx](...)` or `(self.cb)(...)`
        if t == "(" && i > 0 {
            if toks[i - 1].text == "]" {
                if let Some(tbl) = find_ident_before_brackets(&toks, i - 1) {
                    if let Some(enclosing) = find_fn_at_line(line) {
                        indirect_calls.push(IndirectCallSite {
                            caller_fn: enclosing.name.clone(),
                            field_or_table: tbl.to_string(),
                            line,
                        });
                    }
                }
            } else if toks[i - 1].text == ")" {
                // `(self.handler)(...)`
                let mut depth = 1usize;
                let mut open_p = i - 1;
                while open_p > 0 && depth > 0 {
                    open_p -= 1;
                    if toks[open_p].text == ")" {
                        depth += 1;
                    } else if toks[open_p].text == "(" {
                        depth -= 1;
                    }
                }
                if depth == 0 && open_p + 2 < i - 1 {
                    let inner = &toks[open_p + 1..i - 1];
                    if inner.len() >= 2
                        && inner[inner.len() - 2].text == "."
                        && is_plain_ident(inner[inner.len() - 1].text)
                    {
                        if let Some(enclosing) = find_fn_at_line(line) {
                            indirect_calls.push(IndirectCallSite {
                                caller_fn: enclosing.name.clone(),
                                field_or_table: inner[inner.len() - 1].text.to_string(),
                                line,
                            });
                        }
                    }
                }
            }
        }

        i += 1;
    }

    // Check `fn main` entrypoint (outside `#[cfg(test)]`).
    for f in functions {
        if f.name == "main" && f.guard.as_deref() != Some("cfg(test)") {
            entrypoints.push(SemanticEntrypointTag {
                reason: "main".to_string(),
                symbol: Some("main".to_string()),
                line: f.line,
            });
        }
    }

    // Dedup & cap
    trait_impls.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.trait_name.cmp(&b.trait_name))
            .then_with(|| a.method_name.cmp(&b.method_name))
    });
    trait_impls.dedup();
    trait_impls.truncate(MAX_RUST_JS_ENTRIES_PER_FILE);

    indirect_bindings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
            .then_with(|| a.target_fn.cmp(&b.target_fn))
    });
    indirect_bindings.dedup();
    indirect_bindings.truncate(MAX_RUST_JS_ENTRIES_PER_FILE);

    indirect_calls.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.caller_fn.cmp(&b.caller_fn))
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
    });
    indirect_calls.dedup();
    indirect_calls.truncate(MAX_RUST_JS_ENTRIES_PER_FILE);

    entrypoints.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.reason.cmp(&b.reason)));
    entrypoints.dedup();

    RustJsMetadata {
        file_guard: cfg_guards.file_guard,
        macros,
        trait_impls,
        indirect_bindings,
        indirect_calls,
        dispatch_handlers: dispatch_handlers.into_iter().collect(),
        entrypoints,
    }
}

/// Analyze a JS/TS/SFC source file for HTTP router/event-handler dispatch registrations,
/// object/map dispatch tables, and semantic entrypoints (Next.js/server/serverless/CLI).
pub fn analyze_js_ts_file_metadata(
    rel_path: &str,
    language: Language,
    src: &str,
    functions: &[FunctionSummary],
) -> RustJsMetadata {
    let _ = language;
    let stripped = strip_comments_and_strings(src, CommentStyle::JsTs);
    let line_starts = build_line_starts(&stripped.masked);
    let toks: Vec<Token<'_>> = lex_tokens(&stripped)
        .into_iter()
        .filter(|t| t.text != "\n")
        .collect();

    let mut close_brace: Vec<Option<usize>> = vec![None; toks.len()];
    let mut close_paren: Vec<Option<usize>> = vec![None; toks.len()];
    let mut b_stack = Vec::new();
    let mut p_stack = Vec::new();
    for (idx, tok) in toks.iter().enumerate() {
        match tok.text {
            "{" => b_stack.push(idx),
            "}" => {
                if let Some(o) = b_stack.pop() {
                    close_brace[o] = Some(idx);
                }
            }
            "(" => p_stack.push(idx),
            ")" => {
                if let Some(o) = p_stack.pop() {
                    close_paren[o] = Some(idx);
                }
            }
            _ => {}
        }
    }

    let mut indirect_bindings: Vec<FnPtrBinding> = Vec::new();
    let mut indirect_calls: Vec<IndirectCallSite> = Vec::new();
    let mut dispatch_handlers: BTreeSet<String> = BTreeSet::new();
    let mut entrypoints: Vec<SemanticEntrypointTag> = Vec::new();

    // Shebang CLI script (`#!/usr/bin/env node` / `tsx` / `bun`)
    if src.starts_with("#!") {
        entrypoints.push(SemanticEntrypointTag {
            reason: "cli-shebang".to_string(),
            symbol: None,
            line: 1,
        });
    }

    // Next.js / SvelteKit / Remix / Serverless exported handler functions
    for f in functions {
        if f.exported {
            if matches!(
                f.name.as_str(),
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "loader" | "action"
            ) {
                dispatch_handlers.insert(f.name.clone());
                entrypoints.push(SemanticEntrypointTag {
                    reason: "route-export".to_string(),
                    symbol: Some(f.name.clone()),
                    line: f.line,
                });
            } else if matches!(f.name.as_str(), "handler" | "middleware") {
                dispatch_handlers.insert(f.name.clone());
                entrypoints.push(SemanticEntrypointTag {
                    reason: "serverless-handler".to_string(),
                    symbol: Some(f.name.clone()),
                    line: f.line,
                });
            }
        }
    }

    let find_fn_at_line = |line: usize| -> Option<&FunctionSummary> {
        let mut best: Option<&FunctionSummary> = None;
        for f in functions {
            if f.line <= line && line <= f.end_line {
                let replace = match best {
                    None => true,
                    Some(prev) => (f.end_line - f.line) < (prev.end_line - prev.line),
                };
                if replace {
                    best = Some(f);
                }
            }
        }
        best
    };

    let mut i = 0usize;
    while i < toks.len() {
        let t = toks[i].text;
        let line = line_for_offset(&line_starts, toks[i].start);

        // 1. Server bootstrap detection: `app.listen(...)`, `http.createServer(...)`, `Bun.serve(...)`, `Deno.serve(...)`
        if i > 0
            && toks[i - 1].text == "."
            && matches!(t, "listen" | "createServer" | "serve")
            && toks.get(i + 1).map(|x| x.text) == Some("(")
        {
            entrypoints.push(SemanticEntrypointTag {
                reason: "http-server".to_string(),
                symbol: Some(t.to_string()),
                line,
            });
            // `http.createServer(handler)` -> register `handler` as dispatch handler
            if t == "createServer" {
                if let Some(cp) = close_paren[i + 1] {
                    for seg in split_top_level_commas_simple(&toks[i + 2..cp]) {
                        if let Some(h) = extract_js_handler_ident(seg) {
                            dispatch_handlers.insert(h.to_string());
                            indirect_bindings.push(FnPtrBinding {
                                target_fn: h.to_string(),
                                field_or_table: "http:createServer".to_string(),
                                struct_type: Some("Server".to_string()),
                                field_index: None,
                                line,
                            });
                            if let Some(enclosing) = find_fn_at_line(line) {
                                indirect_calls.push(IndirectCallSite {
                                    caller_fn: enclosing.name.clone(),
                                    field_or_table: "http:createServer".to_string(),
                                    line,
                                });
                            }
                        }
                    }
                }
            }
        }

        // 2. Express / Fastify / Hono / Koa / EventEmitter / WebSocket handler registration:
        //    `app.get('/x', authMw, handleGet)` / `router.post('/y', createUser)` / `ws.on('message', onMsg)`
        if i >= 2
            && toks[i - 1].text == "."
            && matches!(
                t,
                "get" | "post" | "put" | "delete" | "patch" | "all" | "use" | "on" | "once" | "addEventListener"
            )
            && toks.get(i + 1).map(|x| x.text) == Some("(")
        {
            let recv = toks[i - 2].text;
            let looks_like_router_or_emitter = matches!(
                recv,
                "app" | "router" | "server" | "fastify" | "hono" | "koa" | "api" | "ws" | "wss"
                    | "socket" | "io" | "emitter" | "bus" | "process" | "window"
            ) || recv.to_ascii_lowercase().contains("router")
                || recv.to_ascii_lowercase().contains("app")
                || recv.to_ascii_lowercase().contains("socket")
                || recv.to_ascii_lowercase().contains("server");
            if looks_like_router_or_emitter {
                if let Some(cp) = close_paren[i + 1] {
                    let args = split_top_level_commas_simple(&toks[i + 2..cp]);
                    let first_is_string = args
                        .first()
                        .and_then(|a| a.first())
                        .is_some_and(|tok| is_string_tok(tok.text));
                    if first_is_string || t == "use" {
                        let start_arg = if first_is_string { 1 } else { 0 };
                        let channel_key = format!("route:{t}");
                        let mut added_any = false;
                        for seg in args.iter().skip(start_arg) {
                            if let Some(handler) = extract_js_handler_ident(seg) {
                                dispatch_handlers.insert(handler.to_string());
                                indirect_bindings.push(FnPtrBinding {
                                    target_fn: handler.to_string(),
                                    field_or_table: channel_key.clone(),
                                    struct_type: Some("Router".to_string()),
                                    field_index: None,
                                    line,
                                });
                                added_any = true;
                            }
                        }
                        if added_any {
                            let caller_name = find_fn_at_line(line)
                                .map(|f| f.name.clone())
                                .unwrap_or_else(|| format!("<module:{}>", rel_path));
                            indirect_calls.push(IndirectCallSite {
                                caller_fn: caller_name,
                                field_or_table: channel_key,
                                line,
                            });
                        }
                    }
                }
            }
        }

        // 3. Object dispatch table: `const handlers = { login: handleLogin, logout: handleLogout };`
        if matches!(t, "const" | "let" | "var")
            && i + 3 < toks.len()
            && is_plain_ident(toks[i + 1].text)
        {
            let tbl_name = toks[i + 1].text;
            // Allow optional TS type annotation before `= {`
            let mut eq_pos = i + 2;
            let limit = (i + 24).min(toks.len());
            while eq_pos < limit && toks[eq_pos].text != "=" && toks[eq_pos].text != ";" {
                eq_pos += 1;
            }
            if eq_pos < limit
                && toks[eq_pos].text == "="
                && toks.get(eq_pos + 1).map(|x| x.text) == Some("{")
            {
                if let Some(cb) = close_brace[eq_pos + 1] {
                    let entries = split_top_level_commas_simple(&toks[eq_pos + 2..cb]);
                    for entry in entries {
                        if let Some(colon) = entry.iter().position(|x| x.text == ":") {
                            let val_slice = &entry[colon + 1..];
                            if let Some(fn_name) = extract_js_handler_ident(val_slice) {
                                indirect_bindings.push(FnPtrBinding {
                                    target_fn: fn_name.to_string(),
                                    field_or_table: tbl_name.to_string(),
                                    struct_type: None,
                                    field_index: None,
                                    line: line_for_offset(&line_starts, entry[0].start),
                                });
                            }
                        } else if entry.len() == 1 {
                            if let Some(fn_name) = extract_js_handler_ident(entry) {
                                indirect_bindings.push(FnPtrBinding {
                                    target_fn: fn_name.to_string(),
                                    field_or_table: tbl_name.to_string(),
                                    struct_type: None,
                                    field_index: None,
                                    line: line_for_offset(&line_starts, entry[0].start),
                                });
                            }
                        }
                    }
                }
            }
        }

        // 4. Indirect call through dispatch table: `handlers[action](...)`
        if t == "(" && i >= 2 && toks[i - 1].text == "]" {
            if let Some(tbl) = find_ident_before_brackets(&toks, i - 1) {
                if let Some(enclosing) = find_fn_at_line(line) {
                    indirect_calls.push(IndirectCallSite {
                        caller_fn: enclosing.name.clone(),
                        field_or_table: tbl.to_string(),
                        line,
                    });
                }
            }
        }

        i += 1;
    }

    indirect_bindings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
            .then_with(|| a.target_fn.cmp(&b.target_fn))
    });
    indirect_bindings.dedup();
    indirect_bindings.truncate(MAX_RUST_JS_ENTRIES_PER_FILE);

    indirect_calls.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.caller_fn.cmp(&b.caller_fn))
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
    });
    indirect_calls.dedup();
    indirect_calls.truncate(MAX_RUST_JS_ENTRIES_PER_FILE);

    entrypoints.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.reason.cmp(&b.reason)));
    entrypoints.dedup();

    RustJsMetadata {
        file_guard: None,
        macros: Vec::new(),
        trait_impls: Vec::new(),
        indirect_bindings,
        indirect_calls,
        dispatch_handlers: dispatch_handlers.into_iter().collect(),
        entrypoints,
    }
}

fn extract_last_type_ident(slice: &[Token<'_>]) -> Option<String> {
    let mut depth = 0usize;
    let mut last: Option<&str> = None;
    for tok in slice {
        match tok.text {
            "<" | "(" | "[" => depth += 1,
            ">" | ")" | "]" => depth = depth.saturating_sub(1),
            t if depth == 0 && is_plain_ident(t) && !matches!(t, "dyn" | "unsafe" | "const") => {
                last = Some(t);
            }
            _ => {}
        }
    }
    last.map(str::to_string)
}

fn extract_first_type_ident(slice: &[Token<'_>]) -> Option<String> {
    let mut depth = 0usize;
    for tok in slice {
        match tok.text {
            "<" | "(" | "[" => depth += 1,
            ">" | ")" | "]" => depth = depth.saturating_sub(1),
            t if depth == 0
                && is_plain_ident(t)
                && !matches!(t, "dyn" | "mut" | "const" | "where") =>
            {
                return Some(t.to_string());
            }
            _ => {}
        }
    }
    None
}

fn extract_rust_handler_ident<'a>(slice: &'a [Token<'a>]) -> Option<&'a str> {
    if slice.is_empty() {
        return None;
    }
    // Accept `handler` or `mod::handler` (no calls/parens/closures).
    if slice.iter().any(|t| matches!(t.text, "(" | ")" | "|" | "{" | "}")) {
        return None;
    }
    let last = slice.last()?.text;
    if !is_plain_ident(last)
        || last.len() < 2
        || matches!(
            last,
            "true" | "false" | "None" | "Some" | "Ok" | "Err" | "self" | "Self" | "super" | "crate"
        )
    {
        return None;
    }
    // Skip ALL_CAPS constants
    if last
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(last)
}

fn extract_js_handler_ident<'a>(slice: &'a [Token<'a>]) -> Option<&'a str> {
    if slice.is_empty() {
        return None;
    }
    if slice
        .iter()
        .any(|t| matches!(t.text, "(" | ")" | "{" | "}" | "=" | ">" | "+" | "?"))
    {
        return None;
    }
    // Accept `fnName` or `controller.fnName`
    let last = slice.last()?.text;
    if !is_plain_ident(last)
        || last.len() < 2
        || matches!(
            last,
            "true" | "false" | "null" | "undefined" | "this" | "new" | "async" | "await" | "function"
        )
    {
        return None;
    }
    if last
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(last)
}

fn find_ident_before_brackets<'a>(toks: &'a [Token<'a>], close_k: usize) -> Option<&'a str> {
    if toks.get(close_k)?.text != "]" {
        return None;
    }
    let mut depth = 1usize;
    let mut i = close_k;
    while i > 0 {
        i -= 1;
        if toks[i].text == "]" {
            depth += 1;
        } else if toks[i].text == "[" {
            depth -= 1;
            if depth == 0 {
                break;
            }
        }
    }
    if depth != 0 || i == 0 {
        return None;
    }
    let name = toks[i - 1].text;
    if is_plain_ident(name) {
        Some(name)
    } else {
        None
    }
}

fn split_top_level_commas_simple<'a>(toks: &'a [Token<'a>]) -> Vec<&'a [Token<'a>]> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, tok) in toks.iter().enumerate() {
        match tok.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                out.push(&toks[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() {
        out.push(&toks[start..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rust_cfg_guards_tag_cfg_test_and_feature_gates() {
        let src = r#"
#[cfg(feature = "fips")]
pub fn fips_sign(data: &[u8]) -> usize {
    data.len()
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit() {}
}
"#;
        let g = compute_rust_cfg_guards(src);
        assert_eq!(g.for_line(3), Some("cfg(feature = \"fips\")"));
        assert_eq!(g.for_line(8), Some("cfg(test)"));
        assert_eq!(g.for_line(10), Some("cfg(test)"));
    }

    #[test]
    fn rust_metadata_extracts_trait_impls_macros_routers_and_ffi() {
        let src = r#"
macro_rules! verify_wrap {
    ($x:expr) => { verify_inner($x) };
}

pub trait Verifier {
    fn verify_sig(&self, msg: &[u8]) -> bool;
}

impl Verifier for Ed25519Verifier {
    fn verify_sig(&self, msg: &[u8]) -> bool {
        verify_wrap!(msg)
    }
}

#[no_mangle]
pub extern "C" fn signal_verify_entry(ptr: *const u8) -> i32 {
    0
}

pub fn build_router() {
    let _r = Router::new().route("/verify", post(handle_verify));
}
"#;
        let df = crate::dataflow::analyze_file_dataflow("src/lib.rs", Language::Rust, src);
        let meta = analyze_rust_file_metadata(src, &df.functions);
        assert_eq!(meta.macros.len(), 1);
        assert_eq!(meta.macros[0].name, "verify_wrap");
        assert_eq!(meta.macros[0].callees, vec!["verify_inner"]);
        assert!(meta
            .trait_impls
            .iter()
            .any(|ti| ti.trait_name == "Verifier" && ti.method_name == "verify_sig"));
        assert!(meta
            .entrypoints
            .iter()
            .any(|e| e.reason == "ffi-export" && e.symbol.as_deref() == Some("signal_verify_entry")));
        assert!(meta.dispatch_handlers.contains(&"handle_verify".to_string()));
    }

    #[test]
    fn js_metadata_extracts_routes_dispatch_tables_and_server_entrypoints() {
        let src = r#"
const handlers = {
  login: handleLogin,
  reset: handleReset,
};
export function dispatchAction(action, payload) {
  return handlers[action](payload);
}
export function registerRoutes(app) {
  app.post('/api/login', authMiddleware, handleLogin);
  app.listen(3000);
}
"#;
        let df = crate::dataflow::analyze_file_dataflow("src/server.ts", Language::TypeScript, src);
        let meta = analyze_js_ts_file_metadata("src/server.ts", Language::TypeScript, src, &df.functions);
        assert!(meta.dispatch_handlers.contains(&"handleLogin".to_string()));
        assert!(meta.dispatch_handlers.contains(&"authMiddleware".to_string()));
        assert!(meta
            .indirect_bindings
            .iter()
            .any(|b| b.field_or_table == "handlers" && b.target_fn == "handleReset"));
        assert!(meta
            .indirect_calls
            .iter()
            .any(|c| c.caller_fn == "dispatchAction" && c.field_or_table == "handlers"));
        assert!(meta.entrypoints.iter().any(|e| e.reason == "http-server"));
    }
}
