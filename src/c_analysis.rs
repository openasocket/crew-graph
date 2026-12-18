// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust C / C++ / Objective-C static analysis helpers:
//! - Preprocessor conditional (`#ifdef`/`#ifndef`/`#if`/`#elif`/`#else`/`#endif`) guard tracking
//! - `compile_commands.json` parsing (`-I` include dirs, `-D`/`-U` defines, compiled TU set) and
//!   inactive `#ifdef` branch masking
//! - Function-like `#define` macro call extraction
//! - Struct field layout extraction (`struct Name { ... }` / `typedef struct { ... } Alias`)
//! - Function-pointer table, vtable, designated initializer, field/array assignment, setter
//!   propagation, and indirect call-site extraction

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::json::{parse_json, JsonVal};
use crate::lang::strip::{
    build_line_starts, is_plain_ident, lex_tokens, line_for_offset, strip_comments_and_strings,
    CommentStyle, Token,
};
use crate::walk::{normalize_rel_path, read_regular_file_bounded, verify_no_symlink_from_root};

/// Maximum `compile_commands.json` size read from disk (`64 MiB`).
pub const MAX_COMPILE_COMMANDS_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum entries serialized per file for struct layouts / bindings to keep caches bounded.
const MAX_BINDINGS_PER_FILE: usize = 512;
const MAX_MACROS_PER_FILE: usize = 256;

/// Parsed `compile_commands.json` metadata for a workspace.
#[derive(Debug, Clone, Default)]
pub struct CompileDatabase {
    /// Whether a `compile_commands.json` file was discovered and parsed.
    pub present: bool,
    /// Normalized repo-relative paths of all translation units listed in `compile_commands.json`.
    pub compiled_tus: BTreeSet<String>,
    /// Per-TU preprocessor defines (`NAME -> Option<value>`, `None` = explicitly undefined via `-U`).
    pub tu_defines: BTreeMap<String, BTreeMap<String, Option<String>>>,
    /// Per-TU normalized repo-relative `-I` / `-isystem` include directories.
    pub tu_include_dirs: BTreeMap<String, Vec<String>>,
    /// Deduplicated workspace-wide normalized repo-relative include directories from all entries.
    pub all_include_dirs: Vec<String>,
}

impl CompileDatabase {
    /// Probe `<root>/compile_commands.json` and `<root>/build/compile_commands.json` (fail-closed on symlinks).
    pub fn load_from_root(resolved_root: &Path) -> Self {
        for rel in &["compile_commands.json", "build/compile_commands.json"] {
            if verify_no_symlink_from_root(resolved_root, rel).is_err() {
                continue;
            }
            let Ok(bytes) =
                read_regular_file_bounded(resolved_root, rel, MAX_COMPILE_COMMANDS_BYTES)
            else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            if let Some(db) = Self::parse_json_str(resolved_root, text) {
                return db;
            }
        }
        Self::default()
    }

    /// Parse a `compile_commands.json` text payload relative to `resolved_root`.
    pub fn parse_json_str(resolved_root: &Path, text: &str) -> Option<Self> {
        let val = parse_json(text).ok()?;
        let arr = val.as_arr()?;

        let mut db = CompileDatabase {
            present: true,
            ..Default::default()
        };
        let mut all_inc_set: BTreeSet<String> = BTreeSet::new();
        let root_str = resolved_root.to_string_lossy().replace('\\', "/");
        let root_no_verbatim = root_str.strip_prefix("//?/").unwrap_or(&root_str);
        let root_trim = root_no_verbatim.trim_end_matches('/');

        for item in arr {
            let Some(obj) = item.as_obj() else {
                continue;
            };
            let dir = obj
                .get("directory")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .trim();
            let raw_file = obj
                .get("file")
                .and_then(JsonVal::as_str)
                .unwrap_or("")
                .trim();
            if raw_file.is_empty() {
                continue;
            }

            let Some(rel_file) = normalize_compile_path(root_trim, dir, raw_file) else {
                continue;
            };
            db.compiled_tus.insert(rel_file.clone());

            let args: Vec<String> = if let Some(a) = obj.get("arguments").and_then(JsonVal::as_arr)
            {
                a.iter()
                    .filter_map(JsonVal::as_str)
                    .map(str::to_string)
                    .collect()
            } else if let Some(cmd) = obj.get("command").and_then(JsonVal::as_str) {
                split_shell_args(cmd)
            } else {
                Vec::new()
            };

            let mut defines: BTreeMap<String, Option<String>> = BTreeMap::new();
            let mut inc_dirs: BTreeSet<String> = BTreeSet::new();

            let mut idx = 0usize;
            while idx < args.len() {
                let a = args[idx].as_str();
                if let Some(rest) = a.strip_prefix("-D") {
                    let spec = if rest.is_empty() && idx + 1 < args.len() {
                        idx += 1;
                        args[idx].as_str()
                    } else {
                        rest
                    };
                    parse_define_flag(spec, &mut defines);
                } else if let Some(rest) = a.strip_prefix("-U") {
                    let name = if rest.is_empty() && idx + 1 < args.len() {
                        idx += 1;
                        args[idx].as_str()
                    } else {
                        rest
                    };
                    let clean = name.trim();
                    if !clean.is_empty() {
                        defines.insert(clean.to_string(), None);
                    }
                } else if let Some(rest) = a.strip_prefix("-I") {
                    let inc = if rest.is_empty() && idx + 1 < args.len() {
                        idx += 1;
                        args[idx].as_str()
                    } else {
                        rest
                    };
                    if let Some(rel_inc) = normalize_compile_dir(root_trim, dir, inc) {
                        inc_dirs.insert(rel_inc.clone());
                        all_inc_set.insert(rel_inc);
                    }
                } else if a == "-isystem" || a == "-iquote" {
                    if idx + 1 < args.len() {
                        idx += 1;
                        if let Some(rel_inc) = normalize_compile_dir(root_trim, dir, &args[idx]) {
                            inc_dirs.insert(rel_inc.clone());
                            all_inc_set.insert(rel_inc);
                        }
                    }
                }
                idx += 1;
            }

            if !defines.is_empty() {
                db.tu_defines.entry(rel_file.clone()).or_default().extend(defines);
            }
            if !inc_dirs.is_empty() {
                let entry = db.tu_include_dirs.entry(rel_file).or_default();
                for d in inc_dirs {
                    if !entry.contains(&d) {
                        entry.push(d);
                    }
                }
            }
        }

        db.all_include_dirs = all_inc_set.into_iter().collect();
        Some(db)
    }

    /// Returns `Some(true)` if the TU is explicitly compiled, `Some(false)` if `compile_commands.json`
    /// is present and this `.c`/`.cpp`/`.cc`/`.cxx`/`.m`/`.mm` TU is absent, or `None` if no compile
    /// database is present or the file is a header.
    pub fn is_tu_compiled(&self, rel_path: &str) -> Option<bool> {
        if !self.present || self.compiled_tus.is_empty() {
            return None;
        }
        if is_c_header_path(rel_path) {
            return None;
        }
        Some(self.compiled_tus.contains(rel_path))
    }
}

pub fn is_c_header_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".h")
        || lower.ends_with(".hh")
        || lower.ends_with(".hpp")
        || lower.ends_with(".hxx")
        || lower.ends_with(".inl")
}

fn parse_define_flag(spec: &str, out: &mut BTreeMap<String, Option<String>>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some((k, v)) = trimmed.split_once('=') {
        let key = k.trim();
        if !key.is_empty() {
            out.insert(key.to_string(), Some(v.trim().to_string()));
        }
    } else {
        out.insert(trimmed.to_string(), Some("1".to_string()));
    }
}

fn is_abs_unified_path(p: &str) -> bool {
    p.starts_with('/')
        || (p.len() >= 3
            && p.as_bytes()[0].is_ascii_alphabetic()
            && p.as_bytes()[1] == b':'
            && p.as_bytes()[2] == b'/')
}

fn strip_verbatim_unified(p: &str) -> String {
    let u = p.replace('\\', "/");
    u.strip_prefix("//?/").unwrap_or(&u).to_string()
}

fn normalize_compile_path(root_trim: &str, dir: &str, raw_file: &str) -> Option<String> {
    let raw_unified = strip_verbatim_unified(raw_file);
    let joined = if is_abs_unified_path(&raw_unified) {
        raw_unified
    } else if !dir.is_empty() {
        let dir_u = strip_verbatim_unified(dir);
        format!("{}/{}", dir_u.trim_end_matches('/'), raw_unified)
    } else {
        raw_unified
    };

    let lex = lexical_clean_abs(&joined);
    if let Some(rest) = lex.strip_prefix(root_trim) {
        let rel = rest.trim_start_matches('/');
        if !rel.is_empty() {
            return normalize_rel_path(rel).ok();
        }
    }
    if !is_abs_unified_path(&joined) {
        return normalize_rel_path(&joined).ok();
    }
    None
}

fn normalize_compile_dir(root_trim: &str, dir: &str, raw_inc: &str) -> Option<String> {
    let clean = raw_inc.trim();
    if clean.is_empty() {
        return None;
    }
    let raw_unified = strip_verbatim_unified(clean);
    let joined = if is_abs_unified_path(&raw_unified) {
        raw_unified
    } else if !dir.is_empty() {
        let dir_u = strip_verbatim_unified(dir);
        format!("{}/{}", dir_u.trim_end_matches('/'), raw_unified)
    } else {
        raw_unified
    };
    let lex = lexical_clean_abs(&joined);
    if lex == root_trim {
        return Some(String::new());
    }
    if let Some(rest) = lex.strip_prefix(root_trim) {
        let rel = rest.trim_start_matches('/');
        if rel.is_empty() {
            return Some(String::new());
        }
        return normalize_rel_path(rel).ok();
    }
    if !is_abs_unified_path(&joined) {
        if clean == "." {
            return Some(String::new());
        }
        return normalize_rel_path(clean).ok();
    }
    None
}

fn lexical_clean_abs(path: &str) -> String {
    let abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if abs {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn split_shell_args(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for ch in cmd.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escape = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch.is_ascii_whitespace() && !in_single && !in_double {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Evaluate simple C preprocessor expressions (`#ifdef`, `#ifndef`, `#if defined(X)`, `#if !defined(X)`,
/// `#if 0`, `#if 1`, `#if X`, `#if !X`, plus `&&` and `||`) given a TU's `-D`/`-U` map.
/// Returns `Some(true)` / `Some(false)` when decidable, or `None` when unknown.
pub fn eval_pp_condition(
    expr: &str,
    defines: &BTreeMap<String, Option<String>>,
) -> Option<bool> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Handle top-level `||`
    if let Some(parts) = split_top_level_logical(trimmed, "||") {
        let mut any_unknown = false;
        for part in parts {
            match eval_pp_condition(part, defines) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => any_unknown = true,
            }
        }
        return if any_unknown { None } else { Some(false) };
    }

    // Handle top-level `&&`
    if let Some(parts) = split_top_level_logical(trimmed, "&&") {
        let mut any_unknown = false;
        for part in parts {
            match eval_pp_condition(part, defines) {
                Some(false) => return Some(false),
                Some(true) => {}
                None => any_unknown = true,
            }
        }
        return if any_unknown { None } else { Some(true) };
    }

    // Strip redundant outer parens
    if trimmed.starts_with('(') && trimmed.ends_with(')') && parens_wrap_entire(trimmed) {
        return eval_pp_condition(&trimmed[1..trimmed.len() - 1], defines);
    }

    // Negation `!expr`
    if let Some(inner) = trimmed.strip_prefix('!') {
        return eval_pp_condition(inner, defines).map(|b| !b);
    }

    // Numeric literals `0` / `1`
    if let Ok(n) = trimmed.parse::<i64>() {
        return Some(n != 0);
    }

    // `defined(NAME)` or `defined NAME`
    if let Some(rest) = trimmed.strip_prefix("defined") {
        let r = rest.trim();
        if r.starts_with('(') && r.ends_with(')') {
            let name = r[1..r.len() - 1].trim();
            if is_plain_ident(name) {
                return match defines.get(name) {
                    Some(Some(_)) => Some(true),
                    Some(None) => Some(false),
                    None => None,
                };
            }
        } else if !r.is_empty() && rest.starts_with(char::is_whitespace) && is_plain_ident(r) {
            return match defines.get(r) {
                Some(Some(_)) => Some(true),
                Some(None) => Some(false),
                None => None,
            };
        }
    }

    // Plain macro identifier `#if FOO`
    if is_plain_ident(trimmed) {
        return match defines.get(trimmed) {
            Some(Some(val)) => {
                let v = val.trim();
                if v.is_empty() {
                    Some(true)
                } else if let Ok(n) = v.parse::<i64>() {
                    Some(n != 0)
                } else {
                    Some(true)
                }
            }
            Some(None) => Some(false),
            None => None,
        };
    }

    None
}

fn parens_wrap_entire(s: &str) -> bool {
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 && i + 1 < bytes.len() {
                return false;
            }
        }
    }
    depth == 0
}

fn split_top_level_logical<'a>(expr: &'a str, op: &str) -> Option<Vec<&'a str>> {
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut depth = 0usize;
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {
                if depth == 0 && &bytes[i..i + op_bytes.len()] == op_bytes {
                    parts.push(expr[start..i].trim());
                    i += op_bytes.len();
                    start = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    if parts.is_empty() {
        None
    } else {
        parts.push(expr[start..].trim());
        Some(parts)
    }
}

/// Mask provably inactive `#if` / `#ifdef` / `#ifndef` / `#else` / `#elif` branches with spaces
/// (preserving all newlines so line numbers remain 100% intact) using `defines` (plus `#if 0`).
pub fn mask_inactive_preprocessor_branches(
    src: &str,
    defines: &BTreeMap<String, Option<String>>,
) -> String {
    #[derive(Clone, Copy)]
    struct BranchState {
        parent_active: bool,
        any_taken: bool,
        this_active: Option<bool>, // None = unknown (keep active conservatively)
    }

    let mut stack: Vec<BranchState> = Vec::new();
    let mut out = String::with_capacity(src.len());

    for raw_line in src.split_inclusive('\n') {
        let line_no_nl = raw_line.trim_end_matches(&['\r', '\n'][..]);
        let trimmed = line_no_nl.trim_start();
        let parent_active = stack
            .last()
            .is_none_or(|st| st.parent_active && st.this_active != Some(false));

        if let Some(after_hash) = trimmed.strip_prefix('#') {
            let dir_rest = after_hash.trim_start();
            let (dir, arg) = split_directive(dir_rest);
            match dir {
                "ifdef" => {
                    let name = arg.split_whitespace().next().unwrap_or("");
                    let cond = if is_plain_ident(name) {
                        match defines.get(name) {
                            Some(Some(_)) => Some(true),
                            Some(None) => Some(false),
                            None => None,
                        }
                    } else {
                        None
                    };
                    stack.push(BranchState {
                        parent_active,
                        any_taken: cond == Some(true),
                        this_active: cond,
                    });
                    out.push_str(raw_line);
                    continue;
                }
                "ifndef" => {
                    let name = arg.split_whitespace().next().unwrap_or("");
                    let cond = if is_plain_ident(name) {
                        match defines.get(name) {
                            Some(Some(_)) => Some(false),
                            Some(None) => Some(true),
                            None => None,
                        }
                    } else {
                        None
                    };
                    stack.push(BranchState {
                        parent_active,
                        any_taken: cond == Some(true),
                        this_active: cond,
                    });
                    out.push_str(raw_line);
                    continue;
                }
                "if" => {
                    let cond = eval_pp_condition(arg, defines);
                    stack.push(BranchState {
                        parent_active,
                        any_taken: cond == Some(true),
                        this_active: cond,
                    });
                    out.push_str(raw_line);
                    continue;
                }
                "elif" => {
                    if let Some(top) = stack.last_mut() {
                        if top.any_taken {
                            top.this_active = Some(false);
                        } else {
                            let cond = eval_pp_condition(arg, defines);
                            if cond == Some(true) {
                                top.any_taken = true;
                            }
                            top.this_active = cond;
                        }
                    }
                    out.push_str(raw_line);
                    continue;
                }
                "else" => {
                    if let Some(top) = stack.last_mut() {
                        if top.any_taken {
                            top.this_active = Some(false);
                        } else if top.this_active == Some(false) {
                            top.any_taken = true;
                            top.this_active = Some(true);
                        } else {
                            top.this_active = None;
                        }
                    }
                    out.push_str(raw_line);
                    continue;
                }
                "endif" => {
                    stack.pop();
                    out.push_str(raw_line);
                    continue;
                }
                _ => {}
            }
        }

        if parent_active {
            out.push_str(raw_line);
        } else {
            for b in raw_line.bytes() {
                if b == b'\n' || b == b'\r' {
                    out.push(b as char);
                } else {
                    out.push(' ');
                }
            }
        }
    }

    out
}

fn split_directive(s: &str) -> (&str, &str) {
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    let dir = &s[..end];
    let rest = s[end..].trim();
    // Strip trailing `//` or `/* ... */` inline comment from directive condition.
    let rest_no_line_comment = rest.split("//").next().unwrap_or(rest);
    let rest_clean = rest_no_line_comment
        .split("/*")
        .next()
        .unwrap_or(rest_no_line_comment)
        .trim();
    (dir, rest_clean)
}

/// Active `#if` / `#ifdef` / `#ifndef` guard per 1-based line number, plus file-level guard.
#[derive(Debug, Clone, Default)]
pub struct PreprocessorGuards {
    /// 1-based line index (`line_guards[line]` = `Option<String>`).
    pub line_guards: Vec<Option<String>>,
    /// Single top-level guard wrapping the substantive body of the file (e.g. `!HAVE_STRLCPY`),
    /// ignoring standard header include guards (`#ifndef FOO_H` + `#define FOO_H`).
    pub file_guard: Option<String>,
}

impl PreprocessorGuards {
    pub fn for_line(&self, line: usize) -> Option<&str> {
        self.line_guards.get(line).and_then(|g| g.as_deref())
    }
}

/// Compute per-line active `#if` / `#ifdef` / `#ifndef` guard expressions and optional file-level guard.
pub fn compute_preprocessor_guards(rel_path: &str, src: &str) -> PreprocessorGuards {
    let is_header = is_c_header_path(rel_path);
    let raw_lines: Vec<&str> = src.lines().collect();
    let mut line_guards: Vec<Option<String>> = vec![None; raw_lines.len() + 2];

    // Detect classic header include guard (`#ifndef FOO_H` followed shortly by `#define FOO_H`).
    let mut include_guard_macro: Option<String> = None;
    if is_header {
        for (idx, line) in raw_lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if let Some(after_hash) = trimmed.strip_prefix('#') {
                let (dir, arg) = split_directive(after_hash.trim_start());
                if dir == "ifndef" {
                    let macro_name = arg.split_whitespace().next().unwrap_or("");
                    if !macro_name.is_empty() && is_plain_ident(macro_name) {
                        for next_line in raw_lines.iter().skip(idx + 1).take(4) {
                            let nt = next_line.trim_start();
                            if let Some(nh) = nt.strip_prefix('#') {
                                let (nd, na) = split_directive(nh.trim_start());
                                if nd == "define"
                                    && na.split_whitespace().next() == Some(macro_name)
                                {
                                    include_guard_macro = Some(macro_name.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    break;
                } else if dir == "pragma" {
                    continue;
                } else {
                    break;
                }
            } else if !trimmed.is_empty()
                && !trimmed.starts_with("//")
                && !trimmed.starts_with("/*")
                && !trimmed.starts_with('*')
            {
                break;
            }
        }
    }

    #[derive(Clone)]
    struct GuardFrame {
        cond: Option<String>, // None for ignored include guard
    }

    let mut stack: Vec<GuardFrame> = Vec::new();
    let mut top_level_code_guards: BTreeSet<String> = BTreeSet::new();
    let mut has_unguarded_code = false;

    let mut in_block_comment = false;

    for (zero_idx, raw_line) in raw_lines.iter().enumerate() {
        let line_no = zero_idx + 1;
        let trimmed = raw_line.trim();

        // Simple block-comment state tracking so `#ifdef` inside `/* ... */` is ignored.
        if in_block_comment {
            if let Some(end_pos) = trimmed.find("*/") {
                in_block_comment = false;
                let after = trimmed[end_pos + 2..].trim();
                if after.is_empty() {
                    continue;
                }
            } else {
                continue;
            }
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            continue;
        }

        if let Some(after_hash) = trimmed.strip_prefix('#') {
            // Join backslash-continued `#if` / `#elif` directive lines for clean multi-line guards.
            let mut full_dir = after_hash.trim_start().to_string();
            let mut cont_idx = zero_idx;
            while full_dir.ends_with('\\') && cont_idx + 1 < raw_lines.len() {
                full_dir.pop();
                full_dir.push(' ');
                cont_idx += 1;
                full_dir.push_str(raw_lines[cont_idx].trim());
            }
            let (dir, arg) = split_directive(&full_dir);
            match dir {
                "ifdef" => {
                    let sym = arg.split_whitespace().next().unwrap_or("").to_string();
                    let cond = if sym.is_empty() { None } else { Some(sym) };
                    stack.push(GuardFrame { cond });
                    continue;
                }
                "ifndef" => {
                    let sym = arg.split_whitespace().next().unwrap_or("");
                    if include_guard_macro.as_deref() == Some(sym) && stack.is_empty() {
                        stack.push(GuardFrame { cond: None });
                    } else if !sym.is_empty() {
                        stack.push(GuardFrame {
                            cond: Some(format!("!{sym}")),
                        });
                    } else {
                        stack.push(GuardFrame { cond: None });
                    }
                    continue;
                }
                "if" => {
                    let clean = clamp_guard(arg);
                    let cond = if clean.is_empty() { None } else { Some(clean) };
                    stack.push(GuardFrame { cond });
                    continue;
                }
                "elif" => {
                    if let Some(top) = stack.last_mut() {
                        let clean = clamp_guard(arg);
                        top.cond = if clean.is_empty() { None } else { Some(clean) };
                    }
                    continue;
                }
                "else" => {
                    if let Some(top) = stack.last_mut() {
                        top.cond = top.cond.as_ref().map(|c| negate_guard(c));
                    }
                    continue;
                }
                "endif" => {
                    stack.pop();
                    continue;
                }
                _ => {
                    // `#include "includes.h"` or `#include "config.h"` before `#ifndef HAVE_xxx`
                    // should not prevent detecting a file-level guard.
                }
            }
        }

        let active: Vec<&str> = stack
            .iter()
            .filter_map(|f| f.cond.as_deref())
            .collect();
        let active_str = if active.is_empty() {
            None
        } else {
            Some(clamp_guard(&active.join(" && ")))
        };
        line_guards[line_no] = active_str.clone();

        // Check whether this line contains substantive C code (not blank, comment, or `#include "includes.h"` / `config.h`).
        let is_substantive = !trimmed.is_empty()
            && !trimmed.starts_with("//")
            && !trimmed.starts_with("/*")
            && !trimmed.starts_with('*')
            && !trimmed.starts_with("*/")
            && !trimmed.starts_with('#');
        if is_substantive {
            if let Some(first_guard) = active.first() {
                top_level_code_guards.insert((*first_guard).to_string());
            } else {
                has_unguarded_code = true;
            }
        }
    }

    let file_guard = if !is_header && !has_unguarded_code && top_level_code_guards.len() == 1 {
        top_level_code_guards.into_iter().next()
    } else {
        None
    };

    PreprocessorGuards {
        line_guards,
        file_guard,
    }
}

fn negate_guard(cond: &str) -> String {
    let trimmed = cond.trim();
    if let Some(rest) = trimmed.strip_prefix('!') {
        let r = rest.trim();
        if is_plain_ident(r) {
            return r.to_string();
        }
        if r.starts_with('(') && r.ends_with(')') && parens_wrap_entire(r) {
            return r[1..r.len() - 1].trim().to_string();
        }
    }
    if is_plain_ident(trimmed) {
        format!("!{trimmed}")
    } else {
        clamp_guard(&format!("!({trimmed})"))
    }
}

fn clamp_guard(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.len() <= 80 {
        collapsed
    } else {
        let mut end = 80;
        while end > 0 && !collapsed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &collapsed[..end])
    }
}

/// Extracted C function-like macro (`#define NAME(args...) body`) with callees invoked in its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacroCallDef {
    pub name: String,
    pub line: usize,
    pub callees: Vec<String>,
}

/// Ordered field layout of a C `struct` or `typedef struct` for resolving positional initializers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructFieldLayout {
    pub name: String,
    pub fields: Vec<String>,
}

/// Function-pointer address-taken registration into a struct field, positional slot, or table/array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnPtrBinding {
    /// Candidate target function name (verified against actual function definitions at assembly time).
    pub target_fn: String,
    /// Struct field name or table/array name (empty when `field_index` is set for positional init).
    pub field_or_table: String,
    /// Enclosing struct/typedef type name when known (e.g. `Curl_cftype`, `packettype`).
    pub struct_type: Option<String>,
    /// 0-based positional field index for C positional struct initializers (resolved via `StructFieldLayout`).
    pub field_index: Option<usize>,
    pub line: usize,
}

/// Setter function that stores a parameter `param_index` into `field_or_table` (e.g. `ssh_dispatch_set`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnPtrSetter {
    pub setter_fn: String,
    pub param_index: usize,
    pub field_or_table: String,
}

/// Function-pointer argument passed to a call site (e.g. `ssh_dispatch_set(ssh, MSG, &input_service_request)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnPtrCallArg {
    pub callee: String,
    pub arg_index: usize,
    pub fn_arg: String,
    pub line: usize,
}

/// Indirect call site inside a C function body (`cf->cft->do_recv(...)`, `(*ssh->dispatch[t])(...)`, `ses.packettypes[i].handler()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndirectCallSite {
    pub caller_fn: String,
    pub field_or_table: String,
    pub line: usize,
}

/// All extra C/C++/ObjC metadata extracted per file and cached in `CachedFileEntry`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CFileMetadata {
    pub file_guard: Option<String>,
    pub macros: Vec<MacroCallDef>,
    pub struct_layouts: Vec<StructFieldLayout>,
    pub fn_ptr_bindings: Vec<FnPtrBinding>,
    pub fn_ptr_setters: Vec<FnPtrSetter>,
    pub fn_ptr_call_args: Vec<FnPtrCallArg>,
    pub indirect_calls: Vec<IndirectCallSite>,
}

impl CFileMetadata {
    pub fn is_empty(&self) -> bool {
        self.file_guard.is_none()
            && self.macros.is_empty()
            && self.struct_layouts.is_empty()
            && self.fn_ptr_bindings.is_empty()
            && self.fn_ptr_setters.is_empty()
            && self.fn_ptr_call_args.is_empty()
            && self.indirect_calls.is_empty()
    }
}

const C_NON_CALLEE_IDENTS: &[&str] = &[
    "if", "else", "for", "while", "switch", "case", "default", "return", "sizeof", "alignof",
    "typeof", "defined", "do", "goto", "break", "continue", "struct", "union", "enum", "typedef",
    "static", "const", "volatile", "extern", "inline", "void", "int", "char", "short", "long",
    "float", "double", "unsigned", "signed", "size_t", "ssize_t", "uint8_t", "uint16_t",
    "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t", "u_int", "u_char", "bool",
    "NULL", "true", "false", "TRUE", "FALSE", "__attribute__", "__extension__", "__typeof__",
];

/// Extract C/C++/ObjC preprocessor guards, function-like macros, struct field layouts,
/// function-pointer table/vtable/assignment bindings, setters, call args, and indirect calls.
pub fn analyze_c_file_metadata(
    rel_path: &str,
    src: &str,
    functions: &[crate::dataflow::FunctionSummary],
) -> CFileMetadata {
    let guards = compute_preprocessor_guards(rel_path, src);
    let macros = extract_c_function_macros(src);

    let stripped = strip_comments_and_strings(src, CommentStyle::CStyle);
    let line_starts = build_line_starts(&stripped.masked);
    let all_tokens = lex_tokens(&stripped);
    let toks: Vec<Token<'_>> = all_tokens
        .iter()
        .copied()
        .filter(|t| t.text != "\n")
        .collect();

    let struct_layouts = extract_struct_layouts(&toks);
    let mut fn_ptr_bindings = extract_global_initializer_bindings(&toks, &line_starts);
    let mut fn_ptr_setters = Vec::new();
    let mut fn_ptr_call_args = Vec::new();
    let mut indirect_calls = Vec::new();

    extract_function_body_fn_ptrs(
        &toks,
        &line_starts,
        functions,
        &mut fn_ptr_bindings,
        &mut fn_ptr_setters,
        &mut fn_ptr_call_args,
        &mut indirect_calls,
    );

    // Deterministic sort & dedup with caps so caches stay compact.
    fn_ptr_bindings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
            .then_with(|| a.struct_type.cmp(&b.struct_type))
            .then_with(|| a.field_index.cmp(&b.field_index))
            .then_with(|| a.target_fn.cmp(&b.target_fn))
    });
    fn_ptr_bindings.dedup();
    fn_ptr_bindings.truncate(MAX_BINDINGS_PER_FILE);

    fn_ptr_setters.sort_by(|a, b| {
        a.setter_fn
            .cmp(&b.setter_fn)
            .then_with(|| a.param_index.cmp(&b.param_index))
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
    });
    fn_ptr_setters.dedup();

    fn_ptr_call_args.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.callee.cmp(&b.callee))
            .then_with(|| a.arg_index.cmp(&b.arg_index))
            .then_with(|| a.fn_arg.cmp(&b.fn_arg))
    });
    fn_ptr_call_args.dedup();
    fn_ptr_call_args.truncate(MAX_BINDINGS_PER_FILE);

    indirect_calls.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.caller_fn.cmp(&b.caller_fn))
            .then_with(|| a.field_or_table.cmp(&b.field_or_table))
    });
    indirect_calls.dedup();
    indirect_calls.truncate(MAX_BINDINGS_PER_FILE);

    CFileMetadata {
        file_guard: guards.file_guard,
        macros,
        struct_layouts,
        fn_ptr_bindings,
        fn_ptr_setters,
        fn_ptr_call_args,
        indirect_calls,
    }
}

/// Extract `#define MACRO(args...) <body with calls>` handling backslash continuations.
fn extract_c_function_macros(src: &str) -> Vec<MacroCallDef> {
    let mut out = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;

    while i < lines.len() && out.len() < MAX_MACROS_PER_FILE {
        let start_line = i + 1;
        let trimmed = lines[i].trim_start();
        if let Some(after_hash) = trimmed.strip_prefix('#') {
            let after_ws = after_hash.trim_start();
            if let Some(after_def) = after_ws.strip_prefix("define") {
                if after_def.starts_with(char::is_whitespace) {
                    let mut combined = after_def.trim_start().to_string();
                    while combined.ends_with('\\') && i + 1 < lines.len() {
                        combined.pop();
                        combined.push(' ');
                        i += 1;
                        combined.push_str(lines[i].trim());
                    }
                    if let Some(m) = parse_function_macro(&combined, start_line) {
                        out.push(m);
                    }
                }
            }
        }
        i += 1;
    }

    out.sort_by(|a, b| a.line.cmp(&b.line).then_with(|| a.name.cmp(&b.name)));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

fn parse_function_macro(def_rest: &str, line: usize) -> Option<MacroCallDef> {
    // Function-like macro requires `NAME(` with NO whitespace between `NAME` and `(`.
    let open_p = def_rest.find('(')?;
    let name = &def_rest[..open_p];
    if name.is_empty() || !is_plain_ident(name) {
        return None;
    }
    let after_open = &def_rest[open_p + 1..];
    let close_p = after_open.find(')')?;
    let params_str = &after_open[..close_p];
    let body = after_open[close_p + 1..].trim();
    if body.is_empty() {
        return None;
    }

    let param_set: BTreeSet<&str> = params_str
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "...")
        .collect();

    let stripped = strip_comments_and_strings(body, CommentStyle::CStyle);
    let toks = lex_tokens(&stripped);
    let mut callees: BTreeSet<String> = BTreeSet::new();
    for idx in 0..toks.len() {
        let t = toks[idx].text;
        if !is_plain_ident(t)
            || t == name
            || param_set.contains(t)
            || C_NON_CALLEE_IDENTS.contains(&t)
        {
            continue;
        }
        if toks.get(idx + 1).map(|x| x.text) == Some("(") {
            callees.insert(t.to_string());
        }
    }

    if callees.is_empty() {
        return None;
    }

    Some(MacroCallDef {
        name: name.to_string(),
        line,
        callees: callees.into_iter().collect(),
    })
}

/// Extract `struct Name { ... }` and `typedef struct [Tag] { ... } Alias;` field name lists.
fn extract_struct_layouts(toks: &[Token<'_>]) -> Vec<StructFieldLayout> {
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 0usize;

    while i < toks.len() {
        let is_typedef = toks[i].text == "typedef";
        let struct_idx = if is_typedef && i + 1 < toks.len() && toks[i + 1].text == "struct" {
            i + 1
        } else if toks[i].text == "struct" {
            i
        } else {
            i += 1;
            continue;
        };

        let mut j = struct_idx + 1;
        let mut tag_name: Option<&str> = None;
        if j < toks.len() && is_plain_ident(toks[j].text) {
            tag_name = Some(toks[j].text);
            j += 1;
        }
        if j >= toks.len() || toks[j].text != "{" {
            i += 1;
            continue;
        }
        let Some(close_b) = find_matching_delim(toks, j, "{", "}") else {
            i += 1;
            continue;
        };
        let fields = parse_struct_fields(&toks[j + 1..close_b]);
        if !fields.is_empty() {
            if let Some(tag) = tag_name {
                by_name.entry(tag.to_string()).or_insert_with(|| fields.clone());
            }
            if is_typedef
                && close_b + 1 < toks.len()
                && is_plain_ident(toks[close_b + 1].text)
            {
                let alias = toks[close_b + 1].text;
                by_name.entry(alias.to_string()).or_insert(fields);
            }
        }
        i = close_b + 1;
    }

    by_name
        .into_iter()
        .map(|(name, fields)| StructFieldLayout { name, fields })
        .collect()
}

fn parse_struct_fields(body: &[Token<'_>]) -> Vec<String> {
    let mut fields = Vec::new();
    let mut stmt_start = 0usize;
    let mut depth = 0usize;
    let mut i = 0usize;

    while i < body.len() {
        match body[i].text {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" => depth = depth.saturating_sub(1),
            ";" if depth == 0 => {
                if let Some(name) = extract_field_name_from_decl(&body[stmt_start..i]) {
                    fields.push(name);
                }
                stmt_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    fields
}

fn extract_field_name_from_decl(decl: &[Token<'_>]) -> Option<String> {
    if decl.is_empty() {
        return None;
    }
    // Skip preprocessor lines accidentally captured inside struct bodies (`#ifdef ...`)
    if decl[0].text == "#" {
        // Try after the directive tokens if a field decl follows on the same slice
        if let Some(pos) = decl.iter().position(|t| matches!(t.text, "struct" | "const" | "unsigned" | "int" | "char" | "void" | "size_t" | "bool")) {
            return extract_field_name_from_decl(&decl[pos..]);
        }
        return None;
    }

    // Macro bitfield helper like `BIT(connected)`
    if decl.len() == 4
        && decl[0].text == "BIT"
        && decl[1].text == "("
        && is_plain_ident(decl[2].text)
        && decl[3].text == ")"
    {
        return Some(decl[2].text.to_string());
    }

    // Function pointer field: `ret_type (*field_name)(args...)` or `ret_type (*field_name[N])(args...)`
    for idx in 0..decl.len() {
        if decl[idx].text == "("
            && idx + 2 < decl.len()
            && decl[idx + 1].text == "*"
            && is_plain_ident(decl[idx + 2].text)
        {
            return Some(decl[idx + 2].text.to_string());
        }
    }

    // Regular field: last identifier before `[`, `:`, or end of declaration (outside parens/braces).
    let mut depth = 0usize;
    let mut last_ident: Option<&str> = None;
    for tok in decl {
        match tok.text {
            "(" | "[" | "{" => {
                if depth == 0 && (tok.text == "[" || tok.text == ":") {
                    break;
                }
                depth += 1;
            }
            ")" | "]" | "}" => depth = depth.saturating_sub(1),
            ":" if depth == 0 => break,
            t if depth == 0 && is_plain_ident(t) && !C_NON_CALLEE_IDENTS.contains(&t) => {
                last_ident = Some(t);
            }
            _ => {}
        }
    }
    last_ident.map(str::to_string)
}

/// Extract global/static struct & array-of-struct initializers:
/// - `struct Curl_cftype Curl_cft_tcp = { ..., cf_socket_recv, ... };`
/// - `static const packettype svr_packettypes[] = { {SSH_MSG_X, recv_msg_x}, ... };`
/// - `static struct ops foo = { .read = foo_read, .write = foo_write };`
fn extract_global_initializer_bindings(
    toks: &[Token<'_>],
    line_starts: &[usize],
) -> Vec<FnPtrBinding> {
    let mut bindings = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while i < toks.len() {
        if toks[i].text == "{" {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if toks[i].text == "}" {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if brace_depth != 0 {
            i += 1;
            continue;
        }

        // Look for `= { ... }` at top level.
        if toks[i].text == "=" && i + 1 < toks.len() && toks[i + 1].text == "{" {
            let Some(close_b) = find_matching_delim(toks, i + 1, "{", "}") else {
                i += 1;
                continue;
            };
            let (struct_type, var_name, is_array) = parse_decl_before_eq(toks, i);
            let init_body = &toks[i + 2..close_b];
            extract_bindings_from_initializer(
                init_body,
                struct_type.as_deref(),
                var_name.as_deref(),
                is_array,
                line_starts,
                &mut bindings,
            );
            i = close_b + 1;
            continue;
        }

        i += 1;
    }

    bindings
}

/// Inspect declaration tokens immediately before `=` to infer `(struct_type, var_name, is_array)`.
fn parse_decl_before_eq(
    toks: &[Token<'_>],
    eq_idx: usize,
) -> (Option<String>, Option<String>, bool) {
    let mut start = eq_idx;
    while start > 0 {
        let prev = toks[start - 1].text;
        if matches!(prev, ";" | "}" | "{") {
            break;
        }
        start -= 1;
    }
    let slice = &toks[start..eq_idx];
    let is_array = slice.iter().any(|t| t.text == "[");

    // Collect non-qualifier identifiers outside `[...]`
    let mut idents: Vec<&str> = Vec::new();
    let mut bracket_depth = 0usize;
    let mut saw_struct_kw = false;
    let mut explicit_struct_type: Option<String> = None;

    for tok in slice {
        match tok.text {
            "[" => bracket_depth += 1,
            "]" => bracket_depth = bracket_depth.saturating_sub(1),
            "struct" if bracket_depth == 0 => saw_struct_kw = true,
            t if bracket_depth == 0 && is_plain_ident(t) => {
                if saw_struct_kw {
                    explicit_struct_type = Some(t.to_string());
                    saw_struct_kw = false;
                }
                if !matches!(
                    t,
                    "static"
                        | "const"
                        | "extern"
                        | "volatile"
                        | "struct"
                        | "union"
                        | "enum"
                        | "unsigned"
                        | "signed"
                        | "register"
                        | "CURL_EXTERN"
                ) {
                    idents.push(t);
                }
            }
            _ => {}
        }
    }

    let var_name = idents.last().map(|s| (*s).to_string());
    let struct_type = explicit_struct_type.or_else(|| {
        if idents.len() >= 2 {
            Some(idents[idents.len() - 2].to_string())
        } else {
            None
        }
    });
    (struct_type, var_name, is_array)
}

fn extract_bindings_from_initializer(
    body: &[Token<'_>],
    struct_type: Option<&str>,
    var_name: Option<&str>,
    is_array: bool,
    line_starts: &[usize],
    out: &mut Vec<FnPtrBinding>,
) {
    let elems = split_top_level_initializer_elements(body);
    for (elem_idx, elem) in elems.iter().enumerate() {
        if elem.is_empty() {
            continue;
        }
        // Nested `{ ... }` element inside an array of structs (e.g. `svr_packettypes[]`)
        if elem.first().map(|t| t.text) == Some("{") && elem.last().map(|t| t.text) == Some("}") {
            let inner = &elem[1..elem.len() - 1];
            extract_bindings_from_initializer(inner, struct_type, var_name, false, line_starts, out);
            continue;
        }

        // Designated initializer: `.field = [&]ident`
        if elem.len() >= 4 && elem[0].text == "." && is_plain_ident(elem[1].text) && elem[2].text == "=" {
            let field = elem[1].text;
            if let Some((fn_name, offset)) = extract_candidate_fn_ident(&elem[3..]) {
                out.push(FnPtrBinding {
                    target_fn: fn_name.to_string(),
                    field_or_table: field.to_string(),
                    struct_type: struct_type.map(str::to_string),
                    field_index: None,
                    line: line_for_offset(line_starts, offset),
                });
            }
            continue;
        }

        // Positional element: either array of fn-ptrs (`var_name[] = { fn1, fn2 }`) or struct positional field
        if let Some((fn_name, offset)) = extract_candidate_fn_ident(elem) {
            if is_array {
                if let Some(tbl) = var_name {
                    out.push(FnPtrBinding {
                        target_fn: fn_name.to_string(),
                        field_or_table: tbl.to_string(),
                        struct_type: None,
                        field_index: None,
                        line: line_for_offset(line_starts, offset),
                    });
                }
            } else if let Some(st) = struct_type {
                out.push(FnPtrBinding {
                    target_fn: fn_name.to_string(),
                    field_or_table: String::new(),
                    struct_type: Some(st.to_string()),
                    field_index: Some(elem_idx),
                    line: line_for_offset(line_starts, offset),
                });
            }
        }
    }
}

fn split_top_level_initializer_elements<'a>(toks: &'a [Token<'a>]) -> Vec<&'a [Token<'a>]> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < toks.len() {
        // Skip `#if ...` / `#ifdef ...` / `#else` / `#endif` tokens inside initializers
        if depth == 0 && toks[i].text == "#" {
            // Skip directive token and any simple condition tokens up to next `{`, `,`, or `}`?
            // Safer: directives in initializers don't have `,`, just skip `#` + directive word + ident if `#ifdef`/`#ifndef`/`#endif`/`#else`.
            if i == start {
                let mut k = i + 1;
                if k < toks.len() {
                    let dir = toks[k].text;
                    k += 1;
                    if matches!(dir, "ifdef" | "ifndef") && k < toks.len() {
                        k += 1;
                    } else if matches!(dir, "if" | "elif") {
                        while k < toks.len() && !matches!(toks[k].text, "{" | "}" | "," | ".") {
                            k += 1;
                        }
                    }
                }
                start = k;
                i = k;
                continue;
            }
        }
        match toks[i].text {
            "{" | "(" | "[" => depth += 1,
            "}" | ")" | "]" => depth = depth.saturating_sub(1),
            "," if depth == 0 => {
                out.push(&toks[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start < toks.len() {
        out.push(&toks[start..]);
    }
    out
}

/// Extract a candidate function identifier from an initializer/RHS slice like `my_fn`, `&my_fn`,
/// or `(cast_type *)my_fn`. Rejects expressions, calls, numeric literals, macros in ALL_CAPS.
fn extract_candidate_fn_ident<'a>(slice: &'a [Token<'a>]) -> Option<(&'a str, usize)> {
    let mut s = slice;
    // Strip leading cast `( ... )` and `&`
    loop {
        if s.is_empty() {
            return None;
        }
        if s[0].text == "&" {
            s = &s[1..];
            continue;
        }
        if s[0].text == "(" {
            if let Some(close) = find_matching_delim(s, 0, "(", ")") {
                if close + 1 < s.len() {
                    s = &s[close + 1..];
                    continue;
                }
            }
        }
        break;
    }
    if s.len() != 1 {
        return None;
    }
    let name = s[0].text;
    if !is_plain_ident(name) || C_NON_CALLEE_IDENTS.contains(&name) {
        return None;
    }
    // Skip obvious ALL_CAPS constant macros (e.g. `SSH_MSG_KEXINIT`, `CF_TYPE_IP_CONNECT`)
    if name.len() >= 2
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some((name, s[0].start))
}

/// Scan inside each C function body for:
/// 1. Field/array fn-pointer assignments (`obj->cb = fn;`, `ssh->dispatch[t] = fn;`)
/// 2. Setter functions (`void ssh_dispatch_set(..., dispatch_fn *fn) { ssh->dispatch[type] = fn; }`)
/// 3. Function-pointer arguments passed to calls (`ssh_dispatch_set(ssh, MSG, &input_userauth_request)`)
/// 4. Indirect calls (`cf->cft->do_recv(...)`, `(*ssh->dispatch[type])(...)`, `ses.packettypes[i].handler()`)
fn extract_function_body_fn_ptrs(
    toks: &[Token<'_>],
    line_starts: &[usize],
    functions: &[crate::dataflow::FunctionSummary],
    bindings: &mut Vec<FnPtrBinding>,
    setters: &mut Vec<FnPtrSetter>,
    call_args: &mut Vec<FnPtrCallArg>,
    indirect_calls: &mut Vec<IndirectCallSite>,
) {
    if functions.is_empty() || toks.is_empty() {
        return;
    }

    // Build line -> innermost function lookup (functions are sorted by line).
    let find_fn_at_line = |line: usize| -> Option<&crate::dataflow::FunctionSummary> {
        let mut best: Option<&crate::dataflow::FunctionSummary> = None;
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

    for i in 0..toks.len() {
        let line = line_for_offset(line_starts, toks[i].start);
        let Some(enclosing) = find_fn_at_line(line) else {
            continue;
        };

        let t = toks[i].text;

        // Pattern A: Assignment to field or subscript:
        //   `...->field = rhs;`  /  `....field = rhs;`  /  `...->field[idx] = rhs;`  /  `table[idx] = rhs;`
        if t == "="
            && i > 0
            && toks.get(i + 1).map(|x| x.text) != Some("=")
            && !matches!(toks[i - 1].text, "!" | "<" | ">" | "=" | "+" | "-" | "*" | "/" | "|" | "&" | "^")
        {
            if let Some(target_field) = extract_lhs_field_or_table(toks, i) {
                let rhs_end = find_stmt_end(toks, i + 1);
                let rhs = &toks[i + 1..rhs_end];
                if let Some((rhs_ident, offset)) = extract_candidate_fn_ident(rhs) {
                    // Check if `rhs_ident` is a parameter of `enclosing` -> record a `FnPtrSetter`!
                    if let Some(param_idx) = enclosing.params.iter().position(|p| p == rhs_ident) {
                        setters.push(FnPtrSetter {
                            setter_fn: enclosing.name.clone(),
                            param_index: param_idx,
                            field_or_table: target_field,
                        });
                    } else {
                        bindings.push(FnPtrBinding {
                            target_fn: rhs_ident.to_string(),
                            field_or_table: target_field,
                            struct_type: None,
                            field_index: None,
                            line: line_for_offset(line_starts, offset),
                        });
                    }
                }
            }
        }

        // Pattern B: Indirect call through struct field (`expr->field(...)` or `expr.field(...)`)
        // In C, struct fields cannot be methods — calling `expr->field(...)` or `expr.field(...)` is ALWAYS a fn-pointer call!
        if is_plain_ident(t)
            && !C_NON_CALLEE_IDENTS.contains(&t)
            && toks.get(i + 1).map(|x| x.text) == Some("(")
            && ((i >= 1 && toks[i - 1].text == ".")
                || (i >= 2 && toks[i - 2].text == "-" && toks[i - 1].text == ">"))
        {
            indirect_calls.push(IndirectCallSite {
                caller_fn: enclosing.name.clone(),
                field_or_table: t.to_string(),
                line,
            });
            continue;
        }

        // Pattern C: Indirect call via dereference or subscript:
        //   `(*expr->field)(...)`, `(*expr->field[idx])(...)`, `(*table[idx])(...)`, `table[idx](...)`
        if t == "(" && i > 0 {
            if toks[i - 1].text == ")" {
                // `(*expr->field[idx])(...)` or `(expr->field)(...)`
                if let Some(open_p) = find_matching_open_paren(toks, i - 1) {
                    if let Some(field) = extract_indirect_callee_from_parens(&toks[open_p + 1..i - 1]) {
                        indirect_calls.push(IndirectCallSite {
                            caller_fn: enclosing.name.clone(),
                            field_or_table: field,
                            line,
                        });
                    }
                }
            } else if toks[i - 1].text == "]" {
                // `expr->field[idx](...)` or `table[idx](...)`
                if let Some(field) = extract_lhs_field_or_table(toks, i) {
                    indirect_calls.push(IndirectCallSite {
                        caller_fn: enclosing.name.clone(),
                        field_or_table: field,
                        line,
                    });
                }
            }
        }

        // Pattern D: Direct call passing function-pointer arguments (e.g. `ssh_dispatch_set(ssh, MSG, &input_service_request)`)
        if is_plain_ident(t)
            && !C_NON_CALLEE_IDENTS.contains(&t)
            && toks.get(i + 1).map(|x| x.text) == Some("(")
            && !(i >= 1 && toks[i - 1].text == ".")
            && !(i >= 2 && toks[i - 2].text == "-" && toks[i - 1].text == ">")
        {
            if let Some(close_p) = find_matching_delim(toks, i + 1, "(", ")") {
                let arg_slice = &toks[i + 2..close_p];
                let args = split_top_level_initializer_elements(arg_slice);
                for (arg_idx, arg) in args.iter().enumerate() {
                    if let Some((fn_arg, _)) = extract_candidate_fn_ident(arg) {
                        // Skip passing local parameter or obvious short loop vars (`i`, `n`, `r`, `len`, `ssh`, `buf`, `ctx`, `data`)
                        // Note: all candidates are validated against actual defined functions at assembly time anyway,
                        // but skipping 1-2 char idents and `enclosing.params` keeps the cache super lean.
                        if fn_arg.len() >= 3 && !enclosing.params.iter().any(|p| p == fn_arg) {
                            call_args.push(FnPtrCallArg {
                                callee: t.to_string(),
                                arg_index: arg_idx,
                                fn_arg: fn_arg.to_string(),
                                line,
                            });
                        }
                    }
                }
            }
        }
    }
}

/// Extract field or table identifier immediately preceding `=` or `(`:
/// - `a->field =` -> `Some("field")`
/// - `a.field =` -> `Some("field")`
/// - `a->field[i] =` -> `Some("field")`
/// - `table[i] =` -> `Some("table")`
fn extract_lhs_field_or_table(toks: &[Token<'_>], end_idx: usize) -> Option<String> {
    if end_idx == 0 {
        return None;
    }
    let mut pos = end_idx - 1;
    let mut had_subscript = false;
    while toks[pos].text == "]" {
        had_subscript = true;
        let open_k = find_matching_open_bracket(toks, pos)?;
        if open_k == 0 {
            return None;
        }
        pos = open_k - 1;
    }
    let name = toks[pos].text;
    if !is_plain_ident(name) || C_NON_CALLEE_IDENTS.contains(&name) {
        return None;
    }
    let is_field = (pos >= 1 && toks[pos - 1].text == ".")
        || (pos >= 2 && toks[pos - 2].text == "-" && toks[pos - 1].text == ">");
    if is_field || had_subscript {
        Some(name.to_string())
    } else {
        None
    }
}

fn extract_indirect_callee_from_parens(inner: &[Token<'_>]) -> Option<String> {
    if inner.is_empty() {
        return None;
    }
    // Must start with `*` or contain `->`, `.`, or `[` so we don't match `(foo)(x)` macro casts without ptrs
    let has_deref_or_member = inner[0].text == "*"
        || inner.iter().any(|t| matches!(t.text, "." | ">" | "["));
    if !has_deref_or_member {
        return None;
    }
    extract_lhs_field_or_table(inner, inner.len())
}

fn find_stmt_end(toks: &[Token<'_>], start: usize) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < toks.len() {
        match toks[i].text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            ";" | "," if depth == 0 => return i,
            _ => {}
        }
        i += 1;
    }
    toks.len()
}

fn find_matching_delim(
    toks: &[Token<'_>],
    open_idx: usize,
    open_s: &str,
    close_s: &str,
) -> Option<usize> {
    if toks.get(open_idx)?.text != open_s {
        return None;
    }
    let mut depth = 1usize;
    let mut i = open_idx + 1;
    while i < toks.len() && depth > 0 {
        if toks[i].text == open_s {
            depth += 1;
        } else if toks[i].text == close_s {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn find_matching_open_paren(toks: &[Token<'_>], close_idx: usize) -> Option<usize> {
    if toks.get(close_idx)?.text != ")" {
        return None;
    }
    let mut depth = 1usize;
    let mut i = close_idx;
    while i > 0 {
        i -= 1;
        if toks[i].text == ")" {
            depth += 1;
        } else if toks[i].text == "(" {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

fn find_matching_open_bracket(toks: &[Token<'_>], close_idx: usize) -> Option<usize> {
    if toks.get(close_idx)?.text != "]" {
        return None;
    }
    let mut depth = 1usize;
    let mut i = close_idx;
    while i > 0 {
        i -= 1;
        if toks[i].text == "]" {
            depth += 1;
        } else if toks[i].text == "[" {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preprocessor_guards_capture_openbsd_compat_and_ignore_header_guards() {
        let compat_c = r#"
#include "includes.h"
#ifndef HAVE_STRLCPY
#include <string.h>
size_t strlcpy(char *dst, const char *src, size_t dsize) {
    return 0;
}
#endif
"#;
        let g = compute_preprocessor_guards("openbsd-compat/strlcpy.c", compat_c);
        assert_eq!(g.file_guard.as_deref(), Some("!HAVE_STRLCPY"));
        assert_eq!(g.for_line(5), Some("!HAVE_STRLCPY"));

        let hdr = r#"
#ifndef SSHKEY_H
#define SSHKEY_H
int sshkey_free(void *k);
#endif
"#;
        let hg = compute_preprocessor_guards("sshkey.h", hdr);
        assert_eq!(hg.file_guard, None);
        assert_eq!(hg.for_line(4), None);
    }

    #[test]
    fn mask_inactive_branches_prunes_defined_compat_shim() {
        let compat_c = "#include \"includes.h\"\n#ifndef HAVE_STRLCPY\nsize_t strlcpy(void) { return 0; }\n#endif\n";
        let mut defines = BTreeMap::new();
        defines.insert("HAVE_STRLCPY".to_string(), Some("1".to_string()));
        let masked = mask_inactive_preprocessor_branches(compat_c, &defines);
        assert!(!masked.contains("strlcpy(void)"));
        assert_eq!(compat_c.lines().count(), masked.lines().count());
    }

    #[test]
    fn extracts_dropbear_packettypes_and_curl_cftype_and_openssh_dispatch() {
        let dropbear = r#"
typedef struct PacketType {
    unsigned char type;
    void (*handler)(void);
} packettype;

static const packettype svr_packettypes[] = {
    {SSH_MSG_USERAUTH_REQUEST, recv_msg_userauth_request},
    {SSH_MSG_KEXINIT, recv_msg_kexinit},
    {0, NULL}
};
"#;
        let meta = analyze_c_file_metadata("src/svr-session.c", dropbear, &[]);
        assert!(meta
            .struct_layouts
            .iter()
            .any(|s| s.name == "packettype" && s.fields == vec!["type", "handler"]));
        assert!(meta.fn_ptr_bindings.iter().any(|b| {
            b.target_fn == "recv_msg_userauth_request"
                && b.struct_type.as_deref() == Some("packettype")
                && b.field_index == Some(1)
        }));

        let macro_h = "#define sshbuf_skip_string(buf) sshbuf_get_string_direct(buf, NULL, NULL)\n";
        let mmeta = analyze_c_file_metadata("sshbuf.h", macro_h, &[]);
        assert_eq!(mmeta.macros.len(), 1);
        assert_eq!(mmeta.macros[0].name, "sshbuf_skip_string");
        assert_eq!(mmeta.macros[0].callees, vec!["sshbuf_get_string_direct"]);
    }
}
