// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::walk::{read_regular_file_bounded, DiscoveredFile, Language, MAX_FILE_BYTES};

use super::{ImportKind, ImportSpec};

const JS_TS_PROBE_EXTS: &[&str] = &[
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro",
];

const JS_TS_INDEX_FILES: &[&str] = &[
    "index.ts",
    "index.tsx",
    "index.mts",
    "index.cts",
    "index.js",
    "index.jsx",
    "index.mjs",
    "index.cjs",
    "index.vue",
    "index.svelte",
    "index.astro",
];

const GO_STDLIB_PREFIXES: &[&str] = &[
    "archive", "bufio", "builtin", "bytes", "cmp", "compress", "container", "context", "crypto",
    "database", "debug", "embed", "encoding", "errors", "expvar", "flag", "fmt", "go", "hash",
    "html", "image", "index", "internal", "io", "iter", "log", "maps", "math", "mime", "net",
    "os", "path", "plugin", "reflect", "regexp", "runtime", "slices", "sort", "strconv",
    "strings", "structs", "sync", "syscall", "testing", "text", "time", "unicode", "unique",
    "unsafe", "weak",
];

/// Deterministic local import resolver operating strictly over the discovered project file set.
#[derive(Debug, Clone)]
pub struct LocalResolver {
    file_set: BTreeSet<String>,
    /// Directory ("" for root) -> sorted `.go` implementation files (or test files if test-only).
    dir_go_files: BTreeMap<String, Vec<String>>,
    /// Directories containing `lib.rs` or `main.rs`, sorted longest path first.
    rust_crate_dirs: Vec<String>,
    /// Optional Go module path parsed from `go.mod` (e.g. `"github.com/org/repo"`).
    go_module_path: Option<String>,
}

impl LocalResolver {
    /// Construct a resolver from an iterator of normalized project-relative file paths.
    pub fn from_paths<'a, I>(paths: I) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut file_set = BTreeSet::new();
        for p in paths {
            let clean = p.trim_matches('/');
            if !clean.is_empty() {
                file_set.insert(clean.to_string());
            }
        }
        Self::build_indices(file_set, None)
    }

    /// Construct a resolver from [`DiscoveredFile`] entries and inspect `go.mod` under `root` if present.
    pub fn from_root_and_files(root: &Path, files: &[DiscoveredFile]) -> Self {
        let mut file_set = BTreeSet::new();
        for f in files {
            file_set.insert(f.rel_path.clone());
        }
        let go_mod = read_go_module_name(root);
        Self::build_indices(file_set, go_mod)
    }

    /// Explicitly attach a Go `module` path (useful for unit tests without a `go.mod` on disk).
    pub fn with_go_module(mut self, module_path: impl Into<String>) -> Self {
        let m = module_path.into().trim().trim_end_matches('/').to_string();
        if !m.is_empty() {
            self.go_module_path = Some(m);
        }
        self
    }

    fn build_indices(file_set: BTreeSet<String>, go_module_path: Option<String>) -> Self {
        let mut go_non_test: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut go_all: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut crate_dirs_set: BTreeSet<String> = BTreeSet::new();

        for path in &file_set {
            let (dir, base) = split_parent_and_name(path);
            if base == "lib.rs" || base == "main.rs" {
                crate_dirs_set.insert(dir.to_string());
            }
            if base.ends_with(".go") {
                go_all
                    .entry(dir.to_string())
                    .or_default()
                    .push(path.clone());
                if !base.ends_with("_test.go") {
                    go_non_test
                        .entry(dir.to_string())
                        .or_default()
                        .push(path.clone());
                }
            }
        }

        let mut dir_go_files = BTreeMap::new();
        for (dir, all_files) in go_all {
            let chosen = go_non_test.remove(&dir).unwrap_or(all_files);
            dir_go_files.insert(dir, chosen);
        }

        let mut rust_crate_dirs: Vec<String> = crate_dirs_set.into_iter().collect();
        rust_crate_dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        Self {
            file_set,
            dir_go_files,
            rust_crate_dirs,
            go_module_path,
        }
    }

    /// Resolve a single [`ImportSpec`] originating from `from_file` into sorted, deduplicated
    /// project-relative target file paths present in the discovered file set.
    pub fn resolve_import(
        &self,
        from_file: &str,
        language: Language,
        spec: &ImportSpec,
    ) -> Vec<String> {
        let mut targets = BTreeSet::new();

        match &spec.kind {
            ImportKind::JsModule => {
                if let Some(hit) = self.resolve_js_like(from_file, &spec.raw) {
                    targets.insert(hit);
                }
            }
            ImportKind::RustMod { custom_path } => {
                if let Some(hit) = self.resolve_rust_mod(from_file, &spec.raw, custom_path.as_deref())
                {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
            ImportKind::RustUse => {
                if let Some(hit) = self.resolve_rust_use(from_file, &spec.raw) {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
            ImportKind::PythonImport => {
                for hit in self.resolve_python_import(from_file, &spec.raw) {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
            ImportKind::PythonFrom { level } => {
                for hit in self.resolve_python_from(from_file, *level, &spec.raw, &spec.symbols) {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
            ImportKind::GoImport => {
                for hit in self.resolve_go_import(from_file, &spec.raw) {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
            ImportKind::RelativeOrPath => {
                for hit in self.resolve_relative_or_path(from_file, language, &spec.raw) {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
            ImportKind::Namespace => {
                for hit in self.resolve_namespace_import(language, &spec.raw) {
                    if hit != from_file {
                        targets.insert(hit);
                    }
                }
            }
        }

        targets.into_iter().collect()
    }

    /// Probe a path candidate with optional extensions and directory `index.*` files.
    pub fn probe_path_with_extensions(&self, cand: &str, exts: &[&str], index_files: &[&str]) -> Option<String> {
        if cand.is_empty() {
            return None;
        }
        if self.file_set.contains(cand) {
            return Some(cand.to_string());
        }

        // TypeScript ESM `.js`/`.jsx`/`.mjs`/`.cjs` -> `.ts`/`.tsx`/`.mts`/`.cts` remapping.
        if let Some(stem) = cand.strip_suffix(".js") {
            for ts_ext in &[".ts", ".tsx", ".mts", ".cts"] {
                let alt = format!("{stem}{ts_ext}");
                if self.file_set.contains(&alt) {
                    return Some(alt);
                }
            }
        } else if let Some(stem) = cand.strip_suffix(".jsx") {
            let alt = format!("{stem}.tsx");
            if self.file_set.contains(&alt) {
                return Some(alt);
            }
        } else if let Some(stem) = cand.strip_suffix(".mjs") {
            let alt = format!("{stem}.mts");
            if self.file_set.contains(&alt) {
                return Some(alt);
            }
        } else if let Some(stem) = cand.strip_suffix(".cjs") {
            let alt = format!("{stem}.cts");
            if self.file_set.contains(&alt) {
                return Some(alt);
            }
        }

        for ext in exts {
            let with_ext = format!("{cand}{ext}");
            if self.file_set.contains(&with_ext) {
                return Some(with_ext);
            }
        }

        for idx_file in index_files {
            let idx_cand = format!("{cand}/{idx_file}");
            if self.file_set.contains(&idx_cand) {
                return Some(idx_cand);
            }
        }

        None
    }

    fn resolve_js_like(&self, from_file: &str, raw_spec: &str) -> Option<String> {
        // Strip Vite/Webpack query/hash suffixes (`./foo.ts?raw`, `./Comp.vue?vue&type=script`).
        let clean = raw_spec
            .split(['?', '#'])
            .next()
            .unwrap_or(raw_spec)
            .trim()
            .replace('\\', "/");
        if clean.is_empty() {
            return None;
        }

        let (from_dir, _) = split_parent_and_name(from_file);
        let mut candidates = Vec::new();

        if clean.starts_with("./") || clean.starts_with("../") || clean == "." || clean == ".." {
            if let Some(joined) = join_and_normalize_within_root(from_dir, &clean) {
                candidates.push(joined);
            }
        } else if let Some(stripped) = clean.strip_prefix('/') {
            if let Some(norm) = join_and_normalize_within_root("", stripped) {
                candidates.push(norm);
            }
        } else if let Some(rest) = clean
            .strip_prefix("@/")
            .or_else(|| clean.strip_prefix("~/"))
        {
            if let Some(src_cand) = join_and_normalize_within_root("src", rest) {
                candidates.push(src_cand);
            }
            if let Some(root_cand) = join_and_normalize_within_root("", rest) {
                candidates.push(root_cand);
            }
        } else {
            // Bare npm or Node builtin specifier (`fs`, `node:path`, `react`): do not match local files.
            return None;
        }

        for cand in candidates {
            if let Some(hit) =
                self.probe_path_with_extensions(&cand, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES)
            {
                return Some(hit);
            }
        }

        None
    }

    fn resolve_relative_or_path(
        &self,
        from_file: &str,
        language: Language,
        raw_spec: &str,
    ) -> Vec<String> {
        let clean = raw_spec.trim().replace('\\', "/");
        if clean.is_empty() {
            return Vec::new();
        }
        let (from_dir, _) = split_parent_and_name(from_file);

        match language {
            Language::Terraform => {
                // Local Terraform modules point to a directory containing `.tf` files.
                if let Some(target_dir) = join_and_normalize_within_root(from_dir, &clean) {
                    let prefix = if target_dir.is_empty() {
                        String::new()
                    } else {
                        format!("{target_dir}/")
                    };
                    let mut hits = Vec::new();
                    for path in &self.file_set {
                        if path.ends_with(".tf") {
                            let in_dir = if prefix.is_empty() {
                                !path.contains('/')
                            } else if let Some(rest) = path.strip_prefix(&prefix) {
                                !rest.contains('/')
                            } else {
                                false
                            };
                            if in_dir {
                                hits.push(path.clone());
                            }
                        }
                    }
                    return hits;
                }
                Vec::new()
            }
            Language::Dart => {
                if clean.starts_with("dart:") {
                    return Vec::new();
                }
                if let Some(after_pkg) = clean.strip_prefix("package:") {
                    if let Some((_, rel_under_lib)) = after_pkg.split_once('/') {
                        // Prefer enclosing `<pkg>/lib` directory (monorepo-friendly), then root `lib`.
                        let mut lib_roots: Vec<String> = Vec::new();
                        let mut cur = from_dir;
                        loop {
                            if cur == "lib" || cur.ends_with("/lib") {
                                lib_roots.push(cur.to_string());
                                break;
                            }
                            let candidate_lib = if cur.is_empty() {
                                "lib".to_string()
                            } else {
                                format!("{cur}/lib")
                            };
                            lib_roots.push(candidate_lib);
                            if cur.is_empty() {
                                break;
                            }
                            let (parent, _) = split_parent_and_name(cur);
                            cur = parent;
                        }
                        if !lib_roots.iter().any(|r| r == "lib") {
                            lib_roots.push("lib".to_string());
                        }
                        for lib_root in lib_roots {
                            if let Some(norm) =
                                join_and_normalize_within_root(&lib_root, rel_under_lib)
                            {
                                if let Some(hit) =
                                    self.probe_path_with_extensions(&norm, &[".dart"], &[])
                                {
                                    return vec![hit];
                                }
                            }
                        }
                    }
                    return Vec::new();
                }
                if let Some(joined) = join_and_normalize_within_root(from_dir, &clean) {
                    if let Some(hit) = self.probe_path_with_extensions(&joined, &[".dart"], &[]) {
                        return vec![hit];
                    }
                }
                Vec::new()
            }
            Language::Ruby => {
                let mut roots = vec![from_dir.to_string()];
                if !clean.starts_with("./") && !clean.starts_with("../") {
                    roots.push("lib".to_string());
                    roots.push(String::new());
                }
                for base in roots {
                    if let Some(joined) = join_and_normalize_within_root(&base, &clean) {
                        if let Some(hit) = self.probe_path_with_extensions(&joined, &[".rb"], &[]) {
                            return vec![hit];
                        }
                    }
                }
                Vec::new()
            }
            Language::Lua => {
                // `dofile("a/b.lua")` vs `require("a.b")`
                let path_form = if clean.ends_with(".lua") || clean.contains('/') {
                    clean.clone()
                } else {
                    clean.replace('.', "/")
                };
                for base in &[from_dir, "", "lua", "src"] {
                    if let Some(joined) = join_and_normalize_within_root(base, &path_form) {
                        if let Some(hit) =
                            self.probe_path_with_extensions(&joined, &[".lua"], &["init.lua"])
                        {
                            return vec![hit];
                        }
                    }
                }
                Vec::new()
            }
            Language::C | Language::Cpp | Language::ObjC => {
                for base in &[from_dir, "", "include", "src"] {
                    if let Some(joined) = join_and_normalize_within_root(base, &clean) {
                        if self.file_set.contains(&joined) {
                            return vec![joined];
                        }
                    }
                }
                Vec::new()
            }
            Language::Protobuf => {
                for base in &[from_dir, "", "proto", "protos"] {
                    if let Some(joined) = join_and_normalize_within_root(base, &clean) {
                        if self.file_set.contains(&joined) {
                            return vec![joined];
                        }
                    }
                }
                Vec::new()
            }
            Language::Zig => {
                if !clean.ends_with(".zig") && !clean.contains('/') {
                    // Builtin or package import like `@import("std")`
                    return Vec::new();
                }
                if let Some(joined) = join_and_normalize_within_root(from_dir, &clean) {
                    if self.file_set.contains(&joined) {
                        return vec![joined];
                    }
                }
                Vec::new()
            }
            _ => self
                .resolve_generic_relative(from_file, &clean)
                .into_iter()
                .collect(),
        }
    }

    fn resolve_namespace_import(&self, language: Language, raw_ns: &str) -> Vec<String> {
        let clean = raw_ns.trim();
        if clean.is_empty() {
            return Vec::new();
        }

        match language {
            Language::Java | Language::Kotlin | Language::Scala => {
                let exts = &[".java", ".kt", ".kts", ".scala", ".sc"];
                if let Some(pkg) = clean.strip_suffix(".*") {
                    let dir_suffix = pkg.replace('.', "/");
                    return self.files_in_matching_dir(&dir_suffix, exts);
                }
                let path_suffix = clean.replace('.', "/");
                let direct = self.files_matching_suffix(&path_suffix, exts);
                if !direct.is_empty() {
                    return direct;
                }
                // Static member import: `com.example.Utils.helper` -> `com/example/Utils.java`
                if let Some((parent, _)) = path_suffix.rsplit_once('/') {
                    return self.files_matching_suffix(parent, exts);
                }
                Vec::new()
            }
            Language::Php => {
                let path_suffix = clean.trim_start_matches('\\').replace('\\', "/");
                let direct = self.files_matching_suffix(&path_suffix, &[".php"]);
                if !direct.is_empty() {
                    return direct;
                }
                // PSR-4 often omits top vendor prefix (`App\Services\Auth` -> `src/Services/Auth.php`)
                if let Some((_, rest)) = path_suffix.split_once('/') {
                    return self.files_matching_suffix(rest, &[".php"]);
                }
                Vec::new()
            }
            Language::CSharp => {
                let dir_suffix = clean.replace('.', "/");
                let by_file = self.files_matching_suffix(&dir_suffix, &[".cs"]);
                if !by_file.is_empty() {
                    return by_file;
                }
                let by_dir = self.files_in_matching_dir(&dir_suffix, &[".cs"]);
                if !by_dir.is_empty() {
                    return by_dir;
                }
                if let Some((_, rest)) = dir_suffix.split_once('/') {
                    return self.files_in_matching_dir(rest, &[".cs"]);
                }
                Vec::new()
            }
            Language::Elixir => {
                let snake_segs: Vec<String> = clean.split('.').map(camel_to_snake).collect();
                let full_suffix = snake_segs.join("/");
                let direct = self.files_matching_suffix(&full_suffix, &[".ex", ".exs"]);
                if !direct.is_empty() {
                    return direct;
                }
                if snake_segs.len() >= 2 {
                    let tail = snake_segs[1..].join("/");
                    return self.files_matching_suffix(&tail, &[".ex", ".exs"]);
                }
                Vec::new()
            }
            Language::Swift => {
                let dir_suffix = clean.replace('.', "/");
                self.files_in_matching_dir(&dir_suffix, &[".swift"])
            }
            _ => Vec::new(),
        }
    }

    fn files_matching_suffix(&self, rel_suffix: &str, exts: &[&str]) -> Vec<String> {
        if rel_suffix.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for path in &self.file_set {
            for ext in exts {
                if let Some(stem) = path.strip_suffix(ext) {
                    if stem == rel_suffix || stem.ends_with(&format!("/{rel_suffix}")) {
                        hits.push(path.clone());
                        break;
                    }
                }
            }
        }
        hits
    }

    fn files_in_matching_dir(&self, dir_suffix: &str, exts: &[&str]) -> Vec<String> {
        if dir_suffix.is_empty() {
            return Vec::new();
        }
        let mut hits = Vec::new();
        for path in &self.file_set {
            if !exts.iter().any(|e| path.ends_with(e)) {
                continue;
            }
            let (dir, _) = split_parent_and_name(path);
            if dir == dir_suffix || dir.ends_with(&format!("/{dir_suffix}")) {
                hits.push(path.clone());
            }
        }
        hits
    }

    fn resolve_generic_relative(&self, from_file: &str, raw_spec: &str) -> Option<String> {
        let clean = raw_spec.trim().replace('\\', "/");
        if clean.is_empty() {
            return None;
        }
        let (from_dir, _) = split_parent_and_name(from_file);
        if let Some(joined) = join_and_normalize_within_root(from_dir, &clean) {
            if self.file_set.contains(&joined) {
                return Some(joined);
            }
        }
        if let Some(root_rel) = join_and_normalize_within_root("", clean.trim_start_matches('/')) {
            if self.file_set.contains(&root_rel) {
                return Some(root_rel);
            }
        }
        None
    }

    fn resolve_rust_mod(
        &self,
        from_file: &str,
        mod_name: &str,
        custom_path: Option<&str>,
    ) -> Option<String> {
        let (from_dir, base) = split_parent_and_name(from_file);

        if let Some(cp) = custom_path {
            let search_base = if matches!(base, "lib.rs" | "main.rs" | "mod.rs") {
                from_dir.to_string()
            } else {
                from_dir.to_string()
            };
            if let Some(joined) = join_and_normalize_within_root(&search_base, cp) {
                if self.file_set.contains(&joined) {
                    return Some(joined);
                }
            }
        }

        let search_dir = if matches!(base, "lib.rs" | "main.rs" | "mod.rs") {
            from_dir.to_string()
        } else {
            let stem = base.strip_suffix(".rs").unwrap_or(base);
            if from_dir.is_empty() {
                stem.to_string()
            } else {
                format!("{from_dir}/{stem}")
            }
        };

        let direct_rs = if search_dir.is_empty() {
            format!("{mod_name}.rs")
        } else {
            format!("{search_dir}/{mod_name}.rs")
        };
        if self.file_set.contains(&direct_rs) {
            return Some(direct_rs);
        }

        let nested_mod_rs = if search_dir.is_empty() {
            format!("{mod_name}/mod.rs")
        } else {
            format!("{search_dir}/{mod_name}/mod.rs")
        };
        if self.file_set.contains(&nested_mod_rs) {
            return Some(nested_mod_rs);
        }

        None
    }

    fn resolve_rust_use(&self, from_file: &str, use_path: &str) -> Option<String> {
        let (from_dir, base) = split_parent_and_name(from_file);
        let crate_dir = self.find_enclosing_rust_crate_dir(from_dir);

        // Compute logical module segments of `from_file` relative to `crate_dir`.
        let rel_dir = if crate_dir.is_empty() {
            from_dir
        } else if from_dir == crate_dir {
            ""
        } else {
            from_dir
                .strip_prefix(&format!("{crate_dir}/"))
                .unwrap_or(from_dir)
        };

        let mut cur_mod: Vec<&str> = if rel_dir.is_empty() {
            Vec::new()
        } else {
            rel_dir.split('/').collect()
        };
        if !matches!(base, "lib.rs" | "main.rs" | "mod.rs") {
            if let Some(stem) = base.strip_suffix(".rs") {
                cur_mod.push(stem);
            }
        }

        let raw_segs: Vec<&str> = use_path.split("::").filter(|s| !s.is_empty()).collect();
        if raw_segs.is_empty() {
            return None;
        }

        let mut target_segs: Vec<&str>;
        let mut idx = 0usize;

        match raw_segs[0] {
            "crate" => {
                target_segs = Vec::new();
                idx = 1;
            }
            "self" => {
                target_segs = cur_mod;
                idx = 1;
            }
            "super" => {
                target_segs = cur_mod;
                while idx < raw_segs.len() && raw_segs[idx] == "super" {
                    if target_segs.is_empty() {
                        return None;
                    }
                    target_segs.pop();
                    idx += 1;
                }
            }
            _ => return None,
        }

        for &seg in &raw_segs[idx..] {
            if seg == "*" || seg == "self" {
                break;
            }
            target_segs.push(seg);
        }

        // Probe longest module prefix down to root (`lib.rs` / `main.rs`).
        for prefix_len in (1..=target_segs.len()).rev() {
            let sub = target_segs[..prefix_len].join("/");
            let rs_cand = if crate_dir.is_empty() {
                format!("{sub}.rs")
            } else {
                format!("{crate_dir}/{sub}.rs")
            };
            if self.file_set.contains(&rs_cand) {
                return if rs_cand == from_file {
                    None
                } else {
                    Some(rs_cand)
                };
            }

            let mod_cand = if crate_dir.is_empty() {
                format!("{sub}/mod.rs")
            } else {
                format!("{crate_dir}/{sub}/mod.rs")
            };
            if self.file_set.contains(&mod_cand) {
                return if mod_cand == from_file {
                    None
                } else {
                    Some(mod_cand)
                };
            }
        }

        // Prefix length 0 -> crate root (`lib.rs` or `main.rs`).
        for root_entry in &["lib.rs", "main.rs"] {
            let cand = if crate_dir.is_empty() {
                (*root_entry).to_string()
            } else {
                format!("{crate_dir}/{root_entry}")
            };
            if self.file_set.contains(&cand) && cand != from_file {
                return Some(cand);
            }
        }

        None
    }

    fn find_enclosing_rust_crate_dir<'a>(&'a self, from_dir: &'a str) -> &'a str {
        for cdir in &self.rust_crate_dirs {
            if cdir.is_empty()
                || from_dir == cdir
                || from_dir.starts_with(&format!("{cdir}/"))
            {
                return cdir.as_str();
            }
        }
        // Fallback when fixture has no `lib.rs` / `main.rs`: use top-level `src` if under `src/`, else "".
        if from_dir == "src" || from_dir.starts_with("src/") {
            "src"
        } else {
            ""
        }
    }

    fn resolve_python_import(&self, from_file: &str, dotted: &str) -> Vec<String> {
        let mut out = Vec::new();
        for root in self.python_candidate_roots(from_file) {
            if let Some(hit) = self.probe_python_module(&root, dotted) {
                out.push(hit);
                break;
            }
        }
        out
    }

    fn resolve_python_from(
        &self,
        from_file: &str,
        level: usize,
        dotted: &str,
        symbols: &[String],
    ) -> Vec<String> {
        let mut results = Vec::new();

        if level >= 1 {
            let (from_dir, _) = split_parent_and_name(from_file);
            let Some(base_dir) = step_up_dirs(from_dir, level - 1) else {
                return results;
            };

            let mut matched_submodule = false;
            for sym in symbols {
                if sym == "*" {
                    continue;
                }
                let sub_dotted = if dotted.is_empty() {
                    sym.clone()
                } else {
                    format!("{dotted}.{sym}")
                };
                if let Some(hit) = self.probe_python_module(&base_dir, &sub_dotted) {
                    results.push(hit);
                    matched_submodule = true;
                }
            }

            if !matched_submodule || !dotted.is_empty() {
                if let Some(hit) = self.probe_python_module(&base_dir, dotted) {
                    results.push(hit);
                }
            }
            return results;
        }

        // `level == 0`: absolute `from pkg.mod import sym`
        for root in self.python_candidate_roots(from_file) {
            let mut found_in_root = false;
            for sym in symbols {
                if sym == "*" {
                    continue;
                }
                let sub_dotted = format!("{dotted}.{sym}");
                if let Some(hit) = self.probe_python_module(&root, &sub_dotted) {
                    results.push(hit);
                    found_in_root = true;
                }
            }
            if let Some(hit) = self.probe_python_module(&root, dotted) {
                results.push(hit);
                found_in_root = true;
            }
            if found_in_root {
                break;
            }
        }

        results
    }

    fn python_candidate_roots(&self, from_file: &str) -> Vec<String> {
        let mut roots = vec![String::new(), "src".to_string()];
        let (from_dir, _) = split_parent_and_name(from_file);
        if !from_dir.is_empty() && from_dir != "src" {
            let init_py = format!("{from_dir}/__init__.py");
            if !self.file_set.contains(&init_py) {
                roots.push(from_dir.to_string());
            }
        }
        roots
    }

    fn probe_python_module(&self, base_dir: &str, dotted: &str) -> Option<String> {
        let rel_mod = dotted.replace('.', "/");
        let prefix = if base_dir.is_empty() {
            rel_mod
        } else if rel_mod.is_empty() {
            base_dir.to_string()
        } else {
            format!("{base_dir}/{rel_mod}")
        };

        if !dotted.is_empty() {
            for ext in &[".py", ".pyi"] {
                let file_cand = format!("{prefix}{ext}");
                if self.file_set.contains(&file_cand) {
                    return Some(file_cand);
                }
            }
        }

        for init_name in &["__init__.py", "__init__.pyi"] {
            let init_cand = if prefix.is_empty() {
                (*init_name).to_string()
            } else {
                format!("{prefix}/{init_name}")
            };
            if self.file_set.contains(&init_cand) {
                return Some(init_cand);
            }
        }

        None
    }

    fn resolve_go_import(&self, from_file: &str, raw_pkg: &str) -> Vec<String> {
        let clean = raw_pkg.trim().trim_end_matches('/');
        if clean.is_empty() {
            return Vec::new();
        }

        // Relative Go import (`./sub` or `../sub`)
        if clean.starts_with("./") || clean.starts_with("../") || clean == "." {
            let (from_dir, _) = split_parent_and_name(from_file);
            if let Some(dir) = join_and_normalize_within_root(from_dir, clean) {
                if let Some(files) = self.dir_go_files.get(&dir) {
                    return files.clone();
                }
            }
            return Vec::new();
        }

        // Exact `go.mod` module prefix match when known.
        if let Some(ref mod_path) = self.go_module_path {
            if clean == mod_path {
                return self.dir_go_files.get("").cloned().unwrap_or_default();
            }
            if let Some(sub_dir) = clean.strip_prefix(&format!("{mod_path}/")) {
                return self.dir_go_files.get(sub_dir).cloned().unwrap_or_default();
            }
            return Vec::new();
        }

        // Without `go.mod`: ignore standard library packages (`"fmt"`, `"net/http"`, etc.).
        if !clean.contains('/') {
            return Vec::new();
        }
        let first_seg = clean.split('/').next().unwrap_or("");
        if !first_seg.contains('.') && GO_STDLIB_PREFIXES.contains(&first_seg) {
            return Vec::new();
        }

        // Match longest suffix directory containing `.go` files in the project.
        let mut cursor = clean;
        loop {
            if let Some(files) = self.dir_go_files.get(cursor) {
                return files.clone();
            }
            match cursor.find('/') {
                Some(pos) => cursor = &cursor[pos + 1..],
                None => break,
            }
        }

        Vec::new()
    }
}

fn split_parent_and_name(rel_path: &str) -> (&str, &str) {
    match rel_path.rfind('/') {
        Some(idx) => (&rel_path[..idx], &rel_path[idx + 1..]),
        None => ("", rel_path),
    }
}

fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_uppercase() {
            let prev_lower_or_digit =
                idx > 0 && (bytes[idx - 1].is_ascii_lowercase() || bytes[idx - 1].is_ascii_digit());
            let next_lower = idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_lowercase();
            if idx > 0 && (prev_lower_or_digit || (bytes[idx - 1].is_ascii_uppercase() && next_lower)) {
                out.push('_');
            }
            out.push((b as char).to_ascii_lowercase());
        } else {
            out.push(b as char);
        }
    }
    out
}

fn step_up_dirs(dir: &str, count: usize) -> Option<String> {
    if count == 0 {
        return Some(dir.to_string());
    }
    let mut parts: Vec<&str> = if dir.is_empty() {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    if count > parts.len() {
        return None;
    }
    for _ in 0..count {
        parts.pop();
    }
    Some(parts.join("/"))
}

/// Join `base_dir` and `rel_spec` lexically within project root (`""`), returning `None` if `..`
/// attempts to escape above root.
pub fn join_and_normalize_within_root(base_dir: &str, rel_spec: &str) -> Option<String> {
    let mut stack: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };

    for seg in rel_spec.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop()?;
        } else {
            stack.push(seg);
        }
    }

    Some(stack.join("/"))
}

fn read_go_module_name(root: &Path) -> Option<String> {
    let bytes = read_regular_file_bounded(root, "go.mod", MAX_FILE_BYTES).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    for raw_line in text.lines() {
        let no_comment = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if let Some(rest) = no_comment.strip_prefix("module") {
            if rest
                .as_bytes()
                .first()
                .map(|b| b.is_ascii_whitespace())
                .unwrap_or(false)
            {
                let mod_name = rest.trim().trim_matches('"');
                if !mod_name.is_empty() {
                    return Some(mod_name.to_string());
                }
            }
        }
    }
    None
}
