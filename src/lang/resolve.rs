// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use crate::json::{parse_json, JsonVal};
use crate::walk::{
    glob_match, is_ignored_dir_name, read_regular_file_bounded, validate_root_dir, DiscoveredFile,
    Language, WalkError, MAX_CONFIG_FILE_BYTES,
};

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

const MAX_CONFIG_ANCESTOR_DIRS: usize = 256;
const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 4;
const MAX_WORKSPACE_SCAN_DEPTH: usize = 8;
const MAX_WORKSPACE_SCAN_DIRS: usize = 4096;

#[derive(Debug, Clone)]
struct TsPathRule {
    pattern_key: String,
    prefix: String,
    suffix: String,
    has_wildcard: bool,
    targets: Vec<String>,
    base_dir: String,
    fallback_dir: Option<String>,
}

impl TsPathRule {
    fn from_entry(
        pattern_key: String,
        targets: Vec<String>,
        base_dir: String,
        fallback_dir: Option<String>,
    ) -> Self {
        if let Some((pre, suf)) = pattern_key.split_once('*') {
            Self {
                prefix: pre.to_string(),
                suffix: suf.to_string(),
                has_wildcard: true,
                pattern_key,
                targets,
                base_dir,
                fallback_dir,
            }
        } else {
            Self {
                prefix: pattern_key.clone(),
                suffix: String::new(),
                has_wildcard: false,
                pattern_key,
                targets,
                base_dir,
                fallback_dir,
            }
        }
    }

    fn apply(&self, spec: &str) -> Option<Vec<String>> {
        if !self.has_wildcard {
            if spec == self.pattern_key {
                return Some(self.targets.clone());
            }
            return None;
        }
        if spec.len() < self.prefix.len() + self.suffix.len()
            || !spec.starts_with(&self.prefix)
            || !spec.ends_with(&self.suffix)
        {
            return None;
        }
        let captured = &spec[self.prefix.len()..spec.len() - self.suffix.len()];
        let mut out = Vec::with_capacity(self.targets.len());
        for tmpl in &self.targets {
            if tmpl.contains('*') {
                out.push(tmpl.replacen('*', captured, 1));
            } else {
                out.push(tmpl.clone());
            }
        }
        Some(out)
    }
}

#[derive(Debug, Clone)]
struct TsConfigScope {
    scope_dir: String,
    explicit_base_dir: Option<String>,
    path_rules: Vec<TsPathRule>,
}

#[derive(Debug, Clone)]
struct JsExportPattern {
    key: String,
    prefix: String,
    suffix: String,
    has_wildcard: bool,
    targets: Vec<String>,
}

impl JsExportPattern {
    fn from_entry(key: String, targets: Vec<String>) -> Self {
        if let Some((pre, suf)) = key.split_once('*') {
            Self {
                prefix: pre.to_string(),
                suffix: suf.to_string(),
                has_wildcard: true,
                key,
                targets,
            }
        } else {
            Self {
                prefix: key.clone(),
                suffix: String::new(),
                has_wildcard: false,
                key,
                targets,
            }
        }
    }

    fn apply(&self, export_key: &str) -> Option<Vec<String>> {
        if !self.has_wildcard {
            if export_key == self.key {
                return Some(self.targets.clone());
            }
            return None;
        }
        if export_key.len() < self.prefix.len() + self.suffix.len()
            || !export_key.starts_with(&self.prefix)
            || !export_key.ends_with(&self.suffix)
        {
            return None;
        }
        let captured = &export_key[self.prefix.len()..export_key.len() - self.suffix.len()];
        let mut out = Vec::with_capacity(self.targets.len());
        for tmpl in &self.targets {
            if tmpl.contains('*') {
                out.push(tmpl.replacen('*', captured, 1));
            } else {
                out.push(tmpl.clone());
            }
        }
        Some(out)
    }
}

#[derive(Debug, Clone)]
struct JsWorkspacePackage {
    name: String,
    dir: String,
    root_entries: Vec<String>,
    subpath_exports: Vec<JsExportPattern>,
}

#[derive(Debug, Clone)]
struct RustWorkspaceCrate {
    entry_file: String,
    module_root_dir: String,
}

#[derive(Debug, Clone)]
struct PythonProjectScope {
    scope_dir: String,
    source_roots: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct WorkspaceConfigs {
    go_module_path: Option<String>,
    ts_scopes: Vec<TsConfigScope>,
    js_workspaces: Vec<JsWorkspacePackage>,
    rust_workspace_crates: BTreeMap<String, RustWorkspaceCrate>,
    rust_crate_entry_files: BTreeSet<String>,
    python_scopes: Vec<PythonProjectScope>,
    python_explicit_roots: Vec<String>,
    c_include_dirs: Vec<String>,
    c_tu_include_dirs: BTreeMap<String, Vec<String>>,
}

/// Deterministic local import resolver operating strictly over the discovered project file set.
#[derive(Debug, Clone)]
pub struct LocalResolver {
    file_set: BTreeSet<String>,
    /// Directory ("" for root) -> sorted `.go` implementation files (or test files if test-only).
    dir_go_files: BTreeMap<String, Vec<String>>,
    /// Directories containing `lib.rs`, `main.rs`, or a Cargo `[lib] path`, sorted longest path first.
    rust_crate_dirs: Vec<String>,
    /// Custom Cargo `[lib] path` entry files treated as crate roots.
    rust_crate_entry_files: BTreeSet<String>,
    /// Cargo workspace & root library crates keyed by normalized Rust crate identifier.
    rust_workspace_crates: BTreeMap<String, RustWorkspaceCrate>,
    /// Optional Go module path parsed from `go.mod` (e.g. `"github.com/org/repo"`).
    go_module_path: Option<String>,
    /// Discovered `tsconfig.json` / `jsconfig.json` scopes sorted longest `scope_dir` first.
    ts_scopes: Vec<TsConfigScope>,
    /// Discovered Node/JS workspace packages sorted longest `name` first.
    js_workspaces: Vec<JsWorkspacePackage>,
    /// Discovered Python project scopes sorted longest `scope_dir` first.
    python_scopes: Vec<PythonProjectScope>,
    /// Global deduplicated Python `src/`-layout & `pyproject.toml` source roots.
    python_src_roots: Vec<String>,
    /// Workspace-wide C/C++ `-I` include directories from `compile_commands.json`.
    c_include_dirs: Vec<String>,
    /// Per-TU C/C++ `-I` include directories from `compile_commands.json`.
    c_tu_include_dirs: BTreeMap<String, Vec<String>>,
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
        Self::build_indices(file_set, WorkspaceConfigs::default())
    }

    /// Construct a resolver from [`DiscoveredFile`] entries and inspect workspace config files
    /// (`tsconfig.json`, `jsconfig.json`, `package.json`, `Cargo.toml`, `pyproject.toml`, `go.mod`)
    /// under `root`, failing closed with [`WalkError`] on symlinked config paths.
    pub fn try_from_root_and_files(
        root: &Path,
        files: &[DiscoveredFile],
    ) -> Result<Self, WalkError> {
        let resolved_root = validate_root_dir(root)?;
        let mut file_set = BTreeSet::new();
        for f in files {
            file_set.insert(f.rel_path.clone());
        }
        let go_module_path = read_go_module_name(&resolved_root)?;
        let (rust_workspace_crates, rust_crate_entry_files) =
            load_cargo_workspaces(&resolved_root, &file_set)?;
        let (js_workspaces, js_workspace_dirs) = load_js_workspaces(&resolved_root)?;
        let ts_scopes = load_ts_configs(&resolved_root, files, &js_workspace_dirs)?;
        let (python_scopes, python_explicit_roots) = load_python_configs(&resolved_root, files)?;
        let compile_db = crate::c_analysis::CompileDatabase::load_from_root(&resolved_root);

        Ok(Self::build_indices(
            file_set,
            WorkspaceConfigs {
                go_module_path,
                ts_scopes,
                js_workspaces,
                rust_workspace_crates,
                rust_crate_entry_files,
                python_scopes,
                python_explicit_roots,
                c_include_dirs: compile_db.all_include_dirs,
                c_tu_include_dirs: compile_db.tu_include_dirs,
            },
        ))
    }

    /// Construct a resolver from [`DiscoveredFile`] entries and inspect workspace configs under `root`
    /// (falling back to pure path-based resolution without following symlinks on I/O error).
    pub fn from_root_and_files(root: &Path, files: &[DiscoveredFile]) -> Self {
        Self::try_from_root_and_files(root, files)
            .unwrap_or_else(|_| Self::from_paths(files.iter().map(|f| f.rel_path.as_str())))
    }

    /// Explicitly attach a Go `module` path (useful for unit tests without a `go.mod` on disk).
    pub fn with_go_module(mut self, module_path: impl Into<String>) -> Self {
        let m = module_path.into().trim().trim_end_matches('/').to_string();
        if !m.is_empty() {
            self.go_module_path = Some(m);
        }
        self
    }

    fn build_indices(file_set: BTreeSet<String>, mut cfg: WorkspaceConfigs) -> Self {
        let mut go_non_test: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut go_all: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut crate_dirs_set: BTreeSet<String> = BTreeSet::new();
        let mut detected_py_src_dirs: BTreeSet<String> = BTreeSet::new();

        for entry_file in &cfg.rust_crate_entry_files {
            if file_set.contains(entry_file) {
                let (dir, _) = split_parent_and_name(entry_file);
                crate_dirs_set.insert(dir.to_string());
            }
        }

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
            // Detect `<src_dir>/<pkg>/__init__.py[i]` layouts where `<src_dir>` is `"src"` or
            // `"<member>/src"` and `<src_dir>` itself is not a Python package.
            if matches!(base, "__init__.py" | "__init__.pyi") && !dir.is_empty() {
                let (parent_of_pkg, _) = split_parent_and_name(dir);
                if (parent_of_pkg == "src" || parent_of_pkg.ends_with("/src"))
                    && !file_set.contains(&format!("{parent_of_pkg}/__init__.py"))
                    && !file_set.contains(&format!("{parent_of_pkg}/__init__.pyi"))
                {
                    detected_py_src_dirs.insert(parent_of_pkg.to_string());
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

        // Merge auto-detected `<project>/src/<pkg>/__init__.py` scopes with `pyproject.toml` scopes.
        let mut py_scope_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for scope in cfg.python_scopes.drain(..) {
            let entry = py_scope_map.entry(scope.scope_dir).or_default();
            for r in scope.source_roots {
                if !entry.contains(&r) {
                    entry.push(r);
                }
            }
        }
        for src_dir in &detected_py_src_dirs {
            let (proj_dir, _) = split_parent_and_name(src_dir);
            let entry = py_scope_map.entry(proj_dir.to_string()).or_default();
            if !entry.contains(src_dir) {
                entry.push(src_dir.clone());
            }
        }

        let mut python_scopes: Vec<PythonProjectScope> = py_scope_map
            .into_iter()
            .map(|(scope_dir, source_roots)| PythonProjectScope {
                scope_dir,
                source_roots,
            })
            .collect();
        python_scopes.sort_by(|a, b| {
            b.scope_dir
                .len()
                .cmp(&a.scope_dir.len())
                .then_with(|| a.scope_dir.cmp(&b.scope_dir))
        });

        let mut python_src_roots: Vec<String> = Vec::new();
        for r in cfg.python_explicit_roots {
            if !python_src_roots.contains(&r) {
                python_src_roots.push(r);
            }
        }
        if detected_py_src_dirs.contains("src") && !python_src_roots.iter().any(|r| r == "src") {
            python_src_roots.push("src".to_string());
        }
        for r in detected_py_src_dirs {
            if !python_src_roots.contains(&r) {
                python_src_roots.push(r);
            }
        }

        cfg.ts_scopes.sort_by(|a, b| {
            b.scope_dir
                .len()
                .cmp(&a.scope_dir.len())
                .then_with(|| a.scope_dir.cmp(&b.scope_dir))
        });
        cfg.js_workspaces.sort_by(|a, b| {
            b.name
                .len()
                .cmp(&a.name.len())
                .then_with(|| a.name.cmp(&b.name))
        });

        Self {
            file_set,
            dir_go_files,
            rust_crate_dirs,
            rust_crate_entry_files: cfg.rust_crate_entry_files,
            rust_workspace_crates: cfg.rust_workspace_crates,
            go_module_path: cfg.go_module_path,
            ts_scopes: cfg.ts_scopes,
            js_workspaces: cfg.js_workspaces,
            python_scopes,
            python_src_roots,
            c_include_dirs: cfg.c_include_dirs,
            c_tu_include_dirs: cfg.c_tu_include_dirs,
        }
    }

    /// Look up a Cargo workspace crate's `(module_root_dir, entry_file)` by normalized Rust crate identifier.
    pub fn rust_workspace_crate(&self, crate_ident: &str) -> Option<(&str, &str)> {
        self.rust_workspace_crates
            .get(crate_ident)
            .map(|c| (c.module_root_dir.as_str(), c.entry_file.as_str()))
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

        // 1. Explicit relative or root-anchored paths.
        if clean.starts_with("./") || clean.starts_with("../") || clean == "." || clean == ".." {
            let joined = join_and_normalize_within_root(from_dir, &clean)?;
            return self.probe_path_with_extensions(&joined, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES);
        }
        if let Some(stripped) = clean.strip_prefix('/') {
            let norm = join_and_normalize_within_root("", stripped)?;
            return self.probe_path_with_extensions(&norm, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES);
        }

        // 2. `tsconfig.json` / `jsconfig.json` `compilerOptions.paths` (enclosing scope -> root).
        for scope in &self.ts_scopes {
            if !dir_within_scope(&scope.scope_dir, from_dir) {
                continue;
            }
            for rule in &scope.path_rules {
                if let Some(mapped_targets) = rule.apply(&clean) {
                    for mapped in mapped_targets {
                        if let Some(cand) = join_and_normalize_within_root(&rule.base_dir, &mapped)
                        {
                            if let Some(hit) = self.probe_path_with_extensions(
                                &cand,
                                JS_TS_PROBE_EXTS,
                                JS_TS_INDEX_FILES,
                            ) {
                                return Some(hit);
                            }
                        }
                        if let Some(ref fb_dir) = rule.fallback_dir {
                            if let Some(cand) = join_and_normalize_within_root(fb_dir, &mapped) {
                                if let Some(hit) = self.probe_path_with_extensions(
                                    &cand,
                                    JS_TS_PROBE_EXTS,
                                    JS_TS_INDEX_FILES,
                                ) {
                                    return Some(hit);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Node/JS workspace package mappings (`package.json` `workspaces`).
        if let Some(hit) = self.resolve_js_workspace_package(&clean) {
            return Some(hit);
        }

        // 4. `tsconfig.json` / `jsconfig.json` `compilerOptions.baseUrl` (non-URI bare specifiers).
        if !clean.contains(':') {
            for scope in &self.ts_scopes {
                if !dir_within_scope(&scope.scope_dir, from_dir) {
                    continue;
                }
                if let Some(ref base_dir) = scope.explicit_base_dir {
                    if let Some(cand) = join_and_normalize_within_root(base_dir, &clean) {
                        if let Some(hit) = self.probe_path_with_extensions(
                            &cand,
                            JS_TS_PROBE_EXTS,
                            JS_TS_INDEX_FILES,
                        ) {
                            return Some(hit);
                        }
                    }
                }
            }
        }

        // 5. Fallback default `@/` and `~/` aliases.
        if let Some(rest) = clean
            .strip_prefix("@/")
            .or_else(|| clean.strip_prefix("~/"))
        {
            let mut candidates = Vec::new();
            for pkg in &self.js_workspaces {
                if !pkg.dir.is_empty() && dir_within_scope(&pkg.dir, from_dir) {
                    let pkg_src = format!("{}/src", pkg.dir);
                    if let Some(pkg_src_cand) = join_and_normalize_within_root(&pkg_src, rest) {
                        candidates.push(pkg_src_cand);
                    }
                    if let Some(pkg_root_cand) = join_and_normalize_within_root(&pkg.dir, rest) {
                        candidates.push(pkg_root_cand);
                    }
                }
            }
            if let Some(src_cand) = join_and_normalize_within_root("src", rest) {
                candidates.push(src_cand);
            }
            if let Some(root_cand) = join_and_normalize_within_root("", rest) {
                candidates.push(root_cand);
            }
            for cand in candidates {
                if let Some(hit) =
                    self.probe_path_with_extensions(&cand, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES)
                {
                    return Some(hit);
                }
            }
        }

        // Bare npm or Node builtin specifier (`fs`, `node:path`, `react`): do not match local files.
        None
    }

    fn resolve_js_workspace_package(&self, clean: &str) -> Option<String> {
        for pkg in &self.js_workspaces {
            if clean == pkg.name {
                for entry in &pkg.root_entries {
                    if let Some(hit) = self.probe_js_member_target(&pkg.dir, entry) {
                        return Some(hit);
                    }
                }
                for default_entry in &["src/index", "index"] {
                    if let Some(hit) = self.probe_js_member_target(&pkg.dir, default_entry) {
                        return Some(hit);
                    }
                }
            } else if let Some(subpath) = clean.strip_prefix(&format!("{}/", pkg.name)) {
                if subpath.is_empty() {
                    continue;
                }
                let export_key = format!("./{subpath}");
                for pat in &pkg.subpath_exports {
                    if let Some(mapped_targets) = pat.apply(&export_key) {
                        for target in mapped_targets {
                            if let Some(hit) = self.probe_js_member_target(&pkg.dir, &target) {
                                return Some(hit);
                            }
                        }
                    }
                }
                for direct_cand in [subpath.to_string(), format!("src/{subpath}")] {
                    if let Some(hit) = self.probe_js_member_target(&pkg.dir, &direct_cand) {
                        return Some(hit);
                    }
                }
            }
        }
        None
    }

    fn probe_js_member_target(&self, member_dir: &str, rel_target: &str) -> Option<String> {
        let trimmed = rel_target.trim().replace('\\', "/");
        let clean_rel = trimmed.strip_prefix("./").unwrap_or(&trimmed);
        if clean_rel.is_empty() {
            return None;
        }
        if let Some(cand) = join_and_normalize_within_root(member_dir, clean_rel) {
            if let Some(hit) =
                self.probe_path_with_extensions(&cand, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES)
            {
                return Some(hit);
            }
            if let Some(stem) = cand.strip_suffix(".d.ts") {
                if let Some(hit) =
                    self.probe_path_with_extensions(stem, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES)
                {
                    return Some(hit);
                }
            }
        }
        // Unbuilt TS workspace fallback: map `dist/*`, `build/*`, `out/*`, `lib/*` -> `src/*`.
        for out_prefix in &["dist/", "build/", "out/", "lib/"] {
            if let Some(rest) = clean_rel.strip_prefix(out_prefix) {
                let src_rel = format!("src/{rest}");
                if let Some(cand) = join_and_normalize_within_root(member_dir, &src_rel) {
                    if let Some(hit) =
                        self.probe_path_with_extensions(&cand, JS_TS_PROBE_EXTS, JS_TS_INDEX_FILES)
                    {
                        return Some(hit);
                    }
                    if let Some(stem) = cand.strip_suffix(".d.ts") {
                        if let Some(hit) = self.probe_path_with_extensions(
                            stem,
                            JS_TS_PROBE_EXTS,
                            JS_TS_INDEX_FILES,
                        ) {
                            return Some(hit);
                        }
                    }
                }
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
                // 1. Directory of the including file
                if let Some(joined) = join_and_normalize_within_root(from_dir, &clean) {
                    if self.file_set.contains(&joined) {
                        return vec![joined];
                    }
                }
                // 2. Per-TU `-I` directories from `compile_commands.json`
                if let Some(tu_dirs) = self.c_tu_include_dirs.get(from_file) {
                    for base in tu_dirs {
                        if let Some(joined) = join_and_normalize_within_root(base, &clean) {
                            if self.file_set.contains(&joined) {
                                return vec![joined];
                            }
                        }
                    }
                }
                // 3. Workspace-wide `-I` directories from `compile_commands.json`
                for base in &self.c_include_dirs {
                    if let Some(joined) = join_and_normalize_within_root(base, &clean) {
                        if self.file_set.contains(&joined) {
                            return vec![joined];
                        }
                    }
                }
                // 4. Conventional C/C++ project include roots
                for base in &["", "include", "src", "lib", "openbsd-compat"] {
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

    fn is_rust_crate_root_file(&self, rel_path: &str, base: &str) -> bool {
        matches!(base, "lib.rs" | "main.rs") || self.rust_crate_entry_files.contains(rel_path)
    }

    fn resolve_rust_mod(
        &self,
        from_file: &str,
        mod_name: &str,
        custom_path: Option<&str>,
    ) -> Option<String> {
        let (from_dir, base) = split_parent_and_name(from_file);
        let is_root_or_mod = base == "mod.rs" || self.is_rust_crate_root_file(from_file, base);

        if let Some(cp) = custom_path {
            let search_base = if is_root_or_mod {
                from_dir.to_string()
            } else {
                let stem = base.strip_suffix(".rs").unwrap_or(base);
                let sub_dir = if from_dir.is_empty() {
                    stem.to_string()
                } else {
                    format!("{from_dir}/{stem}")
                };
                if let Some(joined) = join_and_normalize_within_root(&sub_dir, cp) {
                    if self.file_set.contains(&joined) {
                        return Some(joined);
                    }
                }
                from_dir.to_string()
            };
            if let Some(joined) = join_and_normalize_within_root(&search_base, cp) {
                if self.file_set.contains(&joined) {
                    return Some(joined);
                }
            }
        }

        let search_dir = if is_root_or_mod {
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
        if base != "mod.rs" && !self.is_rust_crate_root_file(from_file, base) {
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
            other_root => {
                // 1. Cross-crate Cargo workspace / root `[package]` resolution (`use member_crate::...`).
                if let Some(ws_crate) = self.rust_workspace_crates.get(other_root) {
                    let mut ws_segs = Vec::new();
                    for &seg in &raw_segs[1..] {
                        if seg == "*" || seg == "self" {
                            break;
                        }
                        ws_segs.push(seg);
                    }
                    if let Some(hit) =
                        self.probe_rust_module_segs(from_file, &ws_crate.module_root_dir, &ws_segs)
                    {
                        return Some(hit);
                    }
                    if self.file_set.contains(&ws_crate.entry_file)
                        && ws_crate.entry_file != from_file
                    {
                        return Some(ws_crate.entry_file.clone());
                    }
                    return None;
                }

                // 2. Rust 2018+ local child-module import (`mod sub; use sub::Item;`),
                //    matching strictly when `<cur_mod>/<sub>.rs` or `<cur_mod>/<sub>/mod.rs` exists
                //    (never falling back to `lib.rs` so external crates like `serde::Serialize` return `None`).
                let mut child_segs = cur_mod;
                for &seg in &raw_segs {
                    if seg == "*" || seg == "self" {
                        break;
                    }
                    child_segs.push(seg);
                }
                return self.probe_rust_module_segs(from_file, crate_dir, &child_segs);
            }
        }

        for &seg in &raw_segs[idx..] {
            if seg == "*" || seg == "self" {
                break;
            }
            target_segs.push(seg);
        }

        if let Some(hit) = self.probe_rust_module_segs(from_file, crate_dir, &target_segs) {
            return Some(hit);
        }

        // Prefix length 0 -> crate root (`lib.rs`, `main.rs`, or custom `[lib] path`).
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
        for custom_entry in &self.rust_crate_entry_files {
            let (entry_dir, _) = split_parent_and_name(custom_entry);
            if entry_dir == crate_dir
                && self.file_set.contains(custom_entry)
                && custom_entry != from_file
            {
                return Some(custom_entry.clone());
            }
        }

        None
    }

    fn probe_rust_module_segs(
        &self,
        from_file: &str,
        crate_dir: &str,
        target_segs: &[&str],
    ) -> Option<String> {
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
        let mut roots: Vec<String> = Vec::new();
        let mut push_unique = |r: String| {
            if !roots.contains(&r) {
                roots.push(r);
            }
        };

        let (from_dir, _) = split_parent_and_name(from_file);

        // 1. Enclosing Python project scopes (`pyproject.toml` or `<dir>/src/<pkg>/__init__.py`).
        for scope in &self.python_scopes {
            if dir_within_scope(&scope.scope_dir, from_dir) {
                for r in &scope.source_roots {
                    push_unique(r.clone());
                }
                if !scope.scope_dir.is_empty() {
                    push_unique(scope.scope_dir.clone());
                }
            }
        }

        // 2. Global `pyproject.toml` & `src/<pkg>/__init__.py` roots (`src/` layout priority).
        for r in &self.python_src_roots {
            push_unique(r.clone());
        }

        // 3. Flat-layout repository root `""` and default `"src"`.
        push_unique(String::new());
        push_unique("src".to_string());

        // 4. Script directory when `from_dir` itself is not a Python package.
        if !from_dir.is_empty() && from_dir != "src" {
            let init_py = format!("{from_dir}/__init__.py");
            let init_pyi = format!("{from_dir}/__init__.pyi");
            if !self.file_set.contains(&init_py) && !self.file_set.contains(&init_pyi) {
                push_unique(from_dir.to_string());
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

fn dir_within_scope(scope_dir: &str, dir: &str) -> bool {
    scope_dir.is_empty() || dir == scope_dir || dir.starts_with(&format!("{scope_dir}/"))
}

/// Safely read an optional UTF-8 config file within `resolved_root` bounded to [`MAX_CONFIG_FILE_BYTES`].
///
/// Missing files, non-regular directory placeholders, oversized configs, and non-UTF-8 files return
/// `Ok(None)`, while symlinks and path traversals fail closed with `Err(WalkError)`.
fn read_optional_config_text(
    resolved_root: &Path,
    rel_path: &str,
) -> Result<Option<String>, WalkError> {
    match read_regular_file_bounded(resolved_root, rel_path, MAX_CONFIG_FILE_BYTES) {
        Ok(bytes) => {
            let Ok(raw) = String::from_utf8(bytes) else {
                return Ok(None);
            };
            let stripped_bom = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
            Ok(Some(stripped_bom.to_string()))
        }
        Err(WalkError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(WalkError::NotADirectory(_))
        | Err(WalkError::NotARegularFile(_))
        | Err(WalkError::FileTooLarge { .. }) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Strip `//` line comments, `/* ... */` block comments, and trailing commas before `]` or `}`
/// from a JSONC document (`tsconfig.json` / `jsconfig.json`) without mutating string literals.
pub fn strip_jsonc(input: &str) -> String {
    let src = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = src.as_bytes();
    let mut no_comments = String::with_capacity(src.len());

    // Pass 1: strip `//` and `/* ... */` outside `"..."` string literals.
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                no_comments.push('\\');
                i += 1;
                if i < bytes.len() {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    no_comments.push(ch);
                    i += ch.len_utf8();
                }
                continue;
            }
            if b == b'"' {
                in_str = false;
                no_comments.push('"');
                i += 1;
                continue;
            }
            let ch = src[i..].chars().next().unwrap_or('\0');
            no_comments.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_str = true;
            no_comments.push('"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            no_comments.push(' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    no_comments.push('\n');
                }
                i += 1;
            }
            continue;
        }

        let ch = src[i..].chars().next().unwrap_or('\0');
        no_comments.push(ch);
        i += ch.len_utf8();
    }

    // Pass 2: remove trailing commas before `]` or `}` outside `"..."` string literals.
    let p1 = no_comments.as_str();
    let p1_bytes = p1.as_bytes();
    let mut out = String::with_capacity(p1.len());
    let mut j = 0usize;
    let mut in_str2 = false;
    while j < p1_bytes.len() {
        let b = p1_bytes[j];
        if in_str2 {
            if b == b'\\' {
                out.push('\\');
                j += 1;
                if j < p1_bytes.len() {
                    let ch = p1[j..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    j += ch.len_utf8();
                }
                continue;
            }
            if b == b'"' {
                in_str2 = false;
                out.push('"');
                j += 1;
                continue;
            }
            let ch = p1[j..].chars().next().unwrap_or('\0');
            out.push(ch);
            j += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_str2 = true;
            out.push('"');
            j += 1;
            continue;
        }
        if b == b',' {
            let mut k = j + 1;
            while k < p1_bytes.len() && matches!(p1_bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
                k += 1;
            }
            if k < p1_bytes.len() && matches!(p1_bytes[k], b']' | b'}') {
                j += 1;
                continue;
            }
        }

        let ch = p1[j..].chars().next().unwrap_or('\0');
        out.push(ch);
        j += ch.len_utf8();
    }

    out
}

fn parse_jsonc_optional(text: &str) -> Option<JsonVal> {
    let cleaned = strip_jsonc(text);
    parse_json(&cleaned).ok()
}

fn normalize_workspace_glob_pattern(raw: &str) -> Option<(bool, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return None;
    }
    let (negated, rest) = if let Some(after_bang) = trimmed.strip_prefix('!') {
        (true, after_bang.trim())
    } else {
        (false, trimmed)
    };
    let mut pat = rest.replace('\\', "/");
    while let Some(s) = pat.strip_prefix("./") {
        pat = s.to_string();
    }
    while pat.ends_with('/') {
        pat.pop();
    }
    if pat.is_empty() || pat.starts_with('/') {
        return None;
    }
    // Reject `..` path traversal patterns escaping `--root`.
    let norm = join_and_normalize_within_root("", &pat)?;
    if norm.is_empty() {
        return None;
    }
    Some((negated, norm))
}

fn glob_can_descend_into(pattern: &str, dir_rel: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let dir_segs: Vec<&str> = dir_rel.split('/').collect();
    for (idx, dseg) in dir_segs.iter().enumerate() {
        let Some(&pseg) = pat_segs.get(idx) else {
            return false;
        };
        if pseg == "**" {
            return true;
        }
        if !glob_match(pseg, dseg) {
            return false;
        }
    }
    pat_segs.len() > dir_segs.len() || pat_segs.last() == Some(&"**")
}

/// Expand workspace member globs (e.g. `"packages/*"`, `"crates/*"`, `"!packages/skip"`) under
/// `resolved_root` without following symlinks, failing closed with [`WalkError::SymlinkRefused`]
/// if a matched workspace path or ancestor is a symlink.
fn expand_workspace_globs(
    resolved_root: &Path,
    raw_includes: &[String],
    raw_excludes: &[String],
) -> Result<BTreeSet<String>, WalkError> {
    let mut includes: Vec<String> = Vec::new();
    let mut excludes: Vec<String> = Vec::new();

    for raw in raw_includes {
        if let Some((negated, norm)) = normalize_workspace_glob_pattern(raw) {
            if negated {
                excludes.push(norm);
            } else {
                includes.push(norm);
            }
        }
    }
    for raw in raw_excludes {
        if let Some((_, norm)) = normalize_workspace_glob_pattern(raw) {
            excludes.push(norm);
        }
    }

    if includes.is_empty() {
        return Ok(BTreeSet::new());
    }

    let max_depth = if includes.iter().any(|p| p.contains("**")) {
        MAX_WORKSPACE_SCAN_DEPTH
    } else {
        includes
            .iter()
            .map(|p| p.bytes().filter(|&b| b == b'/').count() + 1)
            .max()
            .unwrap_or(1)
            .min(MAX_WORKSPACE_SCAN_DEPTH)
    };

    let mut matched = BTreeSet::new();
    let mut visited_count = 0usize;

    fn scan_dir(
        resolved_root: &Path,
        rel_dir: &str,
        depth: usize,
        max_depth: usize,
        includes: &[String],
        excludes: &[String],
        visited_count: &mut usize,
        matched: &mut BTreeSet<String>,
    ) -> Result<(), WalkError> {
        if depth >= max_depth || *visited_count >= MAX_WORKSPACE_SCAN_DIRS {
            return Ok(());
        }
        *visited_count += 1;

        let dir_path = if rel_dir.is_empty() {
            resolved_root.to_path_buf()
        } else {
            resolved_root.join(rel_dir)
        };
        let read_dir = match fs::read_dir(&dir_path) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(source) => {
                return Err(WalkError::Io {
                    path: dir_path,
                    source,
                });
            }
        };

        let mut entries: Vec<(String, std::path::PathBuf)> = Vec::new();
        for item in read_dir {
            let entry = item.map_err(|source| WalkError::Io {
                path: dir_path.clone(),
                source,
            })?;
            if let Some(name) = entry.file_name().to_str() {
                if !name.is_empty()
                    && !name.contains('\0')
                    && !name.contains('\r')
                    && !name.contains('\n')
                {
                    entries.push((name.to_string(), entry.path()));
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, entry_path) in entries {
            if is_ignored_dir_name(&name) {
                continue;
            }
            let child_rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            let is_excluded = excludes.iter().any(|ex| glob_match(ex, &child_rel));
            let is_direct_match =
                !is_excluded && includes.iter().any(|inc| glob_match(inc, &child_rel));
            let can_descend = !is_excluded
                && depth + 1 < max_depth
                && includes
                    .iter()
                    .any(|inc| glob_can_descend_into(inc, &child_rel));

            if !is_direct_match && !can_descend {
                continue;
            }

            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(source) => {
                    return Err(WalkError::Io {
                        path: entry_path,
                        source,
                    });
                }
            };
            if meta.file_type().is_symlink() {
                return Err(WalkError::SymlinkRefused(entry_path));
            }
            if !meta.file_type().is_dir() {
                continue;
            }
            if is_direct_match {
                matched.insert(child_rel.clone());
            }
            if can_descend {
                scan_dir(
                    resolved_root,
                    &child_rel,
                    depth + 1,
                    max_depth,
                    includes,
                    excludes,
                    visited_count,
                    matched,
                )?;
            }
        }
        Ok(())
    }

    scan_dir(
        resolved_root,
        "",
        0,
        max_depth,
        &includes,
        &excludes,
        &mut visited_count,
        &mut matched,
    )?;

    Ok(matched)
}

const JS_EXPORT_CONDITION_PRIORITY: &[&str] = &[
    "source",
    "development",
    "import",
    "module",
    "default",
    "browser",
    "node",
    "require",
    "types",
];

fn collect_export_targets(val: &JsonVal, depth: usize, out: &mut Vec<String>) {
    if depth > 12 {
        return;
    }
    match val {
        JsonVal::Str(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|e| e == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        JsonVal::Arr(items) => {
            for item in items {
                collect_export_targets(item, depth + 1, out);
            }
        }
        JsonVal::Obj(map) => {
            for &cond in JS_EXPORT_CONDITION_PRIORITY {
                if let Some(sub) = map.get(cond) {
                    collect_export_targets(sub, depth + 1, out);
                }
            }
            for (k, sub) in map {
                if !k.starts_with('.') && !JS_EXPORT_CONDITION_PRIORITY.contains(&k.as_str()) {
                    collect_export_targets(sub, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

fn parse_js_package_manifest(dir: &str, val: &JsonVal) -> Option<JsWorkspacePackage> {
    let obj = val.as_obj()?;
    let name = obj.get("name")?.as_str()?.trim();
    if name.is_empty() {
        return None;
    }

    let mut root_entries: Vec<String> = Vec::new();
    let mut subpath_exports: Vec<JsExportPattern> = Vec::new();

    if let Some(exports_val) = obj.get("exports") {
        match exports_val {
            JsonVal::Str(_) | JsonVal::Arr(_) => {
                collect_export_targets(exports_val, 0, &mut root_entries);
            }
            JsonVal::Obj(exp_map) => {
                let has_dot_keys = exp_map.keys().any(|k| k == "." || k.starts_with("./"));
                if has_dot_keys {
                    if let Some(dot_val) = exp_map.get(".") {
                        collect_export_targets(dot_val, 0, &mut root_entries);
                    }
                    for (k, v) in exp_map {
                        if k.starts_with("./") && k != "./" {
                            let mut targets = Vec::new();
                            collect_export_targets(v, 0, &mut targets);
                            if !targets.is_empty() {
                                subpath_exports.push(JsExportPattern::from_entry(
                                    k.clone(),
                                    targets,
                                ));
                            }
                        }
                    }
                } else {
                    collect_export_targets(exports_val, 0, &mut root_entries);
                }
            }
            _ => {}
        }
    }

    for field in &["source", "module", "main", "types", "typings"] {
        if let Some(s) = obj.get(*field).and_then(JsonVal::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !root_entries.iter().any(|e| e == trimmed) {
                root_entries.push(trimmed.to_string());
            }
        }
    }

    subpath_exports.sort_by(|a, b| {
        a.has_wildcard
            .cmp(&b.has_wildcard)
            .then_with(|| b.prefix.len().cmp(&a.prefix.len()))
            .then_with(|| b.suffix.len().cmp(&a.suffix.len()))
            .then_with(|| a.key.cmp(&b.key))
    });

    Some(JsWorkspacePackage {
        name: name.to_string(),
        dir: dir.to_string(),
        root_entries,
        subpath_exports,
    })
}

fn load_js_workspaces(
    resolved_root: &Path,
) -> Result<(Vec<JsWorkspacePackage>, BTreeSet<String>), WalkError> {
    let Some(root_text) = read_optional_config_text(resolved_root, "package.json")? else {
        return Ok((Vec::new(), BTreeSet::new()));
    };
    let Some(root_val) = parse_jsonc_optional(&root_text) else {
        return Ok((Vec::new(), BTreeSet::new()));
    };

    let mut workspace_globs: Vec<String> = Vec::new();
    if let Some(ws_val) = root_val.get("workspaces") {
        let arr_opt = ws_val
            .as_arr()
            .or_else(|| ws_val.get("packages").and_then(JsonVal::as_arr));
        if let Some(arr) = arr_opt {
            for item in arr {
                if let Some(s) = item.as_str() {
                    workspace_globs.push(s.to_string());
                }
            }
        }
    }

    let member_dirs = expand_workspace_globs(resolved_root, &workspace_globs, &[])?;
    let mut packages: Vec<JsWorkspacePackage> = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();

    for member_dir in &member_dirs {
        let manifest_rel = format!("{member_dir}/package.json");
        let Some(member_text) = read_optional_config_text(resolved_root, &manifest_rel)? else {
            continue;
        };
        let Some(member_val) = parse_jsonc_optional(&member_text) else {
            continue;
        };
        if let Some(pkg) = parse_js_package_manifest(member_dir, &member_val) {
            if seen_names.insert(pkg.name.clone()) {
                packages.push(pkg);
            }
        }
    }

    // Support Node package self-referencing imports when root `package.json` defines `name` + entrypoints.
    if let Some(root_pkg) = parse_js_package_manifest("", &root_val) {
        if (!root_pkg.root_entries.is_empty() || !root_pkg.subpath_exports.is_empty())
            && seen_names.insert(root_pkg.name.clone())
        {
            packages.push(root_pkg);
        }
    }

    Ok((packages, member_dirs))
}

#[derive(Debug, Clone, Default)]
struct ParsedTsConfig {
    explicit_base_dir: Option<String>,
    rules_by_key: BTreeMap<String, TsPathRule>,
    reference_dirs: Vec<String>,
}

fn parse_ts_config_file(
    resolved_root: &Path,
    config_rel_path: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> Result<Option<ParsedTsConfig>, WalkError> {
    if depth > MAX_TSCONFIG_EXTENDS_DEPTH || !visited.insert(config_rel_path.to_string()) {
        return Ok(None);
    }
    let Some(text) = read_optional_config_text(resolved_root, config_rel_path)? else {
        return Ok(None);
    };
    let Some(val) = parse_jsonc_optional(&text) else {
        return Ok(None);
    };
    let (config_dir, _) = split_parent_and_name(config_rel_path);

    let mut inherited = ParsedTsConfig::default();
    if let Some(ext_val) = val.get("extends") {
        let mut ext_entries: Vec<&str> = Vec::new();
        if let Some(s) = ext_val.as_str() {
            ext_entries.push(s);
        } else if let Some(arr) = ext_val.as_arr() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    ext_entries.push(s);
                }
            }
        }
        for raw_ext in ext_entries {
            let clean_ext = raw_ext.trim().replace('\\', "/");
            if clean_ext.is_empty() {
                continue;
            }
            let cand_rel = if clean_ext.ends_with(".json") {
                join_and_normalize_within_root(config_dir, &clean_ext)
            } else {
                join_and_normalize_within_root(config_dir, &format!("{clean_ext}.json")).or_else(
                    || join_and_normalize_within_root(config_dir, &format!("{clean_ext}/tsconfig.json")),
                )
            };
            if let Some(parent_rel) = cand_rel {
                if !parent_rel.is_empty() {
                    if let Some(parent_cfg) =
                        parse_ts_config_file(resolved_root, &parent_rel, depth + 1, visited)?
                    {
                        if parent_cfg.explicit_base_dir.is_some() {
                            inherited.explicit_base_dir = parent_cfg.explicit_base_dir;
                        }
                        for (k, rule) in parent_cfg.rules_by_key {
                            inherited.rules_by_key.insert(k, rule);
                        }
                    }
                }
            }
        }
    }

    let mut own_base_dir: Option<String> = None;
    if let Some(comp) = val.get("compilerOptions").and_then(JsonVal::as_obj) {
        if let Some(raw_base) = comp.get("baseUrl").and_then(JsonVal::as_str) {
            let clean_base = raw_base.trim().replace('\\', "/");
            if !clean_base.is_empty() {
                if let Some(norm_base) = join_and_normalize_within_root(config_dir, &clean_base) {
                    own_base_dir = Some(norm_base);
                }
            }
        }

        if let Some(paths_obj) = comp.get("paths").and_then(JsonVal::as_obj) {
            let primary_base = own_base_dir
                .clone()
                .or_else(|| inherited.explicit_base_dir.clone())
                .unwrap_or_else(|| config_dir.to_string());
            let fallback_dir = if own_base_dir.is_none()
                && inherited.explicit_base_dir.is_some()
                && primary_base != config_dir
            {
                Some(config_dir.to_string())
            } else {
                None
            };

            for (pattern_key, targets_val) in paths_obj {
                let Some(arr) = targets_val.as_arr() else {
                    continue;
                };
                let mut targets = Vec::new();
                for item in arr {
                    if let Some(t) = item.as_str() {
                        let clean_t = t.trim().replace('\\', "/");
                        if !clean_t.is_empty() {
                            targets.push(clean_t);
                        }
                    }
                }
                if !targets.is_empty() {
                    let rule = TsPathRule::from_entry(
                        pattern_key.clone(),
                        targets,
                        primary_base.clone(),
                        fallback_dir.clone(),
                    );
                    inherited.rules_by_key.insert(pattern_key.clone(), rule);
                }
            }
        }
    }

    if own_base_dir.is_some() {
        inherited.explicit_base_dir = own_base_dir;
    }

    if let Some(refs) = val.get("references").and_then(JsonVal::as_arr) {
        for r in refs {
            if let Some(raw_p) = r.get("path").and_then(JsonVal::as_str) {
                let clean_p = raw_p.trim().replace('\\', "/");
                if let Some(norm_p) = join_and_normalize_within_root(config_dir, &clean_p) {
                    inherited.reference_dirs.push(norm_p);
                }
            }
        }
    }

    Ok(Some(inherited))
}

fn load_ts_configs(
    resolved_root: &Path,
    files: &[DiscoveredFile],
    js_workspace_dirs: &BTreeSet<String>,
) -> Result<Vec<TsConfigScope>, WalkError> {
    let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
    candidate_dirs.insert(String::new());
    for ws_dir in js_workspace_dirs {
        candidate_dirs.insert(ws_dir.clone());
    }

    for f in files {
        if candidate_dirs.len() >= MAX_CONFIG_ANCESTOR_DIRS {
            break;
        }
        if matches!(
            f.language,
            Language::JavaScript
                | Language::TypeScript
                | Language::Vue
                | Language::Svelte
                | Language::Astro
        ) {
            let (mut cur, _) = split_parent_and_name(&f.rel_path);
            while !cur.is_empty() {
                if candidate_dirs.len() >= MAX_CONFIG_ANCESTOR_DIRS {
                    break;
                }
                if !candidate_dirs.insert(cur.to_string()) {
                    break;
                }
                let (parent, _) = split_parent_and_name(cur);
                cur = parent;
            }
        }
    }

    let mut scopes_by_dir: BTreeMap<String, TsConfigScope> = BTreeMap::new();
    let mut queue: Vec<(String, Option<String>)> = candidate_dirs
        .into_iter()
        .map(|d| (d, None))
        .collect();
    let mut processed_dirs: BTreeSet<String> = BTreeSet::new();
    let mut processed_files: BTreeSet<String> = BTreeSet::new();

    while let Some((dir, explicit_file)) = queue.pop() {
        let config_candidates: Vec<String> = if let Some(file_rel) = explicit_file {
            if !processed_files.insert(file_rel.clone()) {
                continue;
            }
            vec![file_rel]
        } else {
            if !processed_dirs.insert(dir.clone()) {
                continue;
            }
            if dir.is_empty() {
                vec!["tsconfig.json".to_string(), "jsconfig.json".to_string()]
            } else {
                vec![
                    format!("{dir}/tsconfig.json"),
                    format!("{dir}/jsconfig.json"),
                ]
            }
        };

        // Read both `tsconfig.json` and `jsconfig.json` to ensure symlinks on either fail closed;
        // prefer `tsconfig.json` when both exist.
        let mut chosen: Option<ParsedTsConfig> = None;
        for rel_cfg in config_candidates {
            let mut visited = BTreeSet::new();
            if let Some(parsed) = parse_ts_config_file(resolved_root, &rel_cfg, 0, &mut visited)? {
                for ref_target in &parsed.reference_dirs {
                    if ref_target.ends_with(".json") {
                        let (rdir, _) = split_parent_and_name(ref_target);
                        if processed_files.len() < MAX_CONFIG_ANCESTOR_DIRS {
                            queue.push((rdir.to_string(), Some(ref_target.clone())));
                        }
                    } else if processed_dirs.len() < MAX_CONFIG_ANCESTOR_DIRS {
                        queue.push((ref_target.clone(), None));
                    }
                }
                if chosen.is_none() {
                    chosen = Some(parsed);
                }
            }
        }

        if let Some(parsed) = chosen {
            if parsed.explicit_base_dir.is_some() || !parsed.rules_by_key.is_empty() {
                let mut path_rules: Vec<TsPathRule> = parsed.rules_by_key.into_values().collect();
                path_rules.sort_by(|a, b| {
                    a.has_wildcard
                        .cmp(&b.has_wildcard)
                        .then_with(|| b.prefix.len().cmp(&a.prefix.len()))
                        .then_with(|| b.suffix.len().cmp(&a.suffix.len()))
                        .then_with(|| a.pattern_key.cmp(&b.pattern_key))
                });
                scopes_by_dir
                    .entry(dir.clone())
                    .or_insert(TsConfigScope {
                        scope_dir: dir,
                        explicit_base_dir: parsed.explicit_base_dir,
                        path_rules,
                    });
            }
        }
    }

    Ok(scopes_by_dir.into_values().collect())
}

fn strip_toml_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn parse_toml_quoted_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    match esc {
                        '"' | '\\' => out.push(esc),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return Some(trimmed[1..trimmed.len() - 1].to_string());
    }
    None
}

fn extract_toml_array_strings(raw_array_expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = raw_array_expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            if let Some(s) = parse_toml_quoted_string(&raw_array_expr[start..i.min(bytes.len())]) {
                out.push(s);
            }
            continue;
        }
        if b == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            if let Some(s) = parse_toml_quoted_string(&raw_array_expr[start..i]) {
                out.push(s);
            }
            continue;
        }
        i += 1;
    }
    out
}

fn count_unquoted_brackets(s: &str) -> isize {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut depth: isize = 0;
    let mut in_double = false;
    let mut in_single = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => depth += 1,
            b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    depth
}

#[derive(Debug, Default)]
struct ParsedCargoManifest {
    package_name: Option<String>,
    lib_name: Option<String>,
    lib_path: Option<String>,
    workspace_members: Vec<String>,
    workspace_exclude: Vec<String>,
}

fn parse_cargo_toml(content: &str) -> ParsedCargoManifest {
    let mut manifest = ParsedCargoManifest::default();
    let mut section = String::new();
    let mut pending_array_target: Option<(&str, String, isize)> = None;

    for raw_line in content.lines() {
        let clean = strip_toml_line_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        if let Some((key_id, mut buf, mut depth)) = pending_array_target.take() {
            buf.push(' ');
            buf.push_str(clean);
            depth += count_unquoted_brackets(clean);
            if depth <= 0 {
                let items = extract_toml_array_strings(&buf);
                match key_id {
                    "workspace.members" => manifest.workspace_members.extend(items),
                    "workspace.exclude" => manifest.workspace_exclude.extend(items),
                    _ => {}
                }
            } else {
                pending_array_target = Some((key_id, buf, depth));
            }
            continue;
        }

        if clean.starts_with('[') && clean.ends_with(']') {
            let inner = clean
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim();
            section = inner.to_string();
            continue;
        }

        let Some((raw_k, raw_v)) = clean.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();

        match section.as_str() {
            "package" => {
                if key == "name" {
                    if let Some(s) = parse_toml_quoted_string(val) {
                        if !s.trim().is_empty() {
                            manifest.package_name = Some(s.trim().to_string());
                        }
                    }
                }
            }
            "lib" => {
                if key == "name" {
                    if let Some(s) = parse_toml_quoted_string(val) {
                        if !s.trim().is_empty() {
                            manifest.lib_name = Some(s.trim().to_string());
                        }
                    }
                } else if key == "path" {
                    if let Some(s) = parse_toml_quoted_string(val) {
                        if !s.trim().is_empty() {
                            manifest.lib_path = Some(s.trim().to_string());
                        }
                    }
                }
            }
            "workspace" => {
                if (key == "members" || key == "exclude") && val.starts_with('[') {
                    let depth = count_unquoted_brackets(val);
                    let tag = if key == "members" {
                        "workspace.members"
                    } else {
                        "workspace.exclude"
                    };
                    if depth <= 0 {
                        let items = extract_toml_array_strings(val);
                        if key == "members" {
                            manifest.workspace_members.extend(items);
                        } else {
                            manifest.workspace_exclude.extend(items);
                        }
                    } else {
                        pending_array_target = Some((tag, val.to_string(), depth));
                    }
                }
            }
            _ => {}
        }
    }

    manifest
}

fn register_cargo_crate(
    member_dir: &str,
    manifest: &ParsedCargoManifest,
    file_set: &BTreeSet<String>,
    crates: &mut BTreeMap<String, RustWorkspaceCrate>,
    entry_files: &mut BTreeSet<String>,
) {
    let raw_crate_name = manifest
        .lib_name
        .as_deref()
        .or(manifest.package_name.as_deref());
    let Some(raw_name) = raw_crate_name else {
        return;
    };
    let crate_ident = raw_name.trim().replace('-', "_");
    if crate_ident.is_empty() {
        return;
    }

    let resolved_entry = if let Some(ref custom_lib_path) = manifest.lib_path {
        let clean = custom_lib_path.replace('\\', "/");
        let Some(joined) = join_and_normalize_within_root(member_dir, &clean) else {
            return;
        };
        entry_files.insert(joined.clone());
        joined
    } else {
        let default_src_lib = join_and_normalize_within_root(member_dir, "src/lib.rs")
            .unwrap_or_else(|| "src/lib.rs".to_string());
        if file_set.contains(&default_src_lib) {
            default_src_lib
        } else if let Some(flat_lib) = join_and_normalize_within_root(member_dir, "lib.rs") {
            if file_set.contains(&flat_lib) {
                flat_lib
            } else {
                default_src_lib
            }
        } else {
            default_src_lib
        }
    };

    let (module_root_dir, _) = split_parent_and_name(&resolved_entry);
    crates.insert(
        crate_ident,
        RustWorkspaceCrate {
            entry_file: resolved_entry.clone(),
            module_root_dir: module_root_dir.to_string(),
        },
    );
}

fn load_cargo_workspaces(
    resolved_root: &Path,
    file_set: &BTreeSet<String>,
) -> Result<(BTreeMap<String, RustWorkspaceCrate>, BTreeSet<String>), WalkError> {
    let mut crates = BTreeMap::new();
    let mut entry_files = BTreeSet::new();

    let Some(root_toml) = read_optional_config_text(resolved_root, "Cargo.toml")? else {
        return Ok((crates, entry_files));
    };
    let root_manifest = parse_cargo_toml(&root_toml);
    register_cargo_crate("", &root_manifest, file_set, &mut crates, &mut entry_files);

    if !root_manifest.workspace_members.is_empty() {
        let member_dirs = expand_workspace_globs(
            resolved_root,
            &root_manifest.workspace_members,
            &root_manifest.workspace_exclude,
        )?;
        for member_dir in member_dirs {
            if member_dir.is_empty() {
                continue;
            }
            let cargo_rel = format!("{member_dir}/Cargo.toml");
            let Some(member_toml) = read_optional_config_text(resolved_root, &cargo_rel)? else {
                continue;
            };
            let member_manifest = parse_cargo_toml(&member_toml);
            register_cargo_crate(
                &member_dir,
                &member_manifest,
                file_set,
                &mut crates,
                &mut entry_files,
            );
        }
    }

    Ok((crates, entry_files))
}

#[derive(Debug, Default)]
struct ParsedPyproject {
    source_dirs: Vec<String>,
    uv_workspace_members: Vec<String>,
    uv_workspace_exclude: Vec<String>,
}

fn parse_pyproject_toml(content: &str) -> ParsedPyproject {
    let mut out = ParsedPyproject::default();
    let mut section = String::new();
    let mut pending_array: Option<(&str, String, isize)> = None;

    let mut push_dir = |d: String| {
        let clean = d.trim().replace('\\', "/");
        let trimmed = clean.trim_matches('/').to_string();
        if !out.source_dirs.contains(&trimmed) {
            out.source_dirs.push(trimmed);
        }
    };

    for raw_line in content.lines() {
        let clean = strip_toml_line_comment(raw_line).trim();
        if clean.is_empty() {
            continue;
        }

        if let Some((tag, mut buf, mut depth)) = pending_array.take() {
            buf.push(' ');
            buf.push_str(clean);
            depth += count_unquoted_brackets(clean);
            if depth <= 0 {
                let items = extract_toml_array_strings(&buf);
                match tag {
                    "uv.members" => out.uv_workspace_members.extend(items),
                    "uv.exclude" => out.uv_workspace_exclude.extend(items),
                    "source_dirs" => {
                        for item in items {
                            push_dir(item);
                        }
                    }
                    "hatch.packages" => {
                        for item in items {
                            let norm = item.trim().replace('\\', "/");
                            let (parent, _) = split_parent_and_name(norm.trim_matches('/'));
                            push_dir(parent.to_string());
                        }
                    }
                    _ => {}
                }
            } else {
                pending_array = Some((tag, buf, depth));
            }
            continue;
        }

        if clean.starts_with('[') && clean.ends_with(']') {
            let inner = clean
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim();
            section = inner.to_string();
            continue;
        }

        let Some((raw_k, raw_v)) = clean.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().trim_matches('"').trim_matches('\'');
        let val = raw_v.trim();

        match section.as_str() {
            "tool.setuptools.packages.find" if key == "where" => {
                if val.starts_with('[') {
                    let depth = count_unquoted_brackets(val);
                    if depth <= 0 {
                        for item in extract_toml_array_strings(val) {
                            push_dir(item);
                        }
                    } else {
                        pending_array = Some(("source_dirs", val.to_string(), depth));
                    }
                } else if let Some(s) = parse_toml_quoted_string(val) {
                    push_dir(s);
                }
            }
            "tool.setuptools.package-dir" if key.is_empty() => {
                if let Some(s) = parse_toml_quoted_string(val) {
                    push_dir(s);
                }
            }
            "tool.poetry.packages" if key == "from" => {
                if let Some(s) = parse_toml_quoted_string(val) {
                    push_dir(s);
                }
            }
            "tool.maturin" if key == "python-source" => {
                if let Some(s) = parse_toml_quoted_string(val) {
                    push_dir(s);
                }
            }
            "tool.pytest.ini_options" if key == "pythonpath" => {
                if val.starts_with('[') {
                    let depth = count_unquoted_brackets(val);
                    if depth <= 0 {
                        for item in extract_toml_array_strings(val) {
                            push_dir(item);
                        }
                    } else {
                        pending_array = Some(("source_dirs", val.to_string(), depth));
                    }
                } else if let Some(s) = parse_toml_quoted_string(val) {
                    push_dir(s);
                }
            }
            "tool.hatch.build.targets.wheel" | "tool.hatch.build" => {
                if key == "packages" && val.starts_with('[') {
                    let depth = count_unquoted_brackets(val);
                    if depth <= 0 {
                        for item in extract_toml_array_strings(val) {
                            let norm = item.trim().replace('\\', "/");
                            let (parent, _) = split_parent_and_name(norm.trim_matches('/'));
                            push_dir(parent.to_string());
                        }
                    } else {
                        pending_array = Some(("hatch.packages", val.to_string(), depth));
                    }
                } else if key == "sources" && val.starts_with('[') {
                    let depth = count_unquoted_brackets(val);
                    if depth <= 0 {
                        for item in extract_toml_array_strings(val) {
                            push_dir(item);
                        }
                    } else {
                        pending_array = Some(("source_dirs", val.to_string(), depth));
                    }
                }
            }
            "tool.uv.workspace" if (key == "members" || key == "exclude") && val.starts_with('[') =>
            {
                let depth = count_unquoted_brackets(val);
                let tag = if key == "members" {
                    "uv.members"
                } else {
                    "uv.exclude"
                };
                if depth <= 0 {
                    let items = extract_toml_array_strings(val);
                    if key == "members" {
                        out.uv_workspace_members.extend(items);
                    } else {
                        out.uv_workspace_exclude.extend(items);
                    }
                } else {
                    pending_array = Some((tag, val.to_string(), depth));
                }
            }
            _ => {}
        }
    }

    out
}

fn load_python_configs(
    resolved_root: &Path,
    files: &[DiscoveredFile],
) -> Result<(Vec<PythonProjectScope>, Vec<String>), WalkError> {
    let mut candidate_dirs: BTreeSet<String> = BTreeSet::new();
    candidate_dirs.insert(String::new());

    let mut has_py_under_dir: BTreeSet<String> = BTreeSet::new();
    for f in files {
        if f.language == Language::Python {
            let (mut cur, _) = split_parent_and_name(&f.rel_path);
            while !cur.is_empty() {
                has_py_under_dir.insert(cur.to_string());
                if candidate_dirs.len() < MAX_CONFIG_ANCESTOR_DIRS {
                    candidate_dirs.insert(cur.to_string());
                }
                let (parent, _) = split_parent_and_name(cur);
                cur = parent;
            }
        }
    }

    let mut queue: Vec<String> = candidate_dirs.into_iter().collect();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut scopes: Vec<PythonProjectScope> = Vec::new();
    let mut explicit_roots: Vec<String> = Vec::new();

    while let Some(dir) = queue.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        let pyproj_rel = if dir.is_empty() {
            "pyproject.toml".to_string()
        } else {
            format!("{dir}/pyproject.toml")
        };
        let Some(text) = read_optional_config_text(resolved_root, &pyproj_rel)? else {
            continue;
        };
        let parsed = parse_pyproject_toml(&text);

        if !parsed.uv_workspace_members.is_empty() {
            let uv_dirs = expand_workspace_globs(
                resolved_root,
                &parsed.uv_workspace_members,
                &parsed.uv_workspace_exclude,
            )?;
            for uv_dir in uv_dirs {
                if visited.len() < MAX_CONFIG_ANCESTOR_DIRS {
                    queue.push(uv_dir);
                }
            }
        }

        let mut proj_roots: Vec<String> = Vec::new();
        for sd in &parsed.source_dirs {
            let rel_sd = if sd.is_empty() || sd == "." {
                ""
            } else {
                sd.as_str()
            };
            if let Some(norm) = join_and_normalize_within_root(&dir, rel_sd) {
                if !proj_roots.contains(&norm) {
                    proj_roots.push(norm.clone());
                }
                if !explicit_roots.contains(&norm) {
                    explicit_roots.push(norm);
                }
            }
        }

        // Standard PEP 621 `src/` convention when `<dir>/pyproject.toml` exists and `<dir>/src` has Python files.
        let default_src = if dir.is_empty() {
            "src".to_string()
        } else {
            format!("{dir}/src")
        };
        if has_py_under_dir.contains(&default_src) {
            if !proj_roots.contains(&default_src) {
                proj_roots.push(default_src.clone());
            }
            if !explicit_roots.contains(&default_src) {
                explicit_roots.push(default_src);
            }
        }

        if !proj_roots.is_empty() {
            scopes.push(PythonProjectScope {
                scope_dir: dir,
                source_roots: proj_roots,
            });
        }
    }

    Ok((scopes, explicit_roots))
}

fn read_go_module_name(resolved_root: &Path) -> Result<Option<String>, WalkError> {
    let Some(text) = read_optional_config_text(resolved_root, "go.mod")? else {
        return Ok(None);
    };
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
                    return Ok(Some(mod_name.to_string()));
                }
            }
        }
    }
    Ok(None)
}

/// Classification of an [`ImportSpec`] that did not resolve to a local project file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnresolvedKind {
    /// Third-party package or standard library import normalized to its top-level package name.
    External { package: String },
    /// Local/relative/alias import that failed to resolve to any discovered project file.
    UnresolvedLocal,
}

/// Deterministically classify an unresolved [`ImportSpec`] as either an external/stdlib package
/// dependency (normalized to its top-level package name) or a broken/unresolved local import.
pub fn classify_unresolved_import(language: Language, spec: &ImportSpec) -> UnresolvedKind {
    let raw = spec.raw.trim();
    match &spec.kind {
        ImportKind::JsModule => {
            if raw.is_empty()
                || raw == "."
                || raw == ".."
                || raw.starts_with("./")
                || raw.starts_with("../")
                || raw.starts_with('/')
                || raw.starts_with("@/")
                || raw.starts_with("~/")
                || raw.starts_with('#')
            {
                return UnresolvedKind::UnresolvedLocal;
            }
            let clean = raw.split(['?', '#']).next().unwrap_or("").trim();
            if clean.is_empty() {
                return UnresolvedKind::UnresolvedLocal;
            }
            if clean.starts_with("node:")
                || clean.starts_with("bun:")
                || clean.starts_with("deno:")
            {
                let pkg = clean.split('/').next().unwrap_or(clean);
                return UnresolvedKind::External {
                    package: pkg.to_string(),
                };
            }
            if clean.starts_with('@') {
                let mut parts = clean.split('/');
                let scope = parts.next().unwrap_or("");
                let name = parts.next().unwrap_or("");
                if !scope.is_empty() && !name.is_empty() {
                    return UnresolvedKind::External {
                        package: format!("{scope}/{name}"),
                    };
                }
                return UnresolvedKind::UnresolvedLocal;
            }
            let pkg = clean.split('/').next().unwrap_or(clean);
            if pkg.is_empty() {
                UnresolvedKind::UnresolvedLocal
            } else {
                UnresolvedKind::External {
                    package: pkg.to_string(),
                }
            }
        }
        ImportKind::RustMod { .. } => UnresolvedKind::UnresolvedLocal,
        ImportKind::RustUse => {
            let cleaned = raw.trim_start_matches("::");
            let root = cleaned.split("::").next().unwrap_or("");
            if root.is_empty() || matches!(root, "crate" | "super" | "self") {
                UnresolvedKind::UnresolvedLocal
            } else {
                UnresolvedKind::External {
                    package: root.to_string(),
                }
            }
        }
        ImportKind::PythonFrom { level } => {
            if *level > 0 {
                UnresolvedKind::UnresolvedLocal
            } else {
                classify_python_external(raw)
            }
        }
        ImportKind::PythonImport => classify_python_external(raw),
        ImportKind::GoImport => {
            if raw.is_empty()
                || raw == "."
                || raw == ".."
                || raw.starts_with("./")
                || raw.starts_with("../")
                || raw.starts_with('/')
            {
                return UnresolvedKind::UnresolvedLocal;
            }
            UnresolvedKind::External {
                package: normalize_go_external_package(raw),
            }
        }
        ImportKind::RelativeOrPath => {
            if matches!(language, Language::C | Language::Cpp | Language::ObjC) {
                return UnresolvedKind::UnresolvedLocal;
            }
            if raw.is_empty()
                || raw == "."
                || raw == ".."
                || raw.starts_with("./")
                || raw.starts_with("../")
                || raw.starts_with('/')
            {
                return UnresolvedKind::UnresolvedLocal;
            }
            match language {
                Language::Dart => {
                    if raw.starts_with("dart:") {
                        UnresolvedKind::External {
                            package: raw.to_string(),
                        }
                    } else if let Some(rest) = raw.strip_prefix("package:") {
                        let pkg = rest.split('/').next().unwrap_or("");
                        if pkg.is_empty() {
                            UnresolvedKind::UnresolvedLocal
                        } else {
                            UnresolvedKind::External {
                                package: pkg.to_string(),
                            }
                        }
                    } else {
                        UnresolvedKind::UnresolvedLocal
                    }
                }
                Language::Zig => {
                    if !raw.contains('/') && !raw.ends_with(".zig") {
                        UnresolvedKind::External {
                            package: raw.to_string(),
                        }
                    } else {
                        UnresolvedKind::UnresolvedLocal
                    }
                }
                Language::Ruby => {
                    if raw.ends_with(".rb") {
                        UnresolvedKind::UnresolvedLocal
                    } else {
                        let pkg = raw.split('/').next().unwrap_or("");
                        if pkg.is_empty() {
                            UnresolvedKind::UnresolvedLocal
                        } else {
                            UnresolvedKind::External {
                                package: pkg.to_string(),
                            }
                        }
                    }
                }
                Language::Lua => {
                    if raw.ends_with(".lua") || raw.contains('/') {
                        UnresolvedKind::UnresolvedLocal
                    } else {
                        let pkg = raw.split('.').next().unwrap_or("");
                        if pkg.is_empty() {
                            UnresolvedKind::UnresolvedLocal
                        } else {
                            UnresolvedKind::External {
                                package: pkg.to_string(),
                            }
                        }
                    }
                }
                Language::Terraform => {
                    if raw.contains("://") || raw.starts_with("git::") || raw.contains('/') {
                        UnresolvedKind::External {
                            package: raw.to_string(),
                        }
                    } else {
                        UnresolvedKind::UnresolvedLocal
                    }
                }
                _ => UnresolvedKind::UnresolvedLocal,
            }
        }
        ImportKind::Namespace => {
            if raw.is_empty() {
                return UnresolvedKind::UnresolvedLocal;
            }
            match language {
                Language::Php => {
                    let pkg = raw.trim_start_matches('\\').split('\\').next().unwrap_or("");
                    if pkg.is_empty() {
                        UnresolvedKind::UnresolvedLocal
                    } else {
                        UnresolvedKind::External {
                            package: pkg.to_string(),
                        }
                    }
                }
                Language::Java | Language::Kotlin | Language::Scala => {
                    let segs: Vec<&str> = raw.split('.').filter(|s| !s.is_empty()).collect();
                    if segs.is_empty() {
                        UnresolvedKind::UnresolvedLocal
                    } else if segs.len() >= 2
                        && matches!(
                            segs[0],
                            "com"
                                | "org"
                                | "io"
                                | "net"
                                | "dev"
                                | "me"
                                | "co"
                                | "edu"
                                | "gov"
                                | "java"
                                | "javax"
                                | "jakarta"
                                | "kotlin"
                                | "scala"
                        )
                    {
                        UnresolvedKind::External {
                            package: format!("{}.{}", segs[0], segs[1]),
                        }
                    } else {
                        UnresolvedKind::External {
                            package: segs[0].to_string(),
                        }
                    }
                }
                _ => {
                    let pkg = raw.split('.').next().unwrap_or("");
                    if pkg.is_empty() {
                        UnresolvedKind::UnresolvedLocal
                    } else {
                        UnresolvedKind::External {
                            package: pkg.to_string(),
                        }
                    }
                }
            }
        }
    }
}

fn classify_python_external(raw: &str) -> UnresolvedKind {
    if raw.is_empty() || raw.starts_with('.') {
        return UnresolvedKind::UnresolvedLocal;
    }
    let top = raw.split('.').next().unwrap_or("");
    if top.is_empty() {
        UnresolvedKind::UnresolvedLocal
    } else {
        UnresolvedKind::External {
            package: top.to_string(),
        }
    }
}

fn normalize_go_external_package(raw: &str) -> String {
    let segs: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return raw.to_string();
    }
    if segs[0].contains('.') {
        let take_n = if matches!(
            segs[0],
            "github.com" | "gitlab.com" | "bitbucket.org" | "codeberg.org" | "sr.ht"
        ) || (segs[0] == "golang.org" && segs.get(1) == Some(&"x"))
        {
            segs.len().min(3)
        } else {
            segs.len().min(2)
        };
        segs[..take_n].join("/")
    } else {
        // Go stdlib packages (e.g. `fmt`, `net/http`, `encoding/json`) retain their canonical path.
        segs.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static RESOLVE_TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = RESOLVE_TEST_SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crew_graph_resolve_{label}_{}_{}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(full, content).expect("write test file");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_discovered(paths: &[(&str, Language)]) -> Vec<DiscoveredFile> {
        paths
            .iter()
            .map(|(p, lang)| DiscoveredFile {
                rel_path: (*p).to_string(),
                mtime_secs: 1,
                size_bytes: 16,
                language: *lang,
            })
            .collect()
    }

    #[test]
    fn strip_jsonc_preserves_strings_and_strips_comments_and_trailing_commas() {
        let raw = r#"{
            // line comment with "quotes"
            "compilerOptions": {
                /* block comment
                   spanning lines */
                "baseUrl": ".", // inline comment after comma
                "paths": {
                    "@core/*": [
                        "packages/core/src/*", // trailing comma before comment
                    ], /* trailing comma before block comment */
                },
                "urlLiteral": "https://example.com/*not_a_comment*/ // still string,]",
                "escapedQuote": "a \" // not comment \" b",
            },
        }"#;
        let stripped = strip_jsonc(raw);
        let parsed = parse_json(&stripped).expect("stripped JSONC must parse cleanly");
        let comp = parsed.get("compilerOptions").expect("compilerOptions");
        assert_eq!(comp.get("baseUrl").and_then(JsonVal::as_str), Some("."));
        assert_eq!(
            comp.get("urlLiteral").and_then(JsonVal::as_str),
            Some("https://example.com/*not_a_comment*/ // still string,]")
        );
        assert_eq!(
            comp.get("escapedQuote").and_then(JsonVal::as_str),
            Some("a \" // not comment \" b")
        );
    }

    #[test]
    fn resolves_tsconfig_paths_baseurl_and_node_workspaces() {
        let tmp = TempDir::new("ts-workspaces");
        tmp.write(
            "tsconfig.json",
            r#"{
                // Root monorepo tsconfig
                "compilerOptions": {
                    "baseUrl": ".",
                    "paths": {
                        "@core/*": ["packages/core/src/*"],
                    },
                },
            }"#,
        );
        tmp.write(
            "package.json",
            r#"{
                "name": "acme-monorepo",
                "workspaces": {
                    "packages": ["packages/*"]
                }
            }"#,
        );
        tmp.write(
            "packages/ui/package.json",
            r#"{
                "name": "@acme/ui",
                "main": "./dist/index.js",
                "exports": {
                    ".": {
                        "types": "./dist/index.d.ts",
                        "import": "./src/index.ts"
                    },
                    "./button": "./src/components/Button.tsx"
                }
            }"#,
        );
        tmp.write("packages/core/src/math.ts", "export const add = (a: number, b: number) => a + b;\n");
        tmp.write("packages/ui/src/index.ts", "export * from './components/Button';\n");
        tmp.write("packages/ui/src/components/Button.tsx", "export const Button = () => null;\n");
        tmp.write("src/local.ts", "export const localVal = 1;\n");
        tmp.write("apps/web/src/app.tsx", "export const App = () => null;\n");

        let files = mk_discovered(&[
            ("packages/core/src/math.ts", Language::TypeScript),
            ("packages/ui/src/index.ts", Language::TypeScript),
            ("packages/ui/src/components/Button.tsx", Language::TypeScript),
            ("src/local.ts", Language::TypeScript),
            ("apps/web/src/app.tsx", Language::TypeScript),
        ]);

        let resolver =
            LocalResolver::try_from_root_and_files(tmp.path(), &files).expect("load resolver");

        // 1. Wildcard `paths` alias (`@core/*` -> `packages/core/src/*`)
        assert_eq!(
            resolver.resolve_import(
                "apps/web/src/app.tsx",
                Language::TypeScript,
                &ImportSpec {
                    raw: "@core/math".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec!["add".to_string()],
                    line: 1,
                }
            ),
            vec!["packages/core/src/math.ts"]
        );

        // 2. Workspace package root import (`@acme/ui` -> `packages/ui/src/index.ts`)
        assert_eq!(
            resolver.resolve_import(
                "apps/web/src/app.tsx",
                Language::TypeScript,
                &ImportSpec {
                    raw: "@acme/ui".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec![],
                    line: 2,
                }
            ),
            vec!["packages/ui/src/index.ts"]
        );

        // 3. Workspace package subpath export (`@acme/ui/button` -> `packages/ui/src/components/Button.tsx`)
        assert_eq!(
            resolver.resolve_import(
                "apps/web/src/app.tsx",
                Language::TypeScript,
                &ImportSpec {
                    raw: "@acme/ui/button".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec!["Button".to_string()],
                    line: 3,
                }
            ),
            vec!["packages/ui/src/components/Button.tsx"]
        );

        // 4. Default `@/` fallback preserved when `paths` does not override `@/*`
        assert_eq!(
            resolver.resolve_import(
                "apps/web/src/app.tsx",
                Language::TypeScript,
                &ImportSpec {
                    raw: "@/local".to_string(),
                    kind: ImportKind::JsModule,
                    symbols: vec![],
                    line: 4,
                }
            ),
            vec!["src/local.ts"]
        );
    }

    #[test]
    fn resolves_cargo_workspace_cross_crate_uses_and_python_src_layout() {
        let tmp = TempDir::new("cargo-py-workspaces");
        tmp.write(
            "Cargo.toml",
            r#"
[workspace]
resolver = "2"
members = [
    "crates/*", # glob members
    "bins/cli",
]
"#,
        );
        tmp.write(
            "crates/core-types/Cargo.toml",
            r#"
[package]
name = "core-types"
version = "0.1.0"
"#,
        );
        tmp.write("crates/core-types/src/lib.rs", "pub mod model;\n");
        tmp.write("crates/core-types/src/model.rs", "pub struct Id(pub u64);\n");

        tmp.write(
            "crates/engine/Cargo.toml",
            r#"
[package]
name = "crew-engine"
version = "0.1.0"

[lib]
path = "src/custom_entry.rs"
"#,
        );
        tmp.write("crates/engine/src/custom_entry.rs", "pub fn boot() {}\n");
        tmp.write("bins/cli/Cargo.toml", "[package]\nname = \"cli\"\n");
        tmp.write("bins/cli/src/main.rs", "fn main() {}\n");

        tmp.write(
            "pyproject.toml",
            r#"
[project]
name = "demo-py"
version = "0.1.0"
"#,
        );
        tmp.write("src/demo_pkg/__init__.py", "");
        tmp.write("src/demo_pkg/service.py", "def serve(): return 1\n");
        tmp.write("tests/test_service.py", "from demo_pkg.service import serve\n");

        let files = mk_discovered(&[
            ("crates/core-types/src/lib.rs", Language::Rust),
            ("crates/core-types/src/model.rs", Language::Rust),
            ("crates/engine/src/custom_entry.rs", Language::Rust),
            ("bins/cli/src/main.rs", Language::Rust),
            ("src/demo_pkg/__init__.py", Language::Python),
            ("src/demo_pkg/service.py", Language::Python),
            ("tests/test_service.py", Language::Python),
        ]);

        let resolver =
            LocalResolver::try_from_root_and_files(tmp.path(), &files).expect("load resolver");

        // Hyphenated member crate `core-types` imported as `use core_types::model::Id;`
        assert_eq!(
            resolver.resolve_import(
                "bins/cli/src/main.rs",
                Language::Rust,
                &ImportSpec {
                    raw: "core_types::model::Id".to_string(),
                    kind: ImportKind::RustUse,
                    symbols: vec!["Id".to_string()],
                    line: 1,
                }
            ),
            vec!["crates/core-types/src/model.rs"]
        );

        // Custom `[lib] path = "src/custom_entry.rs"`
        assert_eq!(
            resolver.resolve_import(
                "bins/cli/src/main.rs",
                Language::Rust,
                &ImportSpec {
                    raw: "crew_engine::boot".to_string(),
                    kind: ImportKind::RustUse,
                    symbols: vec!["boot".to_string()],
                    line: 2,
                }
            ),
            vec!["crates/engine/src/custom_entry.rs"]
        );

        // Unknown external Rust crate still returns empty
        assert!(resolver
            .resolve_import(
                "bins/cli/src/main.rs",
                Language::Rust,
                &ImportSpec {
                    raw: "serde::Serialize".to_string(),
                    kind: ImportKind::RustUse,
                    symbols: vec!["Serialize".to_string()],
                    line: 3,
                }
            )
            .is_empty());

        // Python `src/` layout resolution (`from demo_pkg.service import serve`)
        assert_eq!(
            resolver.resolve_import(
                "tests/test_service.py",
                Language::Python,
                &ImportSpec {
                    raw: "demo_pkg.service".to_string(),
                    kind: ImportKind::PythonFrom { level: 0 },
                    symbols: vec!["serve".to_string()],
                    line: 1,
                }
            ),
            vec!["src/demo_pkg/service.py"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_config_files_pointing_outside_root() {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new("outside-cfg");
        outside.write(
            "evil-tsconfig.json",
            r#"{"compilerOptions":{"paths":{"@evil/*":["src/*"]}}}"#,
        );
        outside.write("evil-package.json", r#"{"name":"evil","workspaces":["packages/*"]}"#);
        outside.write("evil-Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");

        for cfg_name in &["tsconfig.json", "package.json", "Cargo.toml"] {
            let repo = TempDir::new("repo-symlink-cfg");
            repo.write("src/index.ts", "export const x = 1;\n");
            let target_outside = match *cfg_name {
                "tsconfig.json" => outside.path().join("evil-tsconfig.json"),
                "package.json" => outside.path().join("evil-package.json"),
                _ => outside.path().join("evil-Cargo.toml"),
            };
            symlink(&target_outside, repo.path().join(cfg_name)).expect("create config symlink");

            let files = mk_discovered(&[("src/index.ts", Language::TypeScript)]);
            let err = LocalResolver::try_from_root_and_files(repo.path(), &files).unwrap_err();
            assert!(
                matches!(err, WalkError::SymlinkRefused(_)),
                "expected SymlinkRefused for {cfg_name}, got {err:?}"
            );
        }
    }
}
