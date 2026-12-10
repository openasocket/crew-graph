// SPDX-License-Identifier: AGPL-3.0-only

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// Maximum code-portion size of any single scanned source file (`10 MiB`).
///
/// Pure-code files exceeding this limit are skipped with a structured diagnostic report;
/// files containing embedded data blobs (large string/base64/JSON/array/dict literals) are
/// stripped down to their code portions and indexed if the code portion fits within this limit
/// (up to [`MAX_EMBEDDED_DATA_FILE_BYTES`]).
pub const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// Maximum size of optional config / `.gitignore` files read during traversal (`1 MiB`).
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Hard in-memory ceiling when inspecting an oversized source file for embedded data (`64 MiB`).
pub const MAX_EMBEDDED_DATA_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum interior byte length for a string literal or pure-data `[...]`/`{...}` block to be
/// treated as embedded data and stripped prior to code/dataflow scanning (`4 KiB`).
pub const EMBEDDED_DATA_BLOB_MIN_BYTES: usize = 4096;

/// Maximum number of detailed [`OversizedFileReport`] entries retained in [`WalkStats`].
pub const MAX_OVERSIZED_REPORTS: usize = 64;

/// Maximum number of source files indexed per project root (`25,000`).
pub const MAX_FILES: usize = 25_000;

/// Maximum directory recursion depth relative to project root.
pub const MAX_DEPTH: usize = 64;

/// Maximum total byte budget of discovered files per walk (`256 MiB`).
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// Default wall-clock traversal budget in milliseconds (`30s`).
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// Directories unconditionally skipped during project traversal.
pub const IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "dist",
    "build",
    "coverage",
    "target",
    "vendor",
    ".next",
    ".turbo",
    "__pycache__",
    ".local",
    ".maestro",
    ".ai-audit",
    ".sloptimize",
    ".crew",
    ".propellerhead-graph",
    "rustygraphify-out",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".grok",
    ".worktrees",
    "worktrees",
];

#[cfg(target_os = "macos")]
const DARWIN_SYSTEM_SYMLINKS: &[&str] = &["/var", "/tmp", "/etc"];

/// Supported source and boundary specification languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Language {
    JavaScript,
    TypeScript,
    Vue,
    Svelte,
    Astro,
    Rust,
    Python,
    Go,
    Java,
    Kotlin,
    Scala,
    C,
    Cpp,
    ObjC,
    CSharp,
    Ruby,
    Php,
    Swift,
    Dart,
    Elixir,
    Zig,
    Lua,
    Shell,
    Protobuf,
    Terraform,
}

impl Language {
    /// Stable lowercase identifier used in `.crew/graph.json` and `stats`.
    pub fn as_str(self) -> &'static str {
        match self {
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::Vue => "vue",
            Language::Svelte => "svelte",
            Language::Astro => "astro",
            Language::Rust => "rust",
            Language::Python => "python",
            Language::Go => "go",
            Language::Java => "java",
            Language::Kotlin => "kotlin",
            Language::Scala => "scala",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::ObjC => "objc",
            Language::CSharp => "csharp",
            Language::Ruby => "ruby",
            Language::Php => "php",
            Language::Swift => "swift",
            Language::Dart => "dart",
            Language::Elixir => "elixir",
            Language::Zig => "zig",
            Language::Lua => "lua",
            Language::Shell => "shell",
            Language::Protobuf => "protobuf",
            Language::Terraform => "terraform",
        }
    }

    /// Parse a canonical language identifier back into [`Language`].
    pub fn from_id(id: &str) -> Option<Language> {
        match id {
            "javascript" => Some(Language::JavaScript),
            "typescript" => Some(Language::TypeScript),
            "vue" => Some(Language::Vue),
            "svelte" => Some(Language::Svelte),
            "astro" => Some(Language::Astro),
            "rust" => Some(Language::Rust),
            "python" => Some(Language::Python),
            "go" => Some(Language::Go),
            "java" => Some(Language::Java),
            "kotlin" => Some(Language::Kotlin),
            "scala" => Some(Language::Scala),
            "c" => Some(Language::C),
            "cpp" => Some(Language::Cpp),
            "objc" => Some(Language::ObjC),
            "csharp" => Some(Language::CSharp),
            "ruby" => Some(Language::Ruby),
            "php" => Some(Language::Php),
            "swift" => Some(Language::Swift),
            "dart" => Some(Language::Dart),
            "elixir" => Some(Language::Elixir),
            "zig" => Some(Language::Zig),
            "lua" => Some(Language::Lua),
            "shell" => Some(Language::Shell),
            "protobuf" => Some(Language::Protobuf),
            "terraform" => Some(Language::Terraform),
            _ => None,
        }
    }

    /// Detect language from a file path extension (case-insensitive except `.C` ambiguity).
    pub fn from_path(path: &Path) -> Option<Language> {
        let ext = path.extension()?.to_str()?;
        Self::from_extension(ext)
    }

    /// Detect language from a bare extension string (without leading `.`).
    pub fn from_extension(ext: &str) -> Option<Language> {
        let lower = ext.to_ascii_lowercase();
        match lower.as_str() {
            "js" | "cjs" | "mjs" | "jsx" => Some(Language::JavaScript),
            "ts" | "tsx" | "mts" | "cts" => Some(Language::TypeScript),
            "vue" => Some(Language::Vue),
            "svelte" => Some(Language::Svelte),
            "astro" => Some(Language::Astro),
            "rs" => Some(Language::Rust),
            "py" | "pyi" => Some(Language::Python),
            "go" => Some(Language::Go),
            "java" => Some(Language::Java),
            "kt" | "kts" => Some(Language::Kotlin),
            "scala" | "sc" => Some(Language::Scala),
            "c" | "h" => Some(Language::C),
            "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => Some(Language::Cpp),
            "m" | "mm" => Some(Language::ObjC),
            "cs" => Some(Language::CSharp),
            "rb" => Some(Language::Ruby),
            "php" => Some(Language::Php),
            "swift" => Some(Language::Swift),
            "dart" => Some(Language::Dart),
            "ex" | "exs" => Some(Language::Elixir),
            "zig" => Some(Language::Zig),
            "lua" => Some(Language::Lua),
            "sh" | "bash" | "zsh" => Some(Language::Shell),
            "proto" => Some(Language::Protobuf),
            "tf" => Some(Language::Terraform),
            _ => None,
        }
    }
}

/// Errors returned by symlink-safe filesystem traversal and bounded file reads.
#[derive(Debug)]
pub enum WalkError {
    InvalidPath(String),
    PathTraversal(String),
    SymlinkRefused(PathBuf),
    NotADirectory(PathBuf),
    NotARegularFile(PathBuf),
    FileTooLarge { path: PathBuf, size: u64, max: u64 },
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalkError::InvalidPath(msg) => write!(f, "invalid path: {msg}"),
            WalkError::PathTraversal(msg) => write!(f, "refusing path traversal outside root: {msg}"),
            WalkError::SymlinkRefused(p) => write!(f, "refusing symlink path: {}", p.display()),
            WalkError::NotADirectory(p) => write!(f, "expected directory: {}", p.display()),
            WalkError::NotARegularFile(p) => write!(f, "expected regular file: {}", p.display()),
            WalkError::FileTooLarge { path, size, max } => {
                write!(
                    f,
                    "file exceeds maximum size ({size} > {max} bytes): {}",
                    path.display()
                )
            }
            WalkError::Io { path, source } => {
                write!(f, "filesystem error at {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for WalkError {}

/// Configurable resource limits for directory traversal.
#[derive(Debug, Clone, Copy)]
pub struct WalkLimits {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_depth: usize,
    pub max_total_bytes: u64,
    pub timeout_ms: u64,
}

impl Default for WalkLimits {
    fn default() -> Self {
        Self {
            max_files: MAX_FILES,
            max_file_bytes: MAX_FILE_BYTES,
            max_depth: MAX_DEPTH,
            max_total_bytes: MAX_TOTAL_BYTES,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

/// Metadata recorded per discovered source file for incremental `(mtime_secs, size_bytes)` caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFile {
    pub rel_path: String,
    pub mtime_secs: u64,
    pub size_bytes: u64,
    pub language: Language,
}

/// Detailed analysis of a source file skipped due to exceeding `max_file_bytes` (or containing
/// unindexable binary/minified content), surfaced in CLI warnings and persisted graph stats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OversizedFileReport {
    pub file: String,
    pub size_bytes: u64,
    pub limit_bytes: u64,
    pub lines: usize,
    pub classification: String,
    pub code_bytes: u64,
    pub data_bytes: u64,
    pub code_pct: u8,
    pub data_pct: u8,
    pub reason: String,
    pub hint: String,
}

/// Result of analyzing and stripping embedded data blobs (`>= 4 KiB` string/base64/fixture
/// literals and pure-data array/object/dict tables) from a source file while preserving exact
/// 1-based line numbers.
#[derive(Debug, Clone)]
pub struct EmbeddedDataStrip<'a> {
    pub code: Cow<'a, str>,
    pub lines: usize,
    pub total_bytes: u64,
    pub code_bytes: u64,
    pub data_bytes: u64,
    pub stripped_blobs: usize,
}

/// Diagnostic counters collected during a project walk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalkStats {
    pub skipped_symlinks: usize,
    pub skipped_ignored_dirs: usize,
    pub skipped_ignored_files: usize,
    pub skipped_unsupported: usize,
    pub skipped_oversized: usize,
    pub skipped_over_limit: usize,
    pub skipped_minified: usize,
    pub skipped_cycles: usize,
    pub skipped_depth: usize,
    pub stripped_embedded_data_files: usize,
    pub skipped_oversized_files: Vec<OversizedFileReport>,
    pub truncated_by_max_files: bool,
    pub truncated_by_timeout: bool,
    pub truncated_by_bytes: bool,
}

/// Complete deterministic result of walking a project root.
#[derive(Debug, Clone)]
pub struct WalkResult {
    pub root: PathBuf,
    pub files: Vec<DiscoveredFile>,
    pub stats: WalkStats,
}

impl WalkResult {
    /// Deterministic sorted per-language node counts (`language_id -> file_count`).
    pub fn language_counts(&self) -> BTreeMap<String, usize> {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for f in &self.files {
            *counts.entry(f.language.as_str().to_string()).or_insert(0) += 1;
        }
        counts
    }
}

/// Deterministic multi-language test-file classifier based on normalized project-relative path.
///
/// Matches standard test directory conventions (`tests/`, `__tests__/`, `spec/`, `specs/`, `test/`)
/// and filename conventions (`*_test.*`, `*.test.*`, `*.spec.*`, `test_*.*`, `*Test.java`,
/// `*Tests.java`, `*Test.kt`, `*Tests.cs`, `*Test.cs`, `*Spec.scala`, `*Test.scala`,
/// `*Tests.swift`, `*Test.php`, `*_spec.rb`).
pub fn is_test_path(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/");
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let Some((&file_name, dir_segments)) = segments.split_last() else {
        return false;
    };

    for &seg in dir_segments {
        let lower = seg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "tests" | "__tests__" | "spec" | "specs" | "test"
        ) {
            return true;
        }
    }

    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) => (s, e),
        None => (file_name, ""),
    };
    let stem_lower = stem.to_ascii_lowercase();
    let ext_lower = ext.to_ascii_lowercase();

    if stem_lower.ends_with("_test")
        || stem_lower.ends_with(".test")
        || stem_lower.ends_with(".spec")
        || stem_lower.starts_with("test_")
        || (stem_lower.ends_with("_spec") && ext_lower == "rb")
        || stem_lower.ends_with("_spec")
    {
        return true;
    }

    match ext_lower.as_str() {
        "java" => stem.ends_with("Test") || stem.ends_with("Tests"),
        "kt" | "kts" => stem.ends_with("Test") || stem.ends_with("Tests"),
        "cs" => stem.ends_with("Tests") || stem.ends_with("Test"),
        "scala" => stem.ends_with("Spec") || stem.ends_with("Test"),
        "swift" => stem.ends_with("Tests") || stem.ends_with("Test"),
        "php" => stem.ends_with("Test"),
        _ => false,
    }
}

/// Resolve a path to an absolute lexical path without calling `canonicalize()` (preserving symlinks
/// so ancestor checks detect and refuse them).
pub fn normalize_lexical_abs(path: &Path) -> Result<PathBuf, WalkError> {
    let raw = path.as_os_str().to_string_lossy();
    if raw.is_empty() || raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(WalkError::InvalidPath(raw.into_owned()));
    }

    let base = if path.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir().map_err(|source| WalkError::Io {
            path: PathBuf::from("."),
            source,
        })?
    };

    let combined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                // Do not pop past filesystem root.
                let can_pop = normalized
                    .components()
                    .next_back()
                    .map(|c| matches!(c, Component::Normal(_)))
                    .unwrap_or(false);
                if can_pop {
                    normalized.pop();
                }
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }

    if normalized.as_os_str().is_empty() {
        return Err(WalkError::InvalidPath(raw.into_owned()));
    }
    Ok(normalized)
}

/// Normalize and validate a relative path inside `--root`, rejecting absolute paths, NUL/CRLF,
/// `.` segments, and `..` traversal outside `--root`.
pub fn normalize_rel_path(raw: &str) -> Result<String, WalkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(WalkError::InvalidPath(raw.to_string()));
    }

    let unified = trimmed.replace('\\', "/");
    let stripped = unified.strip_prefix("./").unwrap_or(&unified);
    if stripped.is_empty() || stripped == "." {
        return Err(WalkError::InvalidPath(raw.to_string()));
    }
    if stripped.starts_with('/') {
        return Err(WalkError::PathTraversal(raw.to_string()));
    }
    // Reject Windows drive prefix such as `C:/...`
    if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        return Err(WalkError::PathTraversal(raw.to_string()));
    }

    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(WalkError::PathTraversal(raw.to_string()));
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        return Err(WalkError::InvalidPath(raw.to_string()));
    }
    Ok(parts.join("/"))
}

/// Validate `--root` exists, is a directory, is not a symlink, and has no symlinked ancestors
/// (exempting macOS `/var`, `/tmp`, `/etc` root aliases only when strictly above `--root`).
pub fn validate_root_dir(root: &Path) -> Result<PathBuf, WalkError> {
    let resolved_root = normalize_lexical_abs(root)?;
    let mut current = PathBuf::new();

    for comp in resolved_root.components() {
        match comp {
            Component::Prefix(p) => current.push(p.as_os_str()),
            Component::RootDir => current.push(comp.as_os_str()),
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(seg) => {
                current.push(seg);
                let is_target = current == resolved_root;

                #[cfg(target_os = "macos")]
                if !is_target {
                    if let Some(cur_str) = current.to_str() {
                        if DARWIN_SYSTEM_SYMLINKS.contains(&cur_str) {
                            continue;
                        }
                    }
                }

                let meta = fs::symlink_metadata(&current).map_err(|source| WalkError::Io {
                    path: current.clone(),
                    source,
                })?;
                if meta.file_type().is_symlink() {
                    return Err(WalkError::SymlinkRefused(current));
                }
                if !meta.file_type().is_dir() {
                    return Err(WalkError::NotADirectory(current));
                }
            }
        }
    }

    let root_meta = fs::symlink_metadata(&resolved_root).map_err(|source| WalkError::Io {
        path: resolved_root.clone(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(WalkError::SymlinkRefused(resolved_root));
    }
    if !root_meta.file_type().is_dir() {
        return Err(WalkError::NotADirectory(resolved_root));
    }

    Ok(resolved_root)
}

/// Verify that `rel_path` resolves strictly inside `resolved_root` and that no existing ancestor
/// or leaf component from `resolved_root` to the target is a symlink.
pub fn verify_no_symlink_from_root(
    resolved_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, WalkError> {
    let clean_rel = normalize_rel_path(rel_path)?;
    let root_meta = fs::symlink_metadata(resolved_root).map_err(|source| WalkError::Io {
        path: resolved_root.to_path_buf(),
        source,
    })?;
    if root_meta.file_type().is_symlink() {
        return Err(WalkError::SymlinkRefused(resolved_root.to_path_buf()));
    }
    if !root_meta.file_type().is_dir() {
        return Err(WalkError::NotADirectory(resolved_root.to_path_buf()));
    }

    let segments: Vec<&str> = clean_rel.split('/').collect();
    let mut current = resolved_root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        current.push(seg);
        let is_last = idx + 1 == segments.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WalkError::SymlinkRefused(current));
                }
                if !is_last && !meta.file_type().is_dir() {
                    return Err(WalkError::NotADirectory(current));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Remaining components do not exist yet (e.g. pre-write check for a new file).
                for rest in &segments[idx + 1..] {
                    current.push(rest);
                }
                break;
            }
            Err(source) => {
                return Err(WalkError::Io {
                    path: current,
                    source,
                });
            }
        }
    }

    Ok(current)
}

/// Safely read a regular file inside `resolved_root` up to `max_bytes`, refusing symlinks,
/// ancestor symlinks, non-regular files, and TOCTOU inode swaps.
pub fn read_regular_file_bounded(
    resolved_root: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, WalkError> {
    let full_path = verify_no_symlink_from_root(resolved_root, rel_path)?;
    let lmeta = fs::symlink_metadata(&full_path).map_err(|source| WalkError::Io {
        path: full_path.clone(),
        source,
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(WalkError::SymlinkRefused(full_path));
    }
    if !lmeta.file_type().is_file() {
        return Err(WalkError::NotARegularFile(full_path));
    }
    if lmeta.len() > max_bytes {
        return Err(WalkError::FileTooLarge {
            path: full_path,
            size: lmeta.len(),
            max: max_bytes,
        });
    }

    let file = File::open(&full_path).map_err(|source| WalkError::Io {
        path: full_path.clone(),
        source,
    })?;
    let fmeta = file.metadata().map_err(|source| WalkError::Io {
        path: full_path.clone(),
        source,
    })?;
    if !fmeta.file_type().is_file() {
        return Err(WalkError::NotARegularFile(full_path));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(WalkError::SymlinkRefused(full_path));
        }
    }

    if fmeta.len() > max_bytes {
        return Err(WalkError::FileTooLarge {
            path: full_path,
            size: fmeta.len(),
            max: max_bytes,
        });
    }

    let cap = usize::try_from(fmeta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|source| WalkError::Io {
            path: full_path.clone(),
            source,
        })?;

    if (buf.len() as u64) > max_bytes {
        return Err(WalkError::FileTooLarge {
            path: full_path,
            size: buf.len() as u64,
            max: max_bytes,
        });
    }

    Ok(buf)
}

/// Returns `true` if `dir_name` is in [`IGNORED_DIRS`].
pub fn is_ignored_dir_name(dir_name: &str) -> bool {
    IGNORED_DIRS.contains(&dir_name)
}

/// Walk `root` with default [`WalkLimits`] (`MAX_FILES = 25_000`, `MAX_TOTAL_BYTES = 256 MiB`, `MAX_FILE_BYTES = 10 MiB`).
pub fn walk_project(root: &Path) -> Result<WalkResult, WalkError> {
    walk_project_with_limits(root, WalkLimits::default())
}

/// Maximum raw file size inspected in memory when checking whether an oversized file's code
/// portion fits within `max_file_bytes` after stripping embedded data.
pub fn max_embedded_probe_bytes(max_file_bytes: u64) -> u64 {
    let ceiling = MAX_EMBEDDED_DATA_FILE_BYTES.max(max_file_bytes);
    max_file_bytes
        .saturating_mul(6)
        .clamp(max_file_bytes, ceiling)
}

/// Heuristic detector for truly minified code buffers (intended to run AFTER embedded data blobs
/// have been stripped so single-line base64/SVG strings do not trigger false positives).
pub fn is_minified_source(src: &str) -> bool {
    if src.len() < 8192 {
        return false;
    }
    let mut line_count = 0usize;
    let mut max_line_len = 0usize;
    let mut sample_bytes = 0usize;
    for line in src.split('\n').take(256) {
        line_count += 1;
        let len = line.len();
        if len > max_line_len {
            max_line_len = len;
        }
        sample_bytes += len;
    }
    if line_count == 0 {
        return false;
    }
    // Truly minified bundles either average > 500 bytes/line or pack > 4 KiB into 1..=4 lines.
    (sample_bytes / line_count) > 500 || (line_count <= 4 && max_line_len > 4096)
}

fn count_lines_in_bytes(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let nl = bytes.iter().filter(|&&b| b == b'\n').count();
    if bytes.last() == Some(&b'\n') {
        nl
    } else {
        nl + 1
    }
}

fn has_slash_comments(lang: Language) -> bool {
    matches!(
        lang,
        Language::JavaScript
            | Language::TypeScript
            | Language::Vue
            | Language::Svelte
            | Language::Astro
            | Language::Rust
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
            | Language::Zig
            | Language::Php
            | Language::Protobuf
            | Language::Terraform
    )
}

fn has_hash_comments(lang: Language) -> bool {
    matches!(
        lang,
        Language::Python
            | Language::Ruby
            | Language::Shell
            | Language::Elixir
            | Language::Php
            | Language::Terraform
    )
}

fn has_single_quote_strings(lang: Language) -> bool {
    matches!(
        lang,
        Language::JavaScript
            | Language::TypeScript
            | Language::Vue
            | Language::Svelte
            | Language::Astro
            | Language::Python
            | Language::Ruby
            | Language::Php
            | Language::Lua
            | Language::Shell
            | Language::Dart
            | Language::Elixir
    )
}

fn has_triple_quotes(lang: Language) -> bool {
    matches!(
        lang,
        Language::Python | Language::Kotlin | Language::Scala | Language::Dart | Language::Elixir
    )
}

fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_ident_continue_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_data_literal_ident(word: &str) -> bool {
    matches!(
        word,
        "true" | "false" | "True" | "False" | "null" | "None" | "nil" | "undefined" | "NaN" | "Infinity"
    )
}

/// Analyze `src` in a single `O(N)` pass and strip embedded data blobs (`>= 4 KiB` string/base64/
/// fixture literals and pure-data `[...]` / `{...}` tables) while preserving exact 1-based line
/// numbers (`\n`). Returns `Cow::Borrowed(src)` with zero allocation when no data blobs qualify.
pub fn analyze_and_strip_embedded_data(src: &str, language: Language) -> EmbeddedDataStrip<'_> {
    let bytes = src.as_bytes();
    let total_bytes = bytes.len() as u64;
    let lines = count_lines_in_bytes(bytes);

    if bytes.len() < EMBEDDED_DATA_BLOB_MIN_BYTES {
        return EmbeddedDataStrip {
            code: Cow::Borrowed(src),
            lines,
            total_bytes,
            code_bytes: total_bytes,
            data_bytes: 0,
            stripped_blobs: 0,
        };
    }

    #[derive(Clone, Copy)]
    struct DataFrame {
        open_byte: u8,
        start_byte: usize,
        is_pure_data: bool,
        has_value_context: bool,
    }

    let slash_comments = has_slash_comments(language);
    let hash_comments = has_hash_comments(language);
    let dash_comments = language == Language::Lua;
    let single_quote_str = has_single_quote_strings(language);
    let triple_quote_str = has_triple_quotes(language);
    let js_template_str = matches!(
        language,
        Language::JavaScript
            | Language::TypeScript
            | Language::Vue
            | Language::Svelte
            | Language::Astro
    );
    let go_raw_str = language == Language::Go;
    let rust_raw_str = language == Language::Rust;

    let mut stack: Vec<DataFrame> = Vec::new();
    let mut raw_spans: Vec<(usize, usize)> = Vec::new();
    let mut prev_sig: u8 = 0;
    let mut prev_was_arrow = false;
    let mut prev_was_return = false;
    let mut prev_was_ident = false;

    let mut i = 0usize;
    let n = bytes.len();

    while i < n {
        let b = bytes[i];

        // Whitespace
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Comments (copied verbatim, ignored for pure-data classification)
        if slash_comments && b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if slash_comments && b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < n && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            continue;
        }
        if hash_comments && b == b'#' {
            i += 1;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if dash_comments && b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            if i + 1 < n && bytes[i] == b'[' && bytes[i + 1] == b'[' {
                i += 2;
                while i + 1 < n && !(bytes[i] == b']' && bytes[i + 1] == b']') {
                    i += 1;
                }
                i = (i + 2).min(n);
            } else {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            continue;
        }

        // Rust raw string literals: `r"..."`, `r#"..."#`, `br#"..."#`
        if rust_raw_str && (b == b'r' || (b == b'b' && i + 1 < n && bytes[i + 1] == b'r')) {
            let r_pos = if b == b'b' { i + 1 } else { i };
            let mut j = r_pos + 1;
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                let content_start = j + 1;
                j = content_start;
                let mut content_end = None;
                while j < n {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes && j + 1 + matched < n && bytes[j + 1 + matched] == b'#' {
                            matched += 1;
                        }
                        if matched == hashes {
                            content_end = Some(j);
                            j = j + 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                let end_pos = content_end.unwrap_or(n);
                if end_pos.saturating_sub(content_start) >= EMBEDDED_DATA_BLOB_MIN_BYTES {
                    raw_spans.push((content_start, end_pos));
                }
                prev_sig = b'"';
                prev_was_arrow = false;
                prev_was_return = false;
                prev_was_ident = false;
                i = j;
                continue;
            }
        }

        // Triple-quoted strings (`"""..."""` or `'''...'''`)
        if triple_quote_str
            && (b == b'"' || b == b'\'')
            && i + 2 < n
            && bytes[i + 1] == b
            && bytes[i + 2] == b
        {
            let q = b;
            let content_start = i + 3;
            let mut j = content_start;
            let mut content_end = None;
            while j < n {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(n);
                    continue;
                }
                if j + 2 < n && bytes[j] == q && bytes[j + 1] == q && bytes[j + 2] == q {
                    content_end = Some(j);
                    j += 3;
                    break;
                }
                j += 1;
            }
            let end_pos = content_end.unwrap_or(n);
            if end_pos.saturating_sub(content_start) >= EMBEDDED_DATA_BLOB_MIN_BYTES {
                raw_spans.push((content_start, end_pos));
            }
            prev_sig = q;
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i = j;
            continue;
        }

        // Standard double-quoted or single-quoted string literals
        if b == b'"' || (single_quote_str && b == b'\'') {
            let q = b;
            let content_start = i + 1;
            let mut j = content_start;
            let mut content_end = None;
            while j < n {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(n);
                    continue;
                }
                if bytes[j] == q {
                    content_end = Some(j);
                    j += 1;
                    break;
                }
                if bytes[j] == b'\n' && !matches!(language, Language::Php | Language::Shell) {
                    // Unterminated single-line string; bail safely without stripping.
                    content_end = None;
                    j += 1;
                    break;
                }
                j += 1;
            }
            if let Some(end_pos) = content_end {
                if end_pos.saturating_sub(content_start) >= EMBEDDED_DATA_BLOB_MIN_BYTES {
                    raw_spans.push((content_start, end_pos));
                }
            }
            prev_sig = q;
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i = j;
            continue;
        }

        // JS/TS template literals & Go raw backtick strings
        if b == b'`' && (js_template_str || go_raw_str) {
            let content_start = i + 1;
            let mut j = content_start;
            let mut content_end = None;
            let mut has_interpolation = false;
            while j < n {
                if js_template_str && bytes[j] == b'\\' {
                    j = (j + 2).min(n);
                    continue;
                }
                if js_template_str && bytes[j] == b'$' && j + 1 < n && bytes[j + 1] == b'{' {
                    has_interpolation = true;
                }
                if bytes[j] == b'`' {
                    content_end = Some(j);
                    j += 1;
                    break;
                }
                j += 1;
            }
            if let Some(end_pos) = content_end {
                if !has_interpolation
                    && end_pos.saturating_sub(content_start) >= EMBEDDED_DATA_BLOB_MIN_BYTES
                {
                    raw_spans.push((content_start, end_pos));
                }
            }
            if has_interpolation {
                if let Some(top) = stack.last_mut() {
                    top.is_pure_data = false;
                }
            }
            prev_sig = b'`';
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i = j;
            continue;
        }

        // Arrow `=>`
        if b == b'=' && i + 1 < n && bytes[i + 1] == b'>' {
            if let Some(top) = stack.last_mut() {
                top.is_pure_data = false;
            }
            prev_sig = b'>';
            prev_was_arrow = true;
            prev_was_return = false;
            prev_was_ident = false;
            i += 2;
            continue;
        }

        // Opening `[` or `{`
        if b == b'[' || b == b'{' {
            let has_value_context = !prev_was_arrow
                && (matches!(prev_sig, b'=' | b':' | b',' | b'[' | b'(') || prev_was_return);
            stack.push(DataFrame {
                open_byte: b,
                start_byte: i,
                is_pure_data: true,
                has_value_context,
            });
            prev_sig = b;
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i += 1;
            continue;
        }

        // Closing `]` or `}`
        if b == b']' || b == b'}' {
            let expected_open = if b == b']' { b'[' } else { b'{' };
            if stack.last().is_some_and(|f| f.open_byte == expected_open) {
                let frame = stack.pop().unwrap();
                if let Some(parent) = stack.last_mut() {
                    parent.is_pure_data &= frame.is_pure_data;
                }
                let content_start = frame.start_byte + 1;
                if frame.is_pure_data
                    && frame.has_value_context
                    && i.saturating_sub(content_start) >= EMBEDDED_DATA_BLOB_MIN_BYTES
                {
                    raw_spans.push((content_start, i));
                }
            } else if let Some(top) = stack.last_mut() {
                top.is_pure_data = false;
            }
            prev_sig = b;
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i += 1;
            continue;
        }

        // Numbers (`0x1f`, `123`, `3.14e-2`, `1_000`)
        if b.is_ascii_digit() {
            let mut j = i + 1;
            while j < n
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'.')
            {
                if (bytes[j] == b'e' || bytes[j] == b'E')
                    && j + 1 < n
                    && (bytes[j + 1] == b'+' || bytes[j + 1] == b'-')
                {
                    j += 2;
                    continue;
                }
                j += 1;
            }
            prev_sig = b'0';
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i = j;
            continue;
        }

        // Identifiers & keywords
        if is_ident_start_byte(b) {
            let start = i;
            let mut j = i + 1;
            while j < n && is_ident_continue_byte(bytes[j]) {
                j += 1;
            }
            let word = &src[start..j];
            if !stack.is_empty() && !is_data_literal_ident(word) {
                // Only allow plain object keys (`key: value`, not `ns::x`) inside pure-data frames.
                let mut k = j;
                while k < n && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                let is_object_key = k < n
                    && bytes[k] == b':'
                    && !(k + 1 < n && bytes[k + 1] == b':')
                    && stack.last().is_some_and(|f| f.open_byte == b'{');
                if !is_object_key {
                    if let Some(top) = stack.last_mut() {
                        top.is_pure_data = false;
                    }
                }
            }
            prev_was_return = word == "return";
            prev_was_arrow = false;
            prev_was_ident = true;
            prev_sig = b'a';
            i = j;
            continue;
        }

        // Function call `ident(` disqualifies pure data; standalone tuple `(1, 2)` is allowed.
        if b == b'(' {
            if prev_was_ident {
                if let Some(top) = stack.last_mut() {
                    top.is_pure_data = false;
                }
            }
            prev_sig = b'(';
            prev_was_arrow = false;
            prev_was_return = false;
            prev_was_ident = false;
            i += 1;
            continue;
        }

        // Punctuation allowed inside pure-data literals: `,`, `:`, `-`, `+`, `.`, `)`
        if !matches!(b, b',' | b':' | b'-' | b'+' | b'.' | b')') {
            if let Some(top) = stack.last_mut() {
                top.is_pure_data = false;
            }
        }
        // `::` path separator is code, not JSON/JS key separator.
        if b == b':' && i + 1 < n && bytes[i + 1] == b':' {
            if let Some(top) = stack.last_mut() {
                top.is_pure_data = false;
            }
        }

        prev_sig = b;
        prev_was_arrow = false;
        prev_was_return = false;
        prev_was_ident = false;
        i += 1;
    }

    if raw_spans.is_empty() {
        return EmbeddedDataStrip {
            code: Cow::Borrowed(src),
            lines,
            total_bytes,
            code_bytes: total_bytes,
            data_bytes: 0,
            stripped_blobs: 0,
        };
    }

    // Merge nested/overlapping spans (outer pure-data block subsumes inner string literals).
    raw_spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(raw_spans.len());
    for (s, e) in raw_spans {
        if let Some(last) = spans.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        spans.push((s, e));
    }

    let mut stripped_bytes: u64 = 0;
    let mut out = String::with_capacity(bytes.len().min(64 * 1024));
    let mut cursor = 0usize;
    for &(s, e) in &spans {
        if s > cursor {
            out.push_str(&src[cursor..s]);
        }
        let mut nl_count = 0usize;
        for &ch in &bytes[s..e] {
            if ch == b'\n' {
                out.push('\n');
                nl_count += 1;
            }
        }
        stripped_bytes = stripped_bytes.saturating_add((e - s - nl_count) as u64);
        cursor = e;
    }
    if cursor < n {
        out.push_str(&src[cursor..]);
    }

    let code_bytes = out.len() as u64;
    EmbeddedDataStrip {
        code: Cow::Owned(out),
        lines,
        total_bytes,
        code_bytes,
        data_bytes: stripped_bytes,
        stripped_blobs: spans.len(),
    }
}

fn format_size_human(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn suggested_limit_bytes(needed: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    if needed >= MIB {
        ((needed / MIB) + 1) * MIB
    } else {
        needed.saturating_add(1024)
    }
}

fn classify_file_content(
    is_binary: bool,
    is_minified: bool,
    total_bytes: u64,
    data_bytes: u64,
) -> (&'static str, u8, u8) {
    if is_binary {
        return ("binary", 0, 100);
    }
    if is_minified {
        return ("minified", 100, 0);
    }
    let data_pct = ((data_bytes.saturating_mul(100)) / total_bytes.max(1)).min(100) as u8;
    let code_pct = 100u8.saturating_sub(data_pct);
    let label = if data_bytes == 0 || data_pct < 5 {
        "pure-code"
    } else if data_pct >= 50 {
        "mostly-embedded-data"
    } else {
        "mixed-embedded-data"
    };
    (label, code_pct, data_pct)
}

fn build_oversized_report(
    rel_path: &str,
    size_bytes: u64,
    limit_bytes: u64,
    probe_cap: u64,
    lines: usize,
    code_bytes: u64,
    data_bytes: u64,
    is_binary: bool,
    is_minified: bool,
) -> OversizedFileReport {
    let (classification, code_pct, data_pct) =
        classify_file_content(is_binary, is_minified, size_bytes, data_bytes);
    let size_h = format_size_human(size_bytes);
    let limit_h = format_size_human(limit_bytes);

    let (reason, hint) = if is_binary {
        (
            format!("binary content in source-extension file ({size_h}) skipped"),
            format!("Inspect why '{rel_path}' contains binary data; exclude it via .gitignore if generated/asset."),
        )
    } else if is_minified {
        (
            format!("minified source file ({size_h}, {lines} lines) skipped"),
            format!("Inspect '{rel_path}' ({lines} lines, minified); keep excluded or ignore its output directory in .gitignore."),
        )
    } else if size_bytes > probe_cap {
        let cap_h = format_size_human(probe_cap);
        let next_limit = suggested_limit_bytes(size_bytes);
        (
            format!(
                "file ({size_h}, {lines} lines, {classification}: ~{code_pct}% code / ~{data_pct}% embedded data) exceeds {cap_h} inspection cap"
            ),
            format!(
                "Analyze why '{rel_path}' is {size_h} ({lines} lines, {classification}); move large embedded data out of source, or re-run with --max-file-bytes {next_limit} if indexing is warranted."
            ),
        )
    } else if classification == "pure-code" {
        let next_limit = suggested_limit_bytes(size_bytes);
        (
            format!("pure-code file ({size_h}, {lines} lines) exceeds {limit_h} limit"),
            format!(
                "Analyze why '{rel_path}' is {size_h} ({lines} lines, {code_pct}% pure code — check if generated or monolithic); if indexing is warranted, re-run with --max-file-bytes {next_limit}."
            ),
        )
    } else {
        let code_h = format_size_human(code_bytes);
        let next_limit = suggested_limit_bytes(code_bytes);
        (
            format!(
                "code portion ({code_h} of {size_h}, {lines} lines, {code_pct}% code / {data_pct}% embedded data) exceeds {limit_h} limit"
            ),
            format!(
                "Analyze why '{rel_path}' has {code_h} of code ({lines} lines, {classification}: {code_pct}% code / {data_pct}% data); if indexing is warranted, re-run with --max-file-bytes {next_limit}."
            ),
        )
    };

    OversizedFileReport {
        file: rel_path.to_string(),
        size_bytes,
        limit_bytes,
        lines,
        classification: classification.to_string(),
        code_bytes,
        data_bytes,
        code_pct,
        data_pct,
        reason,
        hint,
    }
}

/// Stream a huge (`> probe_cap`) regular file in bounded 64 KiB chunks to obtain exact line count,
/// binary detection, and a 1 MiB sample code-vs-data estimate without loading the whole file.
fn probe_huge_file_streaming(
    resolved_root: &Path,
    rel_path: &str,
    size_bytes: u64,
    language: Language,
) -> Result<(usize, u64, u64, bool, bool), WalkError> {
    let full_path = verify_no_symlink_from_root(resolved_root, rel_path)?;
    let lmeta = fs::symlink_metadata(&full_path).map_err(|source| WalkError::Io {
        path: full_path.clone(),
        source,
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(WalkError::SymlinkRefused(full_path));
    }
    if !lmeta.file_type().is_file() {
        return Err(WalkError::NotARegularFile(full_path));
    }
    let mut file = File::open(&full_path).map_err(|source| WalkError::Io {
        path: full_path.clone(),
        source,
    })?;
    let fmeta = file.metadata().map_err(|source| WalkError::Io {
        path: full_path.clone(),
        source,
    })?;
    if !fmeta.file_type().is_file() {
        return Err(WalkError::NotARegularFile(full_path));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(WalkError::SymlinkRefused(full_path));
        }
    }
    let mut buf = [0u8; 64 * 1024];
    let mut sample: Vec<u8> = Vec::with_capacity(1024 * 1024);
    let mut newlines = 0usize;
    let mut total_read: u64 = 0;
    let mut last_byte: Option<u8> = None;
    let mut is_binary = false;

    loop {
        let n = file.read(&mut buf).map_err(|source| WalkError::Io {
            path: full_path.clone(),
            source,
        })?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if total_read < 8192 && chunk.iter().take(8192usize.saturating_sub(total_read as usize)).any(|&b| b == 0) {
            is_binary = true;
        }
        newlines += chunk.iter().filter(|&&b| b == b'\n').count();
        last_byte = Some(chunk[n - 1]);
        total_read = total_read.saturating_add(n as u64);
        if sample.len() < 1024 * 1024 {
            let take = (1024 * 1024 - sample.len()).min(n);
            sample.extend_from_slice(&chunk[..take]);
        }
    }

    let lines = if total_read == 0 {
        0
    } else if last_byte == Some(b'\n') {
        newlines
    } else {
        newlines + 1
    };

    if is_binary {
        return Ok((lines, 0, size_bytes, true, false));
    }

    let sample_str = String::from_utf8_lossy(&sample);
    let strip = analyze_and_strip_embedded_data(&sample_str, language);
    let is_min = is_minified_source(&strip.code);
    let sample_len = sample.len().max(1) as u64;
    let est_data = (size_bytes.saturating_mul(strip.data_bytes)) / sample_len;
    let est_code = size_bytes.saturating_sub(est_data);
    Ok((lines, est_code, est_data, false, is_min))
}

enum OversizedDisposition {
    /// Embedded data was detected and the code portion fits within `max_file_bytes` — keep and
    /// index the code portion (counting `code_bytes` toward `total_bytes`).
    IndexCodePortion { code_bytes: u64 },
    /// Skip this file and surface the structured diagnostic report.
    Skip(OversizedFileReport),
}

fn evaluate_oversized_file(
    resolved_root: &Path,
    rel_path: &str,
    size_bytes: u64,
    language: Language,
    limits: WalkLimits,
) -> Result<OversizedDisposition, WalkError> {
    let probe_cap = max_embedded_probe_bytes(limits.max_file_bytes);
    if size_bytes > probe_cap {
        let (lines, est_code, est_data, is_binary, is_min) =
            probe_huge_file_streaming(resolved_root, rel_path, size_bytes, language)?;
        return Ok(OversizedDisposition::Skip(build_oversized_report(
            rel_path,
            size_bytes,
            limits.max_file_bytes,
            probe_cap,
            lines,
            est_code,
            est_data,
            is_binary,
            is_min,
        )));
    }

    let bytes = read_regular_file_bounded(resolved_root, rel_path, probe_cap)?;
    let is_binary = bytes.iter().take(8192).any(|&b| b == 0);
    if is_binary {
        let lines = count_lines_in_bytes(&bytes);
        return Ok(OversizedDisposition::Skip(build_oversized_report(
            rel_path,
            size_bytes,
            limits.max_file_bytes,
            probe_cap,
            lines,
            0,
            size_bytes,
            true,
            false,
        )));
    }

    let src = String::from_utf8_lossy(&bytes);
    let strip = analyze_and_strip_embedded_data(&src, language);
    let is_min = is_minified_source(&strip.code);

    if !is_min && strip.data_bytes > 0 && strip.code_bytes <= limits.max_file_bytes {
        return Ok(OversizedDisposition::IndexCodePortion {
            code_bytes: strip.code_bytes,
        });
    }

    Ok(OversizedDisposition::Skip(build_oversized_report(
        rel_path,
        size_bytes,
        limits.max_file_bytes,
        probe_cap,
        strip.lines,
        strip.code_bytes,
        strip.data_bytes,
        false,
        is_min,
    )))
}

const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "pipfile.lock",
    "gemfile.lock",
    "composer.lock",
    "go.sum",
];

fn is_minified_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".min.js")
        || lower.ends_with(".min.mjs")
        || lower.ends_with(".min.cjs")
        || lower.ends_with(".min.css")
        || lower.ends_with(".bundle.js")
        || lower.ends_with(".chunk.js")
        || lower.ends_with("-min.js")
}

fn is_lockfile_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    LOCKFILE_NAMES.contains(&lower.as_str())
}

#[cfg(unix)]
fn dir_inode_key(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn dir_inode_key(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Deterministically walk `root` with custom [`WalkLimits`], skipping symlinks and ignored paths.
pub fn walk_project_with_limits(root: &Path, limits: WalkLimits) -> Result<WalkResult, WalkError> {
    let resolved_root = validate_root_dir(root)?;
    let gitignore = load_root_gitignore(&resolved_root, MAX_CONFIG_FILE_BYTES.min(limits.max_file_bytes.max(64 * 1024)))?;

    let mut files = Vec::new();
    let mut stats = WalkStats::default();
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let deadline = if limits.timeout_ms > 0 {
        Instant::now().checked_add(Duration::from_millis(limits.timeout_ms))
    } else {
        None
    };

    walk_dir_recursive(
        &resolved_root,
        "",
        0,
        &gitignore,
        limits,
        &mut visited_dirs,
        &mut total_bytes,
        deadline,
        &mut files,
        &mut stats,
    )?;

    Ok(WalkResult {
        root: resolved_root,
        files,
        stats,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_recursive(
    resolved_root: &Path,
    rel_dir: &str,
    depth: usize,
    gitignore: &GitignoreMatcher,
    limits: WalkLimits,
    visited_dirs: &mut HashSet<(u64, u64)>,
    total_bytes: &mut u64,
    deadline: Option<Instant>,
    files: &mut Vec<DiscoveredFile>,
    stats: &mut WalkStats,
) -> Result<(), WalkError> {
    if depth > limits.max_depth {
        stats.skipped_depth += 1;
        return Ok(());
    }
    if let Some(dl) = deadline {
        if Instant::now() >= dl {
            stats.truncated_by_timeout = true;
            return Ok(());
        }
    }
    if *total_bytes >= limits.max_total_bytes {
        stats.truncated_by_bytes = true;
        return Ok(());
    }

    let dir_path = if rel_dir.is_empty() {
        resolved_root.to_path_buf()
    } else {
        verify_no_symlink_from_root(resolved_root, rel_dir)?
    };

    let dir_meta = fs::symlink_metadata(&dir_path).map_err(|source| WalkError::Io {
        path: dir_path.clone(),
        source,
    })?;
    if dir_meta.file_type().is_symlink() {
        stats.skipped_symlinks += 1;
        return Ok(());
    }
    if !dir_meta.file_type().is_dir() {
        return Ok(());
    }
    if let Some(key) = dir_inode_key(&dir_meta) {
        if !visited_dirs.insert(key) {
            stats.skipped_cycles += 1;
            return Ok(());
        }
    }

    let read_dir = fs::read_dir(&dir_path).map_err(|source| WalkError::Io {
        path: dir_path.clone(),
        source,
    })?;

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|source| WalkError::Io {
            path: dir_path.clone(),
            source,
        })?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            // Skip non-UTF-8 filenames deterministically.
            stats.skipped_unsupported += 1;
            continue;
        };
        if name_str.is_empty()
            || name_str.contains('\0')
            || name_str.contains('\r')
            || name_str.contains('\n')
        {
            stats.skipped_unsupported += 1;
            continue;
        }
        entries.push((name_str.to_string(), entry.path()));
    }

    // Deterministic lexical ordering across platforms and filesystems.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, entry_path) in entries {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                stats.truncated_by_timeout = true;
                break;
            }
        }

        let rel_path = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir}/{name}")
        };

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
            stats.skipped_symlinks += 1;
            continue;
        }

        // Verify full ancestor chain from root has zero symlinks.
        if verify_no_symlink_from_root(resolved_root, &rel_path).is_err() {
            stats.skipped_symlinks += 1;
            continue;
        }

        if meta.file_type().is_dir() {
            if is_ignored_dir_name(&name) {
                stats.skipped_ignored_dirs += 1;
                continue;
            }
            if gitignore.is_ignored(&rel_path, true) {
                stats.skipped_ignored_dirs += 1;
                continue;
            }
            walk_dir_recursive(
                resolved_root,
                &rel_path,
                depth + 1,
                gitignore,
                limits,
                visited_dirs,
                total_bytes,
                deadline,
                files,
                stats,
            )?;
            continue;
        }

        if !meta.file_type().is_file() {
            continue;
        }

        if is_lockfile_name(&name) {
            stats.skipped_ignored_files += 1;
            continue;
        }

        if is_minified_filename(&name) {
            stats.skipped_minified += 1;
            continue;
        }

        if gitignore.is_ignored(&rel_path, false) {
            stats.skipped_ignored_files += 1;
            continue;
        }

        let Some(language) = Language::from_path(Path::new(&name)) else {
            stats.skipped_unsupported += 1;
            continue;
        };

        let size_bytes = meta.len();
        let effective_budget_bytes = if size_bytes > limits.max_file_bytes {
            match evaluate_oversized_file(resolved_root, &rel_path, size_bytes, language, limits) {
                Ok(OversizedDisposition::IndexCodePortion { code_bytes }) => code_bytes,
                Ok(OversizedDisposition::Skip(report)) => {
                    stats.skipped_oversized += 1;
                    if stats.skipped_oversized_files.len() < MAX_OVERSIZED_REPORTS {
                        stats.skipped_oversized_files.push(report);
                    }
                    continue;
                }
                Err(WalkError::SymlinkRefused(_)) => {
                    stats.skipped_symlinks += 1;
                    continue;
                }
                Err(WalkError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(_) => {
                    stats.skipped_oversized += 1;
                    continue;
                }
            }
        } else {
            size_bytes
        };

        if total_bytes.saturating_add(effective_budget_bytes) > limits.max_total_bytes {
            stats.truncated_by_bytes = true;
            stats.skipped_over_limit += 1;
            continue;
        }

        if files.len() >= limits.max_files {
            stats.truncated_by_max_files = true;
            stats.skipped_over_limit += 1;
            continue;
        }

        *total_bytes = total_bytes.saturating_add(effective_budget_bytes);

        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        files.push(DiscoveredFile {
            rel_path,
            mtime_secs,
            size_bytes,
            language,
        });
    }

    Ok(())
}

/// Pure-Rust root `.gitignore` matcher (zero child processes).
#[derive(Debug, Clone, Default)]
pub struct GitignoreMatcher {
    rules: Vec<GitignoreRule>,
}

#[derive(Debug, Clone)]
struct GitignoreRule {
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: String,
}

fn load_root_gitignore(
    resolved_root: &Path,
    max_bytes: u64,
) -> Result<GitignoreMatcher, WalkError> {
    let gitignore_path = resolved_root.join(".gitignore");
    let meta = match fs::symlink_metadata(&gitignore_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(GitignoreMatcher::default());
        }
        Err(source) => {
            return Err(WalkError::Io {
                path: gitignore_path,
                source,
            });
        }
    };

    if meta.file_type().is_symlink() {
        // Never follow a symlinked `.gitignore`; refuse or skip safely.
        return Err(WalkError::SymlinkRefused(gitignore_path));
    }
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return Ok(GitignoreMatcher::default());
    }

    let bytes = read_regular_file_bounded(resolved_root, ".gitignore", max_bytes)?;
    let content = String::from_utf8_lossy(&bytes);
    Ok(GitignoreMatcher::parse(&content))
}

impl GitignoreMatcher {
    /// Parse root `.gitignore` text into ordered matching rules.
    pub fn parse(content: &str) -> Self {
        let stripped_bom = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut rules = Vec::new();

        for raw_line in stripped_bom.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = trim_unescaped_trailing_spaces(line);
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                continue;
            }

            let (negated, rest) = if let Some(after_bang) = trimmed.strip_prefix('!') {
                (true, after_bang)
            } else if let Some(escaped) = trimmed.strip_prefix("\\#") {
                (false, &trimmed[1..1 + escaped.len()])
            } else if let Some(escaped) = trimmed.strip_prefix("\\!") {
                (false, &trimmed[1..1 + escaped.len()])
            } else {
                (false, trimmed)
            };

            let mut pat = unescape_gitignore(rest.replace('\\', "/").as_str());
            while pat.starts_with("./") {
                pat = pat[2..].to_string();
            }

            let dir_only = pat.ends_with('/');
            while pat.ends_with('/') {
                pat.pop();
            }

            let leading_slash = pat.starts_with('/');
            while pat.starts_with('/') {
                pat.remove(0);
            }

            if let Some(after_globstar) = pat.strip_prefix("**/") {
                pat = after_globstar.to_string();
                let anchored = false;
                if !pat.is_empty() {
                    rules.push(GitignoreRule {
                        negated,
                        dir_only,
                        anchored,
                        pattern: pat,
                    });
                }
                continue;
            }

            if pat.is_empty() {
                continue;
            }

            // In gitignore, a pattern with a leading `/` or an internal `/` is anchored to root.
            let anchored = leading_slash || pat.contains('/');
            rules.push(GitignoreRule {
                negated,
                dir_only,
                anchored,
                pattern: pat,
            });
        }

        Self { rules }
    }

    /// Evaluate whether `rel_path` (normalized with `/`) is ignored.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule.matches(rel_path, is_dir) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

impl GitignoreRule {
    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        // Also match if any parent directory of `rel_path` matched a directory pattern, unless
        // negated at file level.
        if self.anchored {
            if !self.dir_only || is_dir {
                if glob_match(&self.pattern, rel_path) {
                    return true;
                }
            }
            // Prefix directory match (e.g. pattern `out` or `out/` ignores `out/foo.ts`).
            for (idx, ch) in rel_path.char_indices() {
                if ch == '/' {
                    let ancestor = &rel_path[..idx];
                    if glob_match(&self.pattern, ancestor) {
                        return true;
                    }
                }
            }
            false
        } else {
            let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
            if (!self.dir_only || is_dir) && glob_match(&self.pattern, basename) {
                return true;
            }
            if (!self.dir_only || is_dir) && glob_match(&self.pattern, rel_path) {
                return true;
            }
            // Any intermediate directory segment matching an unanchored pattern ignores descendants.
            let segments: Vec<&str> = rel_path.split('/').collect();
            if segments.len() > 1 {
                for seg in &segments[..segments.len() - 1] {
                    if glob_match(&self.pattern, seg) {
                        return true;
                    }
                }
                // Suffix subpaths for patterns like `foo/bar` after `**/foo/bar`.
                if self.pattern.contains('/') {
                    for (idx, ch) in rel_path.char_indices() {
                        if ch == '/' {
                            let tail = &rel_path[idx + 1..];
                            if (!self.dir_only || is_dir) && glob_match(&self.pattern, tail) {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        }
    }
}

fn trim_unescaped_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        if end >= 2 && bytes[end - 2] == b'\\' {
            break;
        }
        end -= 1;
    }
    &line[..end]
}

fn unescape_gitignore(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(&next) = chars.peek() {
                if matches!(next, ' ' | '#' | '!') {
                    out.push(next);
                    chars.next();
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}

/// Iterative glob matcher supporting `*`, `**`, `?`, and `[...]` character classes over UTF-8 chars.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_chars(&p, &t)
}

#[derive(Debug, Clone, Copy)]
enum GlobTok {
    Literal(char),
    Question,
    Star,
    DoubleStar,
    DoubleStarSlash,
    Class { start: usize },
}

fn tokenize_glob(p: &[char]) -> Vec<GlobTok> {
    let mut tokens = Vec::with_capacity(p.len());
    let mut pi = 0usize;
    while pi < p.len() {
        if p[pi] == '*' {
            let mut stars = 0usize;
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
                stars += 1;
            }
            if stars >= 2 {
                if pi < p.len() && p[pi] == '/' {
                    pi += 1;
                    tokens.push(GlobTok::DoubleStarSlash);
                } else {
                    tokens.push(GlobTok::DoubleStar);
                }
            } else {
                tokens.push(GlobTok::Star);
            }
            continue;
        }
        if p[pi] == '?' {
            pi += 1;
            tokens.push(GlobTok::Question);
            continue;
        }
        if p[pi] == '[' {
            if let Some((_, next_pi)) = match_char_class(&p[pi..], 'a') {
                tokens.push(GlobTok::Class { start: pi });
                pi += next_pi;
                continue;
            }
        }
        tokens.push(GlobTok::Literal(p[pi]));
        pi += 1;
    }
    tokens
}

fn glob_match_chars(p: &[char], t: &[char]) -> bool {
    let tokens = tokenize_glob(p);
    let tlen = t.len();
    let mut dp = vec![false; tlen + 1];
    let mut next = vec![false; tlen + 1];
    dp[0] = true;

    for tok in tokens {
        next.fill(false);
        match tok {
            GlobTok::Literal(c) => {
                for ti in 0..tlen {
                    if dp[ti] && t[ti] == c {
                        next[ti + 1] = true;
                    }
                }
            }
            GlobTok::Question => {
                for ti in 0..tlen {
                    if dp[ti] && t[ti] != '/' {
                        next[ti + 1] = true;
                    }
                }
            }
            GlobTok::Class { start } => {
                for ti in 0..tlen {
                    if dp[ti]
                        && t[ti] != '/'
                        && match_char_class(&p[start..], t[ti]).is_some_and(|(m, _)| m)
                    {
                        next[ti + 1] = true;
                    }
                }
            }
            GlobTok::Star => {
                next[0] = dp[0];
                for ti in 0..tlen {
                    next[ti + 1] = dp[ti + 1] || (next[ti] && t[ti] != '/');
                }
            }
            GlobTok::DoubleStar => {
                let mut seen = dp[0];
                next[0] = seen;
                for ti in 0..tlen {
                    if dp[ti + 1] {
                        seen = true;
                    }
                    next[ti + 1] = seen;
                }
            }
            GlobTok::DoubleStarSlash => {
                let mut seen = dp[0];
                next[0] = dp[0];
                for ti in 0..tlen {
                    next[ti + 1] = dp[ti + 1] || (seen && t[ti] == '/');
                    if dp[ti + 1] {
                        seen = true;
                    }
                }
            }
        }
        std::mem::swap(&mut dp, &mut next);
    }

    dp[tlen]
}

fn match_char_class(p: &[char], ch: char) -> Option<(bool, usize)> {
    if p.first().copied() != Some('[') {
        return None;
    }
    let mut idx = 1usize;
    let mut negated = false;
    if idx < p.len() && (p[idx] == '!' || p[idx] == '^') {
        negated = true;
        idx += 1;
    }
    let mut matched = false;
    let mut found_close = false;
    while idx < p.len() {
        if p[idx] == ']' {
            found_close = true;
            idx += 1;
            break;
        }
        if idx + 2 < p.len() && p[idx + 1] == '-' && p[idx + 2] != ']' {
            let lo = p[idx];
            let hi = p[idx + 2];
            if ch >= lo && ch <= hi {
                matched = true;
            }
            idx += 3;
        } else {
            if p[idx] == ch {
                matched = true;
            }
            idx += 1;
        }
    }
    if !found_close {
        return None;
    }
    let result = if negated { !matched } else { matched };
    Some((result, idx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crew_graph_walk_{prefix}_{}_{}",
                std::process::id(),
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn deterministic_sorted_walk_and_ignored_dirs() {
        let tmp = TempDirGuard::new("sorted");
        fs::create_dir_all(tmp.path().join("src/z")).unwrap();
        fs::create_dir_all(tmp.path().join("src/a")).unwrap();
        fs::create_dir_all(tmp.path().join("node_modules/pkg")).unwrap();
        fs::create_dir_all(tmp.path().join(".crew")).unwrap();
        fs::create_dir_all(tmp.path().join("target/debug")).unwrap();

        fs::write(tmp.path().join("src/z/last.rs"), "pub fn z() {}\n").unwrap();
        fs::write(tmp.path().join("src/a/first.ts"), "export const a = 1;\n").unwrap();
        fs::write(tmp.path().join("src/main.py"), "def main(): pass\n").unwrap();
        fs::write(tmp.path().join("README.md"), "# docs\n").unwrap();
        fs::write(tmp.path().join("node_modules/pkg/index.js"), "module.exports = {};\n").unwrap();
        fs::write(tmp.path().join("target/debug/out.rs"), "fn ignored() {}\n").unwrap();

        let res = walk_project(tmp.path()).expect("walk succeeds");
        let paths: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/a/first.ts", "src/main.py", "src/z/last.rs"]);
        assert_eq!(res.files[0].language, Language::TypeScript);
        assert_eq!(res.files[1].language, Language::Python);
        assert_eq!(res.files[2].language, Language::Rust);
        assert!(res.stats.skipped_ignored_dirs >= 3);
        assert_eq!(res.stats.skipped_unsupported, 1);
    }

    #[test]
    fn gitignore_exclusions_and_negation() {
        let tmp = TempDirGuard::new("gitignore");
        fs::create_dir_all(tmp.path().join("generated/sub")).unwrap();
        fs::create_dir_all(tmp.path().join("src/cache")).unwrap();
        fs::write(
            tmp.path().join(".gitignore"),
            "# comment\n/generated/\n*.gen.ts\n!keep.gen.ts\ncache/\n",
        )
        .unwrap();
        fs::write(tmp.path().join("generated/sub/skip.ts"), "export const x = 1;\n").unwrap();
        fs::write(tmp.path().join("src/foo.gen.ts"), "export const x = 1;\n").unwrap();
        fs::write(tmp.path().join("src/keep.gen.ts"), "export const y = 2;\n").unwrap();
        fs::write(tmp.path().join("src/cache/temp.js"), "export const z = 3;\n").unwrap();
        fs::write(tmp.path().join("src/app.go"), "package main\n").unwrap();

        let res = walk_project(tmp.path()).expect("walk succeeds");
        let paths: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/app.go", "src/keep.gen.ts"]);
    }

    #[test]
    fn enforces_max_file_bytes_and_max_files() {
        let tmp = TempDirGuard::new("limits");
        fs::write(tmp.path().join("a.rs"), "fn a() {}\n").unwrap();
        fs::write(tmp.path().join("b.rs"), "fn b() {}\n").unwrap();
        fs::write(tmp.path().join("c.rs"), "fn c() {}\n").unwrap();
        fs::write(tmp.path().join("huge.rs"), vec![b'x'; 256]).unwrap();

        let res = walk_project_with_limits(
            tmp.path(),
            WalkLimits {
                max_files: 2,
                max_file_bytes: 128,
                ..WalkLimits::default()
            },
        )
        .expect("walk with custom limits");

        let paths: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["a.rs", "b.rs"]);
        assert_eq!(res.stats.skipped_oversized, 1);
        assert_eq!(res.stats.skipped_over_limit, 1);
        assert!(res.stats.truncated_by_max_files);
    }

    #[test]
    fn ignores_agent_harness_and_worktree_dirs_without_gitignore() {
        let tmp = TempDirGuard::new("agent_worktrees");
        // Deliberately NO `.gitignore` anywhere in the repo.
        let ignored_rel_files = [
            ".claude/worktrees/feat-alpha/src/clone.ts",
            ".claude/settings/helper.js",
            ".codex/skills/tool.py",
            ".cursor/rules/check.ts",
            ".gemini/scratch/tmp.rs",
            ".grok/cache/idx.js",
            ".worktrees/wt-1/src/dup.ts",
            "worktrees/wt-2/src/dup2.ts",
            "packages/sub/worktrees/wt-3/src/nested_dup.ts",
            "packages/sub/.worktrees/wt-4/src/nested_dot_dup.ts",
        ];
        for rel in &ignored_rel_files {
            let full = tmp.path().join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, "export const shouldNotBeIndexed = true;\n").unwrap();
        }
        fs::create_dir_all(tmp.path().join("src")).unwrap();
        fs::write(tmp.path().join("src/real.ts"), "export const ok = 1;\n").unwrap();

        let res = walk_project(tmp.path()).expect("walk succeeds");
        let paths: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/real.ts"]);
        assert!(
            res.stats.skipped_ignored_dirs >= 9,
            "expected >= 9 ignored harness/worktree dirs, got {}",
            res.stats.skipped_ignored_dirs
        );
    }

    #[test]
    fn default_walk_limits_and_max_total_bytes_enforcement() {
        let defaults = WalkLimits::default();
        assert_eq!(defaults.max_file_bytes, 10 * 1024 * 1024);
        assert_eq!(defaults.max_total_bytes, 256 * 1024 * 1024);
        assert_eq!(defaults.max_files, 25_000);

        let tmp = TempDirGuard::new("max_total_bytes");
        fs::write(tmp.path().join("a.ts"), vec![b'a'; 64]).unwrap();
        fs::write(tmp.path().join("b.ts"), vec![b'b'; 64]).unwrap();
        fs::write(tmp.path().join("c.ts"), vec![b'c'; 64]).unwrap();

        let res = walk_project_with_limits(
            tmp.path(),
            WalkLimits {
                max_total_bytes: 128,
                ..WalkLimits::default()
            },
        )
        .expect("walk with tight byte budget");

        let paths: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["a.ts", "b.ts"]);
        assert_eq!(res.stats.skipped_over_limit, 1);
        assert!(res.stats.truncated_by_bytes);
    }

    #[test]
    fn strips_embedded_data_preserving_lines_and_code() {
        let mut js = String::new();
        js.push_str("import { render } from './canvas';\n");
        js.push_str("export const LOGO_B64 = \"");
        js.push_str(&"A".repeat(12_000));
        js.push_str("\";\n");
        js.push_str("export const DATA_TABLE = [\n");
        for i in 0..300usize {
            js.push_str(&format!("  {{\"id\": {i}, \"label\": \"item_{i:04}\", \"ok\": true}},\n"));
        }
        js.push_str("];\n");
        js.push_str("export function drawLogo(ctx) {\n  return render(ctx, LOGO_B64);\n}\n");

        let strip = analyze_and_strip_embedded_data(&js, Language::JavaScript);
        assert_eq!(strip.stripped_blobs, 2);
        assert!(strip.data_bytes > 20_000);
        assert!(strip.code_bytes < 2_000);
        assert_eq!(strip.lines, count_lines_in_bytes(js.as_bytes()));
        assert_eq!(
            count_lines_in_bytes(strip.code.as_bytes()),
            strip.lines,
            "line count must be preserved identically after stripping embedded data"
        );
        assert!(strip.code.contains("import { render } from './canvas';"));
        assert!(strip.code.contains("export function drawLogo(ctx)"));
        assert!(!is_minified_source(&strip.code));

        // Verify code inside a template literal `${...}` or object referencing variables is NOT stripped.
        let mut code_obj = String::from("export const HANDLERS = {\n");
        for i in 0..200usize {
            code_obj.push_str(&format!("  h{i}: () => runHandler({i}),\n"));
        }
        code_obj.push_str("};\n");
        let kept = analyze_and_strip_embedded_data(&code_obj, Language::JavaScript);
        assert_eq!(kept.stripped_blobs, 0);
        assert_eq!(kept.data_bytes, 0);
    }

    #[test]
    fn glob_match_is_linear_on_adversarial_double_stars() {
        let pattern: Vec<char> = "**/**/**/**/**/**/**/**/**/**/**/target.rs".chars().collect();
        let text: Vec<char> = "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/miss.rs".chars().collect();
        let start = std::time::Instant::now();
        assert!(!glob_match_chars(&pattern, &text));
        assert!(start.elapsed().as_millis() < 50);

        let hit: Vec<char> = "a/b/c/target.rs".chars().collect();
        assert!(glob_match_chars(&pattern, &hit));
        assert!(glob_match_chars(&pattern, &"target.rs".chars().collect::<Vec<char>>()));
    }

    #[test]
    fn rejects_path_traversal_in_rel_path() {
        assert!(normalize_rel_path("../secret.rs").is_err());
        assert!(normalize_rel_path("src/../../secret.rs").is_err());
        assert!(normalize_rel_path("/etc/passwd").is_err());
        assert_eq!(normalize_rel_path("./src/lib.rs").unwrap(), "src/lib.rs");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_root_and_skips_inner_symlinks() {
        use std::os::unix::fs::symlink;

        let tmp = TempDirGuard::new("symlinks");
        let real_root = tmp.path().join("repo");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(real_root.join("src")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(real_root.join("src/ok.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(outside.join("secret.rs"), "pub fn secret() {}\n").unwrap();

        // Symlinked file & symlinked directory inside repo must be skipped during walk
        // and refused by bounded file reader.
        symlink(outside.join("secret.rs"), real_root.join("src/evil.rs")).unwrap();
        symlink(&outside, real_root.join("src/evil_dir")).unwrap();

        let res = walk_project(&real_root).expect("walk real root");
        let paths: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(paths, vec!["src/ok.rs"]);
        assert_eq!(res.stats.skipped_symlinks, 2);

        assert!(matches!(
            read_regular_file_bounded(&res.root, "src/evil.rs", MAX_FILE_BYTES),
            Err(WalkError::SymlinkRefused(_))
        ));
        assert!(matches!(
            read_regular_file_bounded(&res.root, "src/evil_dir/secret.rs", MAX_FILE_BYTES),
            Err(WalkError::SymlinkRefused(_))
        ));

        // Symlinked `--root` itself must be refused outright.
        let root_link = tmp.path().join("repo_link");
        symlink(&real_root, &root_link).unwrap();
        assert!(matches!(
            walk_project(&root_link),
            Err(WalkError::SymlinkRefused(_))
        ));
    }
}
