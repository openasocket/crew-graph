// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{parse_json, JsonError, JsonVal};
use crate::lang::{
    count_nodes_by_language, scan_source, ImportKind, ImportSpec, LocalResolver, ScannedFile,
    SymbolDef, SymbolKind,
};
use crate::walk::{
    is_test_path, normalize_lexical_abs, normalize_rel_path, read_regular_file_bounded,
    validate_root_dir, verify_no_symlink_from_root, walk_project_with_limits, DiscoveredFile,
    Language, WalkError, WalkLimits, WalkStats,
};

/// Default per-worktree directory storing persisted graph artifacts.
pub const GRAPH_DIR_NAME: &str = ".crew";

/// Default persisted graph filename inside [`GRAPH_DIR_NAME`].
pub const GRAPH_FILE_NAME: &str = "graph.json";

/// Relative path from `--root` to the persisted graph JSON file.
pub const GRAPH_REL_PATH: &str = ".crew/graph.json";

/// Schema identifier written to `.crew/graph.json`.
pub const GRAPH_SCHEMA: &str = "crew.code-graph.v1";

/// Default graph owner identifier when `--owner` is not supplied.
pub const DEFAULT_OWNER: &str = "crew-graph";

/// Canonical owner identifier when CrewFlashMob manages `.crew/graph.json`.
pub const FLASHMOB_OWNER: &str = "crew-flashmob";

/// Maximum size of `$CREW_CONFIG_DIR/graph-owner.json` (`16 KiB`).
pub const MAX_OWNER_FILE_BYTES: u64 = 16 * 1024;

/// Maximum persisted `graph.json` size read back from disk (`32 MiB`).
pub const MAX_GRAPH_READ_BYTES: u64 = 32 * 1024 * 1024;

/// Validate an owner slug (`[a-z0-9][a-z0-9._-]{0,63}`).
pub fn validate_owner_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(format!("invalid --owner '{raw}': expected 1..=64 ASCII [a-z0-9._-] characters"));
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(format!("invalid --owner '{raw}': must start with [a-z0-9]"));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-') {
            return Err(format!("invalid --owner '{raw}': only [a-z0-9._-] allowed"));
        }
    }
    Ok(trimmed.to_string())
}

/// Resolve the global `$CREW_CONFIG_DIR/graph-owner.json` path (default `$HOME/.config/crew/graph-owner.json`).
pub fn resolve_global_owner_path() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("CREW_CONFIG_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("graph-owner.json"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join(".config").join("crew").join("graph-owner.json"));
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join(".config").join("crew").join("graph-owner.json"));
        }
    }
    None
}

/// Read the global graph owner from `$CREW_CONFIG_DIR/graph-owner.json` (fail-closed on symlinks).
pub fn read_global_graph_owner() -> Option<String> {
    let owner_path = resolve_global_owner_path()?;
    let meta = fs::symlink_metadata(&owner_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_OWNER_FILE_BYTES {
        return None;
    }
    if let Some(parent) = owner_path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return None;
            }
        }
    }
    let bytes = fs::read(&owner_path).ok()?;
    if bytes.len() as u64 > MAX_OWNER_FILE_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let val = parse_json(text).ok()?;
    let obj = val.as_obj()?;
    let owner = obj.get("owner").and_then(JsonVal::as_str)?;
    validate_owner_id(owner).ok()
}

/// Read the existing `"owner"` recorded inside `<root>/.crew/graph.json`, if present and valid.
pub fn read_repo_graph_owner(resolved_root: &Path) -> Option<String> {
    if verify_no_symlink_from_root(resolved_root, GRAPH_REL_PATH).is_err() {
        return None;
    }
    let bytes = read_regular_file_bounded(resolved_root, GRAPH_REL_PATH, MAX_GRAPH_READ_BYTES).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let val = parse_json(text).ok()?;
    let owner = val.as_obj()?.get("owner").and_then(JsonVal::as_str)?;
    validate_owner_id(owner).ok()
}

/// Return the effective active owner if `crew-flashmob` currently owns the graph either globally
/// (`$CREW_CONFIG_DIR/graph-owner.json`) or in `<root>/.crew/graph.json`.
pub fn active_flashmob_owner(resolved_root: &Path) -> Option<String> {
    if read_global_graph_owner().as_deref() == Some(FLASHMOB_OWNER) {
        return Some(FLASHMOB_OWNER.to_string());
    }
    if read_repo_graph_owner(resolved_root).as_deref() == Some(FLASHMOB_OWNER) {
        return Some(FLASHMOB_OWNER.to_string());
    }
    None
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Errors produced during graph indexing, persistence, or loading.
#[derive(Debug)]
pub enum GraphError {
    Walk(WalkError),
    Json(JsonError),
    InvalidSchema(String),
}

impl fmt::Display for GraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GraphError::Walk(e) => write!(f, "{e}"),
            GraphError::Json(e) => write!(f, "{e}"),
            GraphError::InvalidSchema(msg) => write!(f, "invalid graph schema: {msg}"),
        }
    }
}

impl std::error::Error for GraphError {}

impl From<WalkError> for GraphError {
    fn from(v: WalkError) -> Self {
        GraphError::Walk(v)
    }
}

impl From<JsonError> for GraphError {
    fn from(v: JsonError) -> Self {
        GraphError::Json(v)
    }
}

/// Options controlling full vs. incremental `crew-graph build`.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub force: bool,
    pub limits: WalkLimits,
    pub owner: Option<String>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            force: false,
            limits: WalkLimits::default(),
            owner: None,
        }
    }
}

/// Incremental per-file cache entry stored under `fileCache` in `graph.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedFileEntry {
    pub mtime_secs: u64,
    pub size_bytes: u64,
    pub language: Language,
    pub scanned: ScannedFile,
}

/// File node with coupling and Martin instability metrics (`I = Ce / (Ca + Ce)`).
#[derive(Debug, Clone, PartialEq)]
pub struct NodeRecord {
    pub id: String,
    pub file: String,
    pub language: Language,
    pub size_bytes: u64,
    pub mtime_secs: u64,
    pub fan_in: usize,
    pub fan_out: usize,
    pub instability: f64,
    pub exports: Vec<String>,
    pub definitions: usize,
    pub is_test: bool,
}

/// Directed file dependency edge (`from` imports/depends on `to`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRecord {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub weight: usize,
}

/// Concrete location of a symbol definition inside a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolLocation {
    pub file: String,
    pub name: String,
    pub kind: SymbolKind,
    pub line: usize,
    pub exported: bool,
}

/// Aggregated definitions and cross-file references for a named symbol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolEntry {
    pub definitions: Vec<SymbolLocation>,
    pub referenced_in: Vec<String>,
}

/// Strongly connected component (`size > 1`) or explicit file `self-loop` (`size == 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleRecord {
    pub kind: String,
    pub size: usize,
    pub nodes: Vec<String>,
}

/// Single reachable node in an N-hop `blast-radius` traversal.
#[derive(Debug, Clone, PartialEq)]
pub struct BlastHop {
    pub file: String,
    pub hop: usize,
    pub language: String,
    pub instability: f64,
    pub is_test: bool,
}

/// Bounded N-hop upstream (`rdeps` callers/importers) and downstream (`deps` callees) impact set.
#[derive(Debug, Clone, PartialEq)]
pub struct BlastRadius {
    pub target: String,
    pub found: bool,
    pub max_depth: usize,
    pub upstream: Vec<BlastHop>,
    pub downstream: Vec<BlastHop>,
}

/// Aggregate graph and incremental-build statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphStats {
    pub node_count: usize,
    pub edge_count: usize,
    pub cycle_count: usize,
    pub symbol_count: usize,
    pub cache_hits: usize,
    pub rescanned: usize,
    pub by_language: BTreeMap<String, usize>,
    pub walk: WalkStats,
}

/// Fast staleness summary comparing discovered workspace files against `graph.file_cache`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StalenessReport {
    pub stale: bool,
    pub stale_files: usize,
    pub added: usize,
    pub modified: usize,
    pub removed: usize,
}

/// Complete code dependency and symbol graph persisted to `.crew/graph.json`.
#[derive(Debug, Clone)]
pub struct CodeGraph {
    pub schema: String,
    pub version: String,
    pub owner: String,
    pub built_at: u64,
    pub nodes: Vec<NodeRecord>,
    pub edges: Vec<EdgeRecord>,
    pub file_cache: BTreeMap<String, CachedFileEntry>,
    pub symbols: BTreeMap<String, SymbolEntry>,
    pub stats: GraphStats,
}

pub fn round3(val: f64) -> f64 {
    if !val.is_finite() || val == 0.0 {
        0.0
    } else {
        (val * 1000.0).round() / 1000.0
    }
}

/// Resolve a user-supplied file or output path (`raw_path`) to a normalized relative path
/// strictly inside `resolved_root`, refusing `..` traversal outside `--root` and refusing symlinks.
pub fn resolve_path_within_root(
    resolved_root: &Path,
    raw_path: &str,
) -> Result<String, WalkError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(WalkError::InvalidPath(raw_path.to_string()));
    }

    let candidate_path = Path::new(trimmed);
    let rel_str = if candidate_path.is_absolute()
        || (trimmed.len() >= 2
            && trimmed.as_bytes()[0].is_ascii_alphabetic()
            && trimmed.as_bytes()[1] == b':')
    {
        let abs = normalize_lexical_abs(candidate_path)?;
        let stripped = strip_root_prefix_platform(&abs, resolved_root)
            .ok_or_else(|| WalkError::PathTraversal(raw_path.to_string()))?;
        let raw_rel = stripped.to_string_lossy().replace('\\', "/");
        if raw_rel.is_empty() {
            return Err(WalkError::InvalidPath(raw_path.to_string()));
        }
        normalize_rel_path(&raw_rel)?
    } else {
        normalize_rel_path(trimmed)?
    };

    verify_no_symlink_from_root(resolved_root, &rel_str)?;
    Ok(rel_str)
}

fn strip_root_prefix_platform<'a>(abs_target: &'a Path, resolved_root: &Path) -> Option<&'a Path> {
    if let Ok(rel) = abs_target.strip_prefix(resolved_root) {
        return Some(rel);
    }

    #[cfg(target_os = "macos")]
    {
        // Align `/private/var` <-> `/var`, `/private/tmp` <-> `/tmp`, `/private/etc` <-> `/etc`.
        let root_str = resolved_root.to_str()?;
        let target_str = abs_target.to_str()?;
        for sys in &["/var", "/tmp", "/etc"] {
            let priv_sys = format!("/private{sys}");
            if let Some(root_tail) = root_str.strip_prefix(sys) {
                let alt_root = PathBuf::from(format!("{priv_sys}{root_tail}"));
                if let Ok(rel) = abs_target.strip_prefix(&alt_root) {
                    return Some(rel);
                }
            } else if let Some(root_tail) = root_str.strip_prefix(&priv_sys) {
                let alt_root = PathBuf::from(format!("{sys}{root_tail}"));
                if let Ok(rel) = abs_target.strip_prefix(&alt_root) {
                    return Some(rel);
                }
            }
            let _ = target_str;
        }
    }

    None
}

/// Atomically write `bytes` to `rel_path` inside `resolved_root` via exclusive temp file + `fsync`
/// + `rename` (`0600` permissions on Unix), refusing any symlinked directory or target file.
pub fn write_atomic_within_root(
    resolved_root: &Path,
    rel_path: &str,
    bytes: &[u8],
) -> Result<PathBuf, GraphError> {
    let clean_rel = normalize_rel_path(rel_path)?;
    // Pre-verify any already-existing prefix has zero symlinks.
    verify_no_symlink_from_root(resolved_root, &clean_rel)?;

    let segments: Vec<&str> = clean_rel.split('/').collect();
    let (file_name, dir_segments) = segments
        .split_last()
        .ok_or_else(|| WalkError::InvalidPath(rel_path.to_string()))?;

    let mut cur_dir = resolved_root.to_path_buf();
    for seg in dir_segments {
        cur_dir.push(seg);
        match fs::symlink_metadata(&cur_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(WalkError::SymlinkRefused(cur_dir).into());
                }
                if !meta.file_type().is_dir() {
                    return Err(WalkError::NotADirectory(cur_dir).into());
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                create_dir_secure(&cur_dir)?;
                let post_meta = fs::symlink_metadata(&cur_dir).map_err(|source| WalkError::Io {
                    path: cur_dir.clone(),
                    source,
                })?;
                if post_meta.file_type().is_symlink() {
                    return Err(WalkError::SymlinkRefused(cur_dir).into());
                }
                if !post_meta.file_type().is_dir() {
                    return Err(WalkError::NotADirectory(cur_dir).into());
                }
            }
            Err(source) => {
                return Err(WalkError::Io {
                    path: cur_dir,
                    source,
                }
                .into());
            }
        }
    }

    let target_path = cur_dir.join(file_name);
    check_target_not_symlink_or_dir(&target_path)?;

    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}.{nanos}");
    let tmp_path = cur_dir.join(tmp_name);

    if let Ok(meta) = fs::symlink_metadata(&tmp_path) {
        if meta.file_type().is_symlink() {
            return Err(WalkError::SymlinkRefused(tmp_path).into());
        }
        return Err(WalkError::Io {
            path: tmp_path,
            source: io::Error::new(io::ErrorKind::AlreadyExists, "temporary file collision"),
        }
        .into());
    }

    let write_res = (|| -> Result<(), GraphError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&tmp_path).map_err(|source| WalkError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.write_all(bytes).map_err(|source| WalkError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.sync_all().map_err(|source| WalkError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        drop(file);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
                WalkError::Io {
                    path: tmp_path.clone(),
                    source,
                }
            })?;
        }

        // Re-verify ancestor chain and target right before atomic rename.
        verify_no_symlink_from_root(resolved_root, &clean_rel)?;
        check_target_not_symlink_or_dir(&target_path)?;

        fs::rename(&tmp_path, &target_path).map_err(|source| WalkError::Io {
            path: target_path.clone(),
            source,
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;

    Ok(target_path)
}

fn create_dir_secure(dir: &Path) -> Result<(), WalkError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(source) => Err(WalkError::Io {
                path: dir.to_path_buf(),
                source,
            }),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::create_dir(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(source) => Err(WalkError::Io {
                path: dir.to_path_buf(),
                source,
            }),
        }
    }
}

fn check_target_not_symlink_or_dir(target_path: &Path) -> Result<(), WalkError> {
    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(WalkError::SymlinkRefused(target_path.to_path_buf()));
            }
            if meta.file_type().is_dir() {
                return Err(WalkError::NotARegularFile(target_path.to_path_buf()));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(WalkError::Io {
            path: target_path.to_path_buf(),
            source,
        }),
    }
}

fn is_minified_source(src: &str) -> bool {
    if src.len() < 8192 {
        return false;
    }
    let mut line_count = 0usize;
    let mut max_line_len = 0usize;
    for line in src.split('\n').take(256) {
        line_count += 1;
        if line.len() > max_line_len {
            max_line_len = line.len();
        }
        if max_line_len > 4096 {
            return true;
        }
    }
    let sample_bytes = src.split('\n').take(256).map(|l| l.len()).sum::<usize>();
    line_count > 0 && (sample_bytes / line_count) > 500
}

/// Build the code graph in memory without writing `.crew/graph.json`.
pub fn build_in_memory(root: &Path, options: BuildOptions) -> Result<CodeGraph, GraphError> {
    let resolved_root = validate_root_dir(root)?;
    let prev_cache = if options.force {
        BTreeMap::new()
    } else {
        load_existing_file_cache(&resolved_root).unwrap_or_default()
    };

    let walk = walk_project_with_limits(&resolved_root, options.limits)?;
    let mut file_cache: BTreeMap<String, CachedFileEntry> = BTreeMap::new();
    let mut cache_hits = 0usize;
    let mut rescanned = 0usize;
    let mut retained_files: Vec<DiscoveredFile> = Vec::with_capacity(walk.files.len());

    for file in &walk.files {
        if let Some(cached) = prev_cache.get(&file.rel_path) {
            if cached.mtime_secs == file.mtime_secs
                && cached.size_bytes == file.size_bytes
                && cached.language == file.language
            {
                cache_hits += 1;
                file_cache.insert(file.rel_path.clone(), cached.clone());
                retained_files.push(file.clone());
                continue;
            }
        }

        let bytes = match read_regular_file_bounded(
            &resolved_root,
            &file.rel_path,
            options.limits.max_file_bytes,
        ) {
            Ok(b) => b,
            Err(WalkError::Io { ref source, .. })
                if source.kind() == io::ErrorKind::NotFound =>
            {
                continue;
            }
            Err(WalkError::FileTooLarge { .. }) => {
                continue;
            }
            Err(err) => return Err(GraphError::Walk(err)),
        };

        if bytes.iter().take(8192).any(|&b| b == 0) {
            continue;
        }
        let src = String::from_utf8_lossy(&bytes);
        if is_minified_source(&src) {
            continue;
        }
        let mut scanned = scan_source(file.language, &src);
        normalize_scanned_file(&mut scanned);
        rescanned += 1;

        file_cache.insert(
            file.rel_path.clone(),
            CachedFileEntry {
                mtime_secs: file.mtime_secs,
                size_bytes: file.size_bytes,
                language: file.language,
                scanned,
            },
        );
        retained_files.push(file.clone());
    }

    let resolver = LocalResolver::from_root_and_files(&resolved_root, &retained_files);
    let mut graph = CodeGraph::assemble(
        &retained_files,
        file_cache,
        &resolver,
        walk.stats,
        cache_hits,
        rescanned,
    );
    if let Some(owner) = options.owner {
        graph.owner = owner;
    }
    Ok(graph)
}

/// Build (incrementally unless `options.force` is set) and atomically persist `.crew/graph.json`.
pub fn build_and_persist(root: &Path, options: BuildOptions) -> Result<CodeGraph, GraphError> {
    let resolved_root = validate_root_dir(root)?;
    // Refuse symlinked `.crew` or `.crew/graph.json` up front.
    verify_no_symlink_from_root(&resolved_root, GRAPH_REL_PATH)?;
    check_target_not_symlink_or_dir(&resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME))?;

    let graph = build_in_memory(&resolved_root, options)?;

    let serialized = graph.to_json_val().to_compact_string();
    let mut out_bytes = serialized.into_bytes();
    out_bytes.push(b'\n');
    write_atomic_within_root(&resolved_root, GRAPH_REL_PATH, &out_bytes)?;

    Ok(graph)
}

/// Fast staleness inspection comparing discovered workspace files against `graph.file_cache`
/// without rescanning file contents.
pub fn check_staleness(
    resolved_root: &Path,
    graph: &CodeGraph,
    limits: WalkLimits,
) -> Result<StalenessReport, GraphError> {
    let walk = walk_project_with_limits(resolved_root, limits)?;
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut added = 0usize;
    let mut modified = 0usize;

    for file in &walk.files {
        seen.insert(file.rel_path.as_str());
        match graph.file_cache.get(&file.rel_path) {
            None => added += 1,
            Some(cached) => {
                if cached.mtime_secs != file.mtime_secs
                    || cached.size_bytes != file.size_bytes
                    || cached.language != file.language
                {
                    modified += 1;
                }
            }
        }
    }

    let mut removed = 0usize;
    for cached_path in graph.file_cache.keys() {
        if !seen.contains(cached_path.as_str()) {
            removed += 1;
        }
    }

    let stale_files = added + modified + removed;
    Ok(StalenessReport {
        stale: stale_files > 0,
        stale_files,
        added,
        modified,
        removed,
    })
}

/// Load persisted `.crew/graph.json` (and compute a cheap [`StalenessReport`]) when `refresh == false`,
/// or run an incremental rebuild when `refresh == true` (or `force == true`, or no graph exists).
/// Honors `read_only` (e.g. `--respect-owner`) by building in memory instead of writing `.crew/graph.json`.
pub fn load_or_refresh_with_options(
    root: &Path,
    refresh: bool,
    force: bool,
    owner: Option<String>,
    read_only: bool,
) -> Result<(CodeGraph, Option<StalenessReport>), GraphError> {
    let resolved_root = validate_root_dir(root)?;
    verify_no_symlink_from_root(&resolved_root, GRAPH_REL_PATH)?;
    check_target_not_symlink_or_dir(&resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME))?;

    if !refresh && !force {
        for candidate in [GRAPH_REL_PATH, ".propellerhead-graph/graph.json"] {
            if candidate != GRAPH_REL_PATH
                && verify_no_symlink_from_root(&resolved_root, candidate).is_err()
            {
                continue;
            }
            match read_regular_file_bounded(&resolved_root, candidate, MAX_GRAPH_READ_BYTES) {
                Ok(bytes) => {
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        if let Ok(val) = parse_json(text) {
                            if let Ok(graph) = CodeGraph::from_json_val(&val) {
                                let report =
                                    check_staleness(&resolved_root, &graph, WalkLimits::default())?;
                                return Ok((graph, Some(report)));
                            }
                        }
                    }
                }
                Err(WalkError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::NotFound => {}
                Err(err) if candidate == GRAPH_REL_PATH => return Err(GraphError::Walk(err)),
                Err(_) => {}
            }
        }
    }

    let opts = BuildOptions {
        force,
        limits: WalkLimits::default(),
        owner,
    };
    let graph = if read_only {
        build_in_memory(&resolved_root, opts)?
    } else {
        build_and_persist(&resolved_root, opts)?
    };
    Ok((graph, None))
}

/// Load persisted `.crew/graph.json` if present (and `force == false`), otherwise
/// build and persist it cleanly (unless `read_only` is true, in which case build in-memory).
pub fn load_or_build_with_options(
    root: &Path,
    force: bool,
    owner: Option<String>,
    read_only: bool,
) -> Result<CodeGraph, GraphError> {
    let resolved_root = validate_root_dir(root)?;
    verify_no_symlink_from_root(&resolved_root, GRAPH_REL_PATH)?;
    check_target_not_symlink_or_dir(&resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME))?;

    if !force {
        for candidate in [GRAPH_REL_PATH, ".propellerhead-graph/graph.json"] {
            if candidate != GRAPH_REL_PATH
                && verify_no_symlink_from_root(&resolved_root, candidate).is_err()
            {
                continue;
            }
            match read_regular_file_bounded(&resolved_root, candidate, MAX_GRAPH_READ_BYTES) {
                Ok(bytes) => {
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        if let Ok(val) = parse_json(text) {
                            if let Ok(graph) = CodeGraph::from_json_val(&val) {
                                return Ok(graph);
                            }
                        }
                    }
                }
                Err(WalkError::Io { ref source, .. })
                    if source.kind() == io::ErrorKind::NotFound => {}
                Err(err) if candidate == GRAPH_REL_PATH => return Err(GraphError::Walk(err)),
                Err(_) => {}
            }
        }
    }

    let opts = BuildOptions {
        force,
        limits: WalkLimits::default(),
        owner,
    };
    if read_only {
        build_in_memory(&resolved_root, opts)
    } else {
        build_and_persist(&resolved_root, opts)
    }
}

/// Load persisted `.crew/graph.json` if present (and `force == false`), otherwise
/// build and persist it cleanly. Always enforces symlink safety on `--root` and `.crew`.
pub fn load_or_build(root: &Path, force: bool) -> Result<CodeGraph, GraphError> {
    load_or_build_with_options(root, force, None, false)
}

fn load_existing_file_cache(
    resolved_root: &Path,
) -> Result<BTreeMap<String, CachedFileEntry>, GraphError> {
    let bytes = match read_regular_file_bounded(resolved_root, GRAPH_REL_PATH, MAX_GRAPH_READ_BYTES)
    {
        Ok(b) => b,
        Err(WalkError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new());
        }
        Err(err) => return Err(GraphError::Walk(err)),
    };

    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(BTreeMap::new());
    };
    let Ok(parsed) = parse_json(text) else {
        return Ok(BTreeMap::new());
    };
    let Some(cache_obj) = parsed.get("fileCache").and_then(JsonVal::as_obj) else {
        return Ok(BTreeMap::new());
    };

    let mut out = BTreeMap::new();
    for (rel_path, entry_val) in cache_obj {
        if normalize_rel_path(rel_path).is_err() {
            continue;
        }
        if let Some(entry) = parse_cached_file_entry(entry_val) {
            out.insert(rel_path.clone(), entry);
        }
    }
    Ok(out)
}

fn normalize_scanned_file(scanned: &mut ScannedFile) {
    scanned.exports.sort();
    scanned.exports.dedup();
    scanned.references.sort();
    scanned.references.dedup();
}

impl CodeGraph {
    /// Assemble a deterministic [`CodeGraph`] from discovered files, per-file [`ScannedFile`] cache,
    /// and a [`LocalResolver`].
    pub fn assemble(
        files: &[DiscoveredFile],
        file_cache: BTreeMap<String, CachedFileEntry>,
        resolver: &LocalResolver,
        walk_stats: WalkStats,
        cache_hits: usize,
        rescanned: usize,
    ) -> Self {
        let mut edge_weights: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut incoming: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for file in files {
            outgoing.entry(file.rel_path.clone()).or_default();
            incoming.entry(file.rel_path.clone()).or_default();
        }

        for file in files {
            let Some(cached) = file_cache.get(&file.rel_path) else {
                continue;
            };
            for spec in &cached.scanned.imports {
                let resolved_targets =
                    resolver.resolve_import(&file.rel_path, file.language, spec);
                for target in resolved_targets {
                    *edge_weights
                        .entry((file.rel_path.clone(), target.clone()))
                        .or_insert(0) += 1;
                    if file.rel_path != target {
                        outgoing
                            .entry(file.rel_path.clone())
                            .or_default()
                            .insert(target.clone());
                        incoming
                            .entry(target)
                            .or_default()
                            .insert(file.rel_path.clone());
                    }
                }
            }
        }

        let mut edges = Vec::with_capacity(edge_weights.len());
        for ((from, to), weight) in edge_weights {
            edges.push(EdgeRecord {
                from,
                to,
                relation: "imports".to_string(),
                weight,
            });
        }

        let mut nodes = Vec::with_capacity(files.len());
        for file in files {
            let ca = incoming.get(&file.rel_path).map_or(0, BTreeSet::len);
            let ce = outgoing.get(&file.rel_path).map_or(0, BTreeSet::len);
            let degree = ca + ce;
            let instability = if degree > 0 {
                round3(ce as f64 / degree as f64)
            } else {
                0.0
            };

            let (exports, definitions) = match file_cache.get(&file.rel_path) {
                Some(c) => (c.scanned.exports.clone(), c.scanned.definitions.len()),
                None => (Vec::new(), 0),
            };

            nodes.push(NodeRecord {
                id: file.rel_path.clone(),
                file: file.rel_path.clone(),
                language: file.language,
                size_bytes: file.size_bytes,
                mtime_secs: file.mtime_secs,
                fan_in: ca,
                fan_out: ce,
                instability,
                exports,
                definitions,
                is_test: is_test_path(&file.rel_path),
            });
        }

        // Build symbol definition & cross-file reference index.
        let mut symbols: BTreeMap<String, SymbolEntry> = BTreeMap::new();
        for (rel_path, cached) in &file_cache {
            for def in &cached.scanned.definitions {
                if def.name.is_empty() {
                    continue;
                }
                symbols
                    .entry(def.name.clone())
                    .or_default()
                    .definitions
                    .push(SymbolLocation {
                        file: rel_path.clone(),
                        name: def.name.clone(),
                        kind: def.kind,
                        line: def.line,
                        exported: def.exported,
                    });
            }
        }
        for (rel_path, cached) in &file_cache {
            for ident in &cached.scanned.references {
                if let Some(sym_entry) = symbols.get_mut(ident) {
                    sym_entry.referenced_in.push(rel_path.clone());
                }
            }
        }
        for sym_entry in symbols.values_mut() {
            sym_entry.definitions.sort_by(|a, b| {
                a.file
                    .cmp(&b.file)
                    .then_with(|| a.line.cmp(&b.line))
                    .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
            });
            sym_entry.referenced_in.sort();
            sym_entry.referenced_in.dedup();
        }

        let by_language = count_nodes_by_language(files);
        let cycle_count = find_tarjan_cycles(&nodes, &edges).len();

        let stats = GraphStats {
            node_count: nodes.len(),
            edge_count: edges.len(),
            cycle_count,
            symbol_count: symbols.len(),
            cache_hits,
            rescanned,
            by_language,
            walk: walk_stats,
        };

        let built_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        CodeGraph {
            schema: GRAPH_SCHEMA.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            owner: DEFAULT_OWNER.to_string(),
            built_at,
            nodes,
            edges,
            file_cache,
            symbols,
            stats,
        }
    }

    /// Compute strongly connected components (`size > 1`) and explicit file `self-loop` cycles
    /// deterministically using iterative Tarjan SCC.
    pub fn find_cycles(&self) -> Vec<CycleRecord> {
        find_tarjan_cycles(&self.nodes, &self.edges)
    }

    /// Look up a [`NodeRecord`] by normalized project-relative file path.
    pub fn node(&self, rel_path: &str) -> Option<&NodeRecord> {
        self.nodes
            .binary_search_by(|n| n.file.as_str().cmp(rel_path))
            .ok()
            .map(|idx| &self.nodes[idx])
            .or_else(|| self.nodes.iter().find(|n| n.file == rel_path))
    }

    /// Direct outgoing dependencies (`rel_path -> target`).
    pub fn direct_deps(&self, rel_path: &str) -> Vec<&EdgeRecord> {
        let mut out: Vec<&EdgeRecord> = self
            .edges
            .iter()
            .filter(|e| e.from == rel_path && e.to != rel_path)
            .collect();
        out.sort_by(|a, b| a.to.cmp(&b.to));
        out
    }

    /// Direct incoming dependents (`source -> rel_path`).
    pub fn direct_rdeps(&self, rel_path: &str) -> Vec<&EdgeRecord> {
        let mut out: Vec<&EdgeRecord> = self
            .edges
            .iter()
            .filter(|e| e.to == rel_path && e.from != rel_path)
            .collect();
        out.sort_by(|a, b| a.from.cmp(&b.from));
        out
    }

    /// Bounded N-hop upstream (`rdeps` callers/importers) and downstream (`deps` callees) blast radius.
    pub fn blast_radius(&self, target_rel: &str, max_depth: usize) -> BlastRadius {
        let found = self.node(target_rel).is_some();
        let node_map: BTreeMap<&str, &NodeRecord> =
            self.nodes.iter().map(|n| (n.file.as_str(), n)).collect();

        let mut out_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut in_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for edge in &self.edges {
            if edge.from == edge.to {
                continue;
            }
            out_adj
                .entry(edge.from.as_str())
                .or_default()
                .push(edge.to.as_str());
            in_adj
                .entry(edge.to.as_str())
                .or_default()
                .push(edge.from.as_str());
        }
        for list in out_adj.values_mut() {
            list.sort();
            list.dedup();
        }
        for list in in_adj.values_mut() {
            list.sort();
            list.dedup();
        }

        let upstream = bfs_hops(target_rel, max_depth, &in_adj, &node_map);
        let downstream = bfs_hops(target_rel, max_depth, &out_adj, &node_map);

        BlastRadius {
            target: target_rel.to_string(),
            found,
            max_depth,
            upstream,
            downstream,
        }
    }

    /// Serialize [`CodeGraph`] to a deterministic [`JsonVal`] object for `.crew/graph.json`.
    pub fn to_json_val(&self) -> JsonVal {
        let nodes_arr: Vec<JsonVal> = self
            .nodes
            .iter()
            .map(|n| {
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), JsonVal::from(n.id.as_str()));
                m.insert("file".to_string(), JsonVal::from(n.file.as_str()));
                m.insert("language".to_string(), JsonVal::from(n.language.as_str()));
                m.insert("sizeBytes".to_string(), JsonVal::from(n.size_bytes));
                m.insert("mtimeSecs".to_string(), JsonVal::from(n.mtime_secs));
                m.insert("fanIn".to_string(), JsonVal::from(n.fan_in));
                m.insert("fanOut".to_string(), JsonVal::from(n.fan_out));
                m.insert("instability".to_string(), JsonVal::from(n.instability));
                m.insert(
                    "exports".to_string(),
                    JsonVal::Arr(n.exports.iter().map(|s| JsonVal::from(s.as_str())).collect()),
                );
                m.insert("definitions".to_string(), JsonVal::from(n.definitions));
                m.insert("isTest".to_string(), JsonVal::from(n.is_test));
                JsonVal::Obj(m)
            })
            .collect();

        let edges_arr: Vec<JsonVal> = self
            .edges
            .iter()
            .map(|e| {
                let mut m = BTreeMap::new();
                m.insert("from".to_string(), JsonVal::from(e.from.as_str()));
                m.insert("to".to_string(), JsonVal::from(e.to.as_str()));
                m.insert("relation".to_string(), JsonVal::from(e.relation.as_str()));
                m.insert("weight".to_string(), JsonVal::from(e.weight));
                JsonVal::Obj(m)
            })
            .collect();

        let mut cache_map = BTreeMap::new();
        for (rel_path, entry) in &self.file_cache {
            cache_map.insert(rel_path.clone(), cached_file_entry_to_json(entry));
        }

        let mut sym_map = BTreeMap::new();
        for (name, entry) in &self.symbols {
            let defs: Vec<JsonVal> = entry
                .definitions
                .iter()
                .map(|d| {
                    let mut dm = BTreeMap::new();
                    dm.insert("file".to_string(), JsonVal::from(d.file.as_str()));
                    dm.insert("kind".to_string(), JsonVal::from(d.kind.as_str()));
                    dm.insert("line".to_string(), JsonVal::from(d.line));
                    dm.insert("exported".to_string(), JsonVal::from(d.exported));
                    JsonVal::Obj(dm)
                })
                .collect();
            let refs: Vec<JsonVal> = entry
                .referenced_in
                .iter()
                .map(|r| JsonVal::from(r.as_str()))
                .collect();
            let mut sm = BTreeMap::new();
            sm.insert("definitions".to_string(), JsonVal::Arr(defs));
            sm.insert("referencedIn".to_string(), JsonVal::Arr(refs));
            sym_map.insert(name.clone(), JsonVal::Obj(sm));
        }

        let mut lang_map = BTreeMap::new();
        for (lang, count) in &self.stats.by_language {
            lang_map.insert(lang.clone(), JsonVal::from(*count));
        }

        let mut stats_map = BTreeMap::new();
        stats_map.insert("nodeCount".to_string(), JsonVal::from(self.stats.node_count));
        stats_map.insert("edgeCount".to_string(), JsonVal::from(self.stats.edge_count));
        stats_map.insert("cycleCount".to_string(), JsonVal::from(self.stats.cycle_count));
        stats_map.insert(
            "symbolCount".to_string(),
            JsonVal::from(self.stats.symbol_count),
        );
        stats_map.insert("cacheHits".to_string(), JsonVal::from(self.stats.cache_hits));
        stats_map.insert("rescanned".to_string(), JsonVal::from(self.stats.rescanned));
        stats_map.insert("byLanguage".to_string(), JsonVal::Obj(lang_map));
        stats_map.insert(
            "skippedSymlinks".to_string(),
            JsonVal::from(self.stats.walk.skipped_symlinks),
        );
        stats_map.insert(
            "skippedIgnoredDirs".to_string(),
            JsonVal::from(self.stats.walk.skipped_ignored_dirs),
        );
        stats_map.insert(
            "skippedIgnoredFiles".to_string(),
            JsonVal::from(self.stats.walk.skipped_ignored_files),
        );
        stats_map.insert(
            "skippedUnsupported".to_string(),
            JsonVal::from(self.stats.walk.skipped_unsupported),
        );
        stats_map.insert(
            "skippedOversized".to_string(),
            JsonVal::from(self.stats.walk.skipped_oversized),
        );
        stats_map.insert(
            "skippedOverLimit".to_string(),
            JsonVal::from(self.stats.walk.skipped_over_limit),
        );
        stats_map.insert(
            "truncatedByMaxFiles".to_string(),
            JsonVal::from(self.stats.walk.truncated_by_max_files),
        );

        let mut root_map = BTreeMap::new();
        root_map.insert("schema".to_string(), JsonVal::from(self.schema.as_str()));
        root_map.insert("version".to_string(), JsonVal::from(self.version.as_str()));
        root_map.insert("owner".to_string(), JsonVal::from(self.owner.as_str()));
        root_map.insert("builtAt".to_string(), JsonVal::from(self.built_at));
        root_map.insert("nodes".to_string(), JsonVal::Arr(nodes_arr));
        root_map.insert("edges".to_string(), JsonVal::Arr(edges_arr));
        root_map.insert("fileCache".to_string(), JsonVal::Obj(cache_map));
        root_map.insert("symbols".to_string(), JsonVal::Obj(sym_map));
        root_map.insert("stats".to_string(), JsonVal::Obj(stats_map));
        JsonVal::Obj(root_map)
    }

    /// Deserialize a persisted [`CodeGraph`] from `.crew/graph.json`.
    pub fn from_json_val(val: &JsonVal) -> Result<Self, GraphError> {
        let obj = val
            .as_obj()
            .ok_or_else(|| GraphError::InvalidSchema("expected top-level JSON object".into()))?;
        let schema = obj
            .get("schema")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| GraphError::InvalidSchema("missing schema".into()))?;
        if schema != GRAPH_SCHEMA && schema != "propellerhead.code-graph.v1" {
            return Err(GraphError::InvalidSchema(format!(
                "unsupported schema '{schema}'"
            )));
        }
        let version = obj
            .get("version")
            .and_then(JsonVal::as_str)
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .to_string();
        let owner = obj
            .get("owner")
            .and_then(JsonVal::as_str)
            .and_then(|raw| validate_owner_id(raw).ok())
            .unwrap_or_else(|| DEFAULT_OWNER.to_string());
        let built_at = obj
            .get("builtAt")
            .and_then(JsonVal::as_u64)
            .unwrap_or(0);

        let nodes_json = obj
            .get("nodes")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| GraphError::InvalidSchema("nodes must be an array".into()))?;
        let mut nodes = Vec::with_capacity(nodes_json.len());
        for n in nodes_json {
            let nobj = n
                .as_obj()
                .ok_or_else(|| GraphError::InvalidSchema("node must be an object".into()))?;
            let raw_file = nobj
                .get("file")
                .or_else(|| nobj.get("id"))
                .and_then(JsonVal::as_str)
                .ok_or_else(|| GraphError::InvalidSchema("node missing file".into()))?;
            let clean_file = normalize_rel_path(raw_file)?;
            let lang_str = nobj
                .get("language")
                .and_then(JsonVal::as_str)
                .unwrap_or("javascript");
            let language = Language::from_id(lang_str)
                .or_else(|| Language::from_path(Path::new(&clean_file)))
                .ok_or_else(|| GraphError::InvalidSchema(format!("unknown language '{lang_str}'")))?;
            let exports = nobj
                .get("exports")
                .and_then(JsonVal::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();

            let is_test = nobj
                .get("isTest")
                .and_then(JsonVal::as_bool)
                .unwrap_or_else(|| is_test_path(&clean_file));

            nodes.push(NodeRecord {
                id: clean_file.clone(),
                file: clean_file,
                language,
                size_bytes: nobj.get("sizeBytes").and_then(JsonVal::as_u64).unwrap_or(0),
                mtime_secs: nobj.get("mtimeSecs").and_then(JsonVal::as_u64).unwrap_or(0),
                fan_in: nobj.get("fanIn").and_then(JsonVal::as_usize).unwrap_or(0),
                fan_out: nobj.get("fanOut").and_then(JsonVal::as_usize).unwrap_or(0),
                instability: nobj
                    .get("instability")
                    .and_then(JsonVal::as_f64)
                    .unwrap_or(0.0),
                exports,
                definitions: nobj
                    .get("definitions")
                    .and_then(JsonVal::as_usize)
                    .unwrap_or(0),
                is_test,
            });
        }
        nodes.sort_by(|a, b| a.file.cmp(&b.file));

        let edges_json = obj
            .get("edges")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| GraphError::InvalidSchema("edges must be an array".into()))?;
        let mut edges = Vec::with_capacity(edges_json.len());
        for e in edges_json {
            let eobj = e
                .as_obj()
                .ok_or_else(|| GraphError::InvalidSchema("edge must be an object".into()))?;
            let raw_from = eobj
                .get("from")
                .or_else(|| eobj.get("source"))
                .and_then(JsonVal::as_str)
                .ok_or_else(|| GraphError::InvalidSchema("edge missing from".into()))?;
            let raw_to = eobj
                .get("to")
                .or_else(|| eobj.get("target"))
                .and_then(JsonVal::as_str)
                .ok_or_else(|| GraphError::InvalidSchema("edge missing to".into()))?;
            edges.push(EdgeRecord {
                from: normalize_rel_path(raw_from)?,
                to: normalize_rel_path(raw_to)?,
                relation: eobj
                    .get("relation")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("imports")
                    .to_string(),
                weight: eobj.get("weight").and_then(JsonVal::as_usize).unwrap_or(1),
            });
        }
        edges.sort_by(|a, b| a.from.cmp(&b.from).then_with(|| a.to.cmp(&b.to)));

        let mut file_cache = BTreeMap::new();
        if let Some(cache_obj) = obj.get("fileCache").and_then(JsonVal::as_obj) {
            for (rel, entry_val) in cache_obj {
                let clean = normalize_rel_path(rel)?;
                if let Some(entry) = parse_cached_file_entry(entry_val) {
                    file_cache.insert(clean, entry);
                }
            }
        }

        let mut symbols = BTreeMap::new();
        if let Some(sym_obj) = obj.get("symbols").and_then(JsonVal::as_obj) {
            for (sym_name, sym_val) in sym_obj {
                let Some(sobj) = sym_val.as_obj() else {
                    continue;
                };
                let mut defs = Vec::new();
                if let Some(darr) = sobj.get("definitions").and_then(JsonVal::as_arr) {
                    for dval in darr {
                        let Some(dobj) = dval.as_obj() else {
                            continue;
                        };
                        let Some(raw_file) = dobj.get("file").and_then(JsonVal::as_str) else {
                            continue;
                        };
                        let Ok(clean_file) = normalize_rel_path(raw_file) else {
                            continue;
                        };
                        let kind = dobj
                            .get("kind")
                            .and_then(JsonVal::as_str)
                            .and_then(SymbolKind::from_id)
                            .unwrap_or(SymbolKind::Function);
                        defs.push(SymbolLocation {
                            file: clean_file,
                            name: sym_name.clone(),
                            kind,
                            line: dobj.get("line").and_then(JsonVal::as_usize).unwrap_or(1),
                            exported: dobj
                                .get("exported")
                                .and_then(JsonVal::as_bool)
                                .unwrap_or(false),
                        });
                    }
                }
                let mut refs = Vec::new();
                if let Some(rarr) = sobj.get("referencedIn").and_then(JsonVal::as_arr) {
                    for rval in rarr {
                        if let Some(rs) = rval.as_str() {
                            if let Ok(clean_ref) = normalize_rel_path(rs) {
                                refs.push(clean_ref);
                            }
                        }
                    }
                }
                symbols.insert(
                    sym_name.clone(),
                    SymbolEntry {
                        definitions: defs,
                        referenced_in: refs,
                    },
                );
            }
        }

        let mut by_language = BTreeMap::new();
        let mut walk = WalkStats::default();
        let mut cache_hits = 0usize;
        let mut rescanned = 0usize;

        if let Some(sobj) = obj.get("stats").and_then(JsonVal::as_obj) {
            cache_hits = sobj.get("cacheHits").and_then(JsonVal::as_usize).unwrap_or(0);
            rescanned = sobj.get("rescanned").and_then(JsonVal::as_usize).unwrap_or(0);
            walk.skipped_symlinks = sobj
                .get("skippedSymlinks")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            walk.skipped_ignored_dirs = sobj
                .get("skippedIgnoredDirs")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            walk.skipped_ignored_files = sobj
                .get("skippedIgnoredFiles")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            walk.skipped_unsupported = sobj
                .get("skippedUnsupported")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            walk.skipped_oversized = sobj
                .get("skippedOversized")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            walk.skipped_over_limit = sobj
                .get("skippedOverLimit")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            walk.truncated_by_max_files = sobj
                .get("truncatedByMaxFiles")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            if let Some(lobj) = sobj.get("byLanguage").and_then(JsonVal::as_obj) {
                for (k, v) in lobj {
                    if let Some(c) = v.as_usize() {
                        by_language.insert(k.clone(), c);
                    }
                }
            }
        }
        if by_language.is_empty() {
            for n in &nodes {
                *by_language
                    .entry(n.language.as_str().to_string())
                    .or_insert(0) += 1;
            }
        }

        let cycle_count = find_tarjan_cycles(&nodes, &edges).len();
        let stats = GraphStats {
            node_count: nodes.len(),
            edge_count: edges.len(),
            cycle_count,
            symbol_count: symbols.len(),
            cache_hits,
            rescanned,
            by_language,
            walk,
        };

        Ok(CodeGraph {
            schema: schema.to_string(),
            version,
            owner,
            built_at,
            nodes,
            edges,
            file_cache,
            symbols,
            stats,
        })
    }
}

fn bfs_hops<'a>(
    start: &'a str,
    max_depth: usize,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    node_map: &BTreeMap<&'a str, &'a NodeRecord>,
) -> Vec<BlastHop> {
    if max_depth == 0 {
        return Vec::new();
    }
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    visited.insert(start);
    let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
    queue.push_back((start, 0));

    let mut hops = Vec::new();
    while let Some((cur, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let Some(neighbors) = adj.get(cur) else {
            continue;
        };
        for &next in neighbors {
            if visited.insert(next) {
                let next_hop = depth + 1;
                let (lang, instab, is_test) = match node_map.get(next) {
                    Some(n) => (n.language.as_str().to_string(), n.instability, n.is_test),
                    None => ("unknown".to_string(), 0.0, is_test_path(next)),
                };
                hops.push(BlastHop {
                    file: next.to_string(),
                    hop: next_hop,
                    language: lang,
                    instability: instab,
                    is_test,
                });
                queue.push_back((next, next_hop));
            }
        }
    }

    hops.sort_by(|a, b| a.hop.cmp(&b.hop).then_with(|| a.file.cmp(&b.file)));
    hops
}

/// Iterative Tarjan strongly connected components algorithm + explicit self-loop cycle detection.
pub fn find_tarjan_cycles(nodes: &[NodeRecord], edges: &[EdgeRecord]) -> Vec<CycleRecord> {
    let mut sorted_nodes: Vec<&str> = nodes.iter().map(|n| n.file.as_str()).collect();
    let mut node_set: BTreeSet<&str> = sorted_nodes.iter().copied().collect();
    for e in edges {
        if node_set.insert(e.from.as_str()) {
            sorted_nodes.push(e.from.as_str());
        }
        if node_set.insert(e.to.as_str()) {
            sorted_nodes.push(e.to.as_str());
        }
    }
    sorted_nodes.sort();

    let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut self_loops: BTreeSet<&str> = BTreeSet::new();
    for &n in &sorted_nodes {
        outgoing.insert(n, Vec::new());
    }
    for e in edges {
        if e.from == e.to {
            self_loops.insert(e.from.as_str());
        } else {
            outgoing
                .entry(e.from.as_str())
                .or_default()
                .push(e.to.as_str());
        }
    }
    for neighbors in outgoing.values_mut() {
        neighbors.sort();
        neighbors.dedup();
    }

    struct Frame<'a> {
        v: &'a str,
        neighbors: Vec<&'a str>,
        ni: usize,
    }

    let mut next_index = 0usize;
    let mut indices: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lowlink: BTreeMap<&str, usize> = BTreeMap::new();
    let mut on_stack: BTreeSet<&str> = BTreeSet::new();
    let mut tarjan_stack: Vec<&str> = Vec::new();
    let mut cycles: Vec<CycleRecord> = Vec::new();

    for &start_node in &sorted_nodes {
        if indices.contains_key(start_node) {
            continue;
        }

        indices.insert(start_node, next_index);
        lowlink.insert(start_node, next_index);
        next_index += 1;
        tarjan_stack.push(start_node);
        on_stack.insert(start_node);

        let mut call_stack = vec![Frame {
            v: start_node,
            neighbors: outgoing.get(start_node).cloned().unwrap_or_default(),
            ni: 0,
        }];

        while let Some(top) = call_stack.last_mut() {
            let v = top.v;
            if top.ni < top.neighbors.len() {
                let w = top.neighbors[top.ni];
                top.ni += 1;

                if !indices.contains_key(w) {
                    indices.insert(w, next_index);
                    lowlink.insert(w, next_index);
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack.insert(w);
                    call_stack.push(Frame {
                        v: w,
                        neighbors: outgoing.get(w).cloned().unwrap_or_default(),
                        ni: 0,
                    });
                } else if on_stack.contains(w) {
                    let w_idx = indices[w];
                    let v_low = lowlink[v];
                    if w_idx < v_low {
                        lowlink.insert(v, w_idx);
                    }
                }
                continue;
            }

            let finished_v = v;
            let v_low = lowlink[finished_v];
            let v_idx = indices[finished_v];
            call_stack.pop();

            if let Some(parent) = call_stack.last() {
                let p_low = lowlink[parent.v];
                if v_low < p_low {
                    lowlink.insert(parent.v, v_low);
                }
            }

            if v_low == v_idx {
                let mut component = Vec::new();
                while let Some(w) = tarjan_stack.pop() {
                    on_stack.remove(w);
                    component.push(w.to_string());
                    if w == finished_v {
                        break;
                    }
                }
                if component.len() > 1 {
                    component.sort();
                    cycles.push(CycleRecord {
                        kind: "scc".to_string(),
                        size: component.len(),
                        nodes: component,
                    });
                }
            }
        }
    }

    for self_node in self_loops {
        cycles.push(CycleRecord {
            kind: "self-loop".to_string(),
            size: 1,
            nodes: vec![self_node.to_string()],
        });
    }

    cycles.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| {
                let a0 = a.nodes.first().map_or("", String::as_str);
                let b0 = b.nodes.first().map_or("", String::as_str);
                a0.cmp(b0)
            })
    });

    cycles
}

fn cached_file_entry_to_json(entry: &CachedFileEntry) -> JsonVal {
    let imports: Vec<JsonVal> = entry
        .scanned
        .imports
        .iter()
        .map(import_spec_to_json)
        .collect();
    let exports: Vec<JsonVal> = entry
        .scanned
        .exports
        .iter()
        .map(|s| JsonVal::from(s.as_str()))
        .collect();
    let defs: Vec<JsonVal> = entry
        .scanned
        .definitions
        .iter()
        .map(|d| {
            let mut dm = BTreeMap::new();
            dm.insert("name".to_string(), JsonVal::from(d.name.as_str()));
            dm.insert("kind".to_string(), JsonVal::from(d.kind.as_str()));
            dm.insert("line".to_string(), JsonVal::from(d.line));
            dm.insert("exported".to_string(), JsonVal::from(d.exported));
            JsonVal::Obj(dm)
        })
        .collect();
    let refs: Vec<JsonVal> = entry
        .scanned
        .references
        .iter()
        .map(|s| JsonVal::from(s.as_str()))
        .collect();

    let mut m = BTreeMap::new();
    m.insert("mtime_secs".to_string(), JsonVal::from(entry.mtime_secs));
    m.insert("size_bytes".to_string(), JsonVal::from(entry.size_bytes));
    m.insert(
        "language".to_string(),
        JsonVal::from(entry.language.as_str()),
    );
    m.insert("imports".to_string(), JsonVal::Arr(imports));
    m.insert("exports".to_string(), JsonVal::Arr(exports));
    m.insert("definitions".to_string(), JsonVal::Arr(defs));
    m.insert("references".to_string(), JsonVal::Arr(refs));
    JsonVal::Obj(m)
}

fn import_spec_to_json(spec: &ImportSpec) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("raw".to_string(), JsonVal::from(spec.raw.as_str()));
    m.insert("line".to_string(), JsonVal::from(spec.line));
    m.insert(
        "symbols".to_string(),
        JsonVal::Arr(
            spec.symbols
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    match &spec.kind {
        ImportKind::JsModule => {
            m.insert("kind".to_string(), JsonVal::from("js_module"));
        }
        ImportKind::RustMod { custom_path } => {
            m.insert("kind".to_string(), JsonVal::from("rust_mod"));
            if let Some(cp) = custom_path {
                m.insert("custom_path".to_string(), JsonVal::from(cp.as_str()));
            }
        }
        ImportKind::RustUse => {
            m.insert("kind".to_string(), JsonVal::from("rust_use"));
        }
        ImportKind::PythonImport => {
            m.insert("kind".to_string(), JsonVal::from("python_import"));
        }
        ImportKind::PythonFrom { level } => {
            m.insert("kind".to_string(), JsonVal::from("python_from"));
            m.insert("level".to_string(), JsonVal::from(*level));
        }
        ImportKind::GoImport => {
            m.insert("kind".to_string(), JsonVal::from("go_import"));
        }
        ImportKind::RelativeOrPath => {
            m.insert("kind".to_string(), JsonVal::from("relative_or_path"));
        }
        ImportKind::Namespace => {
            m.insert("kind".to_string(), JsonVal::from("namespace"));
        }
    }
    JsonVal::Obj(m)
}

fn parse_cached_file_entry(val: &JsonVal) -> Option<CachedFileEntry> {
    let obj = val.as_obj()?;
    let mtime_secs = obj
        .get("mtime_secs")
        .or_else(|| obj.get("mtimeSecs"))
        .and_then(JsonVal::as_u64)?;
    let size_bytes = obj
        .get("size_bytes")
        .or_else(|| obj.get("sizeBytes"))
        .and_then(JsonVal::as_u64)?;
    let language = Language::from_id(obj.get("language")?.as_str()?)?;

    let mut imports = Vec::new();
    for item in obj.get("imports")?.as_arr()? {
        imports.push(parse_import_spec(item)?);
    }

    let exports = obj
        .get("exports")?
        .as_arr()?
        .iter()
        .filter_map(JsonVal::as_str)
        .map(str::to_string)
        .collect();

    let mut definitions = Vec::new();
    for dval in obj.get("definitions")?.as_arr()? {
        let dobj = dval.as_obj()?;
        definitions.push(SymbolDef {
            name: dobj.get("name")?.as_str()?.to_string(),
            kind: SymbolKind::from_id(dobj.get("kind")?.as_str()?)?,
            line: dobj.get("line")?.as_usize()?,
            exported: dobj.get("exported")?.as_bool()?,
        });
    }

    let references = obj
        .get("references")?
        .as_arr()?
        .iter()
        .filter_map(JsonVal::as_str)
        .map(str::to_string)
        .collect();

    Some(CachedFileEntry {
        mtime_secs,
        size_bytes,
        language,
        scanned: ScannedFile {
            imports,
            exports,
            definitions,
            references,
        },
    })
}

fn parse_import_spec(val: &JsonVal) -> Option<ImportSpec> {
    let obj = val.as_obj()?;
    let raw = obj.get("raw")?.as_str()?.to_string();
    let line = obj.get("line").and_then(JsonVal::as_usize).unwrap_or(1);
    let symbols = obj
        .get("symbols")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let kind_str = obj.get("kind")?.as_str()?;
    let kind = match kind_str {
        "js_module" => ImportKind::JsModule,
        "rust_mod" => ImportKind::RustMod {
            custom_path: obj
                .get("custom_path")
                .and_then(JsonVal::as_str)
                .map(str::to_string),
        },
        "rust_use" => ImportKind::RustUse,
        "python_import" => ImportKind::PythonImport,
        "python_from" => ImportKind::PythonFrom {
            level: obj.get("level").and_then(JsonVal::as_usize).unwrap_or(1),
        },
        "go_import" => ImportKind::GoImport,
        "relative_or_path" => ImportKind::RelativeOrPath,
        "namespace" => ImportKind::Namespace,
        _ => return None,
    };

    Some(ImportSpec {
        raw,
        kind,
        symbols,
        line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tarjan_scc_and_self_loops_match_expected_ordering() {
        let names = [
            "src/a.rs",
            "src/b.rs",
            "src/c.rs",
            "src/entry.rs",
            "src/leaf.rs",
            "src/self.rs",
            "src/x.rs",
            "src/y.rs",
        ];
        let nodes: Vec<NodeRecord> = names
            .iter()
            .map(|f| NodeRecord {
                id: (*f).to_string(),
                file: (*f).to_string(),
                language: Language::Rust,
                size_bytes: 10,
                mtime_secs: 1,
                fan_in: 0,
                fan_out: 0,
                instability: 0.0,
                exports: vec![],
                definitions: 0,
                is_test: is_test_path(f),
            })
            .collect();

        let edge_pairs = [
            ("src/entry.rs", "src/a.rs"),
            ("src/a.rs", "src/b.rs"),
            ("src/b.rs", "src/c.rs"),
            ("src/c.rs", "src/a.rs"),
            ("src/x.rs", "src/y.rs"),
            ("src/y.rs", "src/x.rs"),
            ("src/self.rs", "src/self.rs"),
            ("src/a.rs", "src/leaf.rs"),
        ];
        let edges: Vec<EdgeRecord> = edge_pairs
            .iter()
            .map(|(from, to)| EdgeRecord {
                from: (*from).to_string(),
                to: (*to).to_string(),
                relation: "imports".to_string(),
                weight: 1,
            })
            .collect();

        let cycles = find_tarjan_cycles(&nodes, &edges);
        assert_eq!(cycles.len(), 3);
        assert_eq!(cycles[0].kind, "scc");
        assert_eq!(cycles[0].size, 3);
        assert_eq!(cycles[0].nodes, vec!["src/a.rs", "src/b.rs", "src/c.rs"]);
        assert_eq!(cycles[1].kind, "scc");
        assert_eq!(cycles[1].size, 2);
        assert_eq!(cycles[1].nodes, vec!["src/x.rs", "src/y.rs"]);
        assert_eq!(cycles[2].kind, "self-loop");
        assert_eq!(cycles[2].size, 1);
        assert_eq!(cycles[2].nodes, vec!["src/self.rs"]);
    }

    fn make_unique_temp_dir(label: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("crew-graph-{label}-{pid}-{seq}-{nanos}"));
        fs::create_dir_all(&base).expect("create temp dir");
        base
    }

    #[test]
    fn incremental_build_persists_0600_reuses_cache_and_computes_instability_and_blast_radius() {
        let tmp = make_unique_temp_dir("incremental");
        let src_dir = tmp.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        fs::write(
            src_dir.join("entry.ts"),
            "import { runA } from './a';\nexport function mainEntry() { return runA(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("a.ts"),
            "import { runB } from './b';\nexport function runA() { return runB(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("b.ts"),
            "import { runA } from './a';\nimport { leafVal } from './leaf';\nexport function runB() { return leafVal + (runA ? 1 : 0); }\n",
        )
        .unwrap();
        fs::write(src_dir.join("leaf.ts"), "export const leafVal = 42;\n").unwrap();

        // 1. Cold build
        let g1 = build_and_persist(&tmp, BuildOptions::default()).expect("cold build");
        assert_eq!(g1.stats.node_count, 4);
        assert_eq!(g1.stats.rescanned, 4);
        assert_eq!(g1.stats.cache_hits, 0);
        assert_eq!(g1.stats.cycle_count, 1);

        let graph_file = tmp.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME);
        assert!(graph_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&graph_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify Martin instability `I = Ce / (Ca + Ce)`:
        // entry.ts: Ca=0, Ce=1 -> 1.0
        // leaf.ts:  Ca=1, Ce=0 -> 0.0
        // a.ts:     Ca=2 (entry, b), Ce=1 (b) -> 1/3 = 0.333
        // b.ts:     Ca=1 (a), Ce=2 (a, leaf) -> 2/3 = 0.667
        assert_eq!(g1.node("src/entry.ts").unwrap().instability, 1.0);
        assert_eq!(g1.node("src/leaf.ts").unwrap().instability, 0.0);
        assert_eq!(g1.node("src/a.ts").unwrap().instability, 0.333);
        assert_eq!(g1.node("src/b.ts").unwrap().instability, 0.667);

        // Verify bounded blast radius around `src/a.ts` with depth=1 vs depth=2.
        let br1 = g1.blast_radius("src/a.ts", 1);
        let up1: Vec<&str> = br1.upstream.iter().map(|h| h.file.as_str()).collect();
        let down1: Vec<&str> = br1.downstream.iter().map(|h| h.file.as_str()).collect();
        assert_eq!(up1, vec!["src/b.ts", "src/entry.ts"]);
        assert_eq!(down1, vec!["src/b.ts"]);

        let br2 = g1.blast_radius("src/a.ts", 2);
        let down2: Vec<(&str, usize)> = br2
            .downstream
            .iter()
            .map(|h| (h.file.as_str(), h.hop))
            .collect();
        assert_eq!(down2, vec![("src/b.ts", 1), ("src/leaf.ts", 2)]);

        // 2. Warm incremental build with zero changes -> 100% cache hits
        let g2 = build_and_persist(&tmp, BuildOptions::default()).expect("warm build");
        assert_eq!(g2.stats.cache_hits, 4);
        assert_eq!(g2.stats.rescanned, 0);

        // 3. Modify only `src/leaf.ts` (different size) -> 3 cache hits, 1 rescan
        fs::write(
            src_dir.join("leaf.ts"),
            "export const leafVal = 99;\nexport const extraSym = true;\n",
        )
        .unwrap();
        let g3 = build_and_persist(&tmp, BuildOptions::default()).expect("incremental build");
        assert_eq!(g3.stats.cache_hits, 3);
        assert_eq!(g3.stats.rescanned, 1);
        assert!(g3.symbols.contains_key("extraSym"));

        // 4. Force rebuild -> 0 cache hits, 4 rescans
        let g4 = build_and_persist(
            &tmp,
            BuildOptions {
                force: true,
                limits: WalkLimits::default(),
                owner: None,
            },
        )
        .expect("force build");
        assert_eq!(g4.stats.cache_hits, 0);
        assert_eq!(g4.stats.rescanned, 4);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_graph_dir_and_graph_json_and_traversal() {
        use std::os::unix::fs::symlink;

        let tmp = make_unique_temp_dir("symlink-guard");
        let outside = make_unique_temp_dir("outside-target");
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(tmp.join("src/main.rs"), "fn main() {}\n").unwrap();

        // Path traversal rejected
        assert!(matches!(
            resolve_path_within_root(&tmp, "../outside.json"),
            Err(WalkError::PathTraversal(_))
        ));

        // Symlinked `.crew` directory rejected
        symlink(&outside, tmp.join(GRAPH_DIR_NAME)).unwrap();
        let err_dir = build_and_persist(&tmp, BuildOptions::default()).unwrap_err();
        assert!(matches!(err_dir, GraphError::Walk(WalkError::SymlinkRefused(_))));
        fs::remove_file(tmp.join(GRAPH_DIR_NAME)).unwrap();

        // Real `.crew` directory with symlinked `graph.json` rejected
        fs::create_dir_all(tmp.join(GRAPH_DIR_NAME)).unwrap();
        let victim = outside.join("victim.json");
        fs::write(&victim, "{}").unwrap();
        symlink(&victim, tmp.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME)).unwrap();
        let err_file = build_and_persist(&tmp, BuildOptions::default()).unwrap_err();
        assert!(matches!(
            err_file,
            GraphError::Walk(WalkError::SymlinkRefused(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&outside);
    }
}
