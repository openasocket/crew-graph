// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{parse_json, JsonError, JsonVal};
use crate::lang::{
    classify_unresolved_import, count_nodes_by_language, scan_source, ImportKind, ImportSpec,
    LocalResolver, ScannedFile, SymbolDef, SymbolKind, UnresolvedKind,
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
    pub symbols: Vec<String>,
    pub lines: Vec<usize>,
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

/// Edge-confirmed vs. lexical-only cross-file reference split for a symbol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SymbolReferences {
    pub confirmed: Vec<String>,
    pub lexical: Vec<String>,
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
    pub via: String,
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

/// Bounded N-hop deduplicated union upstream and downstream impact set across multiple target files.
#[derive(Debug, Clone, PartialEq)]
pub struct MultiBlastRadius {
    pub targets: Vec<String>,
    pub found_targets: Vec<String>,
    pub missing_targets: Vec<String>,
    pub found: bool,
    pub max_depth: usize,
    pub upstream: Vec<BlastHop>,
    pub downstream: Vec<BlastHop>,
}

/// Single directed dependency step along a shortest-path chain (`from -> to`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEdgeStep {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub weight: usize,
    pub symbols: Vec<String>,
    pub lines: Vec<usize>,
}

/// A single simple shortest dependency path from `from` to `to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyPath {
    pub nodes: Vec<String>,
    pub steps: Vec<PathEdgeStep>,
}

/// Result of a shortest-path query over outgoing dependency edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathQueryResult {
    pub from: String,
    pub to: String,
    pub from_found: bool,
    pub to_found: bool,
    pub found: bool,
    pub hop_count: usize,
    pub path: Vec<String>,
    pub steps: Vec<PathEdgeStep>,
    pub paths: Vec<DependencyPath>,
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

/// Rolled-up directory/module metrics at a fixed prefix depth (`1..=8`).
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleRecord {
    pub module: String,
    pub file_count: usize,
    pub languages: Vec<String>,
    pub internal_edges: usize,
    pub fan_in: usize,
    pub fan_out: usize,
    pub instability: f64,
}

/// Aggregated directed dependency edge between two distinct rolled-up modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleEdge {
    pub from: String,
    pub to: String,
    pub weight: usize,
}

/// Complete architectural directory/module rollup at prefix depth `level`.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleRollup {
    pub level: usize,
    pub modules: Vec<ModuleRecord>,
    pub edges: Vec<ModuleEdge>,
    pub cycles: Vec<CycleRecord>,
}

/// Metadata for a zero-incoming-edge (`fan_in == 0`) non-test file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanFile {
    pub file: String,
    pub language: Language,
    pub fan_out: usize,
    pub exports: usize,
    pub definitions: usize,
}

/// Partition of `fan_in == 0` non-test files into `entrypoints` and `orphans`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrphanReport {
    pub entrypoints: Vec<OrphanFile>,
    pub orphans: Vec<OrphanFile>,
}

/// Exported symbol definition with zero confirmed or cross-file references outside its defining file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadExport {
    pub file: String,
    pub name: String,
    pub kind: SymbolKind,
    pub line: usize,
}

/// Minimum absolute Martin instability shift reported by [`diff_graphs`].
pub const INSTABILITY_DELTA_THRESHOLD: f64 = 0.15;

/// File located in the intersecting blast radius of two file slices ([`CodeGraph::compute_overlap`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapBlastFile {
    pub file: String,
    pub hop_a: usize,
    pub hop_b: usize,
    pub relation_a: String,
    pub relation_b: String,
}

/// Multi-agent task-slice collision and blast-radius overlap analysis ([`CodeGraph::compute_overlap`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapReport {
    pub set_a: Vec<String>,
    pub set_b: Vec<String>,
    pub found_a: Vec<String>,
    pub missing_a: Vec<String>,
    pub found_b: Vec<String>,
    pub missing_b: Vec<String>,
    pub max_depth: usize,
    pub conflicts: bool,
    pub shared_files: Vec<String>,
    pub shared_upstream: Vec<String>,
    pub shared_downstream: Vec<String>,
    pub shared_blast_radius: Vec<OverlapBlastFile>,
    pub boundary_edges: Vec<EdgeRecord>,
}

/// Bounded neighborhood subgraph and boundary contract around `seed_files` ([`CodeGraph::extract_subgraph`]).
#[derive(Debug, Clone, PartialEq)]
pub struct SubgraphReport {
    pub seed_files: Vec<String>,
    pub found_seeds: Vec<String>,
    pub missing_seeds: Vec<String>,
    pub found: bool,
    pub max_depth: usize,
    pub nodes: Vec<NodeRecord>,
    pub internal_edges: Vec<EdgeRecord>,
    pub boundary_inbound: Vec<EdgeRecord>,
    pub boundary_outbound: Vec<EdgeRecord>,
}

/// Publicly exported symbol present in `baseline` that is no longer exported by that file in `current`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedExport {
    pub file: String,
    pub name: String,
    pub kind: Option<SymbolKind>,
    pub file_removed: bool,
}

/// Significant Martin instability shift (`|delta| >= 0.15`) for a file between `baseline` and `current`.
#[derive(Debug, Clone, PartialEq)]
pub struct InstabilityDelta {
    pub file: String,
    pub before: f64,
    pub after: f64,
    pub delta: f64,
}

/// Structural, cycle, public-export, and instability diff between two [`CodeGraph`] snapshots ([`diff_graphs`]).
#[derive(Debug, Clone, PartialEq)]
pub struct GraphDiff {
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub added_edges: Vec<EdgeRecord>,
    pub removed_edges: Vec<EdgeRecord>,
    pub new_cycles: Vec<CycleRecord>,
    pub resolved_cycles: Vec<CycleRecord>,
    pub removed_exports: Vec<RemovedExport>,
    pub instability_deltas: Vec<InstabilityDelta>,
}

impl GraphDiff {
    /// Returns `true` when any structural, cycle, export, or instability delta was detected.
    pub fn has_changes(&self) -> bool {
        !self.added_nodes.is_empty()
            || !self.removed_nodes.is_empty()
            || !self.added_edges.is_empty()
            || !self.removed_edges.is_empty()
            || !self.new_cycles.is_empty()
            || !self.resolved_cycles.is_empty()
            || !self.removed_exports.is_empty()
            || !self.instability_deltas.is_empty()
    }
}

/// A local/relative import specifier that failed to resolve to any discovered project file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedImportRecord {
    pub file: String,
    pub line: usize,
    pub raw: String,
    pub kind: String,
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
    pub externals: BTreeMap<String, Vec<String>>,
    pub unresolved: Vec<UnresolvedImportRecord>,
    pub stats: GraphStats,
}

pub fn round3(val: f64) -> f64 {
    if !val.is_finite() || val == 0.0 {
        0.0
    } else {
        let r = (val * 1000.0).round() / 1000.0;
        if r == 0.0 {
            0.0
        } else {
            r
        }
    }
}

/// Compute the directory prefix bucket for `rel_path` at prefix depth `level` (clamped `1..=8`).
/// Root-level files without a parent directory map to `"."`.
pub fn module_prefix_for_path(rel_path: &str, level: usize) -> String {
    let clamped = level.clamp(1, 8);
    let normalized = rel_path.replace('\\', "/");
    let segments: Vec<&str> = normalized
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let Some((_file_name, dir_segments)) = segments.split_last() else {
        return ".".to_string();
    };
    if dir_segments.is_empty() {
        ".".to_string()
    } else {
        let take_n = dir_segments.len().min(clamped);
        dir_segments[..take_n].join("/")
    }
}

/// Deterministic multi-language entrypoint classifier for normalized project-relative paths.
///
/// Matches standard entrypoint filenames (`main.*`, `index.*`, `mod.rs`, `lib.rs`, `build.rs`,
/// `cli.*`, `__init__.py`, `__main__.py`, `Program.cs`, root `*.config.*` / `manage.py` / `setup.py`)
/// and standard entrypoint directories (`bin/**`, `cmd/**`, `pages/**`, `app/**`, `routes/**`,
/// `scripts/**`, `examples/**`, `benches/**`).
pub fn is_entrypoint_path(rel_path: &str) -> bool {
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
            "bin" | "cmd" | "pages" | "app" | "routes" | "scripts" | "examples" | "benches"
        ) {
            return true;
        }
    }

    let file_lower = file_name.to_ascii_lowercase();
    if matches!(
        file_lower.as_str(),
        "mod.rs" | "lib.rs" | "build.rs" | "__init__.py" | "__main__.py"
    ) {
        return true;
    }

    let (stem, ext) = match file_name.rsplit_once('.') {
        Some((s, e)) => (s, e),
        None => (file_name, ""),
    };
    let stem_lower = stem.to_ascii_lowercase();
    let ext_lower = ext.to_ascii_lowercase();

    if matches!(stem_lower.as_str(), "main" | "index" | "cli")
        || file_lower.starts_with("index.")
        || (ext_lower == "cs" && stem_lower == "program")
    {
        return true;
    }

    if dir_segments.is_empty()
        && (matches!(stem_lower.as_str(), "manage" | "setup")
            || stem_lower.ends_with(".config"))
    {
        return true;
    }

    false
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

    let resolver = LocalResolver::try_from_root_and_files(&resolved_root, &retained_files)?;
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
        #[derive(Default)]
        struct EdgeAccum {
            weight: usize,
            symbols: BTreeSet<String>,
            lines: BTreeSet<usize>,
        }

        let mut edge_accums: BTreeMap<(String, String), EdgeAccum> = BTreeMap::new();
        let mut outgoing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut incoming: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut external_accums: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut unresolved_set: BTreeSet<(String, usize, String, String)> = BTreeSet::new();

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
                if resolved_targets.is_empty() {
                    match classify_unresolved_import(file.language, spec) {
                        UnresolvedKind::External { package } => {
                            if !package.is_empty() {
                                external_accums
                                    .entry(file.rel_path.clone())
                                    .or_default()
                                    .insert(package);
                            }
                        }
                        UnresolvedKind::UnresolvedLocal => {
                            unresolved_set.insert((
                                file.rel_path.clone(),
                                spec.line,
                                spec.raw.clone(),
                                spec.kind.as_str().to_string(),
                            ));
                        }
                    }
                    continue;
                }
                for target in resolved_targets {
                    let accum = edge_accums
                        .entry((file.rel_path.clone(), target.clone()))
                        .or_default();
                    accum.weight += 1;
                    for sym in &spec.symbols {
                        if !sym.is_empty() {
                            accum.symbols.insert(sym.clone());
                        }
                    }
                    if spec.line > 0 {
                        accum.lines.insert(spec.line);
                    }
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

        let mut edges = Vec::with_capacity(edge_accums.len());
        for ((from, to), accum) in edge_accums {
            edges.push(EdgeRecord {
                from,
                to,
                relation: "imports".to_string(),
                weight: accum.weight,
                symbols: accum.symbols.into_iter().collect(),
                lines: accum.lines.into_iter().collect(),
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

        let externals: BTreeMap<String, Vec<String>> = external_accums
            .into_iter()
            .filter(|(_, pkgs)| !pkgs.is_empty())
            .map(|(file, pkgs)| (file, pkgs.into_iter().collect()))
            .collect();
        let unresolved: Vec<UnresolvedImportRecord> = unresolved_set
            .into_iter()
            .map(|(file, line, raw, kind)| UnresolvedImportRecord {
                file,
                line,
                raw,
                kind,
            })
            .collect();

        CodeGraph {
            schema: GRAPH_SCHEMA.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            owner: DEFAULT_OWNER.to_string(),
            built_at,
            nodes,
            edges,
            file_cache,
            symbols,
            externals,
            unresolved,
            stats,
        }
    }

    /// Classify cross-file references to `name` into edge-backed `confirmed` references
    /// (direct or 2-hop re-export dependency edge to a defining/exporting file, or explicit
    /// `ImportSpec.symbols` edge targeting a defining/exporting file) vs. `lexical` token hits.
    pub fn classify_symbol_references(&self, name: &str) -> SymbolReferences {
        self.classify_symbol_references_filtered(name, None, false)
    }

    /// Classify cross-file references to `name` with optional definition `kind` and `exported_only`
    /// constraints on origin definitions.
    pub fn classify_symbol_references_filtered(
        &self,
        name: &str,
        kind_filter: Option<SymbolKind>,
        exported_only: bool,
    ) -> SymbolReferences {
        let mut all_refs: BTreeSet<&str> = BTreeSet::new();
        let mut def_files: BTreeSet<&str> = BTreeSet::new();
        let mut export_files: BTreeSet<&str> = BTreeSet::new();

        if let Some(entry) = self.symbols.get(name) {
            for d in &entry.definitions {
                if let Some(want_kind) = kind_filter {
                    if d.kind != want_kind {
                        continue;
                    }
                }
                if exported_only && !d.exported {
                    continue;
                }
                def_files.insert(d.file.as_str());
                if d.exported {
                    export_files.insert(d.file.as_str());
                }
            }
            for r in &entry.referenced_in {
                all_refs.insert(r.as_str());
            }
        }

        for (rel_path, cached) in &self.file_cache {
            for d in &cached.scanned.definitions {
                if d.name != name {
                    continue;
                }
                if let Some(want_kind) = kind_filter {
                    if d.kind != want_kind {
                        continue;
                    }
                }
                if exported_only && !d.exported {
                    continue;
                }
                def_files.insert(rel_path.as_str());
                if d.exported {
                    export_files.insert(rel_path.as_str());
                }
            }
            if cached
                .scanned
                .references
                .binary_search_by(|s| s.as_str().cmp(name))
                .is_ok()
                || cached.scanned.references.iter().any(|s| s == name)
            {
                all_refs.insert(rel_path.as_str());
            }
        }

        let mut raw_exporters: BTreeSet<&str> = BTreeSet::new();
        for node in &self.nodes {
            if node.exports.iter().any(|s| s == name) {
                raw_exporters.insert(node.file.as_str());
            }
        }
        for (rel_path, cached) in &self.file_cache {
            if cached
                .scanned
                .exports
                .binary_search_by(|s| s.as_str().cmp(name))
                .is_ok()
                || cached.scanned.exports.iter().any(|s| s == name)
            {
                raw_exporters.insert(rel_path.as_str());
            }
        }

        let mut out_edges: BTreeMap<&str, Vec<&EdgeRecord>> = BTreeMap::new();
        for edge in &self.edges {
            if edge.from == edge.to {
                continue;
            }
            out_edges
                .entry(edge.from.as_str())
                .or_default()
                .push(edge);
        }

        if kind_filter.is_none() {
            export_files.extend(raw_exporters.iter().copied());
        } else {
            // Retain re-exporters that reach at least one matching definition file within 2 hops.
            for &exp_file in &raw_exporters {
                if def_files.contains(exp_file) {
                    export_files.insert(exp_file);
                    continue;
                }
                if let Some(edges1) = out_edges.get(exp_file) {
                    let reaches = edges1.iter().any(|e1| {
                        def_files.contains(e1.to.as_str())
                            || (raw_exporters.contains(e1.to.as_str())
                                && out_edges.get(e1.to.as_str()).is_some_and(|edges2| {
                                    edges2
                                        .iter()
                                        .any(|e2| def_files.contains(e2.to.as_str()))
                                }))
                    });
                    if reaches {
                        export_files.insert(exp_file);
                    }
                }
            }
        }

        let mut origin_files: BTreeSet<&str> = def_files.clone();
        origin_files.extend(export_files.iter().copied());

        // Files that re-export `name` explicitly or via wildcard `export * from '...'`.
        let mut reexport_files: BTreeSet<&str> = export_files.clone();
        for edge in &self.edges {
            if edge.from != edge.to
                && origin_files.contains(edge.to.as_str())
                && edge.symbols.iter().any(|s| s == "*")
            {
                reexport_files.insert(edge.from.as_str());
            }
        }

        let mut confirmed_set: BTreeSet<&str> = BTreeSet::new();

        // Rule B: explicit `ImportSpec.symbols` (`EdgeRecord.symbols`) targeting a defining/exporting
        // file (or a wildcard/re-export barrel targeting a defining/exporting file).
        for edge in &self.edges {
            if edge.from == edge.to {
                continue;
            }
            if !edge.symbols.iter().any(|s| s == name) {
                continue;
            }
            let targets_origin = origin_files.contains(edge.to.as_str())
                || (reexport_files.contains(edge.to.as_str())
                    && out_edges.get(edge.to.as_str()).is_some_and(|edges2| {
                        edges2
                            .iter()
                            .any(|e2| e2.to != edge.from && origin_files.contains(e2.to.as_str()))
                    }));
            if targets_origin {
                confirmed_set.insert(edge.from.as_str());
            }
        }

        // Rule A: classify every file in `referenced_in` by 1-hop or 2-hop (via re-exporting files)
        // dependency edge to a defining or exporting file.
        let mut lexical_set: BTreeSet<&str> = BTreeSet::new();
        for &ref_file in &all_refs {
            if confirmed_set.contains(ref_file) {
                continue;
            }
            let mut has_backing_edge = false;
            if let Some(edges1) = out_edges.get(ref_file) {
                for e1 in edges1 {
                    let mid = e1.to.as_str();
                    if origin_files.contains(mid) {
                        has_backing_edge = true;
                        break;
                    }
                    if reexport_files.contains(mid) {
                        if let Some(edges2) = out_edges.get(mid) {
                            if edges2.iter().any(|e2| {
                                e2.to.as_str() != ref_file && origin_files.contains(e2.to.as_str())
                            }) {
                                has_backing_edge = true;
                                break;
                            }
                        }
                    }
                }
            }
            if has_backing_edge {
                confirmed_set.insert(ref_file);
            } else {
                lexical_set.insert(ref_file);
            }
        }

        SymbolReferences {
            confirmed: confirmed_set.into_iter().map(String::from).collect(),
            lexical: lexical_set.into_iter().map(String::from).collect(),
        }
    }

    /// Aggregate nodes and edges to directory prefix depth `level` (clamped `1..=8`), computing
    /// per-module coupling/instability, weighted inter-module edges, and module-level Tarjan SCC cycles.
    pub fn module_rollup(&self, level: usize) -> ModuleRollup {
        let clamped_level = level.clamp(1, 8);

        #[derive(Default)]
        struct ModAccum {
            file_count: usize,
            languages: BTreeSet<String>,
            internal_edges: usize,
        }

        let mut mod_accums: BTreeMap<String, ModAccum> = BTreeMap::new();
        for node in &self.nodes {
            let mod_id = module_prefix_for_path(&node.file, clamped_level);
            let acc = mod_accums.entry(mod_id).or_default();
            acc.file_count += 1;
            acc.languages.insert(node.language.as_str().to_string());
        }

        let mut inter_weights: BTreeMap<(String, String), usize> = BTreeMap::new();
        let mut incoming_mods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut outgoing_mods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for edge in &self.edges {
            let from_mod = module_prefix_for_path(&edge.from, clamped_level);
            let to_mod = module_prefix_for_path(&edge.to, clamped_level);
            mod_accums.entry(from_mod.clone()).or_default();
            mod_accums.entry(to_mod.clone()).or_default();

            if from_mod == to_mod {
                mod_accums.entry(from_mod).or_default().internal_edges += 1;
            } else {
                *inter_weights
                    .entry((from_mod.clone(), to_mod.clone()))
                    .or_insert(0) += 1;
                outgoing_mods
                    .entry(from_mod.clone())
                    .or_default()
                    .insert(to_mod.clone());
                incoming_mods.entry(to_mod).or_default().insert(from_mod);
            }
        }

        let mut modules = Vec::with_capacity(mod_accums.len());
        for (mod_id, acc) in mod_accums {
            let fan_in = incoming_mods.get(&mod_id).map_or(0, BTreeSet::len);
            let fan_out = outgoing_mods.get(&mod_id).map_or(0, BTreeSet::len);
            let degree = fan_in + fan_out;
            let instability = if degree > 0 {
                round3(fan_out as f64 / degree as f64)
            } else {
                0.0
            };
            modules.push(ModuleRecord {
                module: mod_id,
                file_count: acc.file_count,
                languages: acc.languages.into_iter().collect(),
                internal_edges: acc.internal_edges,
                fan_in,
                fan_out,
                instability,
            });
        }

        let mut edges = Vec::with_capacity(inter_weights.len());
        for ((from, to), weight) in inter_weights {
            edges.push(ModuleEdge { from, to, weight });
        }

        let cycles = find_tarjan_cycles_for_ids(
            modules.iter().map(|m| m.module.as_str()),
            edges.iter().map(|e| (e.from.as_str(), e.to.as_str())),
        );

        ModuleRollup {
            level: clamped_level,
            modules,
            edges,
            cycles,
        }
    }

    /// Partition `fan_in == 0` non-test files into heuristic `entrypoints` vs. unreachable `orphans`.
    pub fn find_orphans_and_entrypoints(&self) -> OrphanReport {
        let mut entrypoints = Vec::new();
        let mut orphans = Vec::new();

        for node in &self.nodes {
            if node.is_test || node.fan_in != 0 {
                continue;
            }
            let record = OrphanFile {
                file: node.file.clone(),
                language: node.language,
                fan_out: node.fan_out,
                exports: node.exports.len(),
                definitions: node.definitions,
            };
            if is_entrypoint_path(&node.file) {
                entrypoints.push(record);
            } else {
                orphans.push(record);
            }
        }

        OrphanReport {
            entrypoints,
            orphans,
        }
    }

    /// Find exported symbol definitions whose `confirmedReferences` (and cross-file `referenced_in`
    /// excluding the defining file) are empty, excluding test files, known entrypoint files, and
    /// `main` / `default` symbols.
    pub fn find_dead_exports(&self) -> Vec<DeadExport> {
        let mut js_wildcard_reexported_files: BTreeSet<&str> = BTreeSet::new();
        for edge in &self.edges {
            if edge.from == edge.to || !edge.symbols.iter().any(|s| s == "*") {
                continue;
            }
            let from_is_js_like = self.node(&edge.from).is_some_and(|n| {
                matches!(
                    n.language,
                    Language::JavaScript
                        | Language::TypeScript
                        | Language::Vue
                        | Language::Svelte
                        | Language::Astro
                )
            });
            if from_is_js_like {
                js_wildcard_reexported_files.insert(edge.to.as_str());
            }
        }

        let mut dead = Vec::new();
        for (sym_name, entry) in &self.symbols {
            if matches!(sym_name.as_str(), "main" | "default") {
                continue;
            }

            let candidate_defs: Vec<&SymbolLocation> = entry
                .definitions
                .iter()
                .filter(|d| {
                    if !d.exported || is_entrypoint_path(&d.file) {
                        return false;
                    }
                    let is_test = self
                        .node(&d.file)
                        .map_or_else(|| is_test_path(&d.file), |n| n.is_test);
                    if is_test {
                        return false;
                    }
                    !js_wildcard_reexported_files.contains(d.file.as_str())
                })
                .collect();

            if candidate_defs.is_empty() {
                continue;
            }

            let classified = self.classify_symbol_references(sym_name);
            for d in candidate_defs {
                let has_confirmed_other = classified
                    .confirmed
                    .iter()
                    .any(|f| f.as_str() != d.file.as_str());
                if has_confirmed_other {
                    continue;
                }
                let has_cross_file_ref = entry
                    .referenced_in
                    .iter()
                    .any(|f| f.as_str() != d.file.as_str())
                    || classified
                        .lexical
                        .iter()
                        .any(|f| f.as_str() != d.file.as_str());
                if has_cross_file_ref {
                    continue;
                }
                dead.push(DeadExport {
                    file: d.file.clone(),
                    name: d.name.clone(),
                    kind: d.kind,
                    line: d.line,
                });
            }
        }

        dead.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
        });
        dead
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
        let (node_map, out_adj, in_adj) = self.build_adjacency_maps();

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

    /// Bounded N-hop deduplicated union of upstream and downstream hops across `targets`,
    /// preserving minimum hop distance and lexical tie-breaking on `via`.
    pub fn multi_blast_radius(&self, targets: &[String], max_depth: usize) -> MultiBlastRadius {
        let mut unique_targets: Vec<String> = Vec::with_capacity(targets.len());
        let mut seen_targets: BTreeSet<&str> = BTreeSet::new();
        for t in targets {
            if seen_targets.insert(t.as_str()) {
                unique_targets.push(t.clone());
            }
        }

        let mut found_targets = Vec::new();
        let mut missing_targets = Vec::new();
        for t in &unique_targets {
            if self.node(t).is_some() {
                found_targets.push(t.clone());
            } else {
                missing_targets.push(t.clone());
            }
        }
        let found = !found_targets.is_empty();

        let (node_map, out_adj, in_adj) = self.build_adjacency_maps();
        let seed_refs: Vec<&str> = unique_targets.iter().map(String::as_str).collect();
        let upstream = bfs_hops_multi(&seed_refs, max_depth, &in_adj, &node_map);
        let downstream = bfs_hops_multi(&seed_refs, max_depth, &out_adj, &node_map);

        MultiBlastRadius {
            targets: unique_targets,
            found_targets,
            missing_targets,
            found,
            max_depth,
            upstream,
            downstream,
        }
    }

    /// Find up to `max_paths` simple shortest dependency paths from `from` to `to` using BFS over
    /// outgoing dependency edges (`from -> ... -> to`), ordered deterministically in lexical order.
    pub fn shortest_path(&self, from: &str, to: &str, max_paths: usize) -> PathQueryResult {
        const MAX_ENUMERATED_PATHS: usize = 128;
        let limit = max_paths.clamp(1, MAX_ENUMERATED_PATHS);
        let from_found = self.node(from).is_some();
        let to_found = self.node(to).is_some();

        if from == to {
            let exists = from_found
                || self
                    .edges
                    .iter()
                    .any(|e| e.from == from || e.to == from);
            if exists {
                let single = vec![from.to_string()];
                return PathQueryResult {
                    from: from.to_string(),
                    to: to.to_string(),
                    from_found,
                    to_found,
                    found: true,
                    hop_count: 0,
                    path: single.clone(),
                    steps: Vec::new(),
                    paths: vec![DependencyPath {
                        nodes: single,
                        steps: Vec::new(),
                    }],
                };
            }
            return PathQueryResult {
                from: from.to_string(),
                to: to.to_string(),
                from_found,
                to_found,
                found: false,
                hop_count: 0,
                path: Vec::new(),
                steps: Vec::new(),
                paths: Vec::new(),
            };
        }

        let mut out_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut edge_map: BTreeMap<(&str, &str), &EdgeRecord> = BTreeMap::new();
        for edge in &self.edges {
            if edge.from == edge.to {
                continue;
            }
            out_adj
                .entry(edge.from.as_str())
                .or_default()
                .push(edge.to.as_str());
            edge_map
                .entry((edge.from.as_str(), edge.to.as_str()))
                .or_insert(edge);
        }
        for neighbors in out_adj.values_mut() {
            neighbors.sort();
            neighbors.dedup();
        }

        // Level-by-level BFS up to the depth where `to` is first discovered.
        let mut dist: BTreeMap<&str, usize> = BTreeMap::new();
        dist.insert(from, 0);
        let mut levels: Vec<Vec<&str>> = vec![vec![from]];
        let mut target_dist: Option<usize> = None;

        while target_dist.is_none() {
            let cur_depth = levels.len() - 1;
            let frontier = &levels[cur_depth];
            if frontier.is_empty() {
                break;
            }
            let mut next_set: BTreeSet<&str> = BTreeSet::new();
            for &u in frontier {
                let Some(neighbors) = out_adj.get(u) else {
                    continue;
                };
                for &v in neighbors {
                    if !dist.contains_key(v) {
                        next_set.insert(v);
                    }
                }
            }
            if next_set.is_empty() {
                break;
            }
            let next_depth = cur_depth + 1;
            for &v in &next_set {
                dist.insert(v, next_depth);
            }
            if next_set.contains(to) {
                target_dist = Some(next_depth);
            }
            levels.push(next_set.into_iter().collect());
        }

        let Some(hop_count) = target_dist else {
            return PathQueryResult {
                from: from.to_string(),
                to: to.to_string(),
                from_found,
                to_found,
                found: false,
                hop_count: 0,
                path: Vec::new(),
                steps: Vec::new(),
                paths: Vec::new(),
            };
        };

        // Prune shortest-path DAG backward from `to` so every remaining branch reaches `to` in `hop_count` steps.
        let mut can_reach_to: BTreeSet<&str> = BTreeSet::new();
        can_reach_to.insert(to);
        let mut dag_next: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

        for depth in (0..hop_count).rev() {
            for &u in &levels[depth] {
                let Some(neighbors) = out_adj.get(u) else {
                    continue;
                };
                let mut valid_children = Vec::new();
                for &v in neighbors {
                    if dist.get(v) == Some(&(depth + 1)) && can_reach_to.contains(v) {
                        valid_children.push(v);
                    }
                }
                if !valid_children.is_empty() {
                    can_reach_to.insert(u);
                    dag_next.insert(u, valid_children);
                }
            }
        }

        struct DagFrame<'a> {
            node: &'a str,
            valid_next: Vec<&'a str>,
            idx: usize,
        }

        let make_step = |u: &str, v: &str| -> PathEdgeStep {
            match edge_map.get(&(u, v)) {
                Some(edge) => PathEdgeStep {
                    from: u.to_string(),
                    to: v.to_string(),
                    relation: edge.relation.clone(),
                    weight: edge.weight,
                    symbols: edge.symbols.clone(),
                    lines: edge.lines.clone(),
                },
                None => PathEdgeStep {
                    from: u.to_string(),
                    to: v.to_string(),
                    relation: "imports".to_string(),
                    weight: 1,
                    symbols: Vec::new(),
                    lines: Vec::new(),
                },
            }
        };

        let mut stack = vec![DagFrame {
            node: from,
            valid_next: dag_next.get(from).cloned().unwrap_or_default(),
            idx: 0,
        }];
        let mut paths: Vec<DependencyPath> = Vec::new();

        while let Some(top) = stack.last_mut() {
            if top.node == to {
                let nodes: Vec<String> = stack.iter().map(|f| f.node.to_string()).collect();
                let mut steps = Vec::with_capacity(nodes.len().saturating_sub(1));
                for pair in stack.windows(2) {
                    steps.push(make_step(pair[0].node, pair[1].node));
                }
                paths.push(DependencyPath { nodes, steps });
                if paths.len() >= limit {
                    break;
                }
                stack.pop();
                continue;
            }
            if top.idx < top.valid_next.len() {
                let next_node = top.valid_next[top.idx];
                top.idx += 1;
                let next_choices = dag_next.get(next_node).cloned().unwrap_or_default();
                stack.push(DagFrame {
                    node: next_node,
                    valid_next: next_choices,
                    idx: 0,
                });
            } else {
                stack.pop();
            }
        }

        let (primary_path, primary_steps) = match paths.first() {
            Some(first) => (first.nodes.clone(), first.steps.clone()),
            None => (Vec::new(), Vec::new()),
        };

        PathQueryResult {
            from: from.to_string(),
            to: to.to_string(),
            from_found,
            to_found,
            found: !primary_path.is_empty(),
            hop_count,
            path: primary_path,
            steps: primary_steps,
            paths,
        }
    }

    /// Analyze direct file overlap, shared boundary edges, and upstream/downstream blast-radius
    /// intersections within `max_depth` between two candidate task slices (`set_a` vs. `set_b`).
    pub fn compute_overlap(
        &self,
        set_a: &[String],
        set_b: &[String],
        max_depth: usize,
    ) -> OverlapReport {
        let unique_a = dedup_normalized_paths(set_a);
        let unique_b = dedup_normalized_paths(set_b);

        let mut found_a = Vec::new();
        let mut missing_a = Vec::new();
        for f in &unique_a {
            if self.node(f).is_some() {
                found_a.push(f.clone());
            } else {
                missing_a.push(f.clone());
            }
        }

        let mut found_b = Vec::new();
        let mut missing_b = Vec::new();
        for f in &unique_b {
            if self.node(f).is_some() {
                found_b.push(f.clone());
            } else {
                missing_b.push(f.clone());
            }
        }

        let set_a_btree: BTreeSet<&str> = unique_a.iter().map(String::as_str).collect();
        let set_b_btree: BTreeSet<&str> = unique_b.iter().map(String::as_str).collect();

        let shared_files: Vec<String> = set_a_btree
            .intersection(&set_b_btree)
            .map(|&s| s.to_string())
            .collect();

        let mut boundary_edges: Vec<EdgeRecord> = self
            .edges
            .iter()
            .filter(|e| {
                e.from != e.to
                    && ((set_a_btree.contains(e.from.as_str())
                        && set_b_btree.contains(e.to.as_str()))
                        || (set_b_btree.contains(e.from.as_str())
                            && set_a_btree.contains(e.to.as_str())))
            })
            .cloned()
            .collect();
        boundary_edges.sort_by(|a, b| a.from.cmp(&b.from).then_with(|| a.to.cmp(&b.to)));

        let br_a = self.multi_blast_radius(&unique_a, max_depth);
        let br_b = self.multi_blast_radius(&unique_b, max_depth);

        let up_a: BTreeMap<&str, usize> = br_a
            .upstream
            .iter()
            .map(|h| (h.file.as_str(), h.hop))
            .collect();
        let down_a: BTreeMap<&str, usize> = br_a
            .downstream
            .iter()
            .map(|h| (h.file.as_str(), h.hop))
            .collect();
        let up_b: BTreeMap<&str, usize> = br_b
            .upstream
            .iter()
            .map(|h| (h.file.as_str(), h.hop))
            .collect();
        let down_b: BTreeMap<&str, usize> = br_b
            .downstream
            .iter()
            .map(|h| (h.file.as_str(), h.hop))
            .collect();

        let shared_upstream: Vec<String> = up_a
            .keys()
            .filter(|&&f| up_b.contains_key(f))
            .map(|&f| f.to_string())
            .collect();
        let shared_downstream: Vec<String> = down_a
            .keys()
            .filter(|&&f| down_b.contains_key(f))
            .map(|&f| f.to_string())
            .collect();

        let reach_for = |file: &str,
                         seeds: &BTreeSet<&str>,
                         up: &BTreeMap<&str, usize>,
                         down: &BTreeMap<&str, usize>|
         -> Option<(usize, &'static str)> {
            if seeds.contains(file) {
                return Some((0, "seed"));
            }
            match (up.get(file).copied(), down.get(file).copied()) {
                (Some(u), Some(d)) => Some((u.min(d), "both")),
                (Some(u), None) => Some((u, "upstream")),
                (None, Some(d)) => Some((d, "downstream")),
                (None, None) => None,
            }
        };

        let mut candidates_a: BTreeSet<&str> = set_a_btree.clone();
        candidates_a.extend(up_a.keys().copied());
        candidates_a.extend(down_a.keys().copied());

        let mut shared_blast_radius = Vec::new();
        for file in candidates_a {
            if set_a_btree.contains(file) && set_b_btree.contains(file) {
                continue;
            }
            let (Some((hop_a, rel_a)), Some((hop_b, rel_b))) = (
                reach_for(file, &set_a_btree, &up_a, &down_a),
                reach_for(file, &set_b_btree, &up_b, &down_b),
            ) else {
                continue;
            };
            shared_blast_radius.push(OverlapBlastFile {
                file: file.to_string(),
                hop_a,
                hop_b,
                relation_a: rel_a.to_string(),
                relation_b: rel_b.to_string(),
            });
        }
        shared_blast_radius.sort_by(|a, b| {
            (a.hop_a + a.hop_b)
                .cmp(&(b.hop_a + b.hop_b))
                .then_with(|| a.file.cmp(&b.file))
        });

        let conflicts = !shared_files.is_empty()
            || !boundary_edges.is_empty()
            || !shared_blast_radius.is_empty();

        OverlapReport {
            set_a: unique_a,
            set_b: unique_b,
            found_a,
            missing_a,
            found_b,
            missing_b,
            max_depth,
            conflicts,
            shared_files,
            shared_upstream,
            shared_downstream,
            shared_blast_radius,
            boundary_edges,
        }
    }

    /// Extract the bounded `max_depth`-hop neighborhood around `seed_files`, returning its
    /// `nodes`, `internal_edges`, `boundary_inbound` callers, and `boundary_outbound` dependencies.
    pub fn extract_subgraph(&self, seed_files: &[String], max_depth: usize) -> SubgraphReport {
        let unique_seeds = dedup_normalized_paths(seed_files);
        let mut found_seeds = Vec::new();
        let mut missing_seeds = Vec::new();
        for f in &unique_seeds {
            if self.node(f).is_some() {
                found_seeds.push(f.clone());
            } else {
                missing_seeds.push(f.clone());
            }
        }
        let found = !found_seeds.is_empty();

        let mut slice_set: BTreeSet<String> = found_seeds.iter().cloned().collect();
        if max_depth > 0 && !found_seeds.is_empty() {
            let br = self.multi_blast_radius(&found_seeds, max_depth);
            for h in br.upstream {
                slice_set.insert(h.file);
            }
            for h in br.downstream {
                slice_set.insert(h.file);
            }
        }

        let mut nodes: Vec<NodeRecord> = slice_set
            .iter()
            .filter_map(|file| self.node(file).cloned())
            .collect();
        nodes.sort_by(|a, b| a.file.cmp(&b.file));

        let mut internal_edges = Vec::new();
        let mut boundary_inbound = Vec::new();
        let mut boundary_outbound = Vec::new();

        for edge in &self.edges {
            let from_in = slice_set.contains(&edge.from);
            let to_in = slice_set.contains(&edge.to);
            match (from_in, to_in) {
                (true, true) => internal_edges.push(edge.clone()),
                (false, true) => boundary_inbound.push(edge.clone()),
                (true, false) => boundary_outbound.push(edge.clone()),
                (false, false) => {}
            }
        }

        let edge_cmp =
            |a: &EdgeRecord, b: &EdgeRecord| a.from.cmp(&b.from).then_with(|| a.to.cmp(&b.to));
        internal_edges.sort_by(edge_cmp);
        boundary_inbound.sort_by(edge_cmp);
        boundary_outbound.sort_by(edge_cmp);

        SubgraphReport {
            seed_files: unique_seeds,
            found_seeds,
            missing_seeds,
            found,
            max_depth,
            nodes,
            internal_edges,
            boundary_inbound,
            boundary_outbound,
        }
    }

    /// Compute structural, cycle, public-export, and instability deltas between `baseline` and `current`.
    pub fn diff_graphs(baseline: &CodeGraph, current: &CodeGraph) -> GraphDiff {
        diff_graphs(baseline, current)
    }

    fn build_adjacency_maps(
        &self,
    ) -> (
        BTreeMap<&str, &NodeRecord>,
        BTreeMap<&str, Vec<&str>>,
        BTreeMap<&str, Vec<&str>>,
    ) {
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
        (node_map, out_adj, in_adj)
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
                m.insert(
                    "symbols".to_string(),
                    JsonVal::Arr(
                        e.symbols
                            .iter()
                            .map(|s| JsonVal::from(s.as_str()))
                            .collect(),
                    ),
                );
                m.insert(
                    "lines".to_string(),
                    JsonVal::Arr(e.lines.iter().map(|&l| JsonVal::from(l)).collect()),
                );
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

        let mut ext_map = BTreeMap::new();
        for (rel_path, pkgs) in &self.externals {
            if pkgs.is_empty() {
                continue;
            }
            ext_map.insert(
                rel_path.clone(),
                JsonVal::Arr(pkgs.iter().map(|p| JsonVal::from(p.as_str())).collect()),
            );
        }

        let unresolved_arr: Vec<JsonVal> = self
            .unresolved
            .iter()
            .map(|u| {
                let mut um = BTreeMap::new();
                um.insert("file".to_string(), JsonVal::from(u.file.as_str()));
                um.insert("line".to_string(), JsonVal::from(u.line));
                um.insert("raw".to_string(), JsonVal::from(u.raw.as_str()));
                um.insert("kind".to_string(), JsonVal::from(u.kind.as_str()));
                JsonVal::Obj(um)
            })
            .collect();

        let mut root_map = BTreeMap::new();
        root_map.insert("schema".to_string(), JsonVal::from(self.schema.as_str()));
        root_map.insert("version".to_string(), JsonVal::from(self.version.as_str()));
        root_map.insert("owner".to_string(), JsonVal::from(self.owner.as_str()));
        root_map.insert("builtAt".to_string(), JsonVal::from(self.built_at));
        root_map.insert("nodes".to_string(), JsonVal::Arr(nodes_arr));
        root_map.insert("edges".to_string(), JsonVal::Arr(edges_arr));
        root_map.insert("fileCache".to_string(), JsonVal::Obj(cache_map));
        root_map.insert("symbols".to_string(), JsonVal::Obj(sym_map));
        root_map.insert("externals".to_string(), JsonVal::Obj(ext_map));
        root_map.insert("unresolved".to_string(), JsonVal::Arr(unresolved_arr));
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
            let mut edge_symbols: Vec<String> = eobj
                .get("symbols")
                .and_then(JsonVal::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            edge_symbols.sort();
            edge_symbols.dedup();

            let mut edge_lines: Vec<usize> = eobj
                .get("lines")
                .and_then(JsonVal::as_arr)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonVal::as_usize)
                        .filter(|&l| l > 0)
                        .collect()
                })
                .unwrap_or_default();
            edge_lines.sort();
            edge_lines.dedup();

            edges.push(EdgeRecord {
                from: normalize_rel_path(raw_from)?,
                to: normalize_rel_path(raw_to)?,
                relation: eobj
                    .get("relation")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("imports")
                    .to_string(),
                weight: eobj.get("weight").and_then(JsonVal::as_usize).unwrap_or(1),
                symbols: edge_symbols,
                lines: edge_lines,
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

        let mut externals: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(ext_obj) = obj.get("externals").and_then(JsonVal::as_obj) {
            for (rel, pkgs_val) in ext_obj {
                let Ok(clean) = normalize_rel_path(rel) else {
                    continue;
                };
                if let Some(arr) = pkgs_val.as_arr() {
                    let mut pkgs: Vec<String> = arr
                        .iter()
                        .filter_map(JsonVal::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    pkgs.sort();
                    pkgs.dedup();
                    if !pkgs.is_empty() {
                        externals.insert(clean, pkgs);
                    }
                }
            }
        }

        let mut unresolved_set: BTreeSet<(String, usize, String, String)> = BTreeSet::new();
        if let Some(unres_arr) = obj.get("unresolved").and_then(JsonVal::as_arr) {
            for uval in unres_arr {
                let Some(uobj) = uval.as_obj() else {
                    continue;
                };
                let Some(raw_file) = uobj.get("file").and_then(JsonVal::as_str) else {
                    continue;
                };
                let Ok(clean_file) = normalize_rel_path(raw_file) else {
                    continue;
                };
                let line = uobj.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                let raw = uobj
                    .get("raw")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("")
                    .to_string();
                let kind = uobj
                    .get("kind")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                unresolved_set.insert((clean_file, line, raw, kind));
            }
        }
        let unresolved: Vec<UnresolvedImportRecord> = unresolved_set
            .into_iter()
            .map(|(file, line, raw, kind)| UnresolvedImportRecord {
                file,
                line,
                raw,
                kind,
            })
            .collect();

        Ok(CodeGraph {
            schema: schema.to_string(),
            version,
            owner,
            built_at,
            nodes,
            edges,
            file_cache,
            symbols,
            externals,
            unresolved,
            stats,
        })
    }
}

/// Compute structural, cycle, public-export, and instability (`|delta| >= 0.15`) deltas
/// between a `baseline` [`CodeGraph`] and a `current` [`CodeGraph`].
pub fn diff_graphs(baseline: &CodeGraph, current: &CodeGraph) -> GraphDiff {
    let base_nodes: BTreeMap<&str, &NodeRecord> =
        baseline.nodes.iter().map(|n| (n.file.as_str(), n)).collect();
    let curr_nodes: BTreeMap<&str, &NodeRecord> =
        current.nodes.iter().map(|n| (n.file.as_str(), n)).collect();

    let added_nodes: Vec<String> = curr_nodes
        .keys()
        .filter(|&&f| !base_nodes.contains_key(f))
        .map(|&f| f.to_string())
        .collect();
    let removed_nodes: Vec<String> = base_nodes
        .keys()
        .filter(|&&f| !curr_nodes.contains_key(f))
        .map(|&f| f.to_string())
        .collect();

    let mut base_edges: BTreeMap<(&str, &str), &EdgeRecord> = BTreeMap::new();
    for e in &baseline.edges {
        base_edges
            .entry((e.from.as_str(), e.to.as_str()))
            .or_insert(e);
    }
    let mut curr_edges: BTreeMap<(&str, &str), &EdgeRecord> = BTreeMap::new();
    for e in &current.edges {
        curr_edges
            .entry((e.from.as_str(), e.to.as_str()))
            .or_insert(e);
    }

    let added_edges: Vec<EdgeRecord> = curr_edges
        .iter()
        .filter(|(k, _)| !base_edges.contains_key(*k))
        .map(|(_, &e)| e.clone())
        .collect();
    let removed_edges: Vec<EdgeRecord> = base_edges
        .iter()
        .filter(|(k, _)| !curr_edges.contains_key(*k))
        .map(|(_, &e)| e.clone())
        .collect();

    let base_cycles = baseline.find_cycles();
    let curr_cycles = current.find_cycles();
    let base_cycle_keys: BTreeSet<(&str, &[String])> = base_cycles
        .iter()
        .map(|c| (c.kind.as_str(), c.nodes.as_slice()))
        .collect();
    let curr_cycle_keys: BTreeSet<(&str, &[String])> = curr_cycles
        .iter()
        .map(|c| (c.kind.as_str(), c.nodes.as_slice()))
        .collect();
    let curr_scc_sets: Vec<BTreeSet<&str>> = curr_cycles
        .iter()
        .filter(|c| c.kind == "scc")
        .map(|c| c.nodes.iter().map(String::as_str).collect())
        .collect();

    let new_cycles: Vec<CycleRecord> = curr_cycles
        .iter()
        .filter(|c| !base_cycle_keys.contains(&(c.kind.as_str(), c.nodes.as_slice())))
        .cloned()
        .collect();

    let mut resolved_cycles: Vec<CycleRecord> = Vec::new();
    for c in &base_cycles {
        if curr_cycle_keys.contains(&(c.kind.as_str(), c.nodes.as_slice())) {
            continue;
        }
        if c.kind == "scc"
            && curr_scc_sets
                .iter()
                .any(|s| c.nodes.iter().all(|n| s.contains(n.as_str())))
        {
            // Absorbed into a larger strongly connected component, not resolved.
            continue;
        }
        resolved_cycles.push(c.clone());
    }

    let base_exports = collect_exports_by_file(baseline);
    let curr_exports = collect_exports_by_file(current);
    let mut removed_exports: Vec<RemovedExport> = Vec::new();
    for (file, exports_map) in base_exports {
        let file_removed =
            !curr_nodes.contains_key(file.as_str()) && !current.file_cache.contains_key(&file);
        let curr_file_exports = curr_exports.get(&file);
        for (name, kind) in exports_map {
            let still_exported = curr_file_exports.is_some_and(|m| m.contains_key(&name));
            if !still_exported {
                removed_exports.push(RemovedExport {
                    file: file.clone(),
                    name,
                    kind,
                    file_removed,
                });
            }
        }
    }

    let mut instability_deltas: Vec<InstabilityDelta> = Vec::new();
    for (&file, &curr_node) in &curr_nodes {
        let Some(&base_node) = base_nodes.get(file) else {
            continue;
        };
        let before = round3(base_node.instability);
        let after = round3(curr_node.instability);
        let delta = round3(after - before);
        if delta.abs() >= INSTABILITY_DELTA_THRESHOLD {
            instability_deltas.push(InstabilityDelta {
                file: file.to_string(),
                before,
                after,
                delta,
            });
        }
    }
    instability_deltas.sort_by(|a, b| {
        b.delta
            .abs()
            .total_cmp(&a.delta.abs())
            .then_with(|| a.file.cmp(&b.file))
    });

    GraphDiff {
        added_nodes,
        removed_nodes,
        added_edges,
        removed_edges,
        new_cycles,
        resolved_cycles,
        removed_exports,
        instability_deltas,
    }
}

fn dedup_normalized_paths(raw_paths: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_paths.len());
    let mut seen = BTreeSet::new();
    for raw in raw_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let norm = normalize_rel_path(trimmed).unwrap_or_else(|_| trimmed.to_string());
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn collect_exports_by_file(
    graph: &CodeGraph,
) -> BTreeMap<String, BTreeMap<String, Option<SymbolKind>>> {
    let mut map: BTreeMap<String, BTreeMap<String, Option<SymbolKind>>> = BTreeMap::new();

    for node in &graph.nodes {
        for exp in &node.exports {
            if !exp.is_empty() && exp != "*" {
                map.entry(node.file.clone())
                    .or_default()
                    .entry(exp.clone())
                    .or_insert(None);
            }
        }
    }

    for (rel_path, cached) in &graph.file_cache {
        for exp in &cached.scanned.exports {
            if !exp.is_empty() && exp != "*" {
                map.entry(rel_path.clone())
                    .or_default()
                    .entry(exp.clone())
                    .or_insert(None);
            }
        }
        for def in &cached.scanned.definitions {
            if def.exported && !def.name.is_empty() {
                let slot = map
                    .entry(rel_path.clone())
                    .or_default()
                    .entry(def.name.clone())
                    .or_insert(None);
                if slot.is_none() {
                    *slot = Some(def.kind);
                }
            }
        }
    }

    for entry in graph.symbols.values() {
        for def in &entry.definitions {
            if def.exported && !def.name.is_empty() {
                let slot = map
                    .entry(def.file.clone())
                    .or_default()
                    .entry(def.name.clone())
                    .or_insert(None);
                if slot.is_none() {
                    *slot = Some(def.kind);
                }
            }
        }
    }

    map
}

fn bfs_hops<'a>(
    start: &'a str,
    max_depth: usize,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    node_map: &BTreeMap<&'a str, &'a NodeRecord>,
) -> Vec<BlastHop> {
    bfs_hops_multi(&[start], max_depth, adj, node_map)
}

fn bfs_hops_multi<'a>(
    starts: &[&'a str],
    max_depth: usize,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    node_map: &BTreeMap<&'a str, &'a NodeRecord>,
) -> Vec<BlastHop> {
    if max_depth == 0 || starts.is_empty() {
        return Vec::new();
    }

    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut frontier: Vec<&'a str> = Vec::with_capacity(starts.len());
    for &s in starts {
        if visited.insert(s) {
            frontier.push(s);
        }
    }
    frontier.sort();

    let mut hops = Vec::new();
    for depth in 0..max_depth {
        if frontier.is_empty() {
            break;
        }
        // `frontier` is sorted lexically, so `.or_insert(cur)` deterministically breaks ties
        // among minimum-hop parents by picking the lexicographically smallest `via`.
        let mut next_discovered: BTreeMap<&'a str, &'a str> = BTreeMap::new();
        for &cur in &frontier {
            let Some(neighbors) = adj.get(cur) else {
                continue;
            };
            for &next in neighbors {
                if !visited.contains(next) {
                    next_discovered.entry(next).or_insert(cur);
                }
            }
        }
        if next_discovered.is_empty() {
            break;
        }
        let next_hop = depth + 1;
        let mut next_frontier = Vec::with_capacity(next_discovered.len());
        for (&next, &via) in &next_discovered {
            visited.insert(next);
            let (lang, instab, is_test) = match node_map.get(next) {
                Some(n) => (n.language.as_str().to_string(), n.instability, n.is_test),
                None => ("unknown".to_string(), 0.0, is_test_path(next)),
            };
            hops.push(BlastHop {
                file: next.to_string(),
                hop: next_hop,
                via: via.to_string(),
                language: lang,
                instability: instab,
                is_test,
            });
            next_frontier.push(next);
        }
        frontier = next_frontier;
    }

    hops.sort_by(|a, b| a.hop.cmp(&b.hop).then_with(|| a.file.cmp(&b.file)));
    hops
}

/// Iterative Tarjan strongly connected components algorithm + explicit self-loop cycle detection.
pub fn find_tarjan_cycles(nodes: &[NodeRecord], edges: &[EdgeRecord]) -> Vec<CycleRecord> {
    find_tarjan_cycles_for_ids(
        nodes.iter().map(|n| n.file.as_str()),
        edges.iter().map(|e| (e.from.as_str(), e.to.as_str())),
    )
}

fn find_tarjan_cycles_for_ids<'a>(
    node_ids: impl IntoIterator<Item = &'a str>,
    edge_pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<CycleRecord> {
    let mut node_set: BTreeSet<&str> = node_ids.into_iter().collect();
    let edges_vec: Vec<(&'a str, &'a str)> = edge_pairs.into_iter().collect();
    for &(from, to) in &edges_vec {
        node_set.insert(from);
        node_set.insert(to);
    }
    let sorted_nodes: Vec<&str> = node_set.into_iter().collect();

    let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut self_loops: BTreeSet<&str> = BTreeSet::new();
    for &n in &sorted_nodes {
        outgoing.insert(n, Vec::new());
    }
    for (from, to) in edges_vec {
        if from == to {
            self_loops.insert(from);
        } else {
            outgoing.entry(from).or_default().push(to);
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
                symbols: Vec::new(),
                lines: Vec::new(),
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

    #[test]
    fn edge_symbols_lines_multi_blast_via_tiebreak_and_shortest_path() {
        let tmp = make_unique_temp_dir("phase2-graph");
        let src_dir = tmp.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        // Two target seeds `a.ts` and `z.ts`:
        // - `a.ts` imports `{ runP, zetaSym }` (line 1) and `{ alphaSym, runP }` (line 3) from `p.ts`
        //   AND imports `{ runC }` (line 4) from `c.ts`
        // - `z.ts` imports `{ runB }` (line 2) from `b.ts`
        // - `p.ts` and `b.ts` and `c.ts` all import `shared.ts`
        //   - For `multi_blast_radius(["src/a.ts", "src/z.ts"], 2)`:
        //     `shared.ts` is reachable at hop=2 from both `src/b.ts` and `src/p.ts` (and `src/c.ts`);
        //     lexical tie-breaking on `via` must pick `"src/b.ts"`.
        //   - For `shortest_path("src/a.ts", "src/shared.ts", 2)`:
        //     two 2-hop paths exist (`a -> c -> shared` and `a -> p -> shared`), ordered lexically!
        //   - Add cycle `shared.ts -> a.ts` to verify cycle termination.
        fs::write(
            src_dir.join("a.ts"),
            "import { runP, zetaSym } from './p';\n// comment line 2\nimport { alphaSym, runP as aliasP } from './p';\nimport { runC } from './c';\nexport function runA() { return runP() + runC(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("z.ts"),
            "// header\nimport { runB } from './b';\nexport function runZ() { return runB(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("b.ts"),
            "import { leafShared } from './shared';\nexport function runB() { return leafShared; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("c.ts"),
            "import { leafShared } from './shared';\nexport function runC() { return leafShared; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("p.ts"),
            "import { leafShared } from './shared';\nexport const zetaSym = 1;\nexport const alphaSym = 2;\nexport function runP() { return leafShared; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("shared.ts"),
            "import { runA } from './a';\nexport const leafShared = 7;\nexport function cycleBack() { return runA(); }\n",
        )
        .unwrap();
        fs::write(src_dir.join("island.ts"), "export const lonely = true;\n").unwrap();

        let g = build_and_persist(&tmp, BuildOptions::default()).expect("build graph");

        // 1. EdgeRecord symbols & lines (sorted, deduplicated) + JSON round-trip
        let ap_edge = g
            .edges
            .iter()
            .find(|e| e.from == "src/a.ts" && e.to == "src/p.ts")
            .expect("edge src/a.ts -> src/p.ts");
        assert_eq!(ap_edge.weight, 2);
        assert_eq!(ap_edge.symbols, vec!["alphaSym", "runP", "zetaSym"]);
        assert_eq!(ap_edge.lines, vec![1, 3]);

        let roundtrip = CodeGraph::from_json_val(&g.to_json_val()).expect("roundtrip graph json");
        let rt_edge = roundtrip
            .edges
            .iter()
            .find(|e| e.from == "src/a.ts" && e.to == "src/p.ts")
            .expect("roundtrip edge");
        assert_eq!(rt_edge.symbols, vec!["alphaSym", "runP", "zetaSym"]);
        assert_eq!(rt_edge.lines, vec![1, 3]);

        // Legacy v1 edge without `symbols` or `lines` defaults to empty vectors
        let legacy_val = parse_json(
            r#"{"schema":"crew.code-graph.v1","nodes":[],"edges":[{"from":"src/a.ts","to":"src/p.ts","relation":"imports","weight":1}]}"#,
        )
        .unwrap();
        let legacy_g = CodeGraph::from_json_val(&legacy_val).expect("parse legacy v1");
        assert!(legacy_g.edges[0].symbols.is_empty());
        assert!(legacy_g.edges[0].lines.is_empty());

        // 2. Single-target & multi-target blast radius with `via` lexical tie-breaking
        let single_br = g.blast_radius("src/a.ts", 2);
        let shared_single = single_br
            .downstream
            .iter()
            .find(|h| h.file == "src/shared.ts")
            .expect("shared in single downstream");
        assert_eq!(shared_single.hop, 2);
        assert_eq!(shared_single.via, "src/c.ts");

        let multi_br = g.multi_blast_radius(
            &["src/z.ts".to_string(), "src/a.ts".to_string()],
            2,
        );
        assert!(multi_br.found);
        assert_eq!(multi_br.found_targets.len(), 2);
        assert!(multi_br.missing_targets.is_empty());
        let shared_multi = multi_br
            .downstream
            .iter()
            .find(|h| h.file == "src/shared.ts")
            .expect("shared in multi downstream");
        assert_eq!(shared_multi.hop, 2);
        assert_eq!(
            shared_multi.via, "src/b.ts",
            "lexical tie-break across equal-depth parents must pick src/b.ts"
        );

        // 3. Shortest path (direct, multi-path diamond, cyclic termination, disconnected)
        let sp_direct = g.shortest_path("src/a.ts", "src/p.ts", 1);
        assert!(sp_direct.found);
        assert_eq!(sp_direct.hop_count, 1);
        assert_eq!(sp_direct.path, vec!["src/a.ts", "src/p.ts"]);
        assert_eq!(sp_direct.steps.len(), 1);
        assert_eq!(
            sp_direct.steps[0].symbols,
            vec!["alphaSym", "runP", "zetaSym"]
        );
        assert_eq!(sp_direct.steps[0].lines, vec![1, 3]);

        let sp_multi = g.shortest_path("src/a.ts", "src/shared.ts", 5);
        assert!(sp_multi.found);
        assert_eq!(sp_multi.hop_count, 2);
        assert_eq!(
            sp_multi.path,
            vec!["src/a.ts", "src/c.ts", "src/shared.ts"]
        );
        assert_eq!(sp_multi.paths.len(), 2);
        assert_eq!(
            sp_multi.paths[0].nodes,
            vec!["src/a.ts", "src/c.ts", "src/shared.ts"]
        );
        assert_eq!(
            sp_multi.paths[1].nodes,
            vec!["src/a.ts", "src/p.ts", "src/shared.ts"]
        );

        let sp_disconnected = g.shortest_path("src/a.ts", "src/island.ts", 2);
        assert!(!sp_disconnected.found);
        assert_eq!(sp_disconnected.hop_count, 0);
        assert!(sp_disconnected.path.is_empty());
        assert!(sp_disconnected.steps.is_empty());

        let sp_same = g.shortest_path("src/a.ts", "src/a.ts", 1);
        assert!(sp_same.found);
        assert_eq!(sp_same.hop_count, 0);
        assert_eq!(sp_same.path, vec!["src/a.ts"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn compute_overlap_detects_disjoint_direct_boundary_and_blast_collisions() {
        let tmp = make_unique_temp_dir("phase4-overlap");
        let src_dir = tmp.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        // Component 1: entry.ts -> { a.ts, b.ts }, a.ts -> mid.ts -> b.ts, both a.ts & b.ts -> common.ts
        // Component 2 (disjoint): iso_head.ts -> iso_leaf.ts
        fs::write(
            src_dir.join("entry.ts"),
            "import { runA } from './a';\nimport { runB } from './b';\nexport function boot() { return runA() + runB(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("a.ts"),
            "import { bridge } from './mid';\nimport { utilVal } from './common';\nexport function runA() { return bridge() + utilVal; }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("mid.ts"),
            "import { runB } from './b';\nexport function bridge() { return runB(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("b.ts"),
            "import { utilVal } from './common';\nexport function runB() { return utilVal; }\n",
        )
        .unwrap();
        fs::write(src_dir.join("common.ts"), "export const utilVal = 1;\n").unwrap();
        fs::write(
            src_dir.join("iso_head.ts"),
            "import { isoVal } from './iso_leaf';\nexport function runIso() { return isoVal; }\n",
        )
        .unwrap();
        fs::write(src_dir.join("iso_leaf.ts"), "export const isoVal = 9;\n").unwrap();

        let g = build_and_persist(&tmp, BuildOptions::default()).expect("build overlap graph");

        // 1. Disjoint slices have zero conflicts.
        let disjoint = g.compute_overlap(
            &["src/a.ts".to_string()],
            &["src/iso_head.ts".to_string()],
            3,
        );
        assert!(!disjoint.conflicts);
        assert!(disjoint.shared_files.is_empty());
        assert!(disjoint.shared_upstream.is_empty());
        assert!(disjoint.shared_downstream.is_empty());
        assert!(disjoint.shared_blast_radius.is_empty());
        assert!(disjoint.boundary_edges.is_empty());

        // 2. Blast-radius overlap (common caller `entry.ts`, common callee `common.ts`, bridge `mid.ts`) at depth=1.
        let blast_collide =
            g.compute_overlap(&["src/a.ts".to_string()], &["src/b.ts".to_string()], 1);
        assert!(blast_collide.conflicts);
        assert!(blast_collide.shared_files.is_empty());
        assert!(blast_collide.boundary_edges.is_empty());
        assert_eq!(blast_collide.shared_upstream, vec!["src/entry.ts"]);
        assert_eq!(blast_collide.shared_downstream, vec!["src/common.ts"]);
        let blast_files: Vec<&str> = blast_collide
            .shared_blast_radius
            .iter()
            .map(|h| h.file.as_str())
            .collect();
        assert_eq!(
            blast_files,
            vec!["src/common.ts", "src/entry.ts", "src/mid.ts"]
        );

        // At depth=0, non-adjacent `a.ts` and `b.ts` do not directly collide.
        let depth_zero =
            g.compute_overlap(&["src/a.ts".to_string()], &["src/b.ts".to_string()], 0);
        assert!(!depth_zero.conflicts);

        // 3. Direct boundary edge (`a.ts` -> `mid.ts`) collides even at depth=0.
        let boundary_collide =
            g.compute_overlap(&["src/a.ts".to_string()], &["src/mid.ts".to_string()], 0);
        assert!(boundary_collide.conflicts);
        assert_eq!(boundary_collide.boundary_edges.len(), 1);
        assert_eq!(boundary_collide.boundary_edges[0].from, "src/a.ts");
        assert_eq!(boundary_collide.boundary_edges[0].to, "src/mid.ts");
        assert_eq!(boundary_collide.boundary_edges[0].symbols, vec!["bridge"]);

        // 4. Direct shared file collides even at depth=0.
        let direct_collide = g.compute_overlap(
            &["./src/a.ts".to_string(), "src/mid.ts".to_string()],
            &["src/a.ts".to_string()],
            0,
        );
        assert!(direct_collide.conflicts);
        assert_eq!(direct_collide.shared_files, vec!["src/a.ts"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn extract_subgraph_partitions_internal_inbound_and_outbound_contract_edges() {
        let tmp = make_unique_temp_dir("phase4-subgraph");
        let src_dir = tmp.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        fs::write(
            src_dir.join("caller.ts"),
            "import { startSvc } from './svc';\nexport function runApp() { return startSvc(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("svc.ts"),
            "import { parseItem } from './worker';\nexport function startSvc() { return parseItem(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("worker.ts"),
            "import { dbQuery } from './db';\nexport function parseItem() { return dbQuery(); }\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("db.ts"),
            "export function dbQuery() { return 42; }\n",
        )
        .unwrap();

        let g = build_and_persist(&tmp, BuildOptions::default()).expect("build subgraph fixture");

        // Depth 0 slice over `[svc.ts, worker.ts]`
        let sg0 = g.extract_subgraph(
            &["src/svc.ts".to_string(), "src/worker.ts".to_string()],
            0,
        );
        assert!(sg0.found);
        let node_files: Vec<&str> = sg0.nodes.iter().map(|n| n.file.as_str()).collect();
        assert_eq!(node_files, vec!["src/svc.ts", "src/worker.ts"]);
        assert_eq!(sg0.internal_edges.len(), 1);
        assert_eq!(sg0.internal_edges[0].from, "src/svc.ts");
        assert_eq!(sg0.internal_edges[0].to, "src/worker.ts");
        assert_eq!(sg0.internal_edges[0].symbols, vec!["parseItem"]);

        assert_eq!(sg0.boundary_inbound.len(), 1);
        assert_eq!(sg0.boundary_inbound[0].from, "src/caller.ts");
        assert_eq!(sg0.boundary_inbound[0].to, "src/svc.ts");
        assert_eq!(sg0.boundary_inbound[0].symbols, vec!["startSvc"]);

        assert_eq!(sg0.boundary_outbound.len(), 1);
        assert_eq!(sg0.boundary_outbound[0].from, "src/worker.ts");
        assert_eq!(sg0.boundary_outbound[0].to, "src/db.ts");
        assert_eq!(sg0.boundary_outbound[0].symbols, vec!["dbQuery"]);

        // Depth 1 around `[svc.ts]` expands to `{caller.ts, svc.ts, worker.ts}`, leaving `worker.ts -> db.ts` outbound
        let sg1 = g.extract_subgraph(&["src/svc.ts".to_string()], 1);
        let sg1_files: Vec<&str> = sg1.nodes.iter().map(|n| n.file.as_str()).collect();
        assert_eq!(
            sg1_files,
            vec!["src/caller.ts", "src/svc.ts", "src/worker.ts"]
        );
        assert_eq!(sg1.internal_edges.len(), 2);
        assert!(sg1.boundary_inbound.is_empty());
        assert_eq!(sg1.boundary_outbound.len(), 1);
        assert_eq!(sg1.boundary_outbound[0].to, "src/db.ts");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn diff_graphs_computes_nodes_edges_cycles_removed_exports_and_instability_deltas() {
        let tmp_base = make_unique_temp_dir("phase4-diff-base");
        let tmp_curr = make_unique_temp_dir("phase4-diff-curr");
        fs::create_dir_all(tmp_base.join("src")).unwrap();
        fs::create_dir_all(tmp_curr.join("src")).unwrap();

        // Baseline:
        // - a.ts -> b.ts (no cycle between a & b), exports `keepFn` and `deprecatedFn`
        // - old_cycle_1.ts <-> old_cycle_2.ts (cycle to be resolved in current)
        // - removed.ts exports `goneApi`
        fs::write(
            tmp_base.join("src/a.ts"),
            "import { runB } from './b';\nexport function keepFn() { return runB(); }\nexport function deprecatedFn() { return 0; }\n",
        )
        .unwrap();
        fs::write(
            tmp_base.join("src/b.ts"),
            "export function runB() { return 1; }\n",
        )
        .unwrap();
        fs::write(
            tmp_base.join("src/old_cycle_1.ts"),
            "import { c2 } from './old_cycle_2';\nexport function c1() { return c2(); }\n",
        )
        .unwrap();
        fs::write(
            tmp_base.join("src/old_cycle_2.ts"),
            "import { c1 } from './old_cycle_1';\nexport function c2() { return c1(); }\n",
        )
        .unwrap();
        fs::write(
            tmp_base.join("src/removed.ts"),
            "export const goneApi = true;\n",
        )
        .unwrap();

        // Current:
        // - a.ts -> b.ts AND b.ts -> a.ts (newly introduced cycle!), `deprecatedFn` removed from a.ts
        // - b.ts also imports added.ts (`b.ts` instability shifts from 0.0 -> 2/(1+2) = 0.667, delta +0.667;
        //   `a.ts` instability shifts from 1.0 -> 1/(1+1) = 0.5, delta -0.5)
        // - old_cycle_2.ts no longer imports old_cycle_1.ts (resolved cycle!)
        // - removed.ts deleted; added.ts added
        fs::write(
            tmp_curr.join("src/a.ts"),
            "// added header comment shifting line numbers\nimport { runB } from './b';\nexport function keepFn() { return runB(); }\n",
        )
        .unwrap();
        fs::write(
            tmp_curr.join("src/b.ts"),
            "import { keepFn } from './a';\nimport { extraVal } from './added';\nexport function runB() { return extraVal + (keepFn ? 1 : 0); }\n",
        )
        .unwrap();
        fs::write(
            tmp_curr.join("src/old_cycle_1.ts"),
            "import { c2 } from './old_cycle_2';\nexport function c1() { return c2(); }\n",
        )
        .unwrap();
        fs::write(
            tmp_curr.join("src/old_cycle_2.ts"),
            "export function c2() { return 2; }\n",
        )
        .unwrap();
        fs::write(
            tmp_curr.join("src/added.ts"),
            "export const extraVal = 10;\n",
        )
        .unwrap();

        let base_g = build_and_persist(&tmp_base, BuildOptions::default()).expect("build base");
        let curr_g = build_and_persist(&tmp_curr, BuildOptions::default()).expect("build curr");

        let diff = CodeGraph::diff_graphs(&base_g, &curr_g);
        assert!(diff.has_changes());
        assert_eq!(diff.added_nodes, vec!["src/added.ts"]);
        assert_eq!(diff.removed_nodes, vec!["src/removed.ts"]);

        let added_edge_pairs: Vec<(&str, &str)> = diff
            .added_edges
            .iter()
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(
            added_edge_pairs,
            vec![("src/b.ts", "src/a.ts"), ("src/b.ts", "src/added.ts")]
        );
        let removed_edge_pairs: Vec<(&str, &str)> = diff
            .removed_edges
            .iter()
            .map(|e| (e.from.as_str(), e.to.as_str()))
            .collect();
        assert_eq!(
            removed_edge_pairs,
            vec![("src/old_cycle_2.ts", "src/old_cycle_1.ts")]
        );

        assert_eq!(diff.new_cycles.len(), 1);
        assert_eq!(diff.new_cycles[0].nodes, vec!["src/a.ts", "src/b.ts"]);
        assert_eq!(diff.resolved_cycles.len(), 1);
        assert_eq!(
            diff.resolved_cycles[0].nodes,
            vec!["src/old_cycle_1.ts", "src/old_cycle_2.ts"]
        );

        let removed_exp_summary: Vec<(&str, &str, bool)> = diff
            .removed_exports
            .iter()
            .map(|r| (r.file.as_str(), r.name.as_str(), r.file_removed))
            .collect();
        assert_eq!(
            removed_exp_summary,
            vec![
                ("src/a.ts", "deprecatedFn", false),
                ("src/removed.ts", "goneApi", true),
            ]
        );

        // Verify instability deltas sorted descending by |delta| (`src/old_cycle_2.ts`: -0.5, `src/b.ts`: +0.667, etc.)
        assert!(!diff.instability_deltas.is_empty());
        for pair in diff.instability_deltas.windows(2) {
            assert!(pair[0].delta.abs() >= pair[1].delta.abs());
        }
        assert_eq!(diff.instability_deltas[0].file, "src/b.ts");
        assert_eq!(diff.instability_deltas[0].delta, 0.667);

        // Identical graph diff reports zero changes (and checks exact 0.15 IEEE-754 threshold).
        assert!(!diff_graphs(&curr_g, &curr_g).has_changes());
        let mut tweaked = curr_g.clone();
        if let Some(n) = tweaked.nodes.iter_mut().find(|n| n.file == "src/added.ts") {
            n.instability = 0.20;
        }
        let mut tweaked_after = tweaked.clone();
        if let Some(n) = tweaked_after
            .nodes
            .iter_mut()
            .find(|n| n.file == "src/added.ts")
        {
            n.instability = 0.35; // 0.35 - 0.20 in IEEE-754 is 0.14999999999999997 without round3!
        }
        let boundary_diff = diff_graphs(&tweaked, &tweaked_after);
        assert_eq!(boundary_diff.instability_deltas.len(), 1);
        assert_eq!(boundary_diff.instability_deltas[0].delta, 0.15);

        let _ = fs::remove_dir_all(&tmp_base);
        let _ = fs::remove_dir_all(&tmp_curr);
    }
}
