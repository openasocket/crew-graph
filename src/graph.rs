// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::c_analysis::{
    analyze_c_file_metadata, is_c_header_path, mask_inactive_preprocessor_branches, CFileMetadata,
    CompileDatabase, FnPtrBinding, FnPtrCallArg, FnPtrSetter, IndirectCallSite, MacroCallDef,
    StructFieldLayout,
};
use crate::dataflow::{
    analyze_file_dataflow, CallFlow, FlowConfidence, FlowDirection, FunctionSummary, SinkKind,
    SinkSite,
};
use crate::json::{parse_json, JsonError, JsonVal};
use crate::lang::{
    classify_unresolved_import, count_nodes_by_language, scan_source, ImportKind, ImportSpec,
    LocalResolver, ScannedFile, SymbolDef, SymbolKind, UnresolvedKind,
};
use crate::rust_js_analysis::{
    analyze_js_ts_file_metadata, analyze_rust_file_metadata, RustJsMetadata, RustTraitImplMethod,
    SemanticEntrypointTag, WorkspaceEntrypointConfig,
};
use crate::walk::{
    analyze_and_strip_embedded_data, is_minified_source, is_test_path, max_embedded_probe_bytes,
    normalize_lexical_abs, normalize_rel_path, read_regular_file_bounded, validate_root_dir,
    verify_no_symlink_from_root, walk_project_with_limits, DiscoveredFile, Language,
    OversizedFileReport, WalkError, WalkLimits, WalkStats,
};

/// Default per-worktree directory storing persisted graph artifacts.
pub const GRAPH_DIR_NAME: &str = ".crew";

/// Default persisted graph filename inside [`GRAPH_DIR_NAME`].
pub const GRAPH_FILE_NAME: &str = "graph.json";

/// Relative path from `--root` to the persisted graph JSON file.
pub const GRAPH_REL_PATH: &str = ".crew/graph.json";

/// Default persisted sibling cache filename inside [`GRAPH_DIR_NAME`].
pub const GRAPH_CACHE_FILE_NAME: &str = "graph-cache.json";

/// Relative path from `--root` to the persisted incremental cache JSON file.
pub const GRAPH_CACHE_REL_PATH: &str = ".crew/graph-cache.json";

/// Schema identifier written to `.crew/graph.json`.
pub const GRAPH_SCHEMA: &str = "crew.code-graph.v1";

/// Schema identifier written to `.crew/graph-cache.json`.
pub const GRAPH_CACHE_SCHEMA: &str = "crew.code-graph-cache.v1";

/// Internal cache payload version so schema enrichments (C/Rust/JS sinks, dispatch tables, guards)
/// trigger automatic refresh on `crew-graph build` without requiring `--force`.
pub const GRAPH_CACHE_FORMAT_VERSION: u64 = 4;

/// Default graph owner identifier when `--owner` is not supplied.
pub const DEFAULT_OWNER: &str = "crew-graph";

/// Canonical owner identifier when CrewFlashMob manages `.crew/graph.json`.
pub const FLASHMOB_OWNER: &str = "crew-flashmob";

/// Maximum size of `$CREW_CONFIG_DIR/graph-owner.json` (`16 KiB`).
pub const MAX_OWNER_FILE_BYTES: u64 = 16 * 1024;

/// Maximum persisted `graph.json` size read back from disk (`32 MiB`).
pub const MAX_GRAPH_READ_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum persisted `graph-cache.json` size read back from disk (`128 MiB`).
pub const MAX_CACHE_READ_BYTES: u64 = 128 * 1024 * 1024;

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
    /// Optional worker thread count for parallel file scanning (`None` = auto-detect CPU cores).
    pub jobs: Option<usize>,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            force: false,
            limits: WalkLimits::default(),
            owner: None,
            jobs: None,
        }
    }
}

/// Minimum cache-miss count before auto-parallelizing file scanning across CPU cores.
const PARALLEL_SCAN_THRESHOLD: usize = 8;

/// Resolve effective worker thread count for parallel file scanning.
pub fn resolve_worker_count(jobs: Option<usize>, work_items: usize) -> usize {
    if work_items <= 1 {
        return 1;
    }
    match jobs {
        Some(1) => 1,
        Some(n) => n.max(1).min(work_items),
        None => {
            if work_items < PARALLEL_SCAN_THRESHOLD {
                1
            } else {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .min(work_items)
                    .max(1)
            }
        }
    }
}

/// Filter selecting which directed edge relations to traverse (`all`, `imports`, `calls`, `indirect-calls`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EdgeRelationFilter {
    #[default]
    All,
    Imports,
    Calls,
    IndirectCalls,
}

impl EdgeRelationFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeRelationFilter::All => "all",
            EdgeRelationFilter::Imports => "imports",
            EdgeRelationFilter::Calls => "calls",
            EdgeRelationFilter::IndirectCalls => "indirect-calls",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(EdgeRelationFilter::All),
            "imports" | "import" => Some(EdgeRelationFilter::Imports),
            "calls" | "call" => Some(EdgeRelationFilter::Calls),
            "indirect-calls" | "indirect_calls" | "indirect" => {
                Some(EdgeRelationFilter::IndirectCalls)
            }
            _ => None,
        }
    }

    pub fn matches(self, relation: &str) -> bool {
        match self {
            EdgeRelationFilter::All => true,
            EdgeRelationFilter::Imports => relation == "imports",
            EdgeRelationFilter::Calls => relation == "calls" || relation == "indirect-calls",
            EdgeRelationFilter::IndirectCalls => relation == "indirect-calls",
        }
    }

    pub fn matches_edge(self, edge: &EdgeRecord) -> bool {
        match self {
            EdgeRelationFilter::All => true,
            EdgeRelationFilter::Imports => edge.relation == "imports",
            EdgeRelationFilter::Calls => {
                edge.relation == "calls" || edge.relation == "indirect-calls" || edge.has_calls
            }
            EdgeRelationFilter::IndirectCalls => edge.relation == "indirect-calls",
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
    pub functions: Vec<FunctionSummary>,
    pub sinks: Vec<SinkSite>,
    pub c_meta: CFileMetadata,
    pub rust_js_meta: RustJsMetadata,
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
    /// Optional top-level C/C++ `#ifdef`/`#ifndef`/`#if` guard wrapping the file (e.g. `!HAVE_STRLCPY`).
    pub guard: Option<String>,
    /// Optional build membership from `compile_commands.json` (`Some(true)` = compiled TU, `Some(false)` = not in compile DB).
    pub compiled: Option<bool>,
}

/// Directed file dependency edge (`from` imports/calls `to`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeRecord {
    pub from: String,
    pub to: String,
    pub relation: String,
    pub weight: usize,
    pub symbols: Vec<String>,
    pub lines: Vec<usize>,
    /// Optional `#ifdef` / `#[cfg(...)]` guard condition on this edge or its guarded target file.
    pub guard: Option<String>,
    /// True when an `"imports"` edge also carries confirmed function calls (enables `--relation calls`
    /// on Rust and JS/TS without duplicating import edges).
    pub has_calls: bool,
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
    pub guard: Option<String>,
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
    /// Optional classification reason when listed under `entrypoints` (e.g. `"main"`, `"fuzzer"`, `"daemon-loop"`, `"library-api"`, `"path"`).
    pub entrypoint_reason: Option<String>,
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

/// Default maximum upward call-chain depth for transitive wrapper propagation in [`CodeGraph::query_stores`].
pub const DEFAULT_WRAPPER_DEPTH: usize = 6;

/// Default traversal depth for [`CodeGraph::trace_dataflow`].
pub const DEFAULT_DATAFLOW_DEPTH: usize = 4;

/// Maximum allowed traversal depth for [`CodeGraph::trace_dataflow`].
pub const MAX_DATAFLOW_DEPTH: usize = 32;

/// Function that transitively reaches a concrete [`SinkSite`] through `1..=DEFAULT_WRAPPER_DEPTH` callees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperSink {
    pub file: String,
    pub function: String,
    pub line: usize,
    pub kind: SinkKind,
    pub api: String,
    pub confidence: FlowConfidence,
    pub hop: usize,
    pub via: Vec<String>,
    pub sink_file: String,
    pub sink_function: Option<String>,
    pub sink_line: usize,
}

/// Direct storage/state/boundary sites and optional transitive wrapper functions ([`CodeGraph::query_stores`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoresReport {
    pub filter_kind: Option<SinkKind>,
    pub prefix: Option<String>,
    pub include_wrappers: bool,
    pub by_kind: BTreeMap<String, usize>,
    pub sinks: Vec<SinkSite>,
    pub wrappers: Vec<WrapperSink>,
}

/// Matched starting function or state symbol definition for [`CodeGraph::trace_dataflow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataflowOrigin {
    pub file: String,
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    pub params: Vec<String>,
    pub returns_params: Vec<usize>,
    pub mutates_state: Vec<String>,
    pub is_entrypoint: bool,
}

/// Cross-function call hop traversed during forward (`out`) or backward (`in`) dataflow tracing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataflowHop {
    pub file: String,
    pub function: String,
    pub line: usize,
    pub call_line: usize,
    pub hop: usize,
    pub via: Vec<String>,
    pub arg_param_indices: Vec<(usize, usize)>,
    pub confidence: FlowConfidence,
    pub is_entrypoint: bool,
    pub mutates_state: Vec<String>,
}

/// Terminal storage/network/process sink (`out`) or upstream input source / entrypoint (`in`) reached by [`CodeGraph::trace_dataflow`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataflowBoundary {
    pub file: String,
    pub function: Option<String>,
    pub line: usize,
    pub kind: String,
    pub api: String,
    pub detail: String,
    pub hop: usize,
    pub via: Vec<String>,
    pub confidence: FlowConfidence,
}

/// Bidirectional cross-function dataflow trace around `symbol` ([`CodeGraph::trace_dataflow`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataflowTrace {
    pub symbol: String,
    pub file_filter: Option<String>,
    pub direction: FlowDirection,
    pub max_depth: usize,
    pub found: bool,
    pub origins: Vec<DataflowOrigin>,
    pub forward: Vec<DataflowHop>,
    pub sinks: Vec<DataflowBoundary>,
    pub backward: Vec<DataflowHop>,
    pub sources: Vec<DataflowBoundary>,
}

/// Single step along a function-level call path (`caller -> callee`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionPathStep {
    pub from_file: String,
    pub from_function: String,
    pub to_file: String,
    pub to_function: String,
    pub call_line: usize,
    pub confidence: FlowConfidence,
    pub indirect: bool,
}

/// Result of a function-level shortest call-path query over [`CallGraphIndex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionPathResult {
    pub from: String,
    pub to: String,
    pub from_found: bool,
    pub to_found: bool,
    pub found: bool,
    pub hop_count: usize,
    pub path: Vec<String>,
    pub steps: Vec<FunctionPathStep>,
}

/// Single attacker-source-to-dangerous-sink lead produced by [`CodeGraph::query_taint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintLead {
    pub source_file: String,
    pub source_function: String,
    pub source_line: usize,
    pub source_kind: String,
    pub source_api: String,
    pub sink_file: String,
    pub sink_function: Option<String>,
    pub sink_line: usize,
    pub sink_kind: SinkKind,
    pub sink_api: String,
    pub sink_detail: String,
    pub length_from_param: bool,
    pub source_tainted: bool,
    pub hop: usize,
    pub via: Vec<String>,
    pub confidence: FlowConfidence,
    pub guard: Option<String>,
    /// True when the terminal sink resides inside a low-level buffer/allocator/memory wrapper primitive
    /// (e.g., `sshbuf_put*`, `buf_get*`, `curlx_dyn_*`, `xmalloc`) rather than the calling parser.
    pub primitive_sink: bool,
    /// First non-primitive caller file along `via` that supplies the tainted argument/length, when `primitive_sink` is true.
    pub attributed_file: Option<String>,
    /// First non-primitive caller function name along `via`, when `primitive_sink` is true.
    pub attributed_function: Option<String>,
    /// Call-site line inside `attributed_function` invoking the primitive chain, when `primitive_sink` is true.
    pub attributed_line: Option<usize>,
}

/// Aggregated taint-lite security audit lead report ([`CodeGraph::query_taint`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintReport {
    pub filter_kind: Option<SinkKind>,
    pub prefix: Option<String>,
    pub max_depth: usize,
    pub source_count: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub leads: Vec<TaintLead>,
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

enum SingleFileScanOutcome {
    NotFound,
    Binary,
    Oversized,
    Minified,
    Indexed {
        entry: CachedFileEntry,
        stripped_embedded: bool,
    },
}

fn scan_single_file(
    resolved_root: &Path,
    file: &DiscoveredFile,
    max_file_bytes: u64,
    probe_cap: u64,
    compile_db: &CompileDatabase,
) -> Result<SingleFileScanOutcome, GraphError> {
    let max_read = if file.size_bytes > max_file_bytes {
        probe_cap
    } else {
        max_file_bytes
    };
    let bytes = match read_regular_file_bounded(resolved_root, &file.rel_path, max_read) {
        Ok(b) => b,
        Err(WalkError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(SingleFileScanOutcome::NotFound);
        }
        Err(WalkError::FileTooLarge { .. }) => {
            return Ok(SingleFileScanOutcome::Oversized);
        }
        Err(err) => return Err(GraphError::Walk(err)),
    };

    if bytes.iter().take(8192).any(|&b| b == 0) {
        return Ok(SingleFileScanOutcome::Binary);
    }
    let src = String::from_utf8_lossy(&bytes);
    let strip = analyze_and_strip_embedded_data(&src, file.language);
    if is_minified_source(&strip.code) {
        return Ok(SingleFileScanOutcome::Minified);
    }
    let stripped_embedded = strip.stripped_blobs > 0;
    let is_c_family = matches!(file.language, Language::C | Language::Cpp | Language::ObjC);
    let masked_buf;
    let code_src: &str = if is_c_family {
        if let Some(defines) = compile_db.tu_defines.get(&file.rel_path) {
            masked_buf = mask_inactive_preprocessor_branches(strip.code.as_ref(), defines);
            &masked_buf
        } else {
            strip.code.as_ref()
        }
    } else {
        strip.code.as_ref()
    };

    let mut scanned = scan_source(file.language, code_src);
    normalize_scanned_file(&mut scanned);
    let dataflow = analyze_file_dataflow(&file.rel_path, file.language, code_src);
    let c_meta = if is_c_family {
        analyze_c_file_metadata(&file.rel_path, code_src, &dataflow.functions)
    } else {
        CFileMetadata::default()
    };
    let rust_js_meta = if file.language == Language::Rust {
        analyze_rust_file_metadata(code_src, &dataflow.functions)
    } else if is_js_like_lang(file.language) {
        analyze_js_ts_file_metadata(&file.rel_path, file.language, code_src, &dataflow.functions)
    } else {
        RustJsMetadata::default()
    };

    Ok(SingleFileScanOutcome::Indexed {
        entry: CachedFileEntry {
            mtime_secs: file.mtime_secs,
            size_bytes: file.size_bytes,
            language: file.language,
            scanned,
            functions: dataflow.functions,
            sinks: dataflow.sinks,
            c_meta,
            rust_js_meta,
        },
        stripped_embedded,
    })
}

/// Build the code graph in memory without writing `.crew/graph.json`.
pub fn build_in_memory(root: &Path, options: BuildOptions) -> Result<CodeGraph, GraphError> {
    let resolved_root = validate_root_dir(root)?;
    let compile_db = CompileDatabase::load_from_root(&resolved_root);
    let prev_cache = if options.force || compile_db.present {
        BTreeMap::new()
    } else {
        load_existing_file_cache(&resolved_root).unwrap_or_default()
    };

    let mut walk = walk_project_with_limits(&resolved_root, options.limits)?;
    let mut file_cache: BTreeMap<String, CachedFileEntry> = BTreeMap::new();
    let mut cache_hits = 0usize;
    let mut rescanned = 0usize;
    let probe_cap = max_embedded_probe_bytes(options.limits.max_file_bytes);

    // Partition discovered files into cache hits and cache misses while preserving original indices.
    let mut hit_mask: Vec<bool> = vec![false; walk.files.len()];
    let mut miss_indices: Vec<usize> = Vec::new();

    for (idx, file) in walk.files.iter().enumerate() {
        if let Some(cached) = prev_cache.get(&file.rel_path) {
            if cached.mtime_secs == file.mtime_secs
                && cached.size_bytes == file.size_bytes
                && cached.language == file.language
            {
                cache_hits += 1;
                file_cache.insert(file.rel_path.clone(), cached.clone());
                hit_mask[idx] = true;
                continue;
            }
        }
        miss_indices.push(idx);
    }

    let workers = resolve_worker_count(options.jobs, miss_indices.len());
    let mut miss_outcomes: Vec<(usize, SingleFileScanOutcome)> =
        Vec::with_capacity(miss_indices.len());

    if workers <= 1 {
        for &orig_idx in &miss_indices {
            let outcome = scan_single_file(
                &resolved_root,
                &walk.files[orig_idx],
                options.limits.max_file_bytes,
                probe_cap,
                &compile_db,
            )?;
            miss_outcomes.push((orig_idx, outcome));
        }
    } else {
        let next_pos = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let files_ref = &walk.files;
        let miss_ref = &miss_indices;
        let root_ref = &resolved_root;
        let compile_db_ref = &compile_db;
        let max_file_bytes = options.limits.max_file_bytes;

        let worker_results: Vec<
            Result<Vec<(usize, SingleFileScanOutcome)>, (usize, GraphError)>,
        > = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_pos = &next_pos;
                let failed = &failed;
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        if failed.load(Ordering::Relaxed) {
                            break;
                        }
                        let pos = next_pos.fetch_add(1, Ordering::Relaxed);
                        if pos >= miss_ref.len() {
                            break;
                        }
                        let orig_idx = miss_ref[pos];
                        match scan_single_file(
                            root_ref,
                            &files_ref[orig_idx],
                            max_file_bytes,
                            probe_cap,
                            compile_db_ref,
                        ) {
                            Ok(outcome) => local.push((orig_idx, outcome)),
                            Err(err) => {
                                failed.store(true, Ordering::Relaxed);
                                return Err((orig_idx, err));
                            }
                        }
                    }
                    Ok(local)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("crew-graph scan worker panicked"))
                .collect()
        });

        let mut first_err: Option<(usize, GraphError)> = None;
        for res in worker_results {
            match res {
                Ok(chunk) => miss_outcomes.extend(chunk),
                Err((orig_idx, err)) => {
                    let replace = match &first_err {
                        None => true,
                        Some((best_idx, _)) => orig_idx < *best_idx,
                    };
                    if replace {
                        first_err = Some((orig_idx, err));
                    }
                }
            }
        }
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        miss_outcomes.sort_unstable_by_key(|(orig_idx, _)| *orig_idx);
    }

    let mut miss_retained: Vec<bool> = vec![false; walk.files.len()];
    for (orig_idx, outcome) in miss_outcomes {
        match outcome {
            SingleFileScanOutcome::NotFound | SingleFileScanOutcome::Binary => {}
            SingleFileScanOutcome::Oversized => {
                walk.stats.skipped_oversized += 1;
            }
            SingleFileScanOutcome::Minified => {
                walk.stats.skipped_minified += 1;
            }
            SingleFileScanOutcome::Indexed {
                entry,
                stripped_embedded,
            } => {
                if stripped_embedded {
                    walk.stats.stripped_embedded_data_files += 1;
                }
                rescanned += 1;
                file_cache.insert(walk.files[orig_idx].rel_path.clone(), entry);
                miss_retained[orig_idx] = true;
            }
        }
    }

    let mut retained_files: Vec<DiscoveredFile> = Vec::with_capacity(walk.files.len());
    for (idx, file) in walk.files.iter().enumerate() {
        if hit_mask[idx] || miss_retained[idx] {
            retained_files.push(file.clone());
        }
    }

    // Tag workspace manifest-declared Rust (`Cargo.toml`) and JS/TS (`package.json`) entrypoints.
    let ws_ep_cfg = WorkspaceEntrypointConfig::load_from_root(&resolved_root);
    for rel in &ws_ep_cfg.js_manifest_entrypoints {
        if let Some(entry) = file_cache.get_mut(rel) {
            if !entry
                .rust_js_meta
                .entrypoints
                .iter()
                .any(|e| e.reason == "package-json")
            {
                entry.rust_js_meta.entrypoints.push(SemanticEntrypointTag {
                    reason: "package-json".to_string(),
                    symbol: None,
                    line: 1,
                });
            }
        }
    }
    for rel in &ws_ep_cfg.rust_manifest_entrypoints {
        if let Some(entry) = file_cache.get_mut(rel) {
            if !entry
                .rust_js_meta
                .entrypoints
                .iter()
                .any(|e| e.reason == "cargo-manifest")
            {
                entry.rust_js_meta.entrypoints.push(SemanticEntrypointTag {
                    reason: "cargo-manifest".to_string(),
                    symbol: None,
                    line: 1,
                });
            }
        }
    }

    let resolver = LocalResolver::try_from_root_and_files(&resolved_root, &retained_files)?;
    let mut graph = CodeGraph::assemble_with_compile_db(
        &retained_files,
        file_cache,
        &resolver,
        &compile_db,
        walk.stats,
        cache_hits,
        rescanned,
    );
    if let Some(owner) = options.owner {
        graph.owner = owner;
    }
    Ok(graph)
}

/// Build (incrementally unless `options.force` is set) and atomically persist `.crew/graph.json`
/// (lean structural graph) and `.crew/graph-cache.json` (incremental per-file scan cache).
pub fn build_and_persist(root: &Path, options: BuildOptions) -> Result<CodeGraph, GraphError> {
    let resolved_root = validate_root_dir(root)?;
    // Refuse symlinked `.crew`, `.crew/graph.json`, or `.crew/graph-cache.json` up front.
    verify_no_symlink_from_root(&resolved_root, GRAPH_REL_PATH)?;
    check_target_not_symlink_or_dir(&resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME))?;
    verify_no_symlink_from_root(&resolved_root, GRAPH_CACHE_REL_PATH)?;
    check_target_not_symlink_or_dir(
        &resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
    )?;

    let graph = build_in_memory(&resolved_root, options)?;

    // Persist sibling cache before committing lean `.crew/graph.json` so readers observing the
    // new `builtAt` in `graph.json` always find a matching `graph-cache.json`.
    let cache_serialized = graph.to_cache_json_val().to_compact_string();
    let mut cache_bytes = cache_serialized.into_bytes();
    cache_bytes.push(b'\n');
    write_atomic_within_root(&resolved_root, GRAPH_CACHE_REL_PATH, &cache_bytes)?;

    let serialized = graph.to_json_val().to_compact_string();
    let mut out_bytes = serialized.into_bytes();
    out_bytes.push(b'\n');
    write_atomic_within_root(&resolved_root, GRAPH_REL_PATH, &out_bytes)?;

    Ok(graph)
}

/// Fast staleness inspection comparing discovered workspace files against `graph.file_cache`
/// (or `graph.nodes` when loaded from a lean `.crew/graph.json` without hydrating the cache)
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
    let mut removed = 0usize;

    if !graph.file_cache.is_empty() {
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
        for cached_path in graph.file_cache.keys() {
            if !seen.contains(cached_path.as_str()) {
                removed += 1;
            }
        }
    } else {
        let node_meta: BTreeMap<&str, (u64, u64, Language)> = graph
            .nodes
            .iter()
            .map(|n| (n.file.as_str(), (n.mtime_secs, n.size_bytes, n.language)))
            .collect();
        for file in &walk.files {
            seen.insert(file.rel_path.as_str());
            match node_meta.get(file.rel_path.as_str()) {
                None => added += 1,
                Some(&(mtime_secs, size_bytes, language)) => {
                    if mtime_secs != file.mtime_secs
                        || size_bytes != file.size_bytes
                        || language != file.language
                    {
                        modified += 1;
                    }
                }
            }
        }
        for node_path in node_meta.keys() {
            if !seen.contains(node_path) {
                removed += 1;
            }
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
///
/// When `needs_cache == true` and the persisted `.crew/graph.json` omits inline `fileCache`,
/// hydrates `file_cache` (and derives `symbols`) from `.crew/graph-cache.json`. If the sibling
/// cache is missing, corrupt, or has a mismatched `builtAt`, falls back to rebuilding cleanly.
pub fn load_or_refresh_with_policy(
    root: &Path,
    refresh: bool,
    force: bool,
    owner: Option<String>,
    read_only: bool,
    needs_cache: bool,
    limits: WalkLimits,
    jobs: Option<usize>,
) -> Result<(CodeGraph, Option<StalenessReport>), GraphError> {
    let resolved_root = validate_root_dir(root)?;
    verify_no_symlink_from_root(&resolved_root, GRAPH_REL_PATH)?;
    check_target_not_symlink_or_dir(&resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME))?;
    if needs_cache || !read_only {
        verify_no_symlink_from_root(&resolved_root, GRAPH_CACHE_REL_PATH)?;
        check_target_not_symlink_or_dir(
            &resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
        )?;
    }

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
                            if let Ok(mut graph) = CodeGraph::from_json_val(&val) {
                                let expects_sibling_cache = candidate == GRAPH_REL_PATH
                                    && (val.get("cachePath").is_some()
                                        || !val
                                            .as_obj()
                                            .is_some_and(|o| o.contains_key("fileCache")));
                                if expects_sibling_cache && needs_cache {
                                    let hydrated =
                                        hydrate_graph_cache(&resolved_root, &mut graph)?;
                                    if !hydrated && !graph.nodes.is_empty() {
                                        // Sibling cache missing or out-of-sync: rebuild cleanly.
                                        break;
                                    }
                                }
                                let report = check_staleness(&resolved_root, &graph, limits)?;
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
        limits,
        owner,
        jobs,
    };
    let graph = if read_only {
        build_in_memory(&resolved_root, opts)?
    } else {
        build_and_persist(&resolved_root, opts)?
    };
    Ok((graph, None))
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
    load_or_refresh_with_policy(
        root,
        refresh,
        force,
        owner,
        read_only,
        true,
        WalkLimits::default(),
        None,
    )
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
    verify_no_symlink_from_root(&resolved_root, GRAPH_CACHE_REL_PATH)?;
    check_target_not_symlink_or_dir(
        &resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
    )?;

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
                            if let Ok(mut graph) = CodeGraph::from_json_val(&val) {
                                let expects_sibling_cache = candidate == GRAPH_REL_PATH
                                    && (val.get("cachePath").is_some()
                                        || !val
                                            .as_obj()
                                            .is_some_and(|o| o.contains_key("fileCache")));
                                if expects_sibling_cache {
                                    let hydrated =
                                        hydrate_graph_cache(&resolved_root, &mut graph)?;
                                    if !hydrated && !graph.nodes.is_empty() {
                                        break;
                                    }
                                }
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
        jobs: None,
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

/// Deterministically build the symbol definition & cross-file reference index from `file_cache`.
pub fn build_symbol_index(
    file_cache: &BTreeMap<String, CachedFileEntry>,
) -> BTreeMap<String, SymbolEntry> {
    let mut symbols: BTreeMap<String, SymbolEntry> = BTreeMap::new();
    for (rel_path, cached) in file_cache {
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
    for (rel_path, cached) in file_cache {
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
    symbols
}

fn parse_file_cache_map(
    cache_obj: &BTreeMap<String, JsonVal>,
    require_dataflow_fields: bool,
) -> BTreeMap<String, CachedFileEntry> {
    let mut out = BTreeMap::new();
    for (rel_path, entry_val) in cache_obj {
        let Ok(clean_rel) = normalize_rel_path(rel_path) else {
            continue;
        };
        if require_dataflow_fields {
            // Upgrade older pre-v0.2 cache entries that predate `functions` / `sinks` on rebuild.
            let has_dataflow_fields = entry_val
                .as_obj()
                .is_some_and(|o| o.contains_key("functions") && o.contains_key("sinks"));
            if !has_dataflow_fields {
                continue;
            }
        }
        if let Some(entry) = parse_cached_file_entry(&clean_rel, entry_val) {
            out.insert(clean_rel, entry);
        }
    }
    out
}

fn hydrate_graph_cache(
    resolved_root: &Path,
    graph: &mut CodeGraph,
) -> Result<bool, GraphError> {
    if !graph.file_cache.is_empty() {
        if graph.symbols.is_empty() {
            graph.symbols = build_symbol_index(&graph.file_cache);
            if graph.stats.symbol_count == 0 {
                graph.stats.symbol_count = graph.symbols.len();
            }
        }
        return Ok(true);
    }

    verify_no_symlink_from_root(resolved_root, GRAPH_CACHE_REL_PATH)?;
    check_target_not_symlink_or_dir(
        &resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
    )?;

    let bytes = match read_regular_file_bounded(
        resolved_root,
        GRAPH_CACHE_REL_PATH,
        MAX_CACHE_READ_BYTES,
    ) {
        Ok(b) => b,
        Err(WalkError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(false);
        }
        Err(err) => return Err(GraphError::Walk(err)),
    };

    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Ok(false);
    };
    let Ok(parsed) = parse_json(text) else {
        return Ok(false);
    };
    let Some(obj) = parsed.as_obj() else {
        return Ok(false);
    };
    if obj.get("schema").and_then(JsonVal::as_str) != Some(GRAPH_CACHE_SCHEMA) {
        return Ok(false);
    }
    let cache_built_at = obj.get("builtAt").and_then(JsonVal::as_u64).unwrap_or(0);
    if graph.built_at > 0 && cache_built_at != graph.built_at {
        return Ok(false);
    }
    let Some(cache_obj) = obj.get("fileCache").and_then(JsonVal::as_obj) else {
        return Ok(false);
    };

    let file_cache = parse_file_cache_map(cache_obj, false);
    graph.file_cache = file_cache;
    if graph.symbols.is_empty() {
        graph.symbols = build_symbol_index(&graph.file_cache);
        graph.stats.symbol_count = graph.symbols.len();
    }
    Ok(true)
}

fn load_existing_file_cache(
    resolved_root: &Path,
) -> Result<BTreeMap<String, CachedFileEntry>, GraphError> {
    // 1. Prefer sibling `.crew/graph-cache.json` (fail-closed on symlinks).
    verify_no_symlink_from_root(resolved_root, GRAPH_CACHE_REL_PATH)?;
    check_target_not_symlink_or_dir(
        &resolved_root.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
    )?;
    match read_regular_file_bounded(resolved_root, GRAPH_CACHE_REL_PATH, MAX_CACHE_READ_BYTES) {
        Ok(bytes) => {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                if let Ok(parsed) = parse_json(text) {
                    if parsed.get("schema").and_then(JsonVal::as_str) == Some(GRAPH_CACHE_SCHEMA) {
                        let fmt_ver = parsed
                            .get("cacheFormatVersion")
                            .and_then(JsonVal::as_u64)
                            .unwrap_or(1);
                        if fmt_ver == GRAPH_CACHE_FORMAT_VERSION {
                            if let Some(cache_obj) =
                                parsed.get("fileCache").and_then(JsonVal::as_obj)
                            {
                                return Ok(parse_file_cache_map(cache_obj, true));
                            }
                        }
                    }
                }
            }
        }
        Err(WalkError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(GraphError::Walk(err)),
    }

    // 2. Fallback: upgrade from legacy single-file `.crew/graph.json` carrying inline `fileCache`.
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

    Ok(parse_file_cache_map(cache_obj, true))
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
        Self::assemble_with_compile_db(
            files,
            file_cache,
            resolver,
            &CompileDatabase::default(),
            walk_stats,
            cache_hits,
            rescanned,
        )
    }

    /// Assemble a deterministic [`CodeGraph`] with optional `compile_commands.json` metadata,
    /// emitting import edges plus cross-TU C/C++/ObjC (and cross-crate Rust) direct/macro/indirect
    /// call edges and `#ifdef` guard tags.
    pub fn assemble_with_compile_db(
        files: &[DiscoveredFile],
        file_cache: BTreeMap<String, CachedFileEntry>,
        resolver: &LocalResolver,
        compile_db: &CompileDatabase,
        walk_stats: WalkStats,
        cache_hits: usize,
        rescanned: usize,
    ) -> Self {
        #[derive(Default)]
        struct EdgeAccum {
            relation: &'static str,
            weight: usize,
            symbols: BTreeSet<String>,
            lines: BTreeSet<usize>,
            guard: Option<String>,
            has_calls: bool,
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
                    accum.relation = "imports";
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

        // Synthesize cross-TU C/C++/ObjC (direct, macro-expanded, and P1-A indirect fn-pointer)
        // and cross-crate Rust call edges whenever no `"imports"` edge already links `(from, to)`.
        let synthesized = synthesize_cross_tu_call_edges(
            files,
            &file_cache,
            resolver,
            compile_db,
            &outgoing,
        );
        for (from, to, is_indirect, syms, lines, guard) in synthesized {
            if from == to {
                continue;
            }
            if let Some(existing) = edge_accums.get_mut(&(from.clone(), to.clone())) {
                if existing.relation == "imports" {
                    // Preserve existing import edge (and exact edgeCount) while marking confirmed calls.
                    existing.has_calls = true;
                    for s in syms {
                        existing.symbols.insert(s);
                    }
                    if existing.guard.is_none() {
                        existing.guard = guard;
                    }
                    continue;
                }
                if !is_indirect {
                    existing.relation = "calls";
                }
                existing.has_calls = true;
                existing.weight += lines.len().max(1);
                existing.symbols.extend(syms);
                existing.lines.extend(lines);
                if existing.guard.is_none() {
                    existing.guard = guard;
                }
            } else {
                let mut sym_set = BTreeSet::new();
                sym_set.extend(syms);
                let mut line_set = BTreeSet::new();
                let w = lines.len().max(1);
                line_set.extend(lines);
                edge_accums.insert(
                    (from.clone(), to.clone()),
                    EdgeAccum {
                        relation: if is_indirect { "indirect-calls" } else { "calls" },
                        weight: w,
                        symbols: sym_set,
                        lines: line_set,
                        guard,
                        has_calls: true,
                    },
                );
                outgoing
                    .entry(from.clone())
                    .or_default()
                    .insert(to.clone());
                incoming.entry(to).or_default().insert(from);
            }
        }

        let mut edges = Vec::with_capacity(edge_accums.len());
        for ((from, to), accum) in edge_accums {
            let guard = accum.guard.or_else(|| {
                file_cache.get(&to).and_then(|c| {
                    c.c_meta
                        .file_guard
                        .clone()
                        .or_else(|| c.rust_js_meta.file_guard.clone())
                })
            });
            edges.push(EdgeRecord {
                from,
                to,
                relation: if accum.relation.is_empty() {
                    "imports".to_string()
                } else {
                    accum.relation.to_string()
                },
                weight: accum.weight,
                symbols: accum.symbols.into_iter().collect(),
                lines: accum.lines.into_iter().collect(),
                guard,
                has_calls: accum.has_calls,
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

            let (exports, definitions, guard) = match file_cache.get(&file.rel_path) {
                Some(c) => (
                    c.scanned.exports.clone(),
                    c.scanned.definitions.len(),
                    c.c_meta
                        .file_guard
                        .clone()
                        .or_else(|| c.rust_js_meta.file_guard.clone()),
                ),
                None => (Vec::new(), 0, None),
            };
            let compiled = if matches!(file.language, Language::C | Language::Cpp | Language::ObjC)
            {
                compile_db.is_tu_compiled(&file.rel_path)
            } else {
                None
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
                guard,
                compiled,
            });
        }

        // Build symbol definition & cross-file reference index.
        let symbols = build_symbol_index(&file_cache);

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

    /// Partition `fan_in == 0` non-test files into heuristic `entrypoints` vs. unreachable `orphans`,
    /// recognizing path heuristics plus C/C++/systems semantic entrypoints (`main()`,
    /// `LLVMFuzzerTestOneInput()`, daemon accept/read loops, and public library API TUs).
    pub fn find_orphans_and_entrypoints(&self) -> OrphanReport {
        let mut entrypoints = Vec::new();
        let mut orphans = Vec::new();

        // Collect public header-declared symbols under `include/` for C/C++ library API seeding.
        let mut public_header_idents: BTreeSet<&str> = BTreeSet::new();
        for (rel, entry) in &self.file_cache {
            if matches!(entry.language, Language::C | Language::Cpp | Language::ObjC)
                && is_c_header_path(rel)
                && (rel.starts_with("include/") || rel.contains("/include/"))
            {
                for r in &entry.scanned.references {
                    public_header_idents.insert(r.as_str());
                }
                for e in &entry.scanned.exports {
                    public_header_idents.insert(e.as_str());
                }
            }
        }

        for node in &self.nodes {
            if node.is_test || node.fan_in != 0 {
                continue;
            }
            let reason = classify_entrypoint_reason(
                node,
                self.file_cache.get(&node.file),
                &public_header_idents,
            );
            let record = OrphanFile {
                file: node.file.clone(),
                language: node.language,
                fan_out: node.fan_out,
                exports: node.exports.len(),
                definitions: node.definitions,
                entrypoint_reason: reason,
            };
            if record.entrypoint_reason.is_some() {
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
        self.direct_deps_with_relation(rel_path, EdgeRelationFilter::All)
    }

    /// Direct outgoing dependencies filtered by edge relation (`all`, `imports`, `calls`, `indirect-calls`).
    pub fn direct_deps_with_relation(
        &self,
        rel_path: &str,
        rel_filter: EdgeRelationFilter,
    ) -> Vec<&EdgeRecord> {
        let mut out: Vec<&EdgeRecord> = self
            .edges
            .iter()
            .filter(|e| e.from == rel_path && e.to != rel_path && rel_filter.matches_edge(e))
            .collect();
        out.sort_by(|a, b| a.to.cmp(&b.to));
        out
    }

    /// Direct incoming dependents (`source -> rel_path`).
    pub fn direct_rdeps(&self, rel_path: &str) -> Vec<&EdgeRecord> {
        self.direct_rdeps_with_relation(rel_path, EdgeRelationFilter::All)
    }

    /// Direct incoming dependents filtered by edge relation.
    pub fn direct_rdeps_with_relation(
        &self,
        rel_path: &str,
        rel_filter: EdgeRelationFilter,
    ) -> Vec<&EdgeRecord> {
        let mut out: Vec<&EdgeRecord> = self
            .edges
            .iter()
            .filter(|e| e.to == rel_path && e.from != rel_path && rel_filter.matches_edge(e))
            .collect();
        out.sort_by(|a, b| a.from.cmp(&b.from));
        out
    }

    /// Bounded N-hop upstream (`rdeps` callers/importers) and downstream (`deps` callees) blast radius.
    pub fn blast_radius(&self, target_rel: &str, max_depth: usize) -> BlastRadius {
        self.blast_radius_with_relation(target_rel, max_depth, EdgeRelationFilter::All)
    }

    /// Bounded N-hop blast radius traversing only edges matching `rel_filter`.
    pub fn blast_radius_with_relation(
        &self,
        target_rel: &str,
        max_depth: usize,
        rel_filter: EdgeRelationFilter,
    ) -> BlastRadius {
        let found = self.node(target_rel).is_some();
        let (node_map, out_adj, in_adj) = self.build_adjacency_maps_filtered(rel_filter);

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
        self.multi_blast_radius_with_relation(targets, max_depth, EdgeRelationFilter::All)
    }

    /// Bounded N-hop multi-target blast radius traversing only edges matching `rel_filter`.
    pub fn multi_blast_radius_with_relation(
        &self,
        targets: &[String],
        max_depth: usize,
        rel_filter: EdgeRelationFilter,
    ) -> MultiBlastRadius {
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

        let (node_map, out_adj, in_adj) = self.build_adjacency_maps_filtered(rel_filter);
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
        self.shortest_path_with_relation(from, to, max_paths, EdgeRelationFilter::All)
    }

    /// Find up to `max_paths` simple shortest dependency paths filtered by `rel_filter`.
    pub fn shortest_path_with_relation(
        &self,
        from: &str,
        to: &str,
        max_paths: usize,
        rel_filter: EdgeRelationFilter,
    ) -> PathQueryResult {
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
            if edge.from == edge.to || !rel_filter.matches_edge(edge) {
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
                    guard: edge.guard.clone(),
                },
                None => PathEdgeStep {
                    from: u.to_string(),
                    to: v.to_string(),
                    relation: "imports".to_string(),
                    weight: 1,
                    symbols: Vec::new(),
                    lines: Vec::new(),
                    guard: None,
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
        self.extract_subgraph_with_relation(seed_files, max_depth, EdgeRelationFilter::All)
    }

    /// Extract the bounded `max_depth`-hop neighborhood restricted to edges matching `rel_filter`.
    pub fn extract_subgraph_with_relation(
        &self,
        seed_files: &[String],
        max_depth: usize,
        rel_filter: EdgeRelationFilter,
    ) -> SubgraphReport {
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
            let br = self.multi_blast_radius_with_relation(&found_seeds, max_depth, rel_filter);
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
            if !rel_filter.matches_edge(edge) {
                continue;
            }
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

    /// List direct [`SinkSite`] records across the workspace (optionally filtered by `filter_kind`
    /// and directory `prefix`), and—when `include_wrappers` is `true`—propagate sink reachability
    /// upward across the resolved function call graph so wrapper functions report `via` chains and
    /// `confidence: "summary"`.
    pub fn query_stores(
        &self,
        filter_kind: Option<SinkKind>,
        prefix: Option<&str>,
        include_wrappers: bool,
    ) -> StoresReport {
        let clean_prefix = normalize_optional_prefix(prefix);

        let mut all_direct: Vec<SinkSite> = Vec::new();
        for entry in self.file_cache.values() {
            for sink in &entry.sinks {
                if let Some(want) = filter_kind {
                    if sink.kind != want {
                        continue;
                    }
                }
                all_direct.push(sink.clone());
            }
        }

        let mut wrappers: Vec<WrapperSink> = Vec::new();
        if include_wrappers {
            let cg = self.build_call_graph_index();
            wrappers = propagate_wrapper_sinks(&cg, filter_kind, DEFAULT_WRAPPER_DEPTH);
        }

        if let Some(ref pref) = clean_prefix {
            all_direct.retain(|s| path_matches_prefix(&s.file, pref));
            wrappers.retain(|w| path_matches_prefix(&w.file, pref));
        }

        all_direct.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.api.cmp(&b.api))
                .then_with(|| a.function.cmp(&b.function))
        });
        all_direct.dedup_by(|a, b| {
            a.file == b.file
                && a.line == b.line
                && a.kind == b.kind
                && a.api == b.api
                && a.function == b.function
        });

        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for sink in &all_direct {
            *by_kind
                .entry(sink.kind.as_str().to_string())
                .or_insert(0) += 1;
        }

        wrappers.sort_by(|a, b| {
            a.hop
                .cmp(&b.hop)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.function.cmp(&b.function))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.api.cmp(&b.api))
        });

        StoresReport {
            filter_kind,
            prefix: clean_prefix,
            include_wrappers,
            by_kind,
            sinks: all_direct,
            wrappers,
        }
    }

    /// Trace forward (`out`), backward (`in`), or bidirectional (`both`) cross-function dataflow
    /// around `symbol` (optionally restricted to `file`), bounded to `max_depth` hops and cycle-safe.
    pub fn trace_dataflow(
        &self,
        symbol: &str,
        file: Option<&str>,
        direction: FlowDirection,
        max_depth: usize,
    ) -> DataflowTrace {
        let trimmed_sym = symbol.trim();
        let clean_file = file
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| normalize_rel_path(raw).unwrap_or_else(|_| raw.replace('\\', "/")));
        let effective_depth = max_depth.min(MAX_DATAFLOW_DEPTH);

        let cg = self.build_call_graph_index();

        // 1. Locate seed functions matching `symbol` (or functions mutating state `symbol` if `symbol` is a global store).
        let mut seed_indices: Vec<usize> = cg
            .funcs
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.name == trimmed_sym
                    && clean_file
                        .as_deref()
                        .is_none_or(|want_f| f.file == want_f)
            })
            .map(|(idx, _)| idx)
            .collect();

        if seed_indices.is_empty() && !trimmed_sym.is_empty() {
            seed_indices = cg
                .funcs
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    f.mutates_state.iter().any(|st| st == trimmed_sym)
                        && clean_file
                            .as_deref()
                            .is_none_or(|want_f| f.file == want_f)
                })
                .map(|(idx, _)| idx)
                .collect();
        }

        let symbol_exists = !seed_indices.is_empty()
            || self.symbols.get(trimmed_sym).is_some_and(|entry| {
                clean_file
                    .as_deref()
                    .is_none_or(|wf| entry.definitions.iter().any(|d| d.file == wf))
            });

        let origins: Vec<DataflowOrigin> = seed_indices
            .iter()
            .map(|&idx| {
                let f = cg.funcs[idx];
                let no_callers = cg.incoming.get(&idx).is_none_or(Vec::is_empty);
                DataflowOrigin {
                    file: f.file.clone(),
                    name: f.name.clone(),
                    line: f.line,
                    end_line: f.end_line,
                    params: f.params.clone(),
                    returns_params: f.returns_params.clone(),
                    mutates_state: f.mutates_state.clone(),
                    is_entrypoint: f.name == "main"
                        || (is_entrypoint_path(&f.file) && no_callers),
                }
            })
            .collect();

        let mut forward: Vec<DataflowHop> = Vec::new();
        let mut sinks: Vec<DataflowBoundary> = Vec::new();
        let mut backward: Vec<DataflowHop> = Vec::new();
        let mut sources: Vec<DataflowBoundary> = Vec::new();

        // 2. Forward (`out`) traversal: parameters/locals -> callee arguments -> terminal effect sinks.
        if matches!(direction, FlowDirection::Out | FlowDirection::Both) && !seed_indices.is_empty()
        {
            #[derive(Clone)]
            struct FwdState {
                fn_idx: usize,
                hop: usize,
                via_chain: Vec<String>,
                conf: FlowConfidence,
                active_params: Option<BTreeSet<usize>>,
            }

            let mut visited: BTreeSet<usize> = BTreeSet::new();
            let mut frontier: Vec<FwdState> = Vec::new();

            for &s_idx in &seed_indices {
                if !visited.insert(s_idx) {
                    continue;
                }
                let f0 = cg.funcs[s_idx];
                let chain = vec![f0.name.clone()];
                for sink in &f0.sinks {
                    if sink.kind.is_effect_sink() {
                        sinks.push(DataflowBoundary {
                            file: sink.file.clone(),
                            function: sink.function.clone(),
                            line: sink.line,
                            kind: sink.kind.as_str().to_string(),
                            api: sink.api.clone(),
                            detail: sink.detail.clone(),
                            hop: 0,
                            via: chain.clone(),
                            confidence: sink.confidence,
                        });
                    }
                }
                let init_params = if f0.params.is_empty() {
                    None
                } else {
                    Some((0..f0.params.len()).collect())
                };
                frontier.push(FwdState {
                    fn_idx: s_idx,
                    hop: 0,
                    via_chain: chain,
                    conf: FlowConfidence::Direct,
                    active_params: init_params,
                });
            }

            while !frontier.is_empty() {
                let mut next_frontier: Vec<FwdState> = Vec::new();
                for cur in &frontier {
                    if cur.hop >= effective_depth {
                        continue;
                    }
                    let Some(out_edges) = cg.outgoing.get(&cur.fn_idx) else {
                        continue;
                    };
                    let cur_fn = cg.funcs[cur.fn_idx];

                    for edge in out_edges {
                        let mut matched_pairs: Vec<(usize, usize)> = Vec::new();
                        let mut callee_tainted: BTreeSet<usize> = BTreeSet::new();
                        for &(arg_i, param_j) in &edge.arg_param_indices {
                            let param_is_active = match &cur.active_params {
                                None => true,
                                Some(set) => set.contains(&param_j),
                            };
                            if param_is_active {
                                matched_pairs.push((arg_i, param_j));
                                callee_tainted.insert(arg_i);
                            }
                        }

                        let base_step_conf = if !matched_pairs.is_empty() || cur_fn.params.is_empty()
                        {
                            FlowConfidence::Summary.compose(edge.confidence)
                        } else {
                            FlowConfidence::Heuristic
                        };
                        let step_conf = if cur.hop == 0 {
                            base_step_conf
                        } else {
                            cur.conf.compose(base_step_conf)
                        };

                        if !visited.insert(edge.callee_idx) {
                            continue;
                        }

                        let target_fn = cg.funcs[edge.callee_idx];
                        let next_hop = cur.hop + 1;
                        let no_callers = cg
                            .incoming
                            .get(&edge.callee_idx)
                            .is_none_or(Vec::is_empty);

                        forward.push(DataflowHop {
                            file: target_fn.file.clone(),
                            function: target_fn.name.clone(),
                            line: target_fn.line,
                            call_line: edge.call_line,
                            hop: next_hop,
                            via: cur.via_chain.clone(),
                            arg_param_indices: if matched_pairs.is_empty() {
                                edge.arg_param_indices.clone()
                            } else {
                                matched_pairs
                            },
                            confidence: step_conf,
                            is_entrypoint: target_fn.name == "main"
                                || (is_entrypoint_path(&target_fn.file) && no_callers),
                            mutates_state: target_fn.mutates_state.clone(),
                        });

                        let mut next_chain = cur.via_chain.clone();
                        next_chain.push(target_fn.name.clone());

                        for sink in &target_fn.sinks {
                            if sink.kind.is_effect_sink() {
                                sinks.push(DataflowBoundary {
                                    file: sink.file.clone(),
                                    function: sink.function.clone(),
                                    line: sink.line,
                                    kind: sink.kind.as_str().to_string(),
                                    api: sink.api.clone(),
                                    detail: sink.detail.clone(),
                                    hop: next_hop,
                                    via: next_chain.clone(),
                                    confidence: step_conf.compose(sink.confidence),
                                });
                            }
                        }

                        let next_active = if !callee_tainted.is_empty() {
                            Some(callee_tainted)
                        } else if target_fn.params.is_empty() {
                            None
                        } else {
                            Some((0..target_fn.params.len()).collect())
                        };

                        next_frontier.push(FwdState {
                            fn_idx: edge.callee_idx,
                            hop: next_hop,
                            via_chain: next_chain,
                            conf: step_conf,
                            active_params: next_active,
                        });
                    }
                }
                frontier = next_frontier;
            }
        }

        // 3. Backward (`in`) traversal: upstream callers and input sources (`env-read`, `disk-read`, `db-read`, `network-read`, `entrypoint`).
        if matches!(direction, FlowDirection::In | FlowDirection::Both) && !seed_indices.is_empty()
        {
            #[derive(Clone)]
            struct BwdState {
                fn_idx: usize,
                hop: usize,
                via_chain: Vec<String>,
                conf: FlowConfidence,
            }

            let mut visited: BTreeSet<usize> = BTreeSet::new();
            let mut frontier: Vec<BwdState> = Vec::new();

            for &s_idx in &seed_indices {
                if !visited.insert(s_idx) {
                    continue;
                }
                let f0 = cg.funcs[s_idx];
                let chain = vec![f0.name.clone()];
                for src_site in &f0.sinks {
                    if src_site.kind.is_source() {
                        sources.push(DataflowBoundary {
                            file: src_site.file.clone(),
                            function: src_site.function.clone(),
                            line: src_site.line,
                            kind: src_site.kind.as_str().to_string(),
                            api: src_site.api.clone(),
                            detail: src_site.detail.clone(),
                            hop: 0,
                            via: chain.clone(),
                            confidence: src_site.confidence,
                        });
                    }
                }
                if effective_depth > 0 {
                    append_helper_callee_sources(&cg, s_idx, usize::MAX, 1, &chain, FlowConfidence::Summary, &mut sources);
                }
                frontier.push(BwdState {
                    fn_idx: s_idx,
                    hop: 0,
                    via_chain: chain,
                    conf: FlowConfidence::Direct,
                });
            }

            while !frontier.is_empty() {
                let mut next_frontier: Vec<BwdState> = Vec::new();
                for cur in &frontier {
                    if cur.hop >= effective_depth {
                        continue;
                    }
                    let Some(in_edges) = cg.incoming.get(&cur.fn_idx) else {
                        continue;
                    };

                    for edge in in_edges {
                        if !visited.insert(edge.caller_idx) {
                            continue;
                        }
                        let caller_fn = cg.funcs[edge.caller_idx];
                        let next_hop = cur.hop + 1;
                        let base_conf = FlowConfidence::Summary.compose(edge.confidence);
                        let step_conf = if cur.hop == 0 {
                            base_conf
                        } else {
                            cur.conf.compose(base_conf)
                        };

                        let caller_has_no_callers = cg
                            .incoming
                            .get(&edge.caller_idx)
                            .is_none_or(Vec::is_empty);
                        let is_entry = caller_fn.name == "main"
                            || (is_entrypoint_path(&caller_fn.file) && caller_has_no_callers);

                        backward.push(DataflowHop {
                            file: caller_fn.file.clone(),
                            function: caller_fn.name.clone(),
                            line: caller_fn.line,
                            call_line: edge.call_line,
                            hop: next_hop,
                            via: cur.via_chain.clone(),
                            arg_param_indices: edge.arg_param_indices.clone(),
                            confidence: step_conf,
                            is_entrypoint: is_entry,
                            mutates_state: caller_fn.mutates_state.clone(),
                        });

                        let mut next_chain = cur.via_chain.clone();
                        next_chain.push(caller_fn.name.clone());

                        for src_site in &caller_fn.sinks {
                            if src_site.kind.is_source() {
                                sources.push(DataflowBoundary {
                                    file: src_site.file.clone(),
                                    function: src_site.function.clone(),
                                    line: src_site.line,
                                    kind: src_site.kind.as_str().to_string(),
                                    api: src_site.api.clone(),
                                    detail: src_site.detail.clone(),
                                    hop: next_hop,
                                    via: next_chain.clone(),
                                    confidence: step_conf.compose(src_site.confidence),
                                });
                            }
                        }

                        if next_hop < effective_depth {
                            append_helper_callee_sources(
                                &cg,
                                edge.caller_idx,
                                edge.call_line,
                                next_hop + 1,
                                &next_chain,
                                step_conf,
                                &mut sources,
                            );
                        }

                        if caller_has_no_callers
                            && (is_entry || !caller_fn.params.is_empty())
                        {
                            let detail = if caller_fn.params.is_empty() {
                                format!("{}()", caller_fn.name)
                            } else {
                                format!("{}({})", caller_fn.name, caller_fn.params.join(", "))
                            };
                            sources.push(DataflowBoundary {
                                file: caller_fn.file.clone(),
                                function: Some(caller_fn.name.clone()),
                                line: caller_fn.line,
                                kind: "entrypoint".to_string(),
                                api: caller_fn.name.clone(),
                                detail,
                                hop: next_hop,
                                via: next_chain.clone(),
                                confidence: step_conf,
                            });
                        }

                        next_frontier.push(BwdState {
                            fn_idx: edge.caller_idx,
                            hop: next_hop,
                            via_chain: next_chain,
                            conf: step_conf,
                        });
                    }
                }
                frontier = next_frontier;
            }
        }

        forward.sort_by(|a, b| {
            a.hop
                .cmp(&b.hop)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.function.cmp(&b.function))
        });
        backward.sort_by(|a, b| {
            a.hop
                .cmp(&b.hop)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.function.cmp(&b.function))
        });
        dedup_boundaries(&mut sinks);
        dedup_boundaries(&mut sources);

        DataflowTrace {
            symbol: trimmed_sym.to_string(),
            file_filter: clean_file,
            direction,
            max_depth: effective_depth,
            found: symbol_exists,
            origins,
            forward,
            sinks,
            backward,
            sources,
        }
    }

    /// Find shortest call path between two functions (`func` or `file:func`) over [`CallGraphIndex`]
    /// including cross-TU calls, macro expansions, and indirect fn-pointer/vtable dispatch edges.
    pub fn shortest_function_path(
        &self,
        from_query: &str,
        to_query: &str,
    ) -> FunctionPathResult {
        let cg = self.build_call_graph_index();
        let match_query = |q: &str| -> Vec<usize> {
            let (file_opt, fn_name) = match q.rsplit_once(':') {
                Some((f, n)) if !f.is_empty() && !n.is_empty() => (
                    Some(normalize_rel_path(f).unwrap_or_else(|_| f.replace('\\', "/"))),
                    n,
                ),
                _ => (None, q.trim()),
            };
            cg.funcs
                .iter()
                .enumerate()
                .filter(|(_, f)| {
                    f.name == fn_name
                        && file_opt.as_deref().is_none_or(|wf| f.file == wf)
                })
                .map(|(idx, _)| idx)
                .collect()
        };

        let start_nodes = match_query(from_query);
        let goal_set: BTreeSet<usize> = match_query(to_query).into_iter().collect();
        let from_found = !start_nodes.is_empty();
        let to_found = !goal_set.is_empty();

        if !from_found || !to_found {
            return FunctionPathResult {
                from: from_query.to_string(),
                to: to_query.to_string(),
                from_found,
                to_found,
                found: false,
                hop_count: 0,
                path: Vec::new(),
                steps: Vec::new(),
            };
        }

        for &s in &start_nodes {
            if goal_set.contains(&s) {
                let f = cg.funcs[s];
                return FunctionPathResult {
                    from: from_query.to_string(),
                    to: to_query.to_string(),
                    from_found,
                    to_found,
                    found: true,
                    hop_count: 0,
                    path: vec![format!("{}:{}", f.file, f.name)],
                    steps: Vec::new(),
                };
            }
        }

        // Deterministic BFS from `start_nodes` to first hit in `goal_set`.
        let mut parent: BTreeMap<usize, (usize, ResolvedCallEdge)> = BTreeMap::new();
        let mut visited: BTreeSet<usize> = start_nodes.iter().copied().collect();
        let mut frontier: Vec<usize> = start_nodes;
        let mut reached: Option<usize> = None;

        while !frontier.is_empty() && reached.is_none() {
            let mut next_frontier = Vec::new();
            for cur in frontier {
                let Some(edges) = cg.outgoing.get(&cur) else {
                    continue;
                };
                for edge in edges {
                    if !visited.insert(edge.callee_idx) {
                        continue;
                    }
                    parent.insert(edge.callee_idx, (cur, edge.clone()));
                    if goal_set.contains(&edge.callee_idx) {
                        reached = Some(edge.callee_idx);
                        break;
                    }
                    next_frontier.push(edge.callee_idx);
                }
                if reached.is_some() {
                    break;
                }
            }
            frontier = next_frontier;
        }

        let Some(goal_idx) = reached else {
            return FunctionPathResult {
                from: from_query.to_string(),
                to: to_query.to_string(),
                from_found,
                to_found,
                found: false,
                hop_count: 0,
                path: Vec::new(),
                steps: Vec::new(),
            };
        };

        let mut rev_steps = Vec::new();
        let mut rev_nodes = vec![format!("{}:{}", cg.funcs[goal_idx].file, cg.funcs[goal_idx].name)];
        let mut cursor = goal_idx;
        while let Some((prev_idx, edge)) = parent.get(&cursor) {
            let from_f = cg.funcs[*prev_idx];
            let to_f = cg.funcs[cursor];
            rev_nodes.push(format!("{}:{}", from_f.file, from_f.name));
            rev_steps.push(FunctionPathStep {
                from_file: from_f.file.clone(),
                from_function: from_f.name.clone(),
                to_file: to_f.file.clone(),
                to_function: to_f.name.clone(),
                call_line: edge.call_line,
                confidence: edge.confidence,
                indirect: edge.indirect,
            });
            cursor = *prev_idx;
        }
        rev_nodes.reverse();
        rev_steps.reverse();

        FunctionPathResult {
            from: from_query.to_string(),
            to: to_query.to_string(),
            from_found,
            to_found,
            found: true,
            hop_count: rev_steps.len(),
            path: rev_nodes,
            steps: rev_steps,
        }
    }

    /// Taint-lite security audit lead generator (P3): seed from `network-read` sites, indirect
    /// dispatch handlers, and C/systems entrypoints (`main`, `LLVMFuzzerTestOneInput`), then trace
    /// forward over [`CallGraphIndex`] to security sinks (`memory-copy`, `allocation`, `format-string`,
    /// `process-exec`, `disk-write`), ranking param/source-tainted lengths first.
    pub fn query_taint(
        &self,
        filter_kind: Option<SinkKind>,
        prefix: Option<&str>,
        max_depth: usize,
    ) -> TaintReport {
        let clean_prefix = normalize_optional_prefix(prefix);
        let effective_depth = max_depth.clamp(1, MAX_DATAFLOW_DEPTH);
        let cg = self.build_call_graph_index();

        // Collect all indirect-call targets plus Rust/JS router/dispatch handlers and semantic entrypoints.
        let mut dispatch_targets: BTreeSet<usize> = BTreeSet::new();
        for edges in cg.outgoing.values() {
            for e in edges {
                if e.indirect {
                    dispatch_targets.insert(e.callee_idx);
                }
            }
        }
        let mut rust_js_dispatch_names: BTreeSet<(&str, &str)> = BTreeSet::new();
        let mut rust_js_global_dispatch_names: BTreeSet<&str> = BTreeSet::new();
        let mut rust_js_ep_symbols: BTreeMap<(&str, &str), &str> = BTreeMap::new();
        for (rel, entry) in &self.file_cache {
            for h in &entry.rust_js_meta.dispatch_handlers {
                rust_js_dispatch_names.insert((rel.as_str(), h.as_str()));
                rust_js_global_dispatch_names.insert(h.as_str());
            }
            for ep in &entry.rust_js_meta.entrypoints {
                if let Some(ref sym) = ep.symbol {
                    rust_js_ep_symbols.insert((rel.as_str(), sym.as_str()), ep.reason.as_str());
                }
            }
        }

        // Seed tuples: `(fn_idx, source_kind, source_api, source_line)`
        let mut seeds: Vec<(usize, &'static str, String, usize)> = Vec::new();
        let mut seen_seed_fn: BTreeSet<(usize, &'static str)> = BTreeSet::new();

        for (idx, f) in cg.funcs.iter().enumerate() {
            if is_test_path(&f.file)
                || is_cfg_test_guard(f.guard.as_deref())
                || is_defensive_zero_or_log_fn(&f.name)
                || is_outbound_or_teardown_fn(&f.name)
            {
                continue;
            }
            // 1. Direct network-read source inside the function
            for s in &f.sinks {
                if s.kind == SinkKind::NetworkRead
                    && !is_cfg_test_guard(s.guard.as_deref())
                    && seen_seed_fn.insert((idx, "network-read"))
                {
                    seeds.push((idx, "network-read", s.api.clone(), s.line));
                }
            }
            // 2. Indirect dispatch handler (excluding outbound/send/encode/cleanup/teardown slots)
            let is_rust_js_handler = rust_js_dispatch_names
                .contains(&(f.file.as_str(), f.name.as_str()))
                || (f.exported && rust_js_global_dispatch_names.contains(f.name.as_str()));
            if (dispatch_targets.contains(&idx) || is_rust_js_handler)
                && !is_outbound_or_teardown_fn(&f.name)
                && seen_seed_fn.insert((idx, "dispatch-handler"))
            {
                seeds.push((idx, "dispatch-handler", f.name.clone(), f.line));
            }
            // 3. Explicit binary/fuzzer/FFI/WASM/route entrypoint
            if let Some(&ep_reason) = rust_js_ep_symbols.get(&(f.file.as_str(), f.name.as_str())) {
                let kind_label = match ep_reason {
                    "route" | "route-export" | "serverless-handler" => "dispatch-handler",
                    _ => "entrypoint",
                };
                if !is_outbound_or_teardown_fn(&f.name) && seen_seed_fn.insert((idx, kind_label)) {
                    seeds.push((idx, kind_label, f.name.clone(), f.line));
                }
            }
            if matches!(
                f.name.as_str(),
                "main" | "wmain" | "dropbear_main" | "LLVMFuzzerTestOneInput"
            ) && seen_seed_fn.insert((idx, "entrypoint"))
            {
                seeds.push((idx, "entrypoint", f.name.clone(), f.line));
            }
        }

        let mut leads: Vec<TaintLead> = Vec::new();
        let mut seen_lead: BTreeSet<(String, usize, SinkKind, String, String, String)> =
            BTreeSet::new();

        for &(seed_idx, src_kind, ref src_api, src_line) in &seeds {
            let src_fn = cg.funcs[seed_idx];

            #[derive(Clone)]
            struct State {
                fn_idx: usize,
                hop: usize,
                via_indices: Vec<usize>,
                via_call_lines: Vec<usize>,
                conf: FlowConfidence,
                tainted_params: Option<BTreeSet<usize>>,
                has_inbound_source: bool,
            }

            let mut visited: BTreeSet<usize> = BTreeSet::new();
            visited.insert(seed_idx);
            let mut frontier = vec![State {
                fn_idx: seed_idx,
                hop: 0,
                via_indices: vec![seed_idx],
                via_call_lines: Vec::new(),
                conf: FlowConfidence::Direct,
                tainted_params: if src_kind == "network-read" {
                    // For a `network-read` function, only inbound source-tainted variables (and any explicit params) flow out.
                    if src_fn.params.is_empty() {
                        None
                    } else {
                        Some((0..src_fn.params.len()).collect())
                    }
                } else if src_fn.params.is_empty() {
                    None
                } else {
                    Some((0..src_fn.params.len()).collect())
                },
                has_inbound_source: src_kind == "network-read",
            }];

            while !frontier.is_empty() {
                let mut next_frontier = Vec::new();
                for cur in &frontier {
                    let cur_fn = cg.funcs[cur.fn_idx];
                    if is_defensive_zero_or_log_fn(&cur_fn.name) {
                        continue;
                    }
                    for sink in &cur_fn.sinks {
                        if is_cfg_test_guard(sink.guard.as_deref()) {
                            continue;
                        }
                        if filter_kind.is_none()
                            && sink.kind == SinkKind::UnsafeOp
                            && matches!(sink.api.as_str(), "unsafe" | "unsafe fn" | "extern-ffi")
                        {
                            continue;
                        }
                        let matches_kind = match filter_kind {
                            Some(want) => sink.kind == want,
                            None => sink.kind.is_security_sink(),
                        };
                        if !matches_kind {
                            continue;
                        }
                        if let Some(ref pref) = clean_prefix {
                            if !path_matches_prefix(&sink.file, pref)
                                && !path_matches_prefix(&src_fn.file, pref)
                            {
                                continue;
                            }
                        }

                        // Skip constant-size zeroing (`memset`/`bzero`/`explicit_bzero`) without a tainted runtime length.
                        if matches!(
                            sink.api.as_str(),
                            "memset" | "bzero" | "explicit_bzero" | "OPENSSL_cleanse"
                        ) && !sink.source_tainted
                            && !sink.length_from_param
                        {
                            continue;
                        }

                        // Strict taint check: sink must actually consume a tainted parameter or inbound source variable!
                        let param_overlap = match &cur.tainted_params {
                            None => sink.length_from_param,
                            Some(active) => sink
                                .tainted_args
                                .iter()
                                .any(|&(_, p)| active.contains(&p)),
                        };

                        if cur.hop == 0 {
                            if src_kind == "network-read" {
                                // Inside a `network-read` function, only emit sinks that actually touch the read data
                                // (not unrelated `memset(&sa, 0, sizeof sa)` or constant-length setup).
                                if !sink.source_tainted {
                                    continue;
                                }
                            } else if !sink.source_tainted
                                && !sink.length_from_param
                                && !param_overlap
                            {
                                continue;
                            }
                        } else if !sink.source_tainted && !param_overlap {
                            continue;
                        }

                        let (primitive_sink, attributed_file, attributed_function, attributed_line) =
                            resolve_primitive_caller(&cg.funcs, &cur.via_indices, &cur.via_call_lines);

                        let dedup_attr = attributed_function
                            .as_deref()
                            .unwrap_or(src_fn.name.as_str())
                            .to_string();
                        let key = (
                            sink.file.clone(),
                            sink.line,
                            sink.kind,
                            sink.api.clone(),
                            src_fn.name.clone(),
                            dedup_attr,
                        );
                        if !seen_lead.insert(key) {
                            continue;
                        }
                        let lead_conf = cur.conf.compose(sink.confidence);
                        let via: Vec<String> = cur
                            .via_indices
                            .iter()
                            .map(|&idx| cg.funcs[idx].name.clone())
                            .collect();
                        leads.push(TaintLead {
                            source_file: src_fn.file.clone(),
                            source_function: src_fn.name.clone(),
                            source_line: src_line,
                            source_kind: src_kind.to_string(),
                            source_api: src_api.clone(),
                            sink_file: sink.file.clone(),
                            sink_function: sink.function.clone(),
                            sink_line: sink.line,
                            sink_kind: sink.kind,
                            sink_api: sink.api.clone(),
                            sink_detail: sink.detail.clone(),
                            length_from_param: sink.length_from_param || param_overlap,
                            source_tainted: sink.source_tainted || cur.has_inbound_source,
                            hop: cur.hop,
                            via,
                            confidence: lead_conf,
                            guard: sink.guard.clone(),
                            primitive_sink,
                            attributed_file,
                            attributed_function,
                            attributed_line,
                        });
                    }

                    if cur.hop >= effective_depth {
                        continue;
                    }
                    let Some(out_edges) = cg.outgoing.get(&cur.fn_idx) else {
                        continue;
                    };
                    for edge in out_edges {
                        let callee_fn = cg.funcs[edge.callee_idx];
                        if is_defensive_zero_or_log_fn(&callee_fn.name)
                            || is_outbound_or_teardown_fn(&callee_fn.name)
                        {
                            continue;
                        }
                        let mut next_tainted: BTreeSet<usize> = BTreeSet::new();
                        let mut carries_inbound = cur.has_inbound_source;

                        // Direct inbound source-tainted arguments passed at this call site (`recv(..., buf); foo(buf, n);`)
                        for &arg_i in &edge.source_tainted_args {
                            next_tainted.insert(arg_i);
                            carries_inbound = true;
                        }
                        // Parameter-to-argument taint propagation across call hops
                        if !(cur.hop == 0 && src_kind == "network-read") {
                            for &(arg_i, param_j) in &edge.arg_param_indices {
                                if cur
                                    .tainted_params
                                    .as_ref()
                                    .is_none_or(|act| act.contains(&param_j))
                                {
                                    next_tainted.insert(arg_i);
                                }
                            }
                        }

                        // Dataflow polarity guard: only step into `callee` when tainted data actually flows across
                        // this call edge (or when stepping across an indirect dispatch boundary with no explicit args).
                        if next_tainted.is_empty() && !edge.indirect {
                            continue;
                        }
                        if !visited.insert(edge.callee_idx) {
                            continue;
                        }
                        let mut next_via_indices = cur.via_indices.clone();
                        next_via_indices.push(edge.callee_idx);
                        let mut next_via_lines = cur.via_call_lines.clone();
                        next_via_lines.push(edge.call_line);
                        next_frontier.push(State {
                            fn_idx: edge.callee_idx,
                            hop: cur.hop + 1,
                            via_indices: next_via_indices,
                            via_call_lines: next_via_lines,
                            conf: cur.conf.compose(edge.confidence),
                            tainted_params: if next_tainted.is_empty() {
                                None
                            } else {
                                Some(next_tainted)
                            },
                            has_inbound_source: carries_inbound,
                        });
                    }
                }
                frontier = next_frontier;
            }
        }

        // Rank strongest taint leads first: source_tainted + length_from_param -> shortest hop -> deterministic path/line.
        leads.sort_by(|a, b| {
            let score = |l: &TaintLead| -> u8 {
                let mut s = 0u8;
                if l.source_tainted {
                    s += 4;
                }
                if l.length_from_param {
                    s += 2;
                }
                if l.source_kind == "network-read" {
                    s += 1;
                }
                s
            };
            score(b)
                .cmp(&score(a))
                .then_with(|| a.hop.cmp(&b.hop))
                .then_with(|| a.confidence.cmp(&b.confidence))
                .then_with(|| a.sink_file.cmp(&b.sink_file))
                .then_with(|| a.sink_line.cmp(&b.sink_line))
                .then_with(|| a.sink_api.cmp(&b.sink_api))
                .then_with(|| a.source_function.cmp(&b.source_function))
        });

        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for l in &leads {
            *by_kind.entry(l.sink_kind.as_str().to_string()).or_insert(0) += 1;
        }

        TaintReport {
            filter_kind,
            prefix: clean_prefix,
            max_depth: effective_depth,
            source_count: seeds.len(),
            by_kind,
            leads,
        }
    }

    fn build_call_graph_index(&self) -> CallGraphIndex<'_> {
        build_call_graph_index(self)
    }

    fn build_adjacency_maps_filtered(
        &self,
        rel_filter: EdgeRelationFilter,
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
            if edge.from == edge.to || !rel_filter.matches_edge(edge) {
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

    /// Serialize the sibling incremental cache (`fileCache`) to a deterministic [`JsonVal`]
    /// for `.crew/graph-cache.json`.
    pub fn to_cache_json_val(&self) -> JsonVal {
        let mut cache_map = BTreeMap::new();
        for (rel_path, entry) in &self.file_cache {
            cache_map.insert(rel_path.clone(), cached_file_entry_to_json(entry));
        }

        let mut root_map = BTreeMap::new();
        root_map.insert("schema".to_string(), JsonVal::from(GRAPH_CACHE_SCHEMA));
        root_map.insert("version".to_string(), JsonVal::from(self.version.as_str()));
        root_map.insert(
            "cacheFormatVersion".to_string(),
            JsonVal::from(GRAPH_CACHE_FORMAT_VERSION),
        );
        root_map.insert("builtAt".to_string(), JsonVal::from(self.built_at));
        root_map.insert("fileCache".to_string(), JsonVal::Obj(cache_map));
        JsonVal::Obj(root_map)
    }

    /// Serialize lean [`CodeGraph`] to a deterministic [`JsonVal`] object for `.crew/graph.json`
    /// (persisting `fileCache` and derived symbol tables in `.crew/graph-cache.json`).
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
                if let Some(ref g) = n.guard {
                    m.insert("guard".to_string(), JsonVal::from(g.as_str()));
                }
                if let Some(c) = n.compiled {
                    m.insert("compiled".to_string(), JsonVal::from(c));
                }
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
                if let Some(ref g) = e.guard {
                    m.insert("guard".to_string(), JsonVal::from(g.as_str()));
                }
                if e.has_calls && e.relation == "imports" {
                    m.insert("hasCalls".to_string(), JsonVal::from(true));
                }
                JsonVal::Obj(m)
            })
            .collect();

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
        stats_map.insert(
            "truncatedByBytes".to_string(),
            JsonVal::from(self.stats.walk.truncated_by_bytes),
        );
        stats_map.insert(
            "strippedEmbeddedDataFiles".to_string(),
            JsonVal::from(self.stats.walk.stripped_embedded_data_files),
        );
        if !self.stats.walk.skipped_oversized_files.is_empty() {
            stats_map.insert(
                "skippedOversizedFiles".to_string(),
                JsonVal::Arr(
                    self.stats
                        .walk
                        .skipped_oversized_files
                        .iter()
                        .map(oversized_file_report_to_json)
                        .collect(),
                ),
            );
        }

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
        root_map.insert("cachePath".to_string(), JsonVal::from(GRAPH_CACHE_REL_PATH));
        root_map.insert("nodes".to_string(), JsonVal::Arr(nodes_arr));
        root_map.insert("edges".to_string(), JsonVal::Arr(edges_arr));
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
                guard: nobj
                    .get("guard")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                compiled: nobj.get("compiled").and_then(JsonVal::as_bool),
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
                guard: eobj
                    .get("guard")
                    .and_then(JsonVal::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                has_calls: eobj
                    .get("hasCalls")
                    .and_then(JsonVal::as_bool)
                    .unwrap_or(false),
            });
        }
        edges.sort_by(|a, b| a.from.cmp(&b.from).then_with(|| a.to.cmp(&b.to)));

        let mut file_cache = BTreeMap::new();
        if let Some(cache_obj) = obj.get("fileCache").and_then(JsonVal::as_obj) {
            for (rel, entry_val) in cache_obj {
                let clean = normalize_rel_path(rel)?;
                if let Some(entry) = parse_cached_file_entry(&clean, entry_val) {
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

        let mut persisted_symbol_count: Option<usize> = None;

        if let Some(sobj) = obj.get("stats").and_then(JsonVal::as_obj) {
            persisted_symbol_count = sobj.get("symbolCount").and_then(JsonVal::as_usize);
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
            walk.truncated_by_bytes = sobj
                .get("truncatedByBytes")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            walk.stripped_embedded_data_files = sobj
                .get("strippedEmbeddedDataFiles")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            if let Some(arr) = sobj.get("skippedOversizedFiles").and_then(JsonVal::as_arr) {
                for item in arr {
                    if let Some(rep) = parse_oversized_file_report(item) {
                        walk.skipped_oversized_files.push(rep);
                    }
                }
            }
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
        let symbol_count = if !symbols.is_empty() {
            symbols.len()
        } else {
            persisted_symbol_count.unwrap_or(0)
        };
        let stats = GraphStats {
            node_count: nodes.len(),
            edge_count: edges.len(),
            cycle_count,
            symbol_count,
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

    let functions: Vec<JsonVal> = entry
        .functions
        .iter()
        .map(function_summary_to_json)
        .collect();
    let sinks: Vec<JsonVal> = entry.sinks.iter().map(sink_site_to_json).collect();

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
    m.insert("functions".to_string(), JsonVal::Arr(functions));
    m.insert("sinks".to_string(), JsonVal::Arr(sinks));
    if !entry.c_meta.is_empty() {
        m.insert("c_meta".to_string(), c_meta_to_json(&entry.c_meta));
    }
    if !entry.rust_js_meta.is_empty() {
        m.insert(
            "rust_js_meta".to_string(),
            rust_js_meta_to_json(&entry.rust_js_meta),
        );
    }
    JsonVal::Obj(m)
}

fn rust_js_meta_to_json(meta: &RustJsMetadata) -> JsonVal {
    let mut m = BTreeMap::new();
    if let Some(ref g) = meta.file_guard {
        m.insert("file_guard".to_string(), JsonVal::from(g.as_str()));
    }
    if !meta.macros.is_empty() {
        m.insert(
            "macros".to_string(),
            JsonVal::Arr(
                meta.macros
                    .iter()
                    .map(|mc| {
                        let mut o = BTreeMap::new();
                        o.insert("name".to_string(), JsonVal::from(mc.name.as_str()));
                        o.insert("line".to_string(), JsonVal::from(mc.line));
                        o.insert(
                            "callees".to_string(),
                            JsonVal::Arr(
                                mc.callees.iter().map(|c| JsonVal::from(c.as_str())).collect(),
                            ),
                        );
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.trait_impls.is_empty() {
        m.insert(
            "trait_impls".to_string(),
            JsonVal::Arr(
                meta.trait_impls
                    .iter()
                    .map(|ti| {
                        let mut o = BTreeMap::new();
                        o.insert("trait".to_string(), JsonVal::from(ti.trait_name.as_str()));
                        o.insert("type".to_string(), JsonVal::from(ti.target_type.as_str()));
                        o.insert("method".to_string(), JsonVal::from(ti.method_name.as_str()));
                        o.insert("line".to_string(), JsonVal::from(ti.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.indirect_bindings.is_empty() {
        m.insert(
            "indirect_bindings".to_string(),
            JsonVal::Arr(
                meta.indirect_bindings
                    .iter()
                    .map(|b| {
                        let mut o = BTreeMap::new();
                        o.insert(
                            "field".to_string(),
                            JsonVal::from(b.field_or_table.as_str()),
                        );
                        o.insert("target".to_string(), JsonVal::from(b.target_fn.as_str()));
                        o.insert("line".to_string(), JsonVal::from(b.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.indirect_calls.is_empty() {
        m.insert(
            "indirect_calls".to_string(),
            JsonVal::Arr(
                meta.indirect_calls
                    .iter()
                    .map(|c| {
                        let mut o = BTreeMap::new();
                        o.insert("caller".to_string(), JsonVal::from(c.caller_fn.as_str()));
                        o.insert(
                            "field".to_string(),
                            JsonVal::from(c.field_or_table.as_str()),
                        );
                        o.insert("line".to_string(), JsonVal::from(c.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.dispatch_handlers.is_empty() {
        m.insert(
            "dispatch_handlers".to_string(),
            JsonVal::Arr(
                meta.dispatch_handlers
                    .iter()
                    .map(|h| JsonVal::from(h.as_str()))
                    .collect(),
            ),
        );
    }
    if !meta.entrypoints.is_empty() {
        m.insert(
            "entrypoints".to_string(),
            JsonVal::Arr(
                meta.entrypoints
                    .iter()
                    .map(|ep| {
                        let mut o = BTreeMap::new();
                        o.insert("reason".to_string(), JsonVal::from(ep.reason.as_str()));
                        if let Some(ref sym) = ep.symbol {
                            o.insert("symbol".to_string(), JsonVal::from(sym.as_str()));
                        }
                        o.insert("line".to_string(), JsonVal::from(ep.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    JsonVal::Obj(m)
}

fn parse_rust_js_meta(val: &JsonVal) -> RustJsMetadata {
    let Some(obj) = val.as_obj() else {
        return RustJsMetadata::default();
    };
    let file_guard = obj
        .get("file_guard")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let macros = obj
        .get("macros")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    let name = o.get("name")?.as_str()?.to_string();
                    let line = o.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let callees = o
                        .get("callees")
                        .and_then(JsonVal::as_arr)
                        .map(|a| {
                            a.iter()
                                .filter_map(JsonVal::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(MacroCallDef {
                        name,
                        line,
                        callees,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let trait_impls = obj
        .get("trait_impls")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(RustTraitImplMethod {
                        trait_name: o.get("trait")?.as_str()?.to_string(),
                        target_type: o.get("type")?.as_str()?.to_string(),
                        method_name: o.get("method")?.as_str()?.to_string(),
                        line: o.get("line").and_then(JsonVal::as_usize).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let indirect_bindings = obj
        .get("indirect_bindings")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(FnPtrBinding {
                        field_or_table: o.get("field")?.as_str()?.to_string(),
                        target_fn: o.get("target")?.as_str()?.to_string(),
                        struct_type: None,
                        field_index: None,
                        line: o.get("line").and_then(JsonVal::as_usize).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let indirect_calls = obj
        .get("indirect_calls")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(IndirectCallSite {
                        caller_fn: o.get("caller")?.as_str()?.to_string(),
                        field_or_table: o.get("field")?.as_str()?.to_string(),
                        line: o.get("line").and_then(JsonVal::as_usize).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let dispatch_handlers = obj
        .get("dispatch_handlers")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let entrypoints = obj
        .get("entrypoints")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(SemanticEntrypointTag {
                        reason: o.get("reason")?.as_str()?.to_string(),
                        symbol: o
                            .get("symbol")
                            .and_then(JsonVal::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                        line: o.get("line").and_then(JsonVal::as_usize).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    RustJsMetadata {
        file_guard,
        macros,
        trait_impls,
        indirect_bindings,
        indirect_calls,
        dispatch_handlers,
        entrypoints,
    }
}

fn c_meta_to_json(meta: &CFileMetadata) -> JsonVal {
    let mut m = BTreeMap::new();
    if let Some(ref g) = meta.file_guard {
        m.insert("file_guard".to_string(), JsonVal::from(g.as_str()));
    }
    if !meta.macros.is_empty() {
        m.insert(
            "macros".to_string(),
            JsonVal::Arr(
                meta.macros
                    .iter()
                    .map(|mc| {
                        let mut o = BTreeMap::new();
                        o.insert("name".to_string(), JsonVal::from(mc.name.as_str()));
                        o.insert("line".to_string(), JsonVal::from(mc.line));
                        o.insert(
                            "callees".to_string(),
                            JsonVal::Arr(
                                mc.callees.iter().map(|c| JsonVal::from(c.as_str())).collect(),
                            ),
                        );
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.struct_layouts.is_empty() {
        m.insert(
            "struct_layouts".to_string(),
            JsonVal::Arr(
                meta.struct_layouts
                    .iter()
                    .map(|sl| {
                        let mut o = BTreeMap::new();
                        o.insert("name".to_string(), JsonVal::from(sl.name.as_str()));
                        o.insert(
                            "fields".to_string(),
                            JsonVal::Arr(
                                sl.fields.iter().map(|f| JsonVal::from(f.as_str())).collect(),
                            ),
                        );
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.fn_ptr_bindings.is_empty() {
        m.insert(
            "fn_ptr_bindings".to_string(),
            JsonVal::Arr(
                meta.fn_ptr_bindings
                    .iter()
                    .map(|b| {
                        let mut o = BTreeMap::new();
                        o.insert("target_fn".to_string(), JsonVal::from(b.target_fn.as_str()));
                        if !b.field_or_table.is_empty() {
                            o.insert(
                                "field_or_table".to_string(),
                                JsonVal::from(b.field_or_table.as_str()),
                            );
                        }
                        if let Some(ref st) = b.struct_type {
                            o.insert("struct_type".to_string(), JsonVal::from(st.as_str()));
                        }
                        if let Some(fi) = b.field_index {
                            o.insert("field_index".to_string(), JsonVal::from(fi));
                        }
                        o.insert("line".to_string(), JsonVal::from(b.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.fn_ptr_setters.is_empty() {
        m.insert(
            "fn_ptr_setters".to_string(),
            JsonVal::Arr(
                meta.fn_ptr_setters
                    .iter()
                    .map(|s| {
                        let mut o = BTreeMap::new();
                        o.insert("setter_fn".to_string(), JsonVal::from(s.setter_fn.as_str()));
                        o.insert("param_index".to_string(), JsonVal::from(s.param_index));
                        o.insert(
                            "field_or_table".to_string(),
                            JsonVal::from(s.field_or_table.as_str()),
                        );
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.fn_ptr_call_args.is_empty() {
        m.insert(
            "fn_ptr_call_args".to_string(),
            JsonVal::Arr(
                meta.fn_ptr_call_args
                    .iter()
                    .map(|ca| {
                        let mut o = BTreeMap::new();
                        o.insert("callee".to_string(), JsonVal::from(ca.callee.as_str()));
                        o.insert("arg_index".to_string(), JsonVal::from(ca.arg_index));
                        o.insert("fn_arg".to_string(), JsonVal::from(ca.fn_arg.as_str()));
                        o.insert("line".to_string(), JsonVal::from(ca.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    if !meta.indirect_calls.is_empty() {
        m.insert(
            "indirect_calls".to_string(),
            JsonVal::Arr(
                meta.indirect_calls
                    .iter()
                    .map(|ic| {
                        let mut o = BTreeMap::new();
                        o.insert("caller_fn".to_string(), JsonVal::from(ic.caller_fn.as_str()));
                        o.insert(
                            "field_or_table".to_string(),
                            JsonVal::from(ic.field_or_table.as_str()),
                        );
                        o.insert("line".to_string(), JsonVal::from(ic.line));
                        JsonVal::Obj(o)
                    })
                    .collect(),
            ),
        );
    }
    JsonVal::Obj(m)
}

fn parse_c_meta(val: &JsonVal) -> CFileMetadata {
    let Some(obj) = val.as_obj() else {
        return CFileMetadata::default();
    };
    let file_guard = obj
        .get("file_guard")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let macros = obj
        .get("macros")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    let name = o.get("name")?.as_str()?.to_string();
                    let line = o.get("line").and_then(JsonVal::as_usize).unwrap_or(1);
                    let callees = o
                        .get("callees")
                        .and_then(JsonVal::as_arr)
                        .map(|ca| {
                            ca.iter()
                                .filter_map(JsonVal::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(MacroCallDef { name, line, callees })
                })
                .collect()
        })
        .unwrap_or_default();
    let struct_layouts = obj
        .get("struct_layouts")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    let name = o.get("name")?.as_str()?.to_string();
                    let fields = o
                        .get("fields")
                        .and_then(JsonVal::as_arr)
                        .map(|fa| {
                            fa.iter()
                                .filter_map(JsonVal::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(StructFieldLayout { name, fields })
                })
                .collect()
        })
        .unwrap_or_default();
    let fn_ptr_bindings = obj
        .get("fn_ptr_bindings")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    let target_fn = o.get("target_fn")?.as_str()?.to_string();
                    let field_or_table = o
                        .get("field_or_table")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("")
                        .to_string();
                    let struct_type = o
                        .get("struct_type")
                        .and_then(JsonVal::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let field_index = o.get("field_index").and_then(JsonVal::as_usize);
                    let line = o.get("line").and_then(JsonVal::as_usize).unwrap_or(1);
                    Some(FnPtrBinding {
                        target_fn,
                        field_or_table,
                        struct_type,
                        field_index,
                        line,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let fn_ptr_setters = obj
        .get("fn_ptr_setters")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(FnPtrSetter {
                        setter_fn: o.get("setter_fn")?.as_str()?.to_string(),
                        param_index: o.get("param_index")?.as_usize()?,
                        field_or_table: o.get("field_or_table")?.as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let fn_ptr_call_args = obj
        .get("fn_ptr_call_args")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(FnPtrCallArg {
                        callee: o.get("callee")?.as_str()?.to_string(),
                        arg_index: o.get("arg_index")?.as_usize()?,
                        fn_arg: o.get("fn_arg")?.as_str()?.to_string(),
                        line: o.get("line").and_then(JsonVal::as_usize).unwrap_or(1),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let indirect_calls = obj
        .get("indirect_calls")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let o = v.as_obj()?;
                    Some(IndirectCallSite {
                        caller_fn: o.get("caller_fn")?.as_str()?.to_string(),
                        field_or_table: o.get("field_or_table")?.as_str()?.to_string(),
                        line: o.get("line").and_then(JsonVal::as_usize).unwrap_or(1),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    CFileMetadata {
        file_guard,
        macros,
        struct_layouts,
        fn_ptr_bindings,
        fn_ptr_setters,
        fn_ptr_call_args,
        indirect_calls,
    }
}

fn sink_site_to_json(site: &SinkSite) -> JsonVal {
    let mut m = BTreeMap::new();
    if let Some(ref fn_name) = site.function {
        m.insert("function".to_string(), JsonVal::from(fn_name.as_str()));
    }
    m.insert("line".to_string(), JsonVal::from(site.line));
    m.insert("kind".to_string(), JsonVal::from(site.kind.as_str()));
    m.insert("api".to_string(), JsonVal::from(site.api.as_str()));
    m.insert(
        "confidence".to_string(),
        JsonVal::from(site.confidence.as_str()),
    );
    m.insert("detail".to_string(), JsonVal::from(site.detail.as_str()));
    if let Some(ref g) = site.guard {
        m.insert("guard".to_string(), JsonVal::from(g.as_str()));
    }
    if site.length_from_param {
        m.insert("length_from_param".to_string(), JsonVal::from(true));
    }
    if site.source_tainted {
        m.insert("source_tainted".to_string(), JsonVal::from(true));
    }
    if !site.tainted_args.is_empty() {
        m.insert(
            "tainted_args".to_string(),
            JsonVal::Arr(
                site.tainted_args
                    .iter()
                    .map(|&(a, p)| JsonVal::Arr(vec![JsonVal::from(a), JsonVal::from(p)]))
                    .collect(),
            ),
        );
    }
    JsonVal::Obj(m)
}

fn parse_sink_site(rel_path: &str, val: &JsonVal) -> Option<SinkSite> {
    let obj = val.as_obj()?;
    let file = obj
        .get("file")
        .and_then(JsonVal::as_str)
        .and_then(|raw| normalize_rel_path(raw).ok())
        .unwrap_or_else(|| rel_path.to_string());
    let function = obj
        .get("function")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let line = obj.get("line")?.as_usize()?;
    let kind = SinkKind::from_id(obj.get("kind")?.as_str()?)?;
    let api = obj.get("api")?.as_str()?.to_string();
    let confidence = obj
        .get("confidence")
        .and_then(JsonVal::as_str)
        .and_then(FlowConfidence::from_id)
        .unwrap_or(FlowConfidence::Direct);
    let detail = obj
        .get("detail")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let guard = obj
        .get("guard")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let length_from_param = obj
        .get("length_from_param")
        .or_else(|| obj.get("lengthFromParam"))
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    let source_tainted = obj
        .get("source_tainted")
        .or_else(|| obj.get("sourceTainted"))
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    let mut tainted_args = Vec::new();
    if let Some(tarr) = obj
        .get("tainted_args")
        .or_else(|| obj.get("taintedArgs"))
        .and_then(JsonVal::as_arr)
    {
        for pair in tarr {
            if let Some(items) = pair.as_arr() {
                if items.len() == 2 {
                    if let (Some(a), Some(p)) = (items[0].as_usize(), items[1].as_usize()) {
                        tainted_args.push((a, p));
                    }
                }
            }
        }
    }

    Some(SinkSite {
        file,
        function,
        line,
        kind,
        api,
        confidence,
        detail,
        guard,
        length_from_param,
        source_tainted,
        tainted_args,
    })
}

fn function_summary_to_json(summary: &FunctionSummary) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("name".to_string(), JsonVal::from(summary.name.as_str()));
    m.insert("line".to_string(), JsonVal::from(summary.line));
    m.insert("end_line".to_string(), JsonVal::from(summary.end_line));
    m.insert(
        "params".to_string(),
        JsonVal::Arr(
            summary
                .params
                .iter()
                .map(|p| JsonVal::from(p.as_str()))
                .collect(),
        ),
    );
    let calls: Vec<JsonVal> = summary
        .calls
        .iter()
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert("callee".to_string(), JsonVal::from(c.callee.as_str()));
            cm.insert("line".to_string(), JsonVal::from(c.line));
            if !c.arg_param_indices.is_empty() {
                cm.insert(
                    "arg_param_indices".to_string(),
                    JsonVal::Arr(
                        c.arg_param_indices
                            .iter()
                            .map(|&(a, p)| JsonVal::Arr(vec![JsonVal::from(a), JsonVal::from(p)]))
                            .collect(),
                    ),
                );
            }
            if !c.source_tainted_args.is_empty() {
                cm.insert(
                    "source_args".to_string(),
                    JsonVal::Arr(
                        c.source_tainted_args
                            .iter()
                            .map(|&a| JsonVal::from(a))
                            .collect(),
                    ),
                );
            }
            JsonVal::Obj(cm)
        })
        .collect();
    m.insert("calls".to_string(), JsonVal::Arr(calls));
    if !summary.sinks.is_empty() {
        m.insert(
            "sinks".to_string(),
            JsonVal::Arr(summary.sinks.iter().map(sink_site_to_json).collect()),
        );
    }
    if !summary.returns_params.is_empty() {
        m.insert(
            "returns_params".to_string(),
            JsonVal::Arr(
                summary
                    .returns_params
                    .iter()
                    .map(|&idx| JsonVal::from(idx))
                    .collect(),
            ),
        );
    }
    if !summary.mutates_state.is_empty() {
        m.insert(
            "mutates_state".to_string(),
            JsonVal::Arr(
                summary
                    .mutates_state
                    .iter()
                    .map(|s| JsonVal::from(s.as_str()))
                    .collect(),
            ),
        );
    }
    if !summary.exported {
        m.insert("exported".to_string(), JsonVal::from(false));
    }
    if let Some(ref g) = summary.guard {
        m.insert("guard".to_string(), JsonVal::from(g.as_str()));
    }
    JsonVal::Obj(m)
}

fn parse_function_summary(rel_path: &str, val: &JsonVal) -> Option<FunctionSummary> {
    let obj = val.as_obj()?;
    let file = obj
        .get("file")
        .and_then(JsonVal::as_str)
        .and_then(|raw| normalize_rel_path(raw).ok())
        .unwrap_or_else(|| rel_path.to_string());
    let name = obj.get("name")?.as_str()?.to_string();
    let line = obj.get("line")?.as_usize()?;
    let end_line = obj
        .get("end_line")
        .or_else(|| obj.get("endLine"))
        .and_then(JsonVal::as_usize)
        .unwrap_or(line)
        .max(line);
    let params = obj
        .get("params")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut calls = Vec::new();
    if let Some(carr) = obj.get("calls").and_then(JsonVal::as_arr) {
        for cval in carr {
            let Some(cobj) = cval.as_obj() else {
                continue;
            };
            let Some(callee) = cobj.get("callee").and_then(JsonVal::as_str) else {
                continue;
            };
            let call_line = cobj.get("line").and_then(JsonVal::as_usize).unwrap_or(line);
            let mut arg_param_indices = Vec::new();
            if let Some(parr) = cobj
                .get("arg_param_indices")
                .or_else(|| cobj.get("argParamIndices"))
                .and_then(JsonVal::as_arr)
            {
                for pair in parr {
                    if let Some(items) = pair.as_arr() {
                        if items.len() == 2 {
                            if let (Some(a), Some(p)) =
                                (items[0].as_usize(), items[1].as_usize())
                            {
                                arg_param_indices.push((a, p));
                            }
                        }
                    }
                }
            }
            arg_param_indices.sort();
            arg_param_indices.dedup();
            let mut source_tainted_args: Vec<usize> = cobj
                .get("source_args")
                .or_else(|| cobj.get("sourceTaintedArgs"))
                .and_then(JsonVal::as_arr)
                .map(|arr| arr.iter().filter_map(JsonVal::as_usize).collect())
                .unwrap_or_default();
            source_tainted_args.sort();
            source_tainted_args.dedup();
            calls.push(CallFlow {
                callee: callee.to_string(),
                line: call_line,
                arg_param_indices,
                source_tainted_args,
            });
        }
    }

    let sinks = obj
        .get("sinks")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| parse_sink_site(&file, v))
                .collect()
        })
        .unwrap_or_default();

    let returns_params = obj
        .get("returns_params")
        .or_else(|| obj.get("returnsParams"))
        .and_then(JsonVal::as_arr)
        .map(|arr| arr.iter().filter_map(JsonVal::as_usize).collect())
        .unwrap_or_default();

    let mutates_state = obj
        .get("mutates_state")
        .or_else(|| obj.get("mutatesState"))
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonVal::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let exported = obj
        .get("exported")
        .and_then(JsonVal::as_bool)
        .unwrap_or(true);
    let guard = obj
        .get("guard")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Some(FunctionSummary {
        file,
        name,
        line,
        end_line,
        params,
        calls,
        sinks,
        returns_params,
        mutates_state,
        exported,
        guard,
    })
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

fn parse_cached_file_entry(rel_path: &str, val: &JsonVal) -> Option<CachedFileEntry> {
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

    let functions = obj
        .get("functions")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| parse_function_summary(rel_path, v))
                .collect()
        })
        .unwrap_or_default();

    let sinks = obj
        .get("sinks")
        .and_then(JsonVal::as_arr)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| parse_sink_site(rel_path, v))
                .collect()
        })
        .unwrap_or_default();

    let c_meta = obj
        .get("c_meta")
        .map(parse_c_meta)
        .unwrap_or_default();
    let rust_js_meta = obj
        .get("rust_js_meta")
        .map(parse_rust_js_meta)
        .unwrap_or_default();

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
        functions,
        sinks,
        c_meta,
        rust_js_meta,
    })
}

#[derive(Debug, Clone)]
struct ResolvedCallEdge {
    caller_idx: usize,
    callee_idx: usize,
    call_line: usize,
    arg_param_indices: Vec<(usize, usize)>,
    source_tainted_args: Vec<usize>,
    confidence: FlowConfidence,
    indirect: bool,
}

struct CallGraphIndex<'a> {
    funcs: Vec<&'a FunctionSummary>,
    outgoing: BTreeMap<usize, Vec<ResolvedCallEdge>>,
    incoming: BTreeMap<usize, Vec<ResolvedCallEdge>>,
}

fn normalize_optional_prefix(prefix: Option<&str>) -> Option<String> {
    let raw = prefix?.trim();
    if raw.is_empty() || raw == "." || raw == "./" {
        return None;
    }
    let unified = raw.replace('\\', "/");
    let stripped = unified.strip_prefix("./").unwrap_or(&unified);
    let clean = stripped.trim_matches('/');
    if clean.is_empty() || clean == "." {
        None
    } else {
        Some(clean.to_string())
    }
}

fn path_matches_prefix(file: &str, prefix: &str) -> bool {
    file == prefix
        || (file.len() > prefix.len()
            && file.starts_with(prefix)
            && file.as_bytes()[prefix.len()] == b'/')
}

fn parent_dir_of(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

fn split_callee_qualifier(callee: &str) -> (Option<&str>, &str) {
    if let Some((q, leaf)) = callee.rsplit_once("::") {
        (Some(q), leaf)
    } else if let Some((q, leaf)) = callee.rsplit_once('.') {
        (Some(q), leaf)
    } else {
        (None, callee)
    }
}

fn is_stdlib_or_external_qualifier(qual: &str) -> bool {
    matches!(
        qual,
        "std"
            | "core"
            | "alloc"
            | "fs"
            | "io"
            | "os"
            | "env"
            | "process"
            | "child_process"
            | "subprocess"
            | "shutil"
            | "http"
            | "https"
            | "net"
            | "tokio"
            | "reqwest"
            | "requests"
            | "httpx"
            | "axios"
            | "redis"
            | "localStorage"
            | "sessionStorage"
            | "indexedDB"
            | "File"
            | "Files"
            | "OpenOptions"
            | "Command"
            | "System"
            | "Environment"
            | "Process"
            | "Runtime"
            | "JSON"
            | "json"
            | "Math"
            | "Object"
            | "Array"
            | "Promise"
            | "String"
            | "Vec"
            | "BTreeMap"
            | "BTreeSet"
            | "HashMap"
            | "HashSet"
            | "Option"
            | "Result"
            | "fmt"
            | "strings"
            | "bytes"
            | "sync"
            | "atomic"
            | "time"
            | "path"
            | "filepath"
            | "ioutil"
            | "exec"
    )
}

fn file_matches_module_qualifier(file_path: &str, qual: &str) -> bool {
    let q_lower = qual.to_ascii_lowercase();
    for seg in file_path.split('/') {
        let stem = seg.rsplit_once('.').map_or(seg, |(s, _)| s);
        if stem.eq_ignore_ascii_case(&q_lower) {
            return true;
        }
    }
    false
}

fn build_call_graph_index(graph: &CodeGraph) -> CallGraphIndex<'_> {
    let mut funcs: Vec<&FunctionSummary> = Vec::new();
    for entry in graph.file_cache.values() {
        for f in &entry.functions {
            funcs.push(f);
        }
    }
    funcs.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut by_file_name: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (idx, f) in funcs.iter().enumerate() {
        by_file_name
            .entry((f.file.as_str(), f.name.as_str()))
            .or_default()
            .push(idx);
        by_name.entry(f.name.as_str()).or_default().push(idx);
    }

    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    let mut lang_by_file: BTreeMap<&str, Language> = BTreeMap::new();
    for n in &graph.nodes {
        all_paths.insert(n.file.as_str());
        lang_by_file.insert(n.file.as_str(), n.language);
    }
    for (rel, entry) in &graph.file_cache {
        all_paths.insert(rel.as_str());
        lang_by_file.entry(rel.as_str()).or_insert(entry.language);
    }

    let resolver = LocalResolver::from_paths(all_paths.iter().copied());

    let mut direct_targets: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut symbol_targets: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for edge in &graph.edges {
        if edge.from == edge.to {
            continue;
        }
        direct_targets
            .entry(edge.from.as_str())
            .or_default()
            .insert(edge.to.as_str());
        for sym in &edge.symbols {
            if !sym.is_empty() && sym != "*" {
                symbol_targets
                    .entry((edge.from.as_str(), sym.as_str()))
                    .or_default()
                    .insert(edge.to.as_str());
            }
        }
    }

    // Augment with `LocalResolver` over cached `ImportSpec`s so graphs constructed directly from
    // `file_cache` also resolve relative/package specifiers accurately.
    let mut owned_resolver_targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (rel, entry) in &graph.file_cache {
        for spec in &entry.scanned.imports {
            let targets = resolver.resolve_import(rel, entry.language, spec);
            if !targets.is_empty() {
                owned_resolver_targets
                    .entry(rel.clone())
                    .or_default()
                    .extend(targets);
            }
        }
    }
    for (from_rel, targets) in &owned_resolver_targets {
        if let Some(&interned_from) = all_paths.get(from_rel.as_str()) {
            for t in targets {
                if let Some(&interned_to) = all_paths.get(t.as_str()) {
                    if interned_from != interned_to {
                        direct_targets
                            .entry(interned_from)
                            .or_default()
                            .insert(interned_to);
                    }
                }
            }
        }
    }

    let mut outgoing: BTreeMap<usize, Vec<ResolvedCallEdge>> = BTreeMap::new();
    let mut incoming: BTreeMap<usize, Vec<ResolvedCallEdge>> = BTreeMap::new();

    for (caller_idx, caller) in funcs.iter().enumerate() {
        let caller_file = caller.file.as_str();
        let caller_lang = lang_by_file.get(caller_file).copied();
        let mut seen_callees: BTreeMap<
            usize,
            (usize, Vec<(usize, usize)>, Vec<usize>, FlowConfidence),
        > = BTreeMap::new();

        for call in &caller.calls {
            let (qual_opt, leaf_name) = split_callee_qualifier(&call.callee);
            if leaf_name.is_empty() {
                continue;
            }

            let resolved = resolve_callee_targets(
                graph,
                &funcs,
                &by_file_name,
                &by_name,
                &direct_targets,
                &symbol_targets,
                &lang_by_file,
                caller_file,
                caller_lang,
                qual_opt,
                leaf_name,
            );

            for (callee_idx, conf) in resolved {
                let slot = seen_callees.entry(callee_idx).or_insert_with(|| {
                    (
                        call.line,
                        call.arg_param_indices.clone(),
                        call.source_tainted_args.clone(),
                        conf,
                    )
                });
                if call.line < slot.0 {
                    slot.0 = call.line;
                }
                for &pair in &call.arg_param_indices {
                    if !slot.1.contains(&pair) {
                        slot.1.push(pair);
                    }
                }
                slot.1.sort();
                for &sa in &call.source_tainted_args {
                    if !slot.2.contains(&sa) {
                        slot.2.push(sa);
                    }
                }
                slot.2.sort();
                // Keep strongest confidence if called multiple times in the same function.
                if matches!(
                    (conf, slot.3),
                    (FlowConfidence::Direct, _)
                        | (FlowConfidence::Summary, FlowConfidence::Heuristic)
                ) {
                    slot.3 = conf;
                }
            }
        }

        for (callee_idx, (call_line, arg_param_indices, source_tainted_args, confidence)) in
            seen_callees
        {
            let edge = ResolvedCallEdge {
                caller_idx,
                callee_idx,
                call_line,
                arg_param_indices,
                source_tainted_args,
                confidence,
                indirect: false,
            };
            outgoing.entry(caller_idx).or_default().push(edge.clone());
            incoming.entry(callee_idx).or_default().push(edge);
        }
    }

    // Wire C/C++/ObjC function-like macro expansions and P1-A indirect fn-pointer/vtable edges into CallGraphIndex.
    augment_call_graph_with_c_macros_and_indirect_calls(
        graph,
        &funcs,
        &by_file_name,
        &by_name,
        &mut outgoing,
        &mut incoming,
    );

    CallGraphIndex {
        funcs,
        outgoing,
        incoming,
    }
}

fn is_c_family_lang(lang: Language) -> bool {
    matches!(lang, Language::C | Language::Cpp | Language::ObjC)
}

fn is_js_like_lang(lang: Language) -> bool {
    matches!(
        lang,
        Language::JavaScript
            | Language::TypeScript
            | Language::Vue
            | Language::Svelte
            | Language::Astro
    )
}

fn is_cfg_test_guard(guard: Option<&str>) -> bool {
    guard.is_some_and(|g| g.contains("cfg(test)"))
}

/// Returns `true` for defensive memory-zeroing or diagnostic logging/strerror utilities that
/// should never be flagged as attacker-controlled taint sinks or propagate inbound taint.
fn is_defensive_zero_or_log_fn(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "explicit_bzero"
            | "freezero"
            | "openssl_cleanse"
            | "sodium_memzero"
            | "sshlog"
            | "sshlogv"
            | "sshfatal"
            | "do_log"
            | "logit"
            | "fatal"
            | "error"
            | "debug"
            | "debug2"
            | "debug3"
            | "verbose"
            | "dropbear_log"
            | "dropbear_exit"
            | "curlx_strerror"
            | "get_winsock_error"
            | "ossl_strerror"
            | "curl_dbg_log"
            | "curl_dbg_vlog"
            | "curl_infof"
            | "curl_failf"
            | "sigpipe_init"
            | "sigpipe_apply"
            | "sigpipe_restore"
    ) || lower.ends_with("_strerror")
        || lower.ends_with("_cleanse")
        || lower.ends_with("_memzero")
}

/// Returns `true` when a function name clearly denotes an outbound write/encode/send or teardown/cleanup
/// handler rather than an inbound network-input parser (reduces false taint leads from outbound vtable slots).
fn is_outbound_or_teardown_fn(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    // Exact or prefix outbound/teardown indicators
    let outbound_prefixes = [
        "send_",
        "write_",
        "encode_",
        "format_",
        "print_",
        "close_",
        "free_",
        "destroy_",
        "cleanup_",
        "shutdown_",
        "disconnect",
        "teardown",
        "dispose",
        "cf_send",
        "ws_send",
        "mqtt_connect",
        "mqtt_send",
        "tftp_send",
        "http_send",
    ];
    if outbound_prefixes.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    let outbound_suffixes = [
        "_send",
        "_send_first",
        "_encode",
        "_close",
        "_free",
        "_destroy",
        "_cleanup",
        "_shutdown",
        "_disconnect",
        "_teardown",
        "_dispose",
    ];
    if outbound_suffixes.iter().any(|s| lower.ends_with(s)) {
        return true;
    }
    matches!(
        lower.as_str(),
        "send" | "close" | "destroy" | "cleanup" | "shutdown" | "free" | "encode" | "flush"
    )
}

/// Returns `true` when a function is a low-level buffer, string, or allocator primitive whose
/// memory-copy/allocation sink should be attributed to its calling parser along the taint call chain.
fn is_buffer_or_alloc_primitive(name: &str, file: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let f_lower = file.to_ascii_lowercase();
    let prefixes = [
        "sshbuf_",
        "buf_get",
        "buf_put",
        "buf_incr",
        "buf_resize",
        "buf_set",
        "buf_new",
        "curl_dyn_",
        "curlx_dyn_",
        "dyn_",
        "curlx_str",
        "curlx_mem",
        "curl_dbg_",
        "strbuf_",
        "xmalloc",
        "xcalloc",
        "xrealloc",
        "xstrdup",
        "xasprintf",
        "m_malloc",
        "m_realloc",
        "m_strdup",
    ];
    if prefixes.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    matches!(
        lower.as_str(),
        "snprintf"
            | "vsnprintf"
            | "strlcpy"
            | "strlcat"
            | "strndup"
            | "recallocarray"
            | "reallocarray"
            | "memdup"
            | "memdup0"
    ) || f_lower.ends_with("/dynbuf.c")
        || f_lower.ends_with("/strcopy.c")
        || f_lower.ends_with("/strdup.c")
        || f_lower.ends_with("/xmalloc.c")
        || f_lower.ends_with("/sshbuf.c")
        || f_lower.ends_with("/sshbuf-getput-basic.c")
        || f_lower.ends_with("/sshbuf-misc.c")
        || f_lower.ends_with("/buffer.c")
}

/// If the terminal function in `via_indices` is a low-level buffer/allocator primitive, walk back
/// along `via_indices` to find the first non-primitive caller and its call-site line.
fn resolve_primitive_caller(
    funcs: &[&FunctionSummary],
    via_indices: &[usize],
    via_call_lines: &[usize],
) -> (bool, Option<String>, Option<String>, Option<usize>) {
    let Some(&term_idx) = via_indices.last() else {
        return (false, None, None, None);
    };
    let term_fn = funcs[term_idx];
    if !is_buffer_or_alloc_primitive(&term_fn.name, &term_fn.file) {
        return (false, None, None, None);
    }
    if via_indices.len() < 2 {
        return (true, None, None, None);
    }
    // Walk backward from immediate caller to root to find the first non-primitive caller.
    for pos in (0..via_indices.len() - 1).rev() {
        let caller = funcs[via_indices[pos]];
        if !is_buffer_or_alloc_primitive(&caller.name, &caller.file) {
            let call_line = via_call_lines.get(pos).copied().unwrap_or(caller.line);
            return (
                true,
                Some(caller.file.clone()),
                Some(caller.name.clone()),
                Some(call_line),
            );
        }
    }
    let root_caller = funcs[via_indices[0]];
    let call_line = via_call_lines.first().copied().unwrap_or(root_caller.line);
    (
        true,
        Some(root_caller.file.clone()),
        Some(root_caller.name.clone()),
        Some(call_line),
    )
}

fn is_compat_or_vendor_path(rel_path: &str) -> bool {
    rel_path.starts_with("openbsd-compat/")
        || rel_path.contains("/openbsd-compat/")
        || rel_path.starts_with("compat/")
        || rel_path.contains("/compat/")
}

fn file_stem_lower(rel_path: &str) -> String {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
    stem.to_ascii_lowercase()
}

/// Classify why a `fan_in == 0` non-test file should be treated as an entrypoint (P2).
fn classify_entrypoint_reason(
    node: &NodeRecord,
    cached: Option<&CachedFileEntry>,
    public_header_idents: &BTreeSet<&str>,
) -> Option<String> {
    if is_entrypoint_path(&node.file) {
        return Some("path".to_string());
    }
    let Some(entry) = cached else {
        return None;
    };

    // Semantic Rust & JS/TS entrypoints (`package.json`, `Cargo.toml`, FFI/WASM/binding exports,
    // `fuzz_target!`, `#[tokio::main]`, `#[get]`/`#[post]`, Next.js/SvelteKit/Remix routes,
    // HTTP servers, CLI shebang).
    if let Some(ep) = entry.rust_js_meta.entrypoints.first() {
        return Some(ep.reason.clone());
    }

    let is_c = is_c_family_lang(node.language);

    // Explicit program / fuzzer entrypoints across languages (safe on non-C repos too).
    for f in &entry.functions {
        match f.name.as_str() {
            "LLVMFuzzerTestOneInput" | "FuzzTest" => return Some("fuzzer".to_string()),
            "main" | "wmain" | "WinMain" | "DllMain" | "dropbear_main" if is_c => {
                return Some("main".to_string());
            }
            _ => {}
        }
    }
    if is_c {
        for d in &entry.scanned.definitions {
            match d.name.as_str() {
                "LLVMFuzzerTestOneInput" | "FuzzTest" => return Some("fuzzer".to_string()),
                "main" | "wmain" | "WinMain" | "DllMain" | "dropbear_main" => {
                    return Some("main".to_string());
                }
                _ => {}
            }
        }
    }

    if !is_c || is_c_header_path(&node.file) {
        return None;
    }

    // Daemon accept/listen/event loop with network reads.
    let has_accept_or_listen = entry.functions.iter().any(|f| {
        f.calls.iter().any(|c| {
            matches!(
                c.callee.as_str(),
                "accept" | "accept4" | "listen" | "select" | "poll" | "epoll_wait" | "kqueue"
            )
        })
    });
    let has_net_read = entry
        .sinks
        .iter()
        .any(|s| s.kind == SinkKind::NetworkRead);
    if has_accept_or_listen && has_net_read {
        return Some("daemon-loop".to_string());
    }

    // Public library API implementation file (exports a function declared in an `include/` public header).
    if !public_header_idents.is_empty() {
        let defines_public_api = entry
            .functions
            .iter()
            .any(|f| f.exported && public_header_idents.contains(f.name.as_str()));
        if defines_public_api {
            return Some("library-api".to_string());
        }
    }

    None
}

/// Build resolved indirect fn-pointer target table across all C/C++/ObjC files in `file_cache`:
/// `field_or_table -> Vec<(target_file, target_fn_name)>`
fn resolve_c_indirect_bindings<'a>(
    file_cache: &'a BTreeMap<String, CachedFileEntry>,
    compile_db: Option<&CompileDatabase>,
) -> BTreeMap<String, Vec<(String, String)>> {
    // 1. Aggregate struct field layouts across all C/C++ headers & sources.
    let mut struct_layouts: BTreeMap<&str, &[String]> = BTreeMap::new();
    // 2. Index all C/C++ functions by `(file, fn_name)` and exported functions by `fn_name`.
    let mut fn_in_file: BTreeMap<(&str, &str), ()> = BTreeMap::new();
    let mut exported_fn_files: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    // 3. Collect all `FnPtrSetter`s (`(setter_fn, param_index) -> Vec<field_or_table>`).
    let mut setters: BTreeMap<(&str, usize), Vec<&str>> = BTreeMap::new();

    for (rel, entry) in file_cache {
        if !is_c_family_lang(entry.language) {
            continue;
        }
        if compile_db.is_some_and(|db| db.is_tu_compiled(rel) == Some(false)) {
            continue;
        }
        for sl in &entry.c_meta.struct_layouts {
            struct_layouts
                .entry(sl.name.as_str())
                .or_insert(sl.fields.as_slice());
        }
        for f in &entry.functions {
            fn_in_file.insert((rel.as_str(), f.name.as_str()), ());
            if f.exported && !is_test_path(rel) {
                exported_fn_files
                    .entry(f.name.as_str())
                    .or_default()
                    .push(rel.as_str());
            }
        }
        for s in &entry.c_meta.fn_ptr_setters {
            setters
                .entry((s.setter_fn.as_str(), s.param_index))
                .or_default()
                .push(s.field_or_table.as_str());
        }
    }

    let resolve_fn_target = |origin_file: &str, fn_name: &str| -> Vec<(String, String)> {
        // Prefer intra-file definition (handles `static` vtable callbacks like `cf_socket_recv` in `cf-socket.c`!).
        if fn_in_file.contains_key(&(origin_file, fn_name)) {
            return vec![(origin_file.to_string(), fn_name.to_string())];
        }
        if let Some(files) = exported_fn_files.get(fn_name) {
            let mut non_compat: Vec<&str> = files
                .iter()
                .copied()
                .filter(|f| !is_compat_or_vendor_path(f))
                .collect();
            let chosen = if !non_compat.is_empty() {
                non_compat.sort();
                non_compat.dedup();
                non_compat
            } else {
                let mut all = files.clone();
                all.sort();
                all.dedup();
                all
            };
            return chosen
                .into_iter()
                .take(8)
                .map(|f| (f.to_string(), fn_name.to_string()))
                .collect();
        }
        Vec::new()
    };

    let mut field_targets: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();

    for (rel, entry) in file_cache {
        if !is_c_family_lang(entry.language) || is_test_path(rel) {
            continue;
        }
        if compile_db.is_some_and(|db| db.is_tu_compiled(rel) == Some(false)) {
            continue;
        }

        // Direct / struct / array-of-struct bindings
        for b in &entry.c_meta.fn_ptr_bindings {
            let field_name: Option<&str> = if !b.field_or_table.is_empty() {
                Some(b.field_or_table.as_str())
            } else if let (Some(st), Some(idx)) = (b.struct_type.as_deref(), b.field_index) {
                struct_layouts
                    .get(st)
                    .and_then(|fields| fields.get(idx))
                    .map(String::as_str)
            } else {
                None
            };
            let Some(field) = field_name else {
                continue;
            };
            for target in resolve_fn_target(rel, &b.target_fn) {
                field_targets
                    .entry(field.to_string())
                    .or_default()
                    .insert(target);
            }
        }

        // Setter-propagated bindings (e.g. `ssh_dispatch_set(ssh, MSG, &input_userauth_request)`)
        for ca in &entry.c_meta.fn_ptr_call_args {
            if let Some(fields) = setters.get(&(ca.callee.as_str(), ca.arg_index)) {
                let targets = resolve_fn_target(rel, &ca.fn_arg);
                if targets.is_empty() {
                    continue;
                }
                for &field in fields {
                    for target in &targets {
                        field_targets
                            .entry(field.to_string())
                            .or_default()
                            .insert(target.clone());
                    }
                }
            }
        }
    }

    field_targets
        .into_iter()
        .map(|(k, set)| (k, set.into_iter().take(64).collect()))
        .collect()
}

/// Expand C function-like macro calls up to 2 levels deep.
fn expand_c_macro_callees<'a>(
    callee: &'a str,
    macro_map: &'a BTreeMap<&'a str, Vec<&'a str>>,
) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    let mut seen: BTreeSet<&'a str> = BTreeSet::new();
    seen.insert(callee);
    let mut frontier: Vec<&'a str> = vec![callee];
    for _ in 0..2 {
        let mut next = Vec::new();
        for cur in frontier {
            if let Some(targets) = macro_map.get(cur) {
                for &t in targets {
                    if seen.insert(t) {
                        out.push(t);
                        next.push(t);
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    out
}

/// Synthesize cross-TU C/C++/ObjC call edges (direct, macro-expanded, and P1-A indirect fn-pointer)
/// and cross-crate Rust call edges for [`CodeGraph::assemble_with_compile_db`].
///
/// Returns `(from_file, to_file, is_indirect, symbols, lines, optional_guard)`.
fn synthesize_cross_tu_call_edges(
    files: &[DiscoveredFile],
    file_cache: &BTreeMap<String, CachedFileEntry>,
    resolver: &LocalResolver,
    compile_db: &CompileDatabase,
    import_outgoing: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<(String, String, bool, Vec<String>, Vec<usize>, Option<String>)> {
    const MAX_AMBIGUOUS_CALL_TARGETS: usize = 16;

    // 1. Collect C/C++/ObjC exported function definitions and function-like macros.
    struct CDefInfo<'a> {
        file: &'a str,
        stem: String,
        is_test: bool,
        is_compat: bool,
        guard: Option<&'a str>,
    }

    let mut c_defs: BTreeMap<&str, Vec<CDefInfo<'_>>> = BTreeMap::new();
    let mut c_file_defined_fns: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut c_macros: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    // Rust & JS/TS indexes for direct call marking, re-exports, macros, trait impls, and dispatch tables.
    let mut rust_file_defined_fns: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut rust_exported_by_name: BTreeMap<&str, Vec<(&str, Option<&str>)>> = BTreeMap::new();
    let mut rust_macros: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut rust_trait_impls: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    let mut js_file_defined_fns: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut js_exported_by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for (rel, entry) in file_cache {
        if is_c_family_lang(entry.language) {
            if compile_db.is_tu_compiled(rel) == Some(false) {
                continue;
            }
            let file_is_test = is_test_path(rel);
            let file_is_compat = is_compat_or_vendor_path(rel);
            let stem = file_stem_lower(rel);
            let def_set = c_file_defined_fns.entry(rel.as_str()).or_default();
            for f in &entry.functions {
                def_set.insert(f.name.as_str());
                if f.exported {
                    c_defs.entry(f.name.as_str()).or_default().push(CDefInfo {
                        file: rel.as_str(),
                        stem: stem.clone(),
                        is_test: file_is_test,
                        is_compat: file_is_compat,
                        guard: f.guard.as_deref().or(entry.c_meta.file_guard.as_deref()),
                    });
                }
            }
            for mc in &entry.c_meta.macros {
                let slot = c_macros.entry(mc.name.as_str()).or_default();
                for c in &mc.callees {
                    if !slot.contains(&c.as_str()) {
                        slot.push(c.as_str());
                    }
                }
            }
        } else if entry.language == Language::Rust {
            let file_is_test = is_test_path(rel);
            let def_set = rust_file_defined_fns.entry(rel.as_str()).or_default();
            for f in &entry.functions {
                def_set.insert(f.name.as_str());
                if !file_is_test && f.exported && !is_cfg_test_guard(f.guard.as_deref()) {
                    let g = f
                        .guard
                        .as_deref()
                        .or(entry.rust_js_meta.file_guard.as_deref());
                    rust_exported_by_name
                        .entry(f.name.as_str())
                        .or_default()
                        .push((rel.as_str(), g));
                }
            }
            if !file_is_test {
                for mc in &entry.rust_js_meta.macros {
                    let slot = rust_macros.entry(mc.name.as_str()).or_default();
                    for c in &mc.callees {
                        if !slot.contains(&c.as_str()) {
                            slot.push(c.as_str());
                        }
                    }
                }
                for ti in &entry.rust_js_meta.trait_impls {
                    let slot = rust_trait_impls.entry(ti.method_name.as_str()).or_default();
                    if !slot.contains(&rel.as_str()) {
                        slot.push(rel.as_str());
                    }
                }
            }
        } else if is_js_like_lang(entry.language) {
            let file_is_test = is_test_path(rel);
            let def_set = js_file_defined_fns.entry(rel.as_str()).or_default();
            for f in &entry.functions {
                def_set.insert(f.name.as_str());
                if !file_is_test && f.exported {
                    js_exported_by_name
                        .entry(f.name.as_str())
                        .or_default()
                        .push(rel.as_str());
                }
            }
        }
    }

    // Resolve Rust & JS/TS named dispatch-table bindings globally (while `route:*`/`http:*` stay file-scoped).
    let mut rust_global_table_bindings: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut js_global_table_bindings: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for (rel, entry) in file_cache {
        if entry.language == Language::Rust {
            for b in &entry.rust_js_meta.indirect_bindings {
                if b.field_or_table.starts_with("route:") || b.field_or_table.starts_with("http:") {
                    continue;
                }
                let targets = resolve_rust_js_handler_files(
                    rel,
                    &b.target_fn,
                    import_outgoing,
                    &rust_file_defined_fns,
                    |name| {
                        rust_exported_by_name
                            .get(name)
                            .map(|v| v.iter().map(|&(f, _)| f).collect())
                            .unwrap_or_default()
                    },
                );
                let slot = rust_global_table_bindings
                    .entry(b.field_or_table.as_str())
                    .or_default();
                for tf in targets {
                    let pair = (tf, b.target_fn.as_str());
                    if !slot.contains(&pair) {
                        slot.push(pair);
                    }
                }
            }
        } else if is_js_like_lang(entry.language) {
            for b in &entry.rust_js_meta.indirect_bindings {
                if b.field_or_table.starts_with("route:") || b.field_or_table.starts_with("http:") {
                    continue;
                }
                let targets = resolve_rust_js_handler_files(
                    rel,
                    &b.target_fn,
                    import_outgoing,
                    &js_file_defined_fns,
                    |name| js_exported_by_name.get(name).cloned().unwrap_or_default(),
                );
                let slot = js_global_table_bindings
                    .entry(b.field_or_table.as_str())
                    .or_default();
                for tf in targets {
                    let pair = (tf, b.target_fn.as_str());
                    if !slot.contains(&pair) {
                        slot.push(pair);
                    }
                }
            }
        }
    }

    let indirect_bindings = resolve_c_indirect_bindings(file_cache, Some(compile_db));

    // Helper: compute bounded transitive `#include` header stems for a C file (depth 3).
    let included_header_stems = |start_file: &str| -> BTreeSet<String> {
        let mut stems = BTreeSet::new();
        let mut visited = BTreeSet::new();
        visited.insert(start_file);
        let mut frontier = vec![start_file];
        for _ in 0..3 {
            let mut next = Vec::new();
            for u in frontier {
                if let Some(deps) = import_outgoing.get(u) {
                    for dep in deps {
                        if visited.insert(dep.as_str()) {
                            stems.insert(file_stem_lower(dep));
                            next.push(dep.as_str());
                        }
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        stems
    };

    // Edge accumulator: `(from, to) -> (has_direct, symbols, lines, guard)`
    let mut synthesized: BTreeMap<
        (String, String),
        (bool, BTreeSet<String>, BTreeSet<usize>, Option<String>),
    > = BTreeMap::new();

    for file in files {
        let Some(entry) = file_cache.get(&file.rel_path) else {
            continue;
        };

        if is_c_family_lang(file.language) {
            if compile_db.is_tu_compiled(&file.rel_path) == Some(false) {
                continue;
            }
            let caller_is_test = is_test_path(&file.rel_path);
            let local_defs = c_file_defined_fns.get(file.rel_path.as_str());
            let inc_stems = included_header_stems(&file.rel_path);

            for func in &entry.functions {
                for call in &func.calls {
                    let (_, leaf) = split_callee_qualifier(&call.callee);
                    if leaf.is_empty() {
                        continue;
                    }
                    // Expand macro calls (P2) alongside the direct callee name.
                    let mut candidate_names: Vec<&str> = vec![leaf];
                    if c_macros.contains_key(leaf) {
                        candidate_names.extend(expand_c_macro_callees(leaf, &c_macros));
                    }

                    for cand in candidate_names {
                        if local_defs.is_some_and(|s| s.contains(cand)) {
                            continue;
                        }
                        let Some(defs) = c_defs.get(cand) else {
                            continue;
                        };

                        // Rank & select target TU(s):
                        // 1. Non-test definitions whose file stem matches a transitively `#include`d header (e.g. `sshkey.h` -> `sshkey.c`).
                        // 2. Non-test, non-compat definitions.
                        // 3. Non-test definitions (including compat shims if no primary definition exists).
                        // 4. Test definitions only if caller is also a test file.
                        let eligible: Vec<&CDefInfo<'_>> = defs
                            .iter()
                            .filter(|d| d.file != file.rel_path && (caller_is_test || !d.is_test))
                            .collect();
                        if eligible.is_empty() {
                            continue;
                        }
                        let stem_hits: Vec<&CDefInfo<'_>> = eligible
                            .iter()
                            .copied()
                            .filter(|d| !d.is_compat && inc_stems.contains(&d.stem))
                            .collect();
                        let non_compat_hits: Vec<&CDefInfo<'_>> = if stem_hits.is_empty() {
                            eligible
                                .iter()
                                .copied()
                                .filter(|d| !d.is_compat)
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let chosen: &[&CDefInfo<'_>] = if !stem_hits.is_empty() {
                            &stem_hits
                        } else if !non_compat_hits.is_empty() {
                            &non_compat_hits
                        } else {
                            &eligible
                        };
                        if chosen.len() > MAX_AMBIGUOUS_CALL_TARGETS {
                            continue;
                        }

                        for target in chosen {
                            let slot = synthesized
                                .entry((file.rel_path.clone(), target.file.to_string()))
                                .or_insert_with(|| {
                                    (false, BTreeSet::new(), BTreeSet::new(), None)
                                });
                            slot.0 = true; // direct call
                            slot.1.insert(cand.to_string());
                            if call.line > 0 {
                                slot.2.insert(call.line);
                            }
                            if slot.3.is_none() {
                                slot.3 = func
                                    .guard
                                    .clone()
                                    .or_else(|| target.guard.map(str::to_string));
                            }
                        }
                    }
                }
            }

            // P1-A indirect fn-pointer / dispatch-table / vtable calls
            for ic in &entry.c_meta.indirect_calls {
                let Some(targets) = indirect_bindings.get(&ic.field_or_table) else {
                    continue;
                };
                for (target_file, target_fn) in targets {
                    if target_file == &file.rel_path {
                        continue;
                    }
                    let slot = synthesized
                        .entry((file.rel_path.clone(), target_file.clone()))
                        .or_insert_with(|| (false, BTreeSet::new(), BTreeSet::new(), None));
                    slot.1.insert(target_fn.clone());
                    if ic.line > 0 {
                        slot.2.insert(ic.line);
                    }
                }
            }
        } else if file.language == Language::Rust {
            let local_defs = rust_file_defined_fns.get(file.rel_path.as_str());
            let direct_imports = import_outgoing.get(&file.rel_path);

            for func in &entry.functions {
                for call in &func.calls {
                    let (qual_opt, leaf) = split_callee_qualifier(&call.callee);
                    if leaf.is_empty() {
                        continue;
                    }

                    // A. Mark existing `"imports"` edges that carry confirmed Rust function calls
                    //    (enabling `--relation calls` without changing import edgeCount), and follow
                    //    1-hop `mod.rs`/`lib.rs` re-exports to the defining file.
                    let mut matched_imported = false;
                    if let Some(deps) = direct_imports {
                        for dep in deps {
                            if dep == &file.rel_path {
                                continue;
                            }
                            if rust_file_defined_fns
                                .get(dep.as_str())
                                .is_some_and(|s| s.contains(leaf))
                            {
                                matched_imported = true;
                                let slot = synthesized
                                    .entry((file.rel_path.clone(), dep.clone()))
                                    .or_insert_with(|| {
                                        (false, BTreeSet::new(), BTreeSet::new(), None)
                                    });
                                slot.0 = true;
                                slot.1.insert(leaf.to_string());
                                if call.line > 0 {
                                    slot.2.insert(call.line);
                                }
                                if slot.3.is_none() {
                                    slot.3 = func.guard.clone();
                                }
                            } else if (dep.ends_with("/lib.rs")
                                || dep.ends_with("/mod.rs")
                                || dep == "lib.rs"
                                || dep == "mod.rs")
                                && !local_defs.is_some_and(|s| s.contains(leaf))
                            {
                                // Check 2-hop re-export through `lib.rs` / `mod.rs`
                                if let Some(sub_deps) = import_outgoing.get(dep) {
                                    let sub_hits: Vec<&str> = sub_deps
                                        .iter()
                                        .map(String::as_str)
                                        .filter(|&sf| {
                                            sf != file.rel_path
                                                && rust_exported_by_name
                                                    .get(leaf)
                                                    .is_some_and(|v| v.iter().any(|&(f, _)| f == sf))
                                        })
                                        .collect();
                                    if !sub_hits.is_empty() && sub_hits.len() <= 4 {
                                        matched_imported = true;
                                        for sf in sub_hits {
                                            let slot = synthesized
                                                .entry((file.rel_path.clone(), sf.to_string()))
                                                .or_insert_with(|| {
                                                    (false, BTreeSet::new(), BTreeSet::new(), None)
                                                });
                                            slot.0 = true;
                                            slot.1.insert(leaf.to_string());
                                            if call.line > 0 {
                                                slot.2.insert(call.line);
                                            }
                                            if slot.3.is_none() {
                                                slot.3 = func.guard.clone();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // B. Cross-crate Rust inline qualified calls (`other_crate::func(...)` without explicit `use`).
                    if let Some(crate_q) = qual_opt {
                        let crate_root = crate_q.split("::").next().unwrap_or(crate_q);
                        if let Some((mod_root_dir, crate_entry)) =
                            resolver.rust_workspace_crate(crate_root)
                        {
                            let mut matched_any = false;
                            if let Some(def_files) = rust_exported_by_name.get(leaf) {
                                for &(df, def_guard) in def_files {
                                    if df == file.rel_path {
                                        continue;
                                    }
                                    let in_crate = mod_root_dir.is_empty()
                                        || df == crate_entry
                                        || path_matches_prefix(df, mod_root_dir);
                                    if in_crate {
                                        matched_any = true;
                                        let slot = synthesized
                                            .entry((file.rel_path.clone(), df.to_string()))
                                            .or_insert_with(|| {
                                                (false, BTreeSet::new(), BTreeSet::new(), None)
                                            });
                                        slot.0 = true;
                                        slot.1.insert(leaf.to_string());
                                        if call.line > 0 {
                                            slot.2.insert(call.line);
                                        }
                                        if slot.3.is_none() {
                                            slot.3 = func
                                                .guard
                                                .clone()
                                                .or_else(|| def_guard.map(str::to_string));
                                        }
                                    }
                                }
                            }
                            if !matched_any && crate_entry != file.rel_path {
                                let slot = synthesized
                                    .entry((file.rel_path.clone(), crate_entry.to_string()))
                                    .or_insert_with(|| {
                                        (false, BTreeSet::new(), BTreeSet::new(), None)
                                    });
                                slot.0 = true;
                                slot.1.insert(leaf.to_string());
                                if call.line > 0 {
                                    slot.2.insert(call.line);
                                }
                                if slot.3.is_none() {
                                    slot.3 = func.guard.clone();
                                }
                            }
                        }
                    }

                    // C. Rust `macro_rules!` expansion (`my_macro!(...)` -> callees inside macro body).
                    if rust_macros.contains_key(leaf) {
                        for expanded in expand_c_macro_callees(leaf, &rust_macros) {
                            if local_defs.is_some_and(|s| s.contains(expanded)) {
                                continue;
                            }
                            if let Some(def_files) = rust_exported_by_name.get(expanded) {
                                let eligible: Vec<(&str, Option<&str>)> = def_files
                                    .iter()
                                    .copied()
                                    .filter(|&(df, _)| df != file.rel_path)
                                    .collect();
                                if !eligible.is_empty() && eligible.len() <= 8 {
                                    for (df, def_guard) in eligible {
                                        let slot = synthesized
                                            .entry((file.rel_path.clone(), df.to_string()))
                                            .or_insert_with(|| {
                                                (false, BTreeSet::new(), BTreeSet::new(), None)
                                            });
                                        slot.0 = true;
                                        slot.1.insert(expanded.to_string());
                                        if call.line > 0 {
                                            slot.2.insert(call.line);
                                        }
                                        if slot.3.is_none() {
                                            slot.3 = func
                                                .guard
                                                .clone()
                                                .or_else(|| def_guard.map(str::to_string));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // D. Rust `impl Trait for Type` dynamic dispatch (method call `x.method(...)`
                    //    where `method` is a non-ubiquitous trait method implemented in another file).
                    if !matched_imported
                        && !local_defs.is_some_and(|s| s.contains(leaf))
                        && (call.callee.contains('.') || qual_opt.is_none())
                    {
                        if let Some(impl_files) = rust_trait_impls.get(leaf) {
                            let targets: Vec<&str> = impl_files
                                .iter()
                                .copied()
                                .filter(|&tf| tf != file.rel_path)
                                .collect();
                            if !targets.is_empty() && targets.len() <= 12 {
                                for tf in targets {
                                    let slot = synthesized
                                        .entry((file.rel_path.clone(), tf.to_string()))
                                        .or_insert_with(|| {
                                            (false, BTreeSet::new(), BTreeSet::new(), None)
                                        });
                                    slot.1.insert(leaf.to_string());
                                    if call.line > 0 {
                                        slot.2.insert(call.line);
                                    }
                                    if slot.3.is_none() {
                                        slot.3 = func.guard.clone();
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // E. Rust router registrations (`route:*`) and fn-ptr table indirect calls
            for b in &entry.rust_js_meta.indirect_bindings {
                if b.field_or_table.starts_with("route:") || b.field_or_table.starts_with("http:") {
                    let targets = resolve_rust_js_handler_files(
                        &file.rel_path,
                        &b.target_fn,
                        import_outgoing,
                        &rust_file_defined_fns,
                        |name| {
                            rust_exported_by_name
                                .get(name)
                                .map(|v| v.iter().map(|&(f, _)| f).collect())
                                .unwrap_or_default()
                        },
                    );
                    for tf in targets {
                        if tf == file.rel_path {
                            continue;
                        }
                        let slot = synthesized
                            .entry((file.rel_path.clone(), tf.to_string()))
                            .or_insert_with(|| (false, BTreeSet::new(), BTreeSet::new(), None));
                        slot.1.insert(b.target_fn.clone());
                        if b.line > 0 {
                            slot.2.insert(b.line);
                        }
                    }
                }
            }
            for ic in &entry.rust_js_meta.indirect_calls {
                if ic.field_or_table.starts_with("route:") || ic.field_or_table.starts_with("http:")
                {
                    continue;
                }
                if let Some(targets) = rust_global_table_bindings.get(ic.field_or_table.as_str()) {
                    for &(tf, tfn) in targets {
                        if tf == file.rel_path {
                            continue;
                        }
                        let slot = synthesized
                            .entry((file.rel_path.clone(), tf.to_string()))
                            .or_insert_with(|| (false, BTreeSet::new(), BTreeSet::new(), None));
                        slot.1.insert(tfn.to_string());
                        if ic.line > 0 {
                            slot.2.insert(ic.line);
                        }
                    }
                }
            }
        } else if is_js_like_lang(file.language) {
            let local_defs = js_file_defined_fns.get(file.rel_path.as_str());
            let direct_imports = import_outgoing.get(&file.rel_path);

            for func in &entry.functions {
                for call in &func.calls {
                    let (_, leaf) = split_callee_qualifier(&call.callee);
                    if leaf.is_empty() {
                        continue;
                    }
                    if let Some(deps) = direct_imports {
                        for dep in deps {
                            if dep == &file.rel_path {
                                continue;
                            }
                            if js_file_defined_fns
                                .get(dep.as_str())
                                .is_some_and(|s| s.contains(leaf))
                            {
                                let slot = synthesized
                                    .entry((file.rel_path.clone(), dep.clone()))
                                    .or_insert_with(|| {
                                        (false, BTreeSet::new(), BTreeSet::new(), None)
                                    });
                                slot.0 = true;
                                slot.1.insert(leaf.to_string());
                                if call.line > 0 {
                                    slot.2.insert(call.line);
                                }
                            } else if !local_defs.is_some_and(|s| s.contains(leaf)) {
                                // Follow 2-hop JS/TS barrel re-export when `dep` re-exports `leaf` or `*`
                                let dep_is_barrel = file_cache.get(dep).is_some_and(|c| {
                                    c.scanned.exports.iter().any(|e| e == leaf)
                                        || c.scanned.imports.iter().any(|imp| {
                                            imp.symbols.iter().any(|s| s == "*" || s == leaf)
                                        })
                                }) || matches!(
                                    dep.rsplit('/').next(),
                                    Some(
                                        "index.ts"
                                            | "index.tsx"
                                            | "index.js"
                                            | "index.jsx"
                                            | "index.mjs"
                                            | "index.cjs"
                                    )
                                );
                                if dep_is_barrel {
                                    if let Some(sub_deps) = import_outgoing.get(dep) {
                                        let sub_hits: Vec<&str> = sub_deps
                                            .iter()
                                            .map(String::as_str)
                                            .filter(|&sf| {
                                                sf != file.rel_path
                                                    && js_file_defined_fns
                                                        .get(sf)
                                                        .is_some_and(|s| s.contains(leaf))
                                            })
                                            .collect();
                                        if !sub_hits.is_empty() && sub_hits.len() <= 4 {
                                            for sf in sub_hits {
                                                let slot = synthesized
                                                    .entry((file.rel_path.clone(), sf.to_string()))
                                                    .or_insert_with(|| {
                                                        (
                                                            false,
                                                            BTreeSet::new(),
                                                            BTreeSet::new(),
                                                            None,
                                                        )
                                                    });
                                                slot.0 = true;
                                                slot.1.insert(leaf.to_string());
                                                if call.line > 0 {
                                                    slot.2.insert(call.line);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // JS/TS router / event / http.createServer handler registrations (file-scoped)
            for b in &entry.rust_js_meta.indirect_bindings {
                if b.field_or_table.starts_with("route:") || b.field_or_table.starts_with("http:") {
                    let targets = resolve_rust_js_handler_files(
                        &file.rel_path,
                        &b.target_fn,
                        import_outgoing,
                        &js_file_defined_fns,
                        |name| js_exported_by_name.get(name).cloned().unwrap_or_default(),
                    );
                    for tf in targets {
                        if tf == file.rel_path {
                            continue;
                        }
                        let slot = synthesized
                            .entry((file.rel_path.clone(), tf.to_string()))
                            .or_insert_with(|| (false, BTreeSet::new(), BTreeSet::new(), None));
                        slot.1.insert(b.target_fn.clone());
                        if b.line > 0 {
                            slot.2.insert(b.line);
                        }
                    }
                }
            }
            // JS/TS object dispatch table indirect calls (`handlers[action](...)`)
            for ic in &entry.rust_js_meta.indirect_calls {
                if ic.field_or_table.starts_with("route:") || ic.field_or_table.starts_with("http:")
                {
                    continue;
                }
                if let Some(targets) = js_global_table_bindings.get(ic.field_or_table.as_str()) {
                    for &(tf, tfn) in targets {
                        if tf == file.rel_path {
                            continue;
                        }
                        let slot = synthesized
                            .entry((file.rel_path.clone(), tf.to_string()))
                            .or_insert_with(|| (false, BTreeSet::new(), BTreeSet::new(), None));
                        slot.1.insert(tfn.to_string());
                        if ic.line > 0 {
                            slot.2.insert(ic.line);
                        }
                    }
                }
            }
        }
    }

    synthesized
        .into_iter()
        .map(|((from, to), (has_direct, syms, lines, guard))| {
            (
                from,
                to,
                !has_direct,
                syms.into_iter().collect(),
                lines.into_iter().collect(),
                guard,
            )
        })
        .collect()
}

/// Resolve a Rust or JS/TS handler function name referenced inside `caller_file` to its defining
/// file(s), prioritizing same-file -> directly imported files -> unique global exported definitions.
fn resolve_rust_js_handler_files<'a, F>(
    caller_file: &'a str,
    target_fn: &str,
    import_outgoing: &'a BTreeMap<String, BTreeSet<String>>,
    file_defined_fns: &'a BTreeMap<&'a str, BTreeSet<&'a str>>,
    global_exported: F,
) -> Vec<&'a str>
where
    F: Fn(&str) -> Vec<&'a str>,
{
    if file_defined_fns
        .get(caller_file)
        .is_some_and(|s| s.contains(target_fn))
    {
        return vec![caller_file];
    }
    if let Some(deps) = import_outgoing.get(caller_file) {
        let mut hits = Vec::new();
        for dep in deps {
            if file_defined_fns
                .get(dep.as_str())
                .is_some_and(|s| s.contains(target_fn))
            {
                hits.push(dep.as_str());
            }
        }
        if !hits.is_empty() {
            return hits;
        }
    }
    let global = global_exported(target_fn);
    if global.len() <= 4 {
        global
    } else {
        Vec::new()
    }
}

/// Augment [`CallGraphIndex`] with C/Rust function-like macro call expansions and P1-A indirect
/// function-pointer / dispatch-table / vtable / trait / router call edges across C, Rust, and JS/TS.
fn augment_call_graph_with_c_macros_and_indirect_calls<'a>(
    graph: &'a CodeGraph,
    funcs: &[&'a FunctionSummary],
    by_file_name: &BTreeMap<(&'a str, &'a str), Vec<usize>>,
    by_name: &BTreeMap<&'a str, Vec<usize>>,
    outgoing: &mut BTreeMap<usize, Vec<ResolvedCallEdge>>,
    incoming: &mut BTreeMap<usize, Vec<ResolvedCallEdge>>,
) {
    let mut c_macros: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut rust_macros: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut rust_trait_impls: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut any_c = false;
    let mut any_rust_js = false;
    for (rel, entry) in &graph.file_cache {
        if is_c_family_lang(entry.language) {
            any_c = true;
            for mc in &entry.c_meta.macros {
                let slot = c_macros.entry(mc.name.as_str()).or_default();
                for c in &mc.callees {
                    if !slot.contains(&c.as_str()) {
                        slot.push(c.as_str());
                    }
                }
            }
        } else if entry.language == Language::Rust {
            if !entry.rust_js_meta.is_empty() {
                any_rust_js = true;
            }
            if !is_test_path(rel) {
                for mc in &entry.rust_js_meta.macros {
                    let slot = rust_macros.entry(mc.name.as_str()).or_default();
                    for c in &mc.callees {
                        if !slot.contains(&c.as_str()) {
                            slot.push(c.as_str());
                        }
                    }
                }
                for ti in &entry.rust_js_meta.trait_impls {
                    let slot = rust_trait_impls.entry(ti.method_name.as_str()).or_default();
                    let pair = (rel.as_str(), ti.method_name.as_str());
                    if !slot.contains(&pair) {
                        slot.push(pair);
                    }
                }
            }
        } else if is_js_like_lang(entry.language) && !entry.rust_js_meta.is_empty() {
            any_rust_js = true;
        }
    }
    if !any_c && !any_rust_js {
        return;
    }

    let indirect_bindings = if any_c {
        resolve_c_indirect_bindings(&graph.file_cache, None)
    } else {
        BTreeMap::new()
    };

    let add_edge = |outgoing: &mut BTreeMap<usize, Vec<ResolvedCallEdge>>,
                    incoming: &mut BTreeMap<usize, Vec<ResolvedCallEdge>>,
                    caller_idx: usize,
                    callee_idx: usize,
                    call_line: usize,
                    arg_param_indices: Vec<(usize, usize)>,
                    source_tainted_args: Vec<usize>,
                    confidence: FlowConfidence,
                    indirect: bool| {
        if caller_idx == callee_idx {
            return;
        }
        let already = outgoing
            .get(&caller_idx)
            .is_some_and(|list| list.iter().any(|e| e.callee_idx == callee_idx));
        if already {
            return;
        }
        let edge = ResolvedCallEdge {
            caller_idx,
            callee_idx,
            call_line,
            arg_param_indices,
            source_tainted_args,
            confidence,
            indirect,
        };
        outgoing.entry(caller_idx).or_default().push(edge.clone());
        incoming.entry(callee_idx).or_default().push(edge);
    };

    // 1. Macro-expanded calls for C/C++ and Rust functions
    if !c_macros.is_empty() || !rust_macros.is_empty() {
        for (caller_idx, caller) in funcs.iter().enumerate() {
            let Some(entry) = graph.file_cache.get(&caller.file) else {
                continue;
            };
            let macros_map = if is_c_family_lang(entry.language) {
                &c_macros
            } else if entry.language == Language::Rust {
                &rust_macros
            } else {
                continue;
            };
            if macros_map.is_empty() {
                continue;
            }
            for call in &caller.calls {
                let (_, leaf) = split_callee_qualifier(&call.callee);
                if !macros_map.contains_key(leaf) {
                    continue;
                }
                for expanded in expand_c_macro_callees(leaf, macros_map) {
                    if let Some(intra) = by_file_name.get(&(caller.file.as_str(), expanded)) {
                        for &callee_idx in intra {
                            add_edge(
                                outgoing,
                                incoming,
                                caller_idx,
                                callee_idx,
                                call.line,
                                call.arg_param_indices.clone(),
                                call.source_tainted_args.clone(),
                                FlowConfidence::Summary,
                                false,
                            );
                        }
                    } else if let Some(cands) = by_name.get(expanded) {
                        let exported_cands: Vec<usize> = cands
                            .iter()
                            .copied()
                            .filter(|&idx| {
                                funcs[idx].exported
                                    && !is_test_path(&funcs[idx].file)
                                    && !is_compat_or_vendor_path(&funcs[idx].file)
                                    && !is_cfg_test_guard(funcs[idx].guard.as_deref())
                            })
                            .collect();
                        if !exported_cands.is_empty() && exported_cands.len() <= 8 {
                            for callee_idx in exported_cands {
                                add_edge(
                                    outgoing,
                                    incoming,
                                    caller_idx,
                                    callee_idx,
                                    call.line,
                                    call.arg_param_indices.clone(),
                                    call.source_tainted_args.clone(),
                                    FlowConfidence::Summary,
                                    false,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. P1-A indirect fn-pointer / dispatch-table / vtable call edges for C/C++
    if !indirect_bindings.is_empty() {
        for (rel, entry) in &graph.file_cache {
            if !is_c_family_lang(entry.language) || entry.c_meta.indirect_calls.is_empty() {
                continue;
            }
            for ic in &entry.c_meta.indirect_calls {
                let Some(caller_indices) =
                    by_file_name.get(&(rel.as_str(), ic.caller_fn.as_str()))
                else {
                    continue;
                };
                let Some(targets) = indirect_bindings.get(&ic.field_or_table) else {
                    continue;
                };
                for &caller_idx in caller_indices {
                    for (t_file, t_fn) in targets {
                        if let Some(callee_indices) =
                            by_file_name.get(&(t_file.as_str(), t_fn.as_str()))
                        {
                            for &callee_idx in callee_indices {
                                add_edge(
                                    outgoing,
                                    incoming,
                                    caller_idx,
                                    callee_idx,
                                    ic.line,
                                    Vec::new(),
                                    Vec::new(),
                                    FlowConfidence::Heuristic,
                                    true,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Rust `impl Trait for Type` dynamic dispatch in CallGraphIndex
    if !rust_trait_impls.is_empty() {
        for (caller_idx, caller) in funcs.iter().enumerate() {
            let Some(entry) = graph.file_cache.get(&caller.file) else {
                continue;
            };
            if entry.language != Language::Rust {
                continue;
            }
            for call in &caller.calls {
                let (qual_opt, leaf) = split_callee_qualifier(&call.callee);
                if !(call.callee.contains('.') || qual_opt.is_none()) {
                    continue;
                }
                if by_file_name.contains_key(&(caller.file.as_str(), leaf)) {
                    continue;
                }
                let Some(targets) = rust_trait_impls.get(leaf) else {
                    continue;
                };
                if targets.len() > 12 {
                    continue;
                }
                for &(t_file, t_method) in targets {
                    if let Some(callee_indices) = by_file_name.get(&(t_file, t_method)) {
                        for &callee_idx in callee_indices {
                            add_edge(
                                outgoing,
                                incoming,
                                caller_idx,
                                callee_idx,
                                call.line,
                                call.arg_param_indices.clone(),
                                call.source_tainted_args.clone(),
                                FlowConfidence::Heuristic,
                                true,
                            );
                        }
                    }
                }
            }
        }
    }

    // 4. Rust & JS/TS indirect dispatch-table and router/event call edges in CallGraphIndex
    if any_rust_js {
        // Build global table -> target_fn names for non-route tables, plus file-scoped bindings for `route:`/`http:`.
        let mut global_tables: BTreeMap<(bool, &str), BTreeSet<&str>> = BTreeMap::new();
        for entry in graph.file_cache.values() {
            let is_rust = entry.language == Language::Rust;
            if !is_rust && !is_js_like_lang(entry.language) {
                continue;
            }
            for b in &entry.rust_js_meta.indirect_bindings {
                if !b.field_or_table.starts_with("route:") && !b.field_or_table.starts_with("http:")
                {
                    global_tables
                        .entry((is_rust, b.field_or_table.as_str()))
                        .or_default()
                        .insert(b.target_fn.as_str());
                }
            }
        }

        for (rel, entry) in &graph.file_cache {
            let is_rust = entry.language == Language::Rust;
            if !is_rust && !is_js_like_lang(entry.language) {
                continue;
            }
            for ic in &entry.rust_js_meta.indirect_calls {
                let Some(caller_indices) =
                    by_file_name.get(&(rel.as_str(), ic.caller_fn.as_str()))
                else {
                    continue;
                };
                let mut target_fn_names: Vec<&str> = Vec::new();
                if ic.field_or_table.starts_with("route:") || ic.field_or_table.starts_with("http:")
                {
                    for b in &entry.rust_js_meta.indirect_bindings {
                        if b.field_or_table == ic.field_or_table {
                            target_fn_names.push(b.target_fn.as_str());
                        }
                    }
                } else if let Some(names) = global_tables.get(&(is_rust, ic.field_or_table.as_str()))
                {
                    target_fn_names.extend(names.iter().copied());
                }

                for &caller_idx in caller_indices {
                    for t_fn in &target_fn_names {
                        if let Some(local_hits) = by_file_name.get(&(rel.as_str(), *t_fn)) {
                            for &callee_idx in local_hits {
                                add_edge(
                                    outgoing,
                                    incoming,
                                    caller_idx,
                                    callee_idx,
                                    ic.line,
                                    Vec::new(),
                                    Vec::new(),
                                    FlowConfidence::Heuristic,
                                    true,
                                );
                            }
                        } else if let Some(cands) = by_name.get(*t_fn) {
                            let matched: Vec<usize> = cands
                                .iter()
                                .copied()
                                .filter(|&idx| {
                                    funcs[idx].exported
                                        && !is_test_path(&funcs[idx].file)
                                        && !is_cfg_test_guard(funcs[idx].guard.as_deref())
                                        && graph.file_cache.get(&funcs[idx].file).is_some_and(|c| {
                                            (is_rust && c.language == Language::Rust)
                                                || (!is_rust && is_js_like_lang(c.language))
                                        })
                                })
                                .collect();
                            if !matched.is_empty() && matched.len() <= 8 {
                                for callee_idx in matched {
                                    add_edge(
                                        outgoing,
                                        incoming,
                                        caller_idx,
                                        callee_idx,
                                        ic.line,
                                        Vec::new(),
                                        Vec::new(),
                                        FlowConfidence::Heuristic,
                                        true,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_callee_targets(
    graph: &CodeGraph,
    funcs: &[&FunctionSummary],
    by_file_name: &BTreeMap<(&str, &str), Vec<usize>>,
    by_name: &BTreeMap<&str, Vec<usize>>,
    direct_targets: &BTreeMap<&str, BTreeSet<&str>>,
    symbol_targets: &BTreeMap<(&str, &str), BTreeSet<&str>>,
    lang_by_file: &BTreeMap<&str, Language>,
    caller_file: &str,
    caller_lang: Option<Language>,
    qual_opt: Option<&str>,
    leaf_name: &str,
) -> Vec<(usize, FlowConfidence)> {
    // Priority 1: Intra-file function/method definition.
    let allow_intra = match qual_opt {
        None => true,
        Some(q) => {
            !is_stdlib_or_external_qualifier(q)
                && graph
                    .file_cache
                    .get(caller_file)
                    .is_some_and(|c| c.scanned.definitions.iter().any(|d| d.name == q))
        }
    };
    if allow_intra {
        if let Some(indices) = by_file_name.get(&(caller_file, leaf_name)) {
            return indices
                .iter()
                .map(|&idx| (idx, FlowConfidence::Summary))
                .collect();
        }
    }

    if let Some(q) = qual_opt {
        if is_stdlib_or_external_qualifier(q)
            && !graph.symbols.contains_key(q)
            && !direct_targets
                .get(caller_file)
                .is_some_and(|ts| ts.iter().any(|tf| file_matches_module_qualifier(tf, q)))
        {
            return Vec::new();
        }
    }

    // Priority 2: Explicit imported symbol edge (1-hop or 2-hop via barrel/re-export module).
    if let Some(sym_files) = symbol_targets.get(&(caller_file, leaf_name)) {
        let mut out = Vec::new();
        for &tf in sym_files {
            if let Some(indices) = by_file_name.get(&(tf, leaf_name)) {
                for &idx in indices {
                    out.push((idx, FlowConfidence::Summary));
                }
            } else if let Some(hop2_files) = direct_targets.get(tf) {
                for &tf2 in hop2_files {
                    if let Some(indices) = by_file_name.get(&(tf2, leaf_name)) {
                        for &idx in indices {
                            out.push((idx, FlowConfidence::Summary));
                        }
                    }
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Priority 3: Direct (and 2-hop barrel) outgoing dependency files of `caller_file`.
    if let Some(dep_files) = direct_targets.get(caller_file) {
        let mut qual_matched = Vec::new();
        let mut any_matched = Vec::new();
        for &tf in dep_files {
            if let Some(indices) = by_file_name.get(&(tf, leaf_name)) {
                let q_ok = qual_opt.is_some_and(|q| {
                    file_matches_module_qualifier(tf, q)
                        || graph
                            .file_cache
                            .get(tf)
                            .is_some_and(|c| c.scanned.definitions.iter().any(|d| d.name == q))
                });
                for &idx in indices {
                    if q_ok {
                        qual_matched.push((idx, FlowConfidence::Summary));
                    }
                    any_matched.push((idx, FlowConfidence::Summary));
                }
            }
        }
        if !qual_matched.is_empty() {
            return qual_matched;
        }
        if qual_opt.is_none() && !any_matched.is_empty() {
            return any_matched;
        }
        if !any_matched.is_empty() {
            return any_matched;
        }

        // 2-hop re-export check (e.g. `src/main.rs` -> `src/lib.rs` -> `src/query.rs`).
        let mut hop2_matches = Vec::new();
        for &tf in dep_files {
            let is_reexporter = graph
                .file_cache
                .get(tf)
                .is_some_and(|c| {
                    c.scanned.exports.iter().any(|e| e == leaf_name)
                        || matches!(
                            tf.rsplit('/').next(),
                            Some("lib.rs" | "mod.rs" | "__init__.py")
                        )
                        || tf
                            .rsplit('/')
                            .next()
                            .is_some_and(|n| n.starts_with("index."))
                });
            if !is_reexporter {
                continue;
            }
            if let Some(hop2_files) = direct_targets.get(tf) {
                for &tf2 in hop2_files {
                    if let Some(indices) = by_file_name.get(&(tf2, leaf_name)) {
                        for &idx in indices {
                            hop2_matches.push((idx, FlowConfidence::Summary));
                        }
                    }
                }
            }
        }
        if !hop2_matches.is_empty() {
            return hop2_matches;
        }
    }

    // Priority 3.5: Same-directory / same-package sibling files (Go, Java, Kotlin, Scala, C#, Swift, C/C++).
    if let Some(lang) = caller_lang {
        if matches!(
            lang,
            Language::Go
                | Language::Java
                | Language::Kotlin
                | Language::Scala
                | Language::CSharp
                | Language::Swift
                | Language::C
                | Language::Cpp
                | Language::ObjC
        ) {
            let caller_dir = parent_dir_of(caller_file);
            if let Some(candidates) = by_name.get(leaf_name) {
                let same_pkg: Vec<(usize, FlowConfidence)> = candidates
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        let f = funcs[idx];
                        f.file != caller_file
                            && (!is_c_family_lang(lang) || f.exported)
                            && parent_dir_of(&f.file) == caller_dir
                            && lang_by_file.get(f.file.as_str()) == Some(&lang)
                    })
                    .map(|idx| (idx, FlowConfidence::Summary))
                    .collect();
                if !same_pkg.is_empty() {
                    return same_pkg;
                }
            }
        }
    }

    // Priority 3.75: Cross-TU C/C++/ObjC exported function definitions across the repository
    // (preferring non-test, non-compat definitions and strictly skipping `static` functions in other TUs).
    if caller_lang.is_some_and(is_c_family_lang) {
        if let Some(candidates) = by_name.get(leaf_name) {
            let caller_is_test = is_test_path(caller_file);
            let eligible: Vec<usize> = candidates
                .iter()
                .copied()
                .filter(|&idx| {
                    let f = funcs[idx];
                    f.file != caller_file
                        && f.exported
                        && lang_by_file.get(f.file.as_str()).copied().is_some_and(is_c_family_lang)
                        && (caller_is_test || !is_test_path(&f.file))
                })
                .collect();
            let non_compat: Vec<usize> = eligible
                .iter()
                .copied()
                .filter(|&idx| !is_compat_or_vendor_path(&funcs[idx].file))
                .collect();
            let chosen = if !non_compat.is_empty() {
                non_compat
            } else {
                eligible
            };
            if !chosen.is_empty() && chosen.len() <= 8 {
                return chosen
                    .into_iter()
                    .map(|idx| (idx, FlowConfidence::Summary))
                    .collect();
            }
        }
    }

    // Priority 4: Unique global exported function fallback (`FlowConfidence::Heuristic`).
    if let Some(candidates) = by_name.get(leaf_name) {
        if candidates.len() == 1 {
            let only_idx = candidates[0];
            let target_fn = funcs[only_idx];
            if !target_fn.exported {
                return Vec::new();
            }
            let is_exported = graph.symbols.get(leaf_name).is_some_and(|entry| {
                entry
                    .definitions
                    .iter()
                    .any(|d| d.file == target_fn.file && d.exported)
            });
            if is_exported {
                return vec![(only_idx, FlowConfidence::Heuristic)];
            }
        }
    }

    Vec::new()
}

fn propagate_wrapper_sinks(
    cg: &CallGraphIndex<'_>,
    filter_kind: Option<SinkKind>,
    max_depth: usize,
) -> Vec<WrapperSink> {
    #[derive(Clone)]
    struct SeedReach {
        kind: SinkKind,
        api: String,
        confidence: FlowConfidence,
        hop: usize,
        via: Vec<String>,
        sink_file: String,
        sink_function: Option<String>,
        sink_line: usize,
    }

    let mut best: BTreeMap<(usize, SinkKind), SeedReach> = BTreeMap::new();
    let mut frontier: Vec<(usize, SeedReach)> = Vec::new();

    // Seed with functions directly owning concrete `SinkSite`s.
    for (fn_idx, f) in cg.funcs.iter().enumerate() {
        let mut per_kind: BTreeMap<SinkKind, &SinkSite> = BTreeMap::new();
        for sink in &f.sinks {
            if let Some(want) = filter_kind {
                if sink.kind != want {
                    continue;
                }
            }
            per_kind.entry(sink.kind).or_insert(sink);
        }
        for (kind, sink) in per_kind {
            let seed = SeedReach {
                kind,
                api: sink.api.clone(),
                confidence: sink.confidence,
                hop: 0,
                via: vec![f.name.clone()],
                sink_file: sink.file.clone(),
                sink_function: sink.function.clone(),
                sink_line: sink.line,
            };
            frontier.push((fn_idx, seed));
        }
    }

    for _depth in 0..max_depth {
        if frontier.is_empty() {
            break;
        }
        let mut next_frontier: Vec<(usize, SeedReach)> = Vec::new();
        for (callee_idx, reach) in &frontier {
            let Some(in_edges) = cg.incoming.get(callee_idx) else {
                continue;
            };
            for edge in in_edges {
                if edge.caller_idx == *callee_idx {
                    continue;
                }
                let next_hop = reach.hop + 1;
                let composed_conf = FlowConfidence::Summary
                    .compose(reach.confidence)
                    .compose(edge.confidence);

                let key = (edge.caller_idx, reach.kind);
                if best.contains_key(&key) {
                    continue;
                }
                let caller_fn = cg.funcs[edge.caller_idx];
                let next_reach = SeedReach {
                    kind: reach.kind,
                    api: reach.api.clone(),
                    confidence: composed_conf,
                    hop: next_hop,
                    via: reach.via.clone(),
                    sink_file: reach.sink_file.clone(),
                    sink_function: reach.sink_function.clone(),
                    sink_line: reach.sink_line,
                };
                best.insert(key, next_reach.clone());

                let mut deeper_via = vec![caller_fn.name.clone()];
                deeper_via.extend(reach.via.iter().cloned());
                let mut for_parent = next_reach;
                for_parent.via = deeper_via;
                next_frontier.push((edge.caller_idx, for_parent));
            }
        }
        frontier = next_frontier;
    }

    best.into_iter()
        .map(|((fn_idx, _), r)| {
            let f = cg.funcs[fn_idx];
            WrapperSink {
                file: f.file.clone(),
                function: f.name.clone(),
                line: f.line,
                kind: r.kind,
                api: r.api,
                confidence: r.confidence,
                hop: r.hop,
                via: r.via,
                sink_file: r.sink_file,
                sink_function: r.sink_function,
                sink_line: r.sink_line,
            }
        })
        .collect()
}

fn append_helper_callee_sources(
    cg: &CallGraphIndex<'_>,
    caller_idx: usize,
    before_line: usize,
    hop: usize,
    caller_chain: &[String],
    base_conf: FlowConfidence,
    sources: &mut Vec<DataflowBoundary>,
) {
    let Some(out_edges) = cg.outgoing.get(&caller_idx) else {
        return;
    };
    for out_edge in out_edges {
        if out_edge.call_line > before_line || out_edge.callee_idx == caller_idx {
            continue;
        }
        let helper_fn = cg.funcs[out_edge.callee_idx];
        for site in &helper_fn.sinks {
            if site.kind.is_source() {
                let mut via = caller_chain.to_vec();
                via.push(helper_fn.name.clone());
                sources.push(DataflowBoundary {
                    file: site.file.clone(),
                    function: site.function.clone(),
                    line: site.line,
                    kind: site.kind.as_str().to_string(),
                    api: site.api.clone(),
                    detail: site.detail.clone(),
                    hop,
                    via,
                    confidence: base_conf
                        .compose(out_edge.confidence)
                        .compose(site.confidence),
                });
            }
        }
    }
}

fn boundary_conf_rank(c: FlowConfidence) -> u8 {
    match c {
        FlowConfidence::Direct => 0,
        FlowConfidence::Summary => 1,
        FlowConfidence::Heuristic => 2,
    }
}

fn dedup_boundaries(items: &mut Vec<DataflowBoundary>) {
    items.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.api.cmp(&b.api))
            .then_with(|| a.hop.cmp(&b.hop))
            .then_with(|| boundary_conf_rank(a.confidence).cmp(&boundary_conf_rank(b.confidence)))
    });
    items.dedup_by(|a, b| {
        a.file == b.file && a.line == b.line && a.kind == b.kind && a.api == b.api
    });
    items.sort_by(|a, b| {
        a.hop
            .cmp(&b.hop)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.api.cmp(&b.api))
    });
}

/// Serialize an [`OversizedFileReport`] into a compact JSON object.
pub fn oversized_file_report_to_json(r: &OversizedFileReport) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("file".to_string(), JsonVal::from(r.file.as_str()));
    m.insert("sizeBytes".to_string(), JsonVal::from(r.size_bytes));
    m.insert("limitBytes".to_string(), JsonVal::from(r.limit_bytes));
    m.insert("lines".to_string(), JsonVal::from(r.lines));
    m.insert(
        "classification".to_string(),
        JsonVal::from(r.classification.as_str()),
    );
    m.insert("codeBytes".to_string(), JsonVal::from(r.code_bytes));
    m.insert("dataBytes".to_string(), JsonVal::from(r.data_bytes));
    m.insert("codePct".to_string(), JsonVal::from(r.code_pct as u64));
    m.insert("dataPct".to_string(), JsonVal::from(r.data_pct as u64));
    m.insert("reason".to_string(), JsonVal::from(r.reason.as_str()));
    m.insert("hint".to_string(), JsonVal::from(r.hint.as_str()));
    JsonVal::Obj(m)
}

fn parse_oversized_file_report(val: &JsonVal) -> Option<OversizedFileReport> {
    let obj = val.as_obj()?;
    let raw_file = obj.get("file")?.as_str()?;
    let file = normalize_rel_path(raw_file).ok()?;
    Some(OversizedFileReport {
        file,
        size_bytes: obj.get("sizeBytes").and_then(JsonVal::as_u64).unwrap_or(0),
        limit_bytes: obj.get("limitBytes").and_then(JsonVal::as_u64).unwrap_or(0),
        lines: obj.get("lines").and_then(JsonVal::as_usize).unwrap_or(0),
        classification: obj
            .get("classification")
            .and_then(JsonVal::as_str)
            .unwrap_or("pure-code")
            .to_string(),
        code_bytes: obj.get("codeBytes").and_then(JsonVal::as_u64).unwrap_or(0),
        data_bytes: obj.get("dataBytes").and_then(JsonVal::as_u64).unwrap_or(0),
        code_pct: obj
            .get("codePct")
            .and_then(JsonVal::as_u64)
            .unwrap_or(0)
            .min(100) as u8,
        data_pct: obj
            .get("dataPct")
            .and_then(JsonVal::as_u64)
            .unwrap_or(0)
            .min(100) as u8,
        reason: obj
            .get("reason")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string(),
        hint: obj
            .get("hint")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string(),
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
                guard: None,
                compiled: None,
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
                guard: None,
                has_calls: false,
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
        let cache_file = tmp.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME);
        assert!(graph_file.is_file());
        assert!(cache_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&graph_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let cache_mode = fs::symlink_metadata(&cache_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(cache_mode, 0o600);
        }

        // Verify `.crew/graph.json` is lean (omits inline `fileCache` and `symbols`) while
        // `.crew/graph-cache.json` holds `fileCache` and hydrates `symbols` seamlessly.
        let persisted_graph_val =
            parse_json(&fs::read_to_string(&graph_file).unwrap()).expect("parse lean graph.json");
        let graph_obj = persisted_graph_val.as_obj().unwrap();
        assert!(!graph_obj.contains_key("fileCache"));
        assert!(!graph_obj.contains_key("symbols"));
        assert_eq!(
            graph_obj.get("cachePath").and_then(JsonVal::as_str),
            Some(GRAPH_CACHE_REL_PATH)
        );
        let persisted_cache_val =
            parse_json(&fs::read_to_string(&cache_file).unwrap()).expect("parse graph-cache.json");
        assert_eq!(
            persisted_cache_val.get("schema").and_then(JsonVal::as_str),
            Some(GRAPH_CACHE_SCHEMA)
        );
        assert!(persisted_cache_val
            .get("fileCache")
            .and_then(JsonVal::as_obj)
            .is_some_and(|m| m.len() == 4));

        // Loading via `load_or_build` hydrates `file_cache` and `symbols` from sibling cache.
        let loaded = load_or_build(&tmp, false).expect("load_or_build hydrates sibling cache");
        assert_eq!(loaded.file_cache.len(), 4);
        assert!(loaded.symbols.contains_key("runA"));
        assert!(loaded.symbols.contains_key("leafVal"));
        assert_eq!(loaded.stats.symbol_count, g1.stats.symbol_count);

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
                jobs: None,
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
        fs::remove_file(tmp.join(GRAPH_DIR_NAME).join(GRAPH_FILE_NAME)).unwrap();

        // Real `.crew` directory with symlinked `graph-cache.json` rejected on both build & load
        symlink(
            &victim,
            tmp.join(GRAPH_DIR_NAME).join(GRAPH_CACHE_FILE_NAME),
        )
        .unwrap();
        let err_cache_build = build_and_persist(&tmp, BuildOptions::default()).unwrap_err();
        assert!(matches!(
            err_cache_build,
            GraphError::Walk(WalkError::SymlinkRefused(_))
        ));
        let err_cache_load =
            load_or_refresh_with_options(&tmp, false, false, None, false).unwrap_err();
        assert!(matches!(
            err_cache_load,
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

    #[test]
    fn phase6_stores_wrappers_3hop_dataflow_cycles_and_legacy_cache_compat() {
        let tmp = make_unique_temp_dir("phase6-dataflow");
        let src_dir = tmp.join("src");
        fs::create_dir_all(&src_dir).unwrap();

        // 3-hop TypeScript pipeline + recursive cycle function:
        // handler(req) -> transform(data) -> persist(payload) -> { fs.writeFileSync, memCache.set }
        fs::write(
            src_dir.join("handler.ts"),
            "import { transform } from './transform';\nexport function handler(req: string) {\n  const token = process.env.AUTH_TOKEN;\n  const _ = token;\n  const next = transform(req);\n  return next;\n}\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("transform.ts"),
            "import { persist, recursiveSpin } from './persist';\nexport function transform(data: string) {\n  const normalized = data;\n  recursiveSpin(normalized);\n  return persist(normalized);\n}\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("persist.ts"),
            "// fs.writeFileSync('commented.txt', 'ignore');\nimport fs from 'node:fs';\nconst memCache = new Map<string, string>();\nexport function recursiveSpin(x: string): string {\n  if (!x) return x;\n  return recursiveSpin(x);\n}\nexport function persist(payload: string) {\n  memCache.set('latest', payload);\n  fs.writeFileSync('out.json', payload);\n}\n",
        )
        .unwrap();

        let g1 = build_and_persist(&tmp, BuildOptions::default()).expect("build phase6 fixture");
        assert_eq!(g1.stats.rescanned, 3);
        assert_eq!(g1.stats.cache_hits, 0);

        // 1. Warm incremental build reuses cached `functions` and `sinks` with 0 rescans.
        let g2 = build_and_persist(&tmp, BuildOptions::default()).expect("warm phase6 rebuild");
        assert_eq!(g2.stats.cache_hits, 3);
        assert_eq!(g2.stats.rescanned, 0);

        // 2. `query_stores` direct + transitive wrapper propagation.
        let stores_all = g2.query_stores(Some(SinkKind::DiskWrite), None, true);
        assert_eq!(stores_all.sinks.len(), 1);
        assert_eq!(stores_all.sinks[0].file, "src/persist.ts");
        assert_eq!(stores_all.sinks[0].function.as_deref(), Some("persist"));
        assert_eq!(stores_all.sinks[0].confidence, FlowConfidence::Direct);

        let tr_wrap = stores_all
            .wrappers
            .iter()
            .find(|w| w.function == "transform")
            .expect("transform wrapper");
        assert_eq!(tr_wrap.hop, 1);
        assert_eq!(tr_wrap.via, vec!["persist"]);
        assert_eq!(tr_wrap.confidence, FlowConfidence::Summary);

        let h_wrap = stores_all
            .wrappers
            .iter()
            .find(|w| w.function == "handler")
            .expect("handler 2-hop wrapper");
        assert_eq!(h_wrap.hop, 2);
        assert_eq!(h_wrap.via, vec!["transform", "persist"]);
        assert_eq!(h_wrap.confidence, FlowConfidence::Summary);

        let direct_only = g2.query_stores(Some(SinkKind::DiskWrite), None, false);
        assert_eq!(direct_only.sinks.len(), 1);
        assert!(direct_only.wrappers.is_empty());

        // 3. Forward (`out`) trace from `handler` reaches `transform` (hop 1), `persist` (hop 2),
        //    and terminal `disk-write` + `memory-store` sinks without hanging on `recursiveSpin`.
        let fwd = g2.trace_dataflow("handler", None, FlowDirection::Out, 5);
        assert!(fwd.found);
        assert_eq!(fwd.origins.len(), 1);
        assert!(fwd
            .forward
            .iter()
            .any(|h| h.function == "transform" && h.hop == 1 && h.via == vec!["handler"]));
        assert!(fwd.forward.iter().any(|h| {
            h.function == "persist"
                && h.hop == 2
                && h.via == vec!["handler", "transform"]
                && h.confidence == FlowConfidence::Summary
        }));
        assert!(fwd.sinks.iter().any(|s| {
            s.kind == "disk-write"
                && s.hop == 2
                && s.via == vec!["handler", "transform", "persist"]
                && s.confidence == FlowConfidence::Summary
        }));
        assert!(fwd.sinks.iter().any(|s| {
            s.kind == "memory-store"
                && s.hop == 2
                && s.via == vec!["handler", "transform", "persist"]
        }));

        // 4. Backward (`in`) trace from `persist` reaches `transform` (hop 1), `handler` (hop 2),
        //    and `env-read` (`process.env`) + `entrypoint` sources.
        let bwd = g2.trace_dataflow("persist", None, FlowDirection::In, 5);
        assert!(bwd.found);
        assert!(bwd
            .backward
            .iter()
            .any(|h| h.function == "transform" && h.hop == 1 && h.via == vec!["persist"]));
        assert!(bwd.backward.iter().any(|h| {
            h.function == "handler" && h.hop == 2 && h.via == vec!["persist", "transform"]
        }));
        assert!(bwd
            .sources
            .iter()
            .any(|s| s.kind == "env-read" && s.api == "process.env" && s.hop == 2));
        assert!(bwd
            .sources
            .iter()
            .any(|s| s.kind == "entrypoint" && s.api == "handler" && s.hop == 2));

        // 5. Legacy v1 `graph.json` without `functions` / `sinks` loads cleanly and defaults to empty.
        let legacy_json = r#"{
            "schema": "crew.code-graph.v1",
            "nodes": [{"id":"src/persist.ts","file":"src/persist.ts","language":"typescript"}],
            "edges": [],
            "fileCache": {
                "src/persist.ts": {
                    "mtime_secs": 1,
                    "size_bytes": 10,
                    "language": "typescript",
                    "imports": [],
                    "exports": ["persist"],
                    "definitions": [{"name":"persist","kind":"function","line":1,"exported":true}],
                    "references": []
                }
            }
        }"#;
        let legacy_val = parse_json(legacy_json).unwrap();
        let legacy_g = CodeGraph::from_json_val(&legacy_val).expect("load legacy v1");
        assert!(legacy_g.file_cache["src/persist.ts"].functions.is_empty());
        assert!(legacy_g.file_cache["src/persist.ts"].sinks.is_empty());
        assert!(legacy_g.query_stores(None, None, true).sinks.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
