// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::dataflow::{FlowDirection, SinkKind, SinkSite};
use crate::graph::{
    active_flashmob_owner, build_and_persist, diff_graphs, load_or_refresh_with_policy,
    oversized_file_report_to_json, resolve_path_within_root, validate_owner_id,
    write_atomic_within_root, BlastHop, BuildOptions, CodeGraph, DataflowBoundary, DataflowHop,
    DataflowOrigin, EdgeRecord, EdgeRelationFilter, FunctionPathResult, GraphError, PathEdgeStep,
    StalenessReport, TaintLead, WrapperSink, DEFAULT_DATAFLOW_DEPTH, FLASHMOB_OWNER,
    GRAPH_CACHE_REL_PATH, GRAPH_REL_PATH, MAX_DATAFLOW_DEPTH, MAX_GRAPH_READ_BYTES,
};
use crate::json::JsonVal;
use crate::lang::{ImportKind, LocalResolver, SymbolKind};
use crate::matcher::{compile_pattern, match_pattern_in_files, PatternMatch};
use crate::walk::{
    is_test_path, normalize_rel_path, read_regular_file_bounded, validate_root_dir, Language,
    WalkError, WalkLimits,
};

/// Hard default UTF-8 stdout budget for every CLI response (`8 KiB`).
pub const MAX_OUTPUT_BYTES: usize = 8192;

/// Maximum bytes read from `--stdin` for newline-separated file lists (`1 MiB`).
pub const MAX_STDIN_BYTES: usize = 1024 * 1024;

/// Schema identifier emitted by `--json` CLI commands.
pub const QUERY_SCHEMA: &str = "crew.graph-query.v1";

/// Default N-hop traversal depth for `blast-radius`.
pub const DEFAULT_BLAST_DEPTH: usize = 3;

/// Maximum allowed N-hop traversal depth for `blast-radius`.
pub const MAX_BLAST_DEPTH: usize = 64;

/// Default directory prefix depth for `modules` rollups.
pub const DEFAULT_MODULE_LEVEL: usize = 2;

/// Minimum allowed directory prefix depth for `modules` rollups.
pub const MIN_MODULE_LEVEL: usize = 1;

/// Maximum allowed directory prefix depth for `modules` rollups.
pub const MAX_MODULE_LEVEL: usize = 8;

/// Maximum number of JSONL query objects accepted per `batch` invocation.
pub const MAX_BATCH_QUERIES: usize = 256;

/// Default maximum nodes emitted by `export` before bounding.
pub const DEFAULT_EXPORT_MAX_NODES: usize = 100;

/// Default maximum edges emitted by `export` before bounding.
pub const DEFAULT_EXPORT_MAX_EDGES: usize = 300;

/// Supported visual graph export formats for `crew-graph export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Mermaid,
    Dot,
}

impl ExportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            ExportFormat::Mermaid => "mermaid",
            ExportFormat::Dot => "dot",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mermaid" | "mmd" => Some(ExportFormat::Mermaid),
            "dot" | "graphviz" => Some(ExportFormat::Dot),
            _ => None,
        }
    }
}

/// Parsed CLI command variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subcommand {
    Build,
    Deps { files: Vec<String> },
    Rdeps { files: Vec<String> },
    BlastRadius { files: Vec<String> },
    Path { from: String, to: String },
    Outline { file: String },
    Cycles,
    Symbol { name: String },
    Symbols,
    Modules,
    Orphans,
    DeadExports,
    Stats,
    Overlap {
        set_a: Vec<String>,
        set_b: Vec<String>,
    },
    Subgraph { files: Vec<String> },
    Diff { against: String },
    Batch,
    Export {
        format: ExportFormat,
        target: Option<String>,
    },
    Externals {
        file: Option<String>,
        package: Option<String>,
    },
    Unresolved {
        file: Option<String>,
    },
    Stores,
    Dataflow {
        symbol: String,
        file: Option<String>,
    },
    Match {
        pattern: String,
    },
    Taint,
}

impl Subcommand {
    pub fn as_str(&self) -> &'static str {
        match self {
            Subcommand::Build => "build",
            Subcommand::Deps { .. } => "deps",
            Subcommand::Rdeps { .. } => "rdeps",
            Subcommand::BlastRadius { .. } => "blast-radius",
            Subcommand::Path { .. } => "path",
            Subcommand::Outline { .. } => "outline",
            Subcommand::Cycles => "cycles",
            Subcommand::Symbol { .. } => "symbol",
            Subcommand::Symbols => "symbols",
            Subcommand::Modules => "modules",
            Subcommand::Orphans => "orphans",
            Subcommand::DeadExports => "dead-exports",
            Subcommand::Stats => "stats",
            Subcommand::Overlap { .. } => "overlap",
            Subcommand::Subgraph { .. } => "subgraph",
            Subcommand::Diff { .. } => "diff",
            Subcommand::Batch => "batch",
            Subcommand::Export { .. } => "export",
            Subcommand::Externals { .. } => "externals",
            Subcommand::Unresolved { .. } => "unresolved",
            Subcommand::Stores => "stores",
            Subcommand::Dataflow { .. } => "dataflow",
            Subcommand::Match { .. } => "match",
            Subcommand::Taint => "taint",
        }
    }

    /// Returns `true` if this subcommand produces a file-path list suitable for `--paths-only` / `--null`.
    pub fn supports_paths_only(&self) -> bool {
        matches!(
            self,
            Subcommand::Deps { .. }
                | Subcommand::Rdeps { .. }
                | Subcommand::BlastRadius { .. }
                | Subcommand::Path { .. }
                | Subcommand::Cycles
                | Subcommand::Symbol { .. }
                | Subcommand::Symbols
                | Subcommand::Orphans
                | Subcommand::DeadExports
                | Subcommand::Overlap { .. }
                | Subcommand::Subgraph { .. }
                | Subcommand::Externals { .. }
                | Subcommand::Unresolved { .. }
                | Subcommand::Stores
                | Subcommand::Dataflow { .. }
                | Subcommand::Match { .. }
                | Subcommand::Taint
        )
    }

    /// Returns `true` if this subcommand requires per-file scan cache (`file_cache`) or symbol
    /// index hydration from `.crew/graph-cache.json`.
    pub fn needs_cache(&self) -> bool {
        matches!(
            self,
            Subcommand::Outline { .. }
                | Subcommand::Symbol { .. }
                | Subcommand::Symbols
                | Subcommand::Orphans
                | Subcommand::DeadExports
                | Subcommand::Diff { .. }
                | Subcommand::Batch
                | Subcommand::Stores
                | Subcommand::Dataflow { .. }
                | Subcommand::Taint
        )
    }
}

/// Parsed CLI flags and subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    Help,
    Version,
    Run(CliRequest),
}

/// Direction filter for `blast-radius` traversal output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BlastDirection {
    Upstream,
    Downstream,
    #[default]
    Both,
}

impl BlastDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            BlastDirection::Upstream => "upstream",
            BlastDirection::Downstream => "downstream",
            BlastDirection::Both => "both",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "upstream" => Some(BlastDirection::Upstream),
            "downstream" => Some(BlastDirection::Downstream),
            "both" => Some(BlastDirection::Both),
            _ => None,
        }
    }
}

/// Optional query result filters and pagination applied prior to compaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryFilters {
    pub direction: BlastDirection,
    pub relation: EdgeRelationFilter,
    pub lang: Option<Language>,
    pub prefix: Option<String>,
    pub offset: usize,
    pub tests_only: bool,
    pub exclude_tests: bool,
    pub strict: bool,
    pub kind: Option<SymbolKind>,
    pub exported_only: bool,
    pub entrypoints_only: bool,
}

impl QueryFilters {
    fn from_request(req: &CliRequest) -> Self {
        Self {
            direction: req.direction,
            relation: req.relation,
            lang: req.lang,
            prefix: req.prefix.clone(),
            offset: req.offset,
            tests_only: req.tests_only,
            exclude_tests: req.exclude_tests,
            strict: req.strict,
            kind: req.kind,
            exported_only: req.exported_only,
            entrypoints_only: req.entrypoints_only,
        }
    }

    fn has_item_filter(&self) -> bool {
        self.lang.is_some() || self.prefix.is_some() || self.tests_only || self.exclude_tests
    }

    fn matches_file(&self, file: &str, lang_opt: Option<&str>, is_test: bool) -> bool {
        if let Some(want_lang) = self.lang {
            if lang_opt != Some(want_lang.as_str()) {
                return false;
            }
        }
        if let Some(ref pref) = self.prefix {
            let matches_prefix = file == pref.as_str()
                || (file.len() > pref.len()
                    && file.starts_with(pref.as_str())
                    && file.as_bytes()[pref.len()] == b'/');
            if !matches_prefix {
                return false;
            }
        }
        if self.tests_only && !is_test {
            return false;
        }
        if self.exclude_tests && is_test {
            return false;
        }
        true
    }

    fn matches_graph_file(&self, graph: &CodeGraph, file: &str) -> bool {
        match graph.node(file) {
            Some(node) => self.matches_file(file, Some(node.language.as_str()), node.is_test),
            None => {
                let lang = Language::from_path(Path::new(file)).map(Language::as_str);
                self.matches_file(file, lang, is_test_path(file))
            }
        }
    }
}

/// Validated execution parameters for a graph CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliRequest {
    pub command: Subcommand,
    pub root: PathBuf,
    pub top: Option<usize>,
    pub depth: usize,
    pub level: usize,
    pub direction: BlastDirection,
    pub flow_direction: FlowDirection,
    pub relation: EdgeRelationFilter,
    pub sink: Option<SinkKind>,
    pub direct_only: bool,
    pub entrypoints_only: bool,
    pub list: bool,
    pub lang: Option<Language>,
    pub prefix: Option<String>,
    pub file: Option<String>,
    pub kind: Option<SymbolKind>,
    pub exported_only: bool,
    pub strict: bool,
    pub offset: usize,
    pub tests_only: bool,
    pub exclude_tests: bool,
    pub refresh: bool,
    pub stdin: bool,
    pub out: Option<String>,
    pub owner: Option<String>,
    pub respect_owner: bool,
    pub max_file_bytes: Option<u64>,
    pub max_bytes: Option<u64>,
    pub max_files: Option<usize>,
    pub in_blast_radius: Option<String>,
    pub jobs: Option<usize>,
    pub paths_only: bool,
    pub null_delim: bool,
    pub json: bool,
    pub force: bool,
}

/// Errors produced during CLI parsing or query execution.
#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Graph(GraphError),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(msg) => write!(f, "{msg}"),
            CliError::Graph(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<GraphError> for CliError {
    fn from(v: GraphError) -> Self {
        CliError::Graph(v)
    }
}

/// Options controlling `<= 8192`-byte deterministic JSON compaction.
#[derive(Debug, Clone)]
pub struct CompactOptions<'a> {
    pub max_bytes: usize,
    pub top: Option<usize>,
    pub trailing_newline: bool,
    pub resolved_root: Option<&'a Path>,
    pub out_rel_path: Option<&'a str>,
}

impl<'a> Default for CompactOptions<'a> {
    fn default() -> Self {
        Self {
            max_bytes: MAX_OUTPUT_BYTES,
            top: None,
            trailing_newline: true,
            resolved_root: None,
            out_rel_path: None,
        }
    }
}

/// Result of compacting a [`JsonVal`] into the `<= 8192`-byte agent budget.
#[derive(Debug, Clone)]
pub struct CompactedJson {
    pub json: String,
    pub truncated: bool,
    pub omitted: usize,
    pub full_report_path: Option<String>,
}

/// Return concise CLI usage help text.
pub fn help_text() -> &'static str {
    concat!(
        "crew-graph ",
        env!("CARGO_PKG_VERSION"),
        " - Pure-Rust multi-language code dependency graph CLI\n\n",
        "USAGE:\n",
        "  crew-graph <COMMAND> [ARGS] [OPTIONS]\n\n",
        "COMMANDS:\n",
        "  build                        Scan source files and persist .crew/graph.json\n",
        "  deps <file>...               List direct outgoing dependencies of one or more files\n",
        "  rdeps <file>...              List direct incoming dependents of one or more files\n",
        "  blast-radius <file>...       Compute bounded N-hop upstream/downstream impact set\n",
        "  path <from> <to>             Find shortest file or function call path(s) from <from> to <to>\n",
        "  outline <file>               Show cached exports, definitions, and imports for <file>\n",
        "  cycles                       Detect circular dependencies (Tarjan SCC + self-loops)\n",
        "  symbol <name>                Locate definitions, exports, and references for <name>\n",
        "  symbols                      List/search symbols by prefix, file, kind, or export status\n",
        "  modules                      Aggregate directory/module coupling, edges, and module cycles\n",
        "  orphans                      Partition zero-fan-in non-test files into entrypoints and orphans\n",
        "  dead-exports                 Find exported symbols with zero confirmed or cross-file references\n",
        "  stats                        Summarize nodes, edges, languages, cycles, and hotspots\n",
        "  overlap <files> --vs <files> Detect direct/blast-radius collisions between two file sets\n",
        "  subgraph <file>...           Extract bounded neighborhood nodes and inbound/outbound boundary edges\n",
        "  diff --against <path>        Diff current graph against a baseline graph.json snapshot\n",
        "  batch                        Execute up to 256 newline-delimited JSON queries from stdin\n",
        "  export --format <fmt> [tgt]  Export bounded Mermaid flowchart or Graphviz DOT diagram\n",
        "  externals [file]             List external/stdlib package dependencies and importing files\n",
        "  unresolved [file]            List unresolved local/relative import specifiers\n",
        "  stores                       List detected storage/memory/allocation/format/unsafe/eval/XSS/network/process sinks\n",
        "  dataflow <symbol>            Trace forward/backward cross-function dataflow around <symbol>\n",
        "  taint                        Trace attacker-source/entrypoint paths to dangerous C/Rust/JS/TS security sinks\n",
        "  match <pattern>              Read-only token-aware structural search ($VAR / $$$) scoped by graph\n\n",
        "OPTIONS:\n",
        "  --root <dir>                 Project root directory (default: .)\n",
        "  --depth <n>                  Max hop depth for blast-radius/overlap/subgraph/export/dataflow/taint/match\n",
        "  --level <n>                  Directory prefix depth 1..=8 for modules/export (default: 2)\n",
        "  --relation <rel>             Filter edges for deps/rdeps/blast-radius/path/subgraph (all|imports|calls|indirect-calls)\n",
        "  --list                       Print full blast-radius member file list in text mode\n",
        "  --entrypoints                Focus orphans output on detected entrypoints (main/fuzzer/FFI/route/package.json/Cargo.toml)\n",
        "  --vs                         Separator between file set A and set B for overlap\n",
        "  --against <path>             Relative path to baseline graph.json for diff\n",
        "  --format <mermaid|dot>       Output diagram format for export\n",
        "  --package <name>             Filter externals to a single package name (e.g. serde, react)\n",
        "  --sink <kind>                Filter stores/taint by kind (memory-copy, allocation, format-string, unsafe-op, code-eval, dom-xss, network-read, disk-write, process-exec, ...)\n",
        "  --direct-only                Exclude transitive wrapper functions from stores output\n",
        "  --in-blast-radius <file>     Scope match to <file> and its N-hop blast radius\n",
        "  --direction <dir>            Direction: blast-radius/match (upstream|downstream|both) or dataflow (in|out|both)\n",
        "  --lang <id>                  Filter results to a single language id (e.g. rust, typescript)\n",
        "  --prefix <dir|str>           Filter by relative directory prefix (or symbol prefix for symbols)\n",
        "  --file <path>                Filter symbols, dataflow, or match to a specific relative file path\n",
        "  --kind <symbol-kind>         Filter symbols by kind (e.g. function, struct, class, interface)\n",
        "  --exported-only              Include only exported symbol definitions\n",
        "  --strict                     Restrict symbol referencedIn to edge-confirmed references\n",
        "  --offset <n>                 Skip the first <n> items before applying --top\n",
        "  --tests-only                 Include only test files in query results\n",
        "  --exclude-tests              Exclude test files from query results\n",
        "  --refresh                    Incrementally refresh graph before running query\n",
        "  --stdin                      Read newline-separated target file paths from stdin (deps/rdeps/blast-radius)\n",
        "  --top <n>                    Cap array lengths to <n> items (or max paths for path)\n",
        "  --out <path>                 Write full untruncated JSON report inside --root\n",
        "  --owner <id>                 Record graph owner slug (e.g. crew-flashmob, neckbeard)\n",
        "  --respect-owner              Yield writes if crew-flashmob owns the graph\n",
        "  --max-file-bytes <n>         Override max single-file pure-code size in bytes (default: 10485760 / 10 MiB; embedded data stripped)\n",
        "  --max-bytes <n>              Override max total walked source bytes (default: 268435456 / 256 MiB)\n",
        "  --max-files <n>              Override max indexed source files (default: 25000)\n",
        "  -j, --jobs <n>               Worker thread count for parallel build/match (default: auto CPU cores)\n",
        "  --paths-only                 Emit deduplicated relative file paths (one per line) for piping to sg/rg/xargs\n",
        "  -0, --null                   Emit NUL-delimited relative file paths for safe `xargs -0` pipelines\n",
        "  --json                       Emit compact <= 8192-byte UTF-8 JSON (including errors)\n",
        "  --force                      Ignore mtime/size cache and rescan all files\n",
        "  -h, --help                   Show this help message\n",
        "  -V, --version                Show version information\n"
    )
}

/// Detect whether `--json` was requested in raw CLI arguments (before `--`), even if parsing fails.
pub fn args_request_json<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args {
        let s = arg.as_ref();
        if s == "--" {
            break;
        }
        if s == "--json" {
            return true;
        }
    }
    false
}

/// Map a [`CliError`] to a stable machine-readable error code.
pub fn error_code_for_cli_error(err: &CliError) -> &'static str {
    match err {
        CliError::Usage(_) => "usage",
        CliError::Graph(GraphError::InvalidSchema(_)) | CliError::Graph(GraphError::Json(_)) => {
            "schema"
        }
        CliError::Graph(GraphError::Walk(walk_err)) => match walk_err {
            WalkError::SymlinkRefused(_) => "symlink_refused",
            WalkError::PathTraversal(_) => "path_traversal",
            WalkError::InvalidPath(_) => "usage",
            WalkError::NotADirectory(_) | WalkError::NotARegularFile(_) => "not_found",
            WalkError::Io { source, .. }
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                "not_found"
            }
            WalkError::Io { .. } | WalkError::FileTooLarge { .. } => "io",
        },
    }
}

/// Format a [`CliError`] as a bounded single-line `<= 8192`-byte JSON error envelope.
pub fn format_error_json(err: &CliError) -> String {
    let code = error_code_for_cli_error(err);
    let raw_msg = err.to_string();
    let budget = MAX_OUTPUT_BYTES.saturating_sub(1);

    let build_env = |msg: &str| -> String {
        let mut err_obj = BTreeMap::new();
        err_obj.insert("code".to_string(), JsonVal::from(code));
        err_obj.insert("message".to_string(), JsonVal::from(msg));

        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonVal::from(false));
        root.insert("schema".to_string(), JsonVal::from(QUERY_SCHEMA));
        root.insert("error".to_string(), JsonVal::Obj(err_obj));
        JsonVal::Obj(root).to_compact_string()
    };

    let serialized = build_env(&raw_msg);
    if serialized.len() <= budget {
        return serialized;
    }

    // Binary search the longest UTF-8 char prefix of `raw_msg` that fits within `budget`.
    let chars: Vec<char> = raw_msg.chars().collect();
    let mut low = 0usize;
    let mut high = chars.len();
    let mut best = build_env("...");
    while low <= high {
        let mid = low + (high - low) / 2;
        let mut candidate_msg: String = chars[..mid].iter().collect();
        candidate_msg.push_str("...");
        let candidate = build_env(&candidate_msg);
        if candidate.len() <= budget {
            best = candidate;
            low = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            high = mid - 1;
        }
    }
    best
}

/// Parse command-line arguments (excluding `argv[0]`).
pub fn parse_cli_args<I, S>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();

    // Check `--help` / `--version` first unless after `--`.
    for arg in &raw_args {
        if arg == "--" {
            break;
        }
        if arg == "--help" || arg == "-h" {
            return Ok(CliAction::Help);
        }
        if arg == "--version" || arg == "-V" {
            return Ok(CliAction::Version);
        }
    }

    if raw_args.is_empty() {
        return Err(CliError::Usage(
            "missing command (expected: build, deps, rdeps, blast-radius, path, outline, cycles, symbol, symbols, modules, orphans, dead-exports, stats, overlap, subgraph, diff, batch, export, externals, unresolved, stores, dataflow, match; pass --help for usage)".into(),
        ));
    }

    let mut root = PathBuf::from(".");
    let mut top: Option<usize> = None;
    let mut depth: Option<usize> = None;
    let mut level: Option<usize> = None;
    let mut raw_direction: Option<String> = None;
    let mut sink: Option<SinkKind> = None;
    let mut direct_only = false;
    let mut lang: Option<Language> = None;
    let mut raw_prefix: Option<String> = None;
    let mut file: Option<String> = None;
    let mut kind: Option<SymbolKind> = None;
    let mut exported_only = false;
    let mut strict = false;
    let mut offset: usize = 0;
    let mut tests_only = false;
    let mut exclude_tests = false;
    let mut refresh = false;
    let mut stdin = false;
    let mut out: Option<String> = None;
    let mut owner: Option<String> = None;
    let mut respect_owner = false;
    let mut max_file_bytes: Option<u64> = None;
    let mut max_bytes: Option<u64> = None;
    let mut max_files: Option<usize> = None;
    let mut in_blast_radius: Option<String> = None;
    let mut jobs: Option<usize> = None;
    let mut paths_only = false;
    let mut null_delim = false;
    let mut json = false;
    let mut force = false;
    let mut list = false;
    let mut entrypoints_only = false;
    let mut relation: Option<EdgeRelationFilter> = None;
    let mut vs_split_pos: Option<usize> = None;
    let mut against: Option<String> = None;
    let mut format: Option<ExportFormat> = None;
    let mut package: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut idx = 0usize;
    let mut passthrough = false;
    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        if passthrough {
            positionals.push(arg.clone());
            idx += 1;
            continue;
        }
        if arg == "--" {
            passthrough = true;
            idx += 1;
            continue;
        }

        if arg == "--json" {
            json = true;
            idx += 1;
            continue;
        }
        if arg == "--paths-only" {
            paths_only = true;
            idx += 1;
            continue;
        }
        if arg == "--null" || arg == "-0" {
            null_delim = true;
            paths_only = true;
            idx += 1;
            continue;
        }
        if arg == "--force" {
            force = true;
            idx += 1;
            continue;
        }
        if arg == "--respect-owner" {
            respect_owner = true;
            idx += 1;
            continue;
        }
        if arg == "--refresh" {
            refresh = true;
            idx += 1;
            continue;
        }
        if arg == "--stdin" {
            stdin = true;
            idx += 1;
            continue;
        }
        if arg == "--list" {
            list = true;
            idx += 1;
            continue;
        }
        if arg == "--entrypoints" {
            entrypoints_only = true;
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--relation=") {
            relation = Some(parse_relation_flag(val)?);
            idx += 1;
            continue;
        }
        if arg == "--relation" {
            idx += 1;
            let val = raw_args.get(idx).ok_or_else(|| {
                CliError::Usage(
                    "--relation requires one of: all, imports, calls, indirect-calls".into(),
                )
            })?;
            relation = Some(parse_relation_flag(val)?);
            idx += 1;
            continue;
        }
        if arg == "--tests-only" {
            tests_only = true;
            idx += 1;
            continue;
        }
        if arg == "--exclude-tests" {
            exclude_tests = true;
            idx += 1;
            continue;
        }
        if arg == "--strict" {
            strict = true;
            idx += 1;
            continue;
        }
        if arg == "--exported-only" {
            exported_only = true;
            idx += 1;
            continue;
        }
        if arg == "--direct-only" {
            direct_only = true;
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--sink=") {
            sink = Some(parse_sink_flag(val)?);
            idx += 1;
            continue;
        }
        if arg == "--sink" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--sink requires a sink kind identifier".into()))?;
            sink = Some(parse_sink_flag(val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--kind=") {
            kind = Some(parse_kind_flag(val)?);
            idx += 1;
            continue;
        }
        if arg == "--kind" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--kind requires a symbol kind identifier".into()))?;
            kind = Some(parse_kind_flag(val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--file=") {
            if val.trim().is_empty() {
                return Err(CliError::Usage("--file requires a file path".into()));
            }
            file = Some(val.to_string());
            idx += 1;
            continue;
        }
        if arg == "--file" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--file requires a file path".into()))?;
            if val.trim().is_empty() {
                return Err(CliError::Usage("--file requires a file path".into()));
            }
            file = Some(val.clone());
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--package=") {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(CliError::Usage("--package requires a package name".into()));
            }
            package = Some(trimmed.to_string());
            idx += 1;
            continue;
        }
        if arg == "--package" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--package requires a package name".into()))?;
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err(CliError::Usage("--package requires a package name".into()));
            }
            package = Some(trimmed.to_string());
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--direction=") {
            raw_direction = Some(val.to_string());
            idx += 1;
            continue;
        }
        if arg == "--direction" {
            idx += 1;
            let val = raw_args.get(idx).ok_or_else(|| {
                CliError::Usage(
                    "--direction requires a direction value (upstream|downstream|both or in|out|both)"
                        .into(),
                )
            })?;
            raw_direction = Some(val.clone());
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--lang=") {
            lang = Some(parse_lang_flag(val)?);
            idx += 1;
            continue;
        }
        if arg == "--lang" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--lang requires a language identifier".into()))?;
            lang = Some(parse_lang_flag(val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--prefix=") {
            raw_prefix = Some(val.to_string());
            idx += 1;
            continue;
        }
        if arg == "--prefix" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--prefix requires a value".into()))?;
            raw_prefix = Some(val.clone());
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--offset=") {
            offset = parse_usize_flag("--offset", val)?;
            idx += 1;
            continue;
        }
        if arg == "--offset" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--offset requires a non-negative integer".into()))?;
            offset = parse_usize_flag("--offset", val)?;
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--owner=") {
            owner = Some(validate_owner_id(val).map_err(CliError::Usage)?);
            idx += 1;
            continue;
        }
        if arg == "--owner" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--owner requires an owner identifier".into()))?;
            owner = Some(validate_owner_id(val).map_err(CliError::Usage)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--root=") {
            if val.is_empty() {
                return Err(CliError::Usage("--root requires a directory path".into()));
            }
            root = PathBuf::from(val);
            idx += 1;
            continue;
        }
        if arg == "--root" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--root requires a directory path".into()))?;
            if val.is_empty() {
                return Err(CliError::Usage("--root requires a directory path".into()));
            }
            root = PathBuf::from(val);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--top=") {
            top = Some(parse_usize_flag("--top", val)?);
            idx += 1;
            continue;
        }
        if arg == "--top" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--top requires a non-negative integer".into()))?;
            top = Some(parse_usize_flag("--top", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--depth=") {
            depth = Some(parse_usize_flag("--depth", val)?);
            idx += 1;
            continue;
        }
        if arg == "--depth" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--depth requires a non-negative integer".into()))?;
            depth = Some(parse_usize_flag("--depth", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--level=") {
            level = Some(parse_usize_flag("--level", val)?);
            idx += 1;
            continue;
        }
        if arg == "--level" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--level requires an integer 1..=8".into()))?;
            level = Some(parse_usize_flag("--level", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--out=") {
            if val.trim().is_empty() {
                return Err(CliError::Usage("--out requires a file path".into()));
            }
            out = Some(val.to_string());
            idx += 1;
            continue;
        }
        if arg == "--out" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--out requires a file path".into()))?;
            if val.trim().is_empty() {
                return Err(CliError::Usage("--out requires a file path".into()));
            }
            out = Some(val.clone());
            idx += 1;
            continue;
        }
        if arg == "--vs" {
            if vs_split_pos.is_some() {
                return Err(CliError::Usage("--vs may only be specified once".into()));
            }
            vs_split_pos = Some(positionals.len());
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--against=") {
            if val.trim().is_empty() {
                return Err(CliError::Usage(
                    "--against requires a relative path to a baseline graph.json".into(),
                ));
            }
            against = Some(val.to_string());
            idx += 1;
            continue;
        }
        if arg == "--against" {
            idx += 1;
            let val = raw_args.get(idx).ok_or_else(|| {
                CliError::Usage(
                    "--against requires a relative path to a baseline graph.json".into(),
                )
            })?;
            if val.trim().is_empty() {
                return Err(CliError::Usage(
                    "--against requires a relative path to a baseline graph.json".into(),
                ));
            }
            against = Some(val.clone());
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--format=") {
            format = Some(parse_export_format_flag(val)?);
            idx += 1;
            continue;
        }
        if arg == "--format" {
            idx += 1;
            let val = raw_args.get(idx).ok_or_else(|| {
                CliError::Usage("--format requires one of: mermaid, dot".into())
            })?;
            format = Some(parse_export_format_flag(val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--max-file-bytes=") {
            max_file_bytes = Some(parse_positive_u64_flag("--max-file-bytes", val)?);
            idx += 1;
            continue;
        }
        if arg == "--max-file-bytes" {
            idx += 1;
            let val = raw_args.get(idx).ok_or_else(|| {
                CliError::Usage("--max-file-bytes requires a positive integer".into())
            })?;
            max_file_bytes = Some(parse_positive_u64_flag("--max-file-bytes", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--max-bytes=") {
            max_bytes = Some(parse_positive_u64_flag("--max-bytes", val)?);
            idx += 1;
            continue;
        }
        if arg == "--max-bytes" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--max-bytes requires a positive integer".into()))?;
            max_bytes = Some(parse_positive_u64_flag("--max-bytes", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--max-files=") {
            max_files = Some(parse_positive_usize_flag("--max-files", val)?);
            idx += 1;
            continue;
        }
        if arg == "--max-files" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--max-files requires a positive integer".into()))?;
            max_files = Some(parse_positive_usize_flag("--max-files", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--jobs=") {
            jobs = Some(parse_positive_usize_flag("--jobs", val)?);
            idx += 1;
            continue;
        }
        if arg == "--jobs" || arg == "-j" {
            idx += 1;
            let val = raw_args
                .get(idx)
                .ok_or_else(|| CliError::Usage("--jobs requires a positive integer".into()))?;
            jobs = Some(parse_positive_usize_flag("--jobs", val)?);
            idx += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--in-blast-radius=") {
            if val.trim().is_empty() {
                return Err(CliError::Usage(
                    "--in-blast-radius requires a file path".into(),
                ));
            }
            in_blast_radius = Some(val.to_string());
            idx += 1;
            continue;
        }
        if arg == "--in-blast-radius" {
            idx += 1;
            let val = raw_args.get(idx).ok_or_else(|| {
                CliError::Usage("--in-blast-radius requires a file path".into())
            })?;
            if val.trim().is_empty() {
                return Err(CliError::Usage(
                    "--in-blast-radius requires a file path".into(),
                ));
            }
            in_blast_radius = Some(val.clone());
            idx += 1;
            continue;
        }

        if arg.starts_with('-') {
            return Err(CliError::Usage(format!("unknown flag: {arg}")));
        }

        positionals.push(arg.clone());
        idx += 1;
    }

    let Some(cmd_name) = positionals.first().map(String::as_str) else {
        return Err(CliError::Usage("missing subcommand".into()));
    };

    if cmd_name == "help" {
        return Ok(CliAction::Help);
    }

    let command = match cmd_name {
        "build" => {
            expect_arg_count("build", &positionals, 1)?;
            Subcommand::Build
        }
        "deps" => {
            let files: Vec<String> = positionals[1..].to_vec();
            if files.is_empty() && !stdin {
                return Err(CliError::Usage(
                    "missing required argument for 'deps' (pass one or more <file> arguments or --stdin)".into(),
                ));
            }
            Subcommand::Deps { files }
        }
        "rdeps" => {
            let files: Vec<String> = positionals[1..].to_vec();
            if files.is_empty() && !stdin {
                return Err(CliError::Usage(
                    "missing required argument for 'rdeps' (pass one or more <file> arguments or --stdin)".into(),
                ));
            }
            Subcommand::Rdeps { files }
        }
        "blast-radius" => {
            let files: Vec<String> = positionals[1..].to_vec();
            if files.is_empty() && !stdin {
                return Err(CliError::Usage(
                    "missing required argument for 'blast-radius' (pass one or more <file> arguments or --stdin)".into(),
                ));
            }
            Subcommand::BlastRadius { files }
        }
        "path" => {
            expect_arg_count("path", &positionals, 3)?;
            Subcommand::Path {
                from: positionals[1].clone(),
                to: positionals[2].clone(),
            }
        }
        "outline" => {
            expect_arg_count("outline", &positionals, 2)?;
            Subcommand::Outline {
                file: positionals[1].clone(),
            }
        }
        "cycles" => {
            expect_arg_count("cycles", &positionals, 1)?;
            Subcommand::Cycles
        }
        "symbol" => {
            expect_arg_count("symbol", &positionals, 2)?;
            let sym = positionals[1].trim();
            if sym.is_empty() {
                return Err(CliError::Usage("symbol requires a non-empty <name>".into()));
            }
            Subcommand::Symbol {
                name: sym.to_string(),
            }
        }
        "symbols" => {
            expect_arg_count("symbols", &positionals, 1)?;
            Subcommand::Symbols
        }
        "modules" => {
            expect_arg_count("modules", &positionals, 1)?;
            Subcommand::Modules
        }
        "orphans" => {
            expect_arg_count("orphans", &positionals, 1)?;
            Subcommand::Orphans
        }
        "dead-exports" => {
            expect_arg_count("dead-exports", &positionals, 1)?;
            Subcommand::DeadExports
        }
        "stats" => {
            expect_arg_count("stats", &positionals, 1)?;
            Subcommand::Stats
        }
        "overlap" => {
            let Some(split_pos) = vs_split_pos else {
                return Err(CliError::Usage(
                    "overlap requires '--vs' separating two file sets (usage: crew-graph overlap <files...> --vs <files...> [--depth <n>])".into(),
                ));
            };
            if split_pos <= 1 {
                return Err(CliError::Usage(
                    "overlap requires at least one <file> before '--vs'".into(),
                ));
            }
            let set_a = positionals[1..split_pos].to_vec();
            let set_b = positionals[split_pos..].to_vec();
            if set_b.is_empty() {
                return Err(CliError::Usage(
                    "overlap requires at least one <file> after '--vs'".into(),
                ));
            }
            Subcommand::Overlap { set_a, set_b }
        }
        "subgraph" => {
            let files: Vec<String> = positionals[1..].to_vec();
            if files.is_empty() && !stdin {
                return Err(CliError::Usage(
                    "missing required argument for 'subgraph' (pass one or more <file> arguments or --stdin)".into(),
                ));
            }
            Subcommand::Subgraph { files }
        }
        "diff" => {
            expect_arg_count("diff", &positionals, 1)?;
            let against_path = against.take().ok_or_else(|| {
                CliError::Usage("diff requires --against <rel-path-to-graph.json>".into())
            })?;
            Subcommand::Diff {
                against: against_path,
            }
        }
        "batch" => {
            expect_arg_count("batch", &positionals, 1)?;
            Subcommand::Batch
        }
        "export" => {
            if positionals.len() > 2 {
                return Err(CliError::Usage(format!(
                    "unexpected extra argument '{}' for 'export'",
                    positionals[2]
                )));
            }
            let fmt = format.take().ok_or_else(|| {
                CliError::Usage("export requires --format <mermaid|dot>".into())
            })?;
            let target = positionals.get(1).cloned();
            Subcommand::Export {
                format: fmt,
                target,
            }
        }
        "externals" => {
            if positionals.len() > 2 {
                return Err(CliError::Usage(format!(
                    "unexpected extra argument '{}' for 'externals'",
                    positionals[2]
                )));
            }
            Subcommand::Externals {
                file: positionals.get(1).cloned(),
                package: package.take(),
            }
        }
        "unresolved" => {
            if positionals.len() > 2 {
                return Err(CliError::Usage(format!(
                    "unexpected extra argument '{}' for 'unresolved'",
                    positionals[2]
                )));
            }
            Subcommand::Unresolved {
                file: positionals.get(1).cloned(),
            }
        }
        "stores" => {
            expect_arg_count("stores", &positionals, 1)?;
            Subcommand::Stores
        }
        "dataflow" => {
            expect_arg_count("dataflow", &positionals, 2)?;
            Subcommand::Dataflow {
                symbol: positionals[1].clone(),
                file: file.take(),
            }
        }
        "match" => {
            expect_arg_count("match", &positionals, 2)?;
            compile_pattern(&positionals[1]).map_err(|err| CliError::Usage(err.0))?;
            Subcommand::Match {
                pattern: positionals[1].clone(),
            }
        }
        "taint" => {
            expect_arg_count("taint", &positionals, 1)?;
            Subcommand::Taint
        }
        other => {
            return Err(CliError::Usage(format!(
                "unknown subcommand '{other}' (expected: build, deps, rdeps, blast-radius, path, outline, cycles, symbol, symbols, modules, orphans, dead-exports, stats, overlap, subgraph, diff, batch, export, externals, unresolved, stores, dataflow, taint, match)"
            )));
        }
    };

    let prefix = match raw_prefix {
        Some(raw) if matches!(command, Subcommand::Symbols) => {
            Some(parse_symbol_prefix_flag(&raw)?)
        }
        Some(raw) => Some(parse_prefix_flag(&raw)?),
        None => None,
    };

    let (direction, flow_direction) = match (&command, raw_direction.as_deref()) {
        (Subcommand::BlastRadius { .. } | Subcommand::Match { .. }, Some(raw)) => {
            (parse_direction_flag(raw)?, FlowDirection::Both)
        }
        (Subcommand::Dataflow { .. }, Some(raw)) => {
            (BlastDirection::Both, parse_flow_direction_flag(raw)?)
        }
        (_, None) => (BlastDirection::Both, FlowDirection::Both),
        (_, Some(_)) => {
            return Err(CliError::Usage(
                "--direction is only supported with 'blast-radius', 'dataflow', and 'match'".into(),
            ));
        }
    };

    if vs_split_pos.is_some() && !matches!(command, Subcommand::Overlap { .. }) {
        return Err(CliError::Usage(
            "--vs is only supported with the 'overlap' subcommand".into(),
        ));
    }
    if against.is_some() {
        return Err(CliError::Usage(
            "--against is only supported with the 'diff' subcommand".into(),
        ));
    }
    if format.is_some() {
        return Err(CliError::Usage(
            "--format is only supported with the 'export' subcommand".into(),
        ));
    }
    if package.is_some() {
        return Err(CliError::Usage(
            "--package is only supported with the 'externals' subcommand".into(),
        ));
    }
    if sink.is_some() && !matches!(command, Subcommand::Stores | Subcommand::Taint) {
        return Err(CliError::Usage(
            "--sink is only supported with 'stores' and 'taint'".into(),
        ));
    }
    if list && !matches!(command, Subcommand::BlastRadius { .. }) {
        return Err(CliError::Usage(
            "--list is only supported with the 'blast-radius' subcommand".into(),
        ));
    }
    if entrypoints_only && !matches!(command, Subcommand::Orphans) {
        return Err(CliError::Usage(
            "--entrypoints is only supported with the 'orphans' subcommand".into(),
        ));
    }
    if relation.is_some()
        && !matches!(
            command,
            Subcommand::Deps { .. }
                | Subcommand::Rdeps { .. }
                | Subcommand::BlastRadius { .. }
                | Subcommand::Path { .. }
                | Subcommand::Subgraph { .. }
        )
    {
        return Err(CliError::Usage(
            "--relation is only supported with 'deps', 'rdeps', 'blast-radius', 'path', and 'subgraph'"
                .into(),
        ));
    }
    if direct_only && !matches!(command, Subcommand::Stores) {
        return Err(CliError::Usage(
            "--direct-only is only supported with the 'stores' subcommand".into(),
        ));
    }
    if in_blast_radius.is_some() && !matches!(command, Subcommand::Match { .. }) {
        return Err(CliError::Usage(
            "--in-blast-radius is only supported with the 'match' subcommand".into(),
        ));
    }
    if file.is_some() && !matches!(command, Subcommand::Symbols | Subcommand::Match { .. }) {
        return Err(CliError::Usage(
            "--file is only supported with 'symbols', 'dataflow', and 'match'".into(),
        ));
    }
    if paths_only && json {
        return Err(CliError::Usage(
            "--paths-only/--null cannot be used together with --json".into(),
        ));
    }
    if paths_only && !command.supports_paths_only() {
        return Err(CliError::Usage(format!(
            "--paths-only/--null is not supported with '{}'",
            command.as_str()
        )));
    }

    if depth.is_some()
        && !matches!(
            command,
            Subcommand::BlastRadius { .. }
                | Subcommand::Overlap { .. }
                | Subcommand::Subgraph { .. }
                | Subcommand::Export { .. }
                | Subcommand::Dataflow { .. }
                | Subcommand::Match { .. }
                | Subcommand::Taint
        )
    {
        return Err(CliError::Usage(
            "--depth is only supported with 'blast-radius', 'overlap', 'subgraph', 'export', 'dataflow', 'taint', and 'match'"
                .into(),
        ));
    }
    if level.is_some()
        && !matches!(command, Subcommand::Modules | Subcommand::Export { .. })
    {
        return Err(CliError::Usage(
            "--level is only supported with 'modules' and 'export'".into(),
        ));
    }
    if stdin
        && !matches!(
            command,
            Subcommand::Deps { .. }
                | Subcommand::Rdeps { .. }
                | Subcommand::BlastRadius { .. }
                | Subcommand::Subgraph { .. }
                | Subcommand::Batch
        )
    {
        return Err(CliError::Usage(
            "--stdin is only supported with 'deps', 'rdeps', 'blast-radius', 'subgraph', and 'batch'"
                .into(),
        ));
    }
    if tests_only && exclude_tests {
        return Err(CliError::Usage(
            "--tests-only and --exclude-tests cannot be used together".into(),
        ));
    }

    let clamped_depth = if matches!(command, Subcommand::Dataflow { .. } | Subcommand::Taint) {
        depth
            .unwrap_or(DEFAULT_DATAFLOW_DEPTH)
            .min(MAX_DATAFLOW_DEPTH)
    } else {
        depth.unwrap_or(DEFAULT_BLAST_DEPTH).min(MAX_BLAST_DEPTH)
    };
    let clamped_level = level
        .unwrap_or(DEFAULT_MODULE_LEVEL)
        .clamp(MIN_MODULE_LEVEL, MAX_MODULE_LEVEL);

    Ok(CliAction::Run(CliRequest {
        command,
        root,
        top,
        depth: clamped_depth,
        level: clamped_level,
        direction,
        flow_direction,
        relation: relation.unwrap_or(EdgeRelationFilter::All),
        sink,
        direct_only,
        entrypoints_only,
        list,
        lang,
        prefix,
        file,
        kind,
        exported_only,
        strict,
        offset,
        tests_only,
        exclude_tests,
        refresh,
        stdin,
        out,
        owner,
        respect_owner,
        max_file_bytes,
        max_bytes,
        max_files,
        in_blast_radius,
        jobs,
        paths_only,
        null_delim,
        json,
        force,
    }))
}

fn parse_export_format_flag(raw: &str) -> Result<ExportFormat, CliError> {
    ExportFormat::parse(raw).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --format '{raw}': expected mermaid or dot"
        ))
    })
}

fn parse_kind_flag(raw: &str) -> Result<SymbolKind, CliError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    SymbolKind::from_id(&trimmed).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --kind '{raw}': expected function, class, struct, enum, interface, trait, type, const, module, impl, package, service, message, or resource"
        ))
    })
}

fn parse_symbol_prefix_flag(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
    {
        return Err(CliError::Usage(
            "--prefix requires a non-empty symbol name prefix".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_direction_flag(raw: &str) -> Result<BlastDirection, CliError> {
    BlastDirection::parse(raw).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --direction '{raw}': expected upstream, downstream, or both"
        ))
    })
}

fn parse_flow_direction_flag(raw: &str) -> Result<FlowDirection, CliError> {
    FlowDirection::parse(raw).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --direction '{raw}': expected in, out, or both"
        ))
    })
}

fn parse_sink_flag(raw: &str) -> Result<SinkKind, CliError> {
    SinkKind::parse(raw).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --sink '{raw}': expected disk-write, disk-read, db-write, db-read, memory-store, memory-copy, allocation, format-string, unsafe-op, code-eval, dom-xss, network-write, network-read, process-exec, or env-read"
        ))
    })
}

fn parse_relation_flag(raw: &str) -> Result<EdgeRelationFilter, CliError> {
    EdgeRelationFilter::parse(raw).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --relation '{raw}': expected all, imports, calls, or indirect-calls"
        ))
    })
}

fn parse_lang_flag(raw: &str) -> Result<Language, CliError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    Language::from_id(&trimmed).ok_or_else(|| {
        CliError::Usage(format!(
            "invalid --lang '{raw}': unknown language identifier"
        ))
    })
}

fn parse_prefix_flag(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches('\\');
    if trimmed.is_empty() {
        return Err(CliError::Usage("--prefix requires a non-empty relative directory".into()));
    }
    normalize_rel_path(trimmed).map_err(|err| CliError::Graph(GraphError::Walk(err)))
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize, CliError> {
    raw.parse::<usize>()
        .map_err(|_| CliError::Usage(format!("{flag} expects a non-negative integer, got '{raw}'")))
}

fn parse_positive_usize_flag(flag: &str, raw: &str) -> Result<usize, CliError> {
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| CliError::Usage(format!("{flag} expects a positive integer, got '{raw}'")))?;
    if parsed == 0 {
        return Err(CliError::Usage(format!("{flag} must be >= 1, got '0'")));
    }
    Ok(parsed)
}

fn parse_positive_u64_flag(flag: &str, raw: &str) -> Result<u64, CliError> {
    let parsed = raw
        .parse::<u64>()
        .map_err(|_| CliError::Usage(format!("{flag} expects a positive integer, got '{raw}'")))?;
    if parsed == 0 {
        return Err(CliError::Usage(format!("{flag} must be >= 1, got '0'")));
    }
    Ok(parsed)
}

fn expect_arg_count(cmd: &str, positionals: &[String], expected_total: usize) -> Result<(), CliError> {
    if positionals.len() < expected_total {
        return Err(CliError::Usage(format!(
            "missing required argument for '{cmd}'"
        )));
    }
    if positionals.len() > expected_total {
        return Err(CliError::Usage(format!(
            "unexpected extra argument '{}' for '{cmd}'",
            positionals[expected_total]
        )));
    }
    Ok(())
}

/// Read newline-separated relative file paths from `reader` with a bounded byte limit.
pub fn read_paths_from_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<String>, CliError> {
    let mut buf = Vec::new();
    reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| CliError::Usage(format!("failed to read file paths from stdin: {err}")))?;
    if buf.len() > max_bytes {
        return Err(CliError::Usage(format!(
            "stdin input exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| CliError::Usage("stdin input must be valid UTF-8".into()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(String::from)
        .collect())
}

fn resolve_target_files<R: Read>(
    cmd_name: &str,
    resolved_root: &Path,
    positional_files: &[String],
    read_stdin: bool,
    stdin_reader: R,
) -> Result<Vec<String>, CliError> {
    let mut raw_files: Vec<String> = positional_files.to_vec();
    if read_stdin {
        raw_files.extend(read_paths_from_reader(stdin_reader, MAX_STDIN_BYTES)?);
    }
    if raw_files.is_empty() {
        return Err(CliError::Usage(format!(
            "no file paths provided for '{cmd_name}'"
        )));
    }
    let mut resolved = Vec::with_capacity(raw_files.len());
    let mut seen = BTreeSet::new();
    for raw in &raw_files {
        let rel = resolve_path_within_root(resolved_root, raw).map_err(GraphError::from)?;
        if seen.insert(rel.clone()) {
            resolved.push(rel);
        }
    }
    Ok(resolved)
}

/// Execute a validated [`CliRequest`] and return the formatted stdout string (without trailing `\n`).
pub fn execute_request(req: &CliRequest) -> Result<String, CliError> {
    let stdin = std::io::stdin();
    execute_request_with_stdin(req, stdin.lock())
}

/// Execute a validated [`CliRequest`] reading `--stdin` target lists from `stdin_reader`.
pub fn execute_request_with_stdin<R: Read>(
    req: &CliRequest,
    stdin_reader: R,
) -> Result<String, CliError> {
    let resolved_root = validate_root_dir(&req.root).map_err(GraphError::from)?;

    let validated_out_rel = match &req.out {
        Some(raw_out) => {
            let rel = resolve_path_within_root(&resolved_root, raw_out).map_err(GraphError::from)?;
            if rel == GRAPH_REL_PATH || rel == GRAPH_CACHE_REL_PATH {
                return Err(CliError::Usage(format!(
                    "--out must not overwrite internal graph store '{rel}'"
                )));
            }
            Some(rel)
        }
        None => None,
    };

    let caller_is_flashmob = req.owner.as_deref() == Some(FLASHMOB_OWNER);
    let flashmob_owner = if req.respect_owner && !caller_is_flashmob {
        active_flashmob_owner(&resolved_root)
    } else {
        None
    };

    if matches!(req.command, Subcommand::Build) {
        if let Some(active_owner) = flashmob_owner.as_deref() {
            let mut m = base_envelope("build");
            m.insert("deferred".to_string(), JsonVal::from(true));
            m.insert("owner".to_string(), JsonVal::from(active_owner));
            m.insert(
                "reason".to_string(),
                JsonVal::from("owned-by-crew-flashmob"),
            );
            m.insert("graphPath".to_string(), JsonVal::from(GRAPH_REL_PATH));
            let payload = JsonVal::Obj(m);
            let compacted = compact_json_payload(
                &payload,
                &CompactOptions {
                    max_bytes: MAX_OUTPUT_BYTES,
                    top: req.top,
                    trailing_newline: true,
                    resolved_root: Some(&resolved_root),
                    out_rel_path: validated_out_rel.as_deref(),
                },
            )?;
            return if req.json {
                Ok(compacted.json)
            } else {
                Ok(format!(
                    "crew-graph build deferred: graph is owned by {active_owner} ({GRAPH_REL_PATH}); run `crew-flashmob graph refresh` to update"
                ))
            };
        }
    }

    let query_read_only = flashmob_owner.is_some();
    let filters = QueryFilters::from_request(req);
    let walk_limits = walk_limits_from_request(req);
    let needs_cache = req.command.needs_cache();
    let load_graph = || {
        load_or_refresh_with_policy(
            &resolved_root,
            req.refresh,
            req.force,
            req.owner.clone(),
            query_read_only,
            needs_cache,
            walk_limits,
            req.jobs,
        )
    };

    if matches!(req.command, Subcommand::Batch) {
        let (g, stale) = load_graph()?;
        return execute_batch(
            &resolved_root,
            &g,
            stale.as_ref(),
            req,
            &filters,
            stdin_reader,
            validated_out_rel.as_deref(),
        );
    }

    let (graph, staleness_opt, mut payload) = match &req.command {
        Subcommand::Build => {
            let g = build_and_persist(
                &resolved_root,
                BuildOptions {
                    force: req.force,
                    limits: walk_limits,
                    owner: req.owner.clone(),
                    jobs: req.jobs,
                },
            )?;
            let p = build_payload(&g);
            (g, None, p)
        }
        Subcommand::Deps { files } => {
            let targets =
                resolve_target_files("deps", &resolved_root, files, req.stdin, stdin_reader)?;
            let (g, stale) = load_graph()?;
            let p = if targets.len() == 1 {
                deps_payload_filtered(&g, &targets[0], &filters)
            } else {
                multi_deps_payload_filtered(&g, &targets, &filters)
            };
            (g, stale, p)
        }
        Subcommand::Rdeps { files } => {
            let targets =
                resolve_target_files("rdeps", &resolved_root, files, req.stdin, stdin_reader)?;
            let (g, stale) = load_graph()?;
            let p = if targets.len() == 1 {
                rdeps_payload_filtered(&g, &targets[0], &filters)
            } else {
                multi_rdeps_payload_filtered(&g, &targets, &filters)
            };
            (g, stale, p)
        }
        Subcommand::BlastRadius { files } => {
            let targets = resolve_target_files(
                "blast-radius",
                &resolved_root,
                files,
                req.stdin,
                stdin_reader,
            )?;
            let (g, stale) = load_graph()?;
            let p = if targets.len() == 1 {
                blast_radius_payload_filtered(&g, &targets[0], req.depth, &filters)
            } else {
                multi_blast_radius_payload_filtered(&g, &targets, req.depth, &filters)
            };
            (g, stale, p)
        }
        Subcommand::Path { from, to } => {
            let from_rel_opt = if from.contains(':') {
                None
            } else {
                resolve_path_within_root(&resolved_root, from).ok()
            };
            let to_rel_opt = if to.contains(':') {
                None
            } else {
                resolve_path_within_root(&resolved_root, to).ok()
            };
            let (g, stale) = load_graph()?;
            let both_are_graph_files = from_rel_opt
                .as_deref()
                .is_some_and(|f| g.node(f).is_some())
                && to_rel_opt.as_deref().is_some_and(|t| g.node(t).is_some());
            if both_are_graph_files {
                let max_paths = req.top.unwrap_or(1).max(1);
                let p = path_payload_filtered(
                    &g,
                    from_rel_opt.as_deref().unwrap_or(from),
                    to_rel_opt.as_deref().unwrap_or(to),
                    max_paths,
                    filters.relation,
                );
                (g, stale, p)
            } else if from.contains(':')
                || to.contains(':')
                || (from_rel_opt.as_deref().is_none_or(|f| !f.contains('.'))
                    && to_rel_opt.as_deref().is_none_or(|t| !t.contains('.')))
            {
                let (g_full, stale_full) = load_or_refresh_with_policy(
                    &resolved_root,
                    req.refresh,
                    req.force,
                    req.owner.clone(),
                    query_read_only,
                    true,
                    walk_limits,
                    req.jobs,
                )?;
                let fn_res = g_full.shortest_function_path(from, to);
                let p = function_path_payload(&fn_res);
                (g_full, stale_full, p)
            } else {
                let from_rel =
                    resolve_path_within_root(&resolved_root, from).map_err(GraphError::from)?;
                let to_rel =
                    resolve_path_within_root(&resolved_root, to).map_err(GraphError::from)?;
                let max_paths = req.top.unwrap_or(1).max(1);
                let p = path_payload_filtered(&g, &from_rel, &to_rel, max_paths, filters.relation);
                (g, stale, p)
            }
        }
        Subcommand::Outline { file } => {
            let target_rel =
                resolve_path_within_root(&resolved_root, file).map_err(GraphError::from)?;
            let (g, stale) = load_graph()?;
            let p = outline_payload(&g, &target_rel);
            (g, stale, p)
        }
        Subcommand::Cycles => {
            let (g, stale) = load_graph()?;
            let p = cycles_payload_filtered(&g, &filters);
            (g, stale, p)
        }
        Subcommand::Symbol { name } => {
            let (g, stale) = load_graph()?;
            let p = symbol_payload_filtered(&g, name, &filters);
            (g, stale, p)
        }
        Subcommand::Symbols => {
            let target_file = match &req.file {
                Some(raw_f) => Some(
                    resolve_path_within_root(&resolved_root, raw_f)
                        .map_err(GraphError::from)?,
                ),
                None => None,
            };
            let (g, stale) = load_graph()?;
            let mut sym_filters = filters.clone();
            sym_filters.prefix = None;
            let p = symbols_payload_filtered(
                &g,
                req.prefix.as_deref(),
                target_file.as_deref(),
                &sym_filters,
            );
            (g, stale, p)
        }
        Subcommand::Modules => {
            let (g, stale) = load_graph()?;
            let p = modules_payload_filtered(&g, req.level, &filters);
            (g, stale, p)
        }
        Subcommand::Orphans => {
            let (g, stale) = load_graph()?;
            let p = orphans_payload_filtered(&g, &filters);
            (g, stale, p)
        }
        Subcommand::DeadExports => {
            let (g, stale) = load_graph()?;
            let p = dead_exports_payload_filtered(&g, &filters);
            (g, stale, p)
        }
        Subcommand::Stats => {
            let (g, stale) = load_graph()?;
            let p = stats_payload_filtered(&g, &filters);
            (g, stale, p)
        }
        Subcommand::Overlap { set_a, set_b } => {
            let norm_a = resolve_path_list(&resolved_root, set_a)?;
            let norm_b = resolve_path_list(&resolved_root, set_b)?;
            let (g, stale) = load_graph()?;
            let p = overlap_payload(&g, &norm_a, &norm_b, req.depth);
            (g, stale, p)
        }
        Subcommand::Subgraph { files } => {
            let targets =
                resolve_target_files("subgraph", &resolved_root, files, req.stdin, stdin_reader)?;
            let (g, stale) = load_graph()?;
            let p = subgraph_payload_filtered(&g, &targets, req.depth, filters.relation);
            (g, stale, p)
        }
        Subcommand::Diff { against } => {
            let (against_rel, baseline) = load_graph_snapshot(&resolved_root, against)?;
            let (g, stale) = load_graph()?;
            let p = diff_payload(&baseline, &g, &against_rel);
            (g, stale, p)
        }
        Subcommand::Batch => unreachable!("batch handled before match"),
        Subcommand::Export { format, target } => {
            let target_rel = match target {
                Some(raw) => Some(
                    resolve_path_within_root(&resolved_root, raw).map_err(GraphError::from)?,
                ),
                None => None,
            };
            let (g, stale) = load_graph()?;
            let mut p = export_payload_filtered(
                &g,
                *format,
                target_rel.as_deref(),
                req.depth,
                req.level,
                req.top,
                &filters,
            );
            if let Some(ref out_rel) = validated_out_rel {
                let diagram = p
                    .get("diagram")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("");
                let mut bytes = diagram.as_bytes().to_vec();
                if !bytes.ends_with(b"\n") {
                    bytes.push(b'\n');
                }
                write_atomic_within_root(&resolved_root, out_rel, &bytes)?;
                if let Some(obj) = p.as_obj_mut() {
                    obj.insert("outPath".to_string(), JsonVal::from(out_rel.as_str()));
                }
            }
            (g, stale, p)
        }
        Subcommand::Externals { file, package } => {
            let file_rel = match file {
                Some(raw) => Some(
                    resolve_path_within_root(&resolved_root, raw).map_err(GraphError::from)?,
                ),
                None => None,
            };
            let (g, stale) = load_graph()?;
            let p = externals_payload_filtered(
                &g,
                file_rel.as_deref(),
                package.as_deref(),
                &filters,
            );
            (g, stale, p)
        }
        Subcommand::Unresolved { file } => {
            let file_rel = match file {
                Some(raw) => Some(
                    resolve_path_within_root(&resolved_root, raw).map_err(GraphError::from)?,
                ),
                None => None,
            };
            let (g, stale) = load_graph()?;
            let p = unresolved_payload_filtered(&g, file_rel.as_deref(), &filters);
            (g, stale, p)
        }
        Subcommand::Stores => {
            let (g, stale) = load_graph()?;
            let p = stores_payload_filtered(&g, req.sink, !req.direct_only, &filters);
            (g, stale, p)
        }
        Subcommand::Dataflow { symbol, file } => {
            let file_rel = match file {
                Some(raw) => Some(
                    resolve_path_within_root(&resolved_root, raw).map_err(GraphError::from)?,
                ),
                None => None,
            };
            let (g, stale) = load_graph()?;
            let p = dataflow_payload(
                &g,
                symbol,
                file_rel.as_deref(),
                req.flow_direction,
                req.depth,
            );
            (g, stale, p)
        }
        Subcommand::Match { pattern } => {
            let file_rel = match &req.file {
                Some(raw) => Some(
                    resolve_path_within_root(&resolved_root, raw).map_err(GraphError::from)?,
                ),
                None => None,
            };
            let blast_seed_rel = match &req.in_blast_radius {
                Some(raw) => Some(
                    resolve_path_within_root(&resolved_root, raw).map_err(GraphError::from)?,
                ),
                None => None,
            };
            let (g, stale) = load_graph()?;
            let p = match_payload_filtered(
                &resolved_root,
                &g,
                pattern,
                file_rel.as_deref(),
                blast_seed_rel.as_deref(),
                req.depth,
                &filters,
                walk_limits,
                req.jobs,
            )?;
            (g, stale, p)
        }
        Subcommand::Taint => {
            let (g, stale) = load_graph()?;
            let p = taint_payload_filtered(&g, req.sink, req.depth, &filters);
            (g, stale, p)
        }
    };

    attach_freshness_meta(&mut payload, &graph, staleness_opt.as_ref());

    if req.paths_only {
        if let Some(ref out_rel) = validated_out_rel {
            let mut full_text = payload.to_pretty_string();
            full_text.push('\n');
            write_atomic_within_root(&resolved_root, out_rel, full_text.as_bytes())?;
        }
        let paths = extract_paths_from_payload(&req.command, &payload, req.top);
        return Ok(format_paths_output(&paths, req.null_delim));
    }

    let compact_top = if matches!(
        req.command,
        Subcommand::Path { .. } | Subcommand::Export { .. }
    ) {
        None
    } else {
        req.top
    };

    let compact_out_rel = if matches!(req.command, Subcommand::Export { .. }) {
        None
    } else {
        validated_out_rel.as_deref()
    };

    let compacted = compact_json_payload(
        &payload,
        &CompactOptions {
            max_bytes: MAX_OUTPUT_BYTES,
            top: compact_top,
            trailing_newline: true,
            resolved_root: Some(&resolved_root),
            out_rel_path: compact_out_rel,
        },
    )?;

    if req.json {
        Ok(compacted.json)
    } else {
        Ok(format_human_summary(
            &req.command,
            &graph,
            &payload,
            &compacted,
            req.list,
            req.top,
        ))
    }
}

fn walk_limits_from_request(req: &CliRequest) -> WalkLimits {
    let mut walk_limits = WalkLimits::default();
    if let Some(max_file_bytes) = req.max_file_bytes {
        walk_limits.max_file_bytes = max_file_bytes;
    }
    if let Some(max_bytes) = req.max_bytes {
        walk_limits.max_total_bytes = max_bytes;
    }
    if let Some(max_files) = req.max_files {
        walk_limits.max_files = max_files;
    }
    walk_limits
}

fn pattern_match_json(hit: &PatternMatch) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("file".to_string(), JsonVal::from(hit.file.as_str()));
    m.insert(
        "language".to_string(),
        JsonVal::from(hit.language.as_str()),
    );
    m.insert("line".to_string(), JsonVal::from(hit.line));
    m.insert("endLine".to_string(), JsonVal::from(hit.end_line));
    m.insert("column".to_string(), JsonVal::from(hit.column));
    if let Some(ref func) = hit.function {
        m.insert("function".to_string(), JsonVal::from(func.as_str()));
    }
    m.insert("snippet".to_string(), JsonVal::from(hit.snippet.as_str()));
    if !hit.captures.is_empty() {
        let mut caps = BTreeMap::new();
        for (k, v) in &hit.captures {
            caps.insert(k.clone(), JsonVal::from(v.as_str()));
        }
        m.insert("captures".to_string(), JsonVal::Obj(caps));
    }
    JsonVal::Obj(m)
}

#[allow(clippy::too_many_arguments)]
pub fn match_payload_filtered(
    resolved_root: &Path,
    graph: &CodeGraph,
    raw_pattern: &str,
    file_filter: Option<&str>,
    in_blast_radius: Option<&str>,
    max_depth: usize,
    filters: &QueryFilters,
    walk_limits: WalkLimits,
    jobs: Option<usize>,
) -> Result<JsonVal, CliError> {
    let compiled = compile_pattern(raw_pattern).map_err(|err| CliError::Usage(err.0))?;

    let mut scope_seed_found = true;
    let mut candidate_set: BTreeSet<String> = BTreeSet::new();

    if let Some(seed) = in_blast_radius {
        let br = graph.blast_radius(seed, max_depth);
        scope_seed_found = br.found;
        if br.found {
            candidate_set.insert(br.target.clone());
        }
        let include_upstream = matches!(
            filters.direction,
            BlastDirection::Upstream | BlastDirection::Both
        );
        let include_downstream = matches!(
            filters.direction,
            BlastDirection::Downstream | BlastDirection::Both
        );
        if include_upstream {
            for hop in &br.upstream {
                candidate_set.insert(hop.file.clone());
            }
        }
        if include_downstream {
            for hop in &br.downstream {
                candidate_set.insert(hop.file.clone());
            }
        }
    } else if let Some(target_file) = file_filter {
        candidate_set.insert(target_file.to_string());
    } else {
        for node in &graph.nodes {
            candidate_set.insert(node.file.clone());
        }
    }

    if let (Some(target_file), Some(_)) = (file_filter, in_blast_radius) {
        candidate_set.retain(|f| f == target_file);
    }

    let mut candidates: Vec<(String, Language)> = Vec::new();
    for rel_path in candidate_set {
        let lang_opt = graph
            .node(&rel_path)
            .map(|n| n.language)
            .or_else(|| Language::from_path(Path::new(&rel_path)));
        let Some(lang) = lang_opt else {
            continue;
        };
        if !filters.matches_graph_file(graph, &rel_path) {
            continue;
        }
        candidates.push((rel_path, lang));
    }

    let report = match_pattern_in_files(
        resolved_root,
        graph,
        &candidates,
        &compiled,
        walk_limits,
        jobs,
    )
    .map_err(CliError::Graph)?;

    let total_matches = report.matches.len();
    let matches_arr: Vec<JsonVal> = report
        .matches
        .iter()
        .skip(filters.offset)
        .map(pattern_match_json)
        .collect();

    let mut m = base_envelope("match");
    m.insert("pattern".to_string(), JsonVal::from(compiled.raw.as_str()));
    if let Some(target_file) = file_filter {
        m.insert("file".to_string(), JsonVal::from(target_file));
    }
    if let Some(seed) = in_blast_radius {
        let mut scope = BTreeMap::new();
        scope.insert("inBlastRadius".to_string(), JsonVal::from(seed));
        scope.insert("found".to_string(), JsonVal::from(scope_seed_found));
        scope.insert(
            "direction".to_string(),
            JsonVal::from(filters.direction.as_str()),
        );
        scope.insert("maxDepth".to_string(), JsonVal::from(max_depth));
        m.insert("scope".to_string(), JsonVal::Obj(scope));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert(
        "candidateFileCount".to_string(),
        JsonVal::from(report.candidate_files),
    );
    m.insert(
        "scannedFileCount".to_string(),
        JsonVal::from(report.scanned_files),
    );
    m.insert(
        "matchedFileCount".to_string(),
        JsonVal::from(report.matched_files),
    );
    m.insert("totalMatches".to_string(), JsonVal::from(total_matches));
    m.insert("matchCount".to_string(), JsonVal::from(matches_arr.len()));
    m.insert("matches".to_string(), JsonVal::Arr(matches_arr));
    Ok(JsonVal::Obj(m))
}

fn push_unique_path(out: &mut Vec<String>, seen: &mut BTreeSet<String>, path: &str) {
    if !path.is_empty() && seen.insert(path.to_string()) {
        out.push(path.to_string());
    }
}

fn collect_object_file_field(
    payload: &JsonVal,
    array_key: &str,
    field_key: &str,
    out: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    if let Some(arr) = payload.get(array_key).and_then(JsonVal::as_arr) {
        for item in arr {
            if let Some(f) = item.get(field_key).and_then(JsonVal::as_str) {
                push_unique_path(out, seen, f);
            }
        }
    }
}

fn collect_string_array(
    payload: &JsonVal,
    array_key: &str,
    out: &mut Vec<String>,
    seen: &mut BTreeSet<String>,
) {
    if let Some(arr) = payload.get(array_key).and_then(JsonVal::as_arr) {
        for item in arr {
            if let Some(f) = item.as_str() {
                push_unique_path(out, seen, f);
            }
        }
    }
}

/// Extract deterministic deduplicated relative file paths from an uncompacted query payload
/// for `--paths-only` / `--null` shell pipelines (`xargs sg ...`, `xargs -0 rg ...`).
pub fn extract_paths_from_payload(
    cmd: &Subcommand,
    payload: &JsonVal,
    top: Option<usize>,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    match cmd {
        Subcommand::Deps { .. } => {
            collect_object_file_field(payload, "dependencies", "file", &mut out, &mut seen);
        }
        Subcommand::Rdeps { .. } => {
            collect_object_file_field(payload, "dependents", "file", &mut out, &mut seen);
        }
        Subcommand::BlastRadius { .. } => {
            collect_object_file_field(payload, "upstream", "file", &mut out, &mut seen);
            collect_object_file_field(payload, "downstream", "file", &mut out, &mut seen);
        }
        Subcommand::Path { .. } => {
            if let Some(paths_arr) = payload.get("paths").and_then(JsonVal::as_arr) {
                for p in paths_arr {
                    if let Some(nodes) = p.get("path").and_then(JsonVal::as_arr) {
                        for n in nodes {
                            if let Some(f) = n.as_str() {
                                push_unique_path(&mut out, &mut seen, f);
                            }
                        }
                    }
                }
            } else {
                collect_string_array(payload, "path", &mut out, &mut seen);
            }
        }
        Subcommand::Cycles => {
            if let Some(cycles) = payload.get("cycles").and_then(JsonVal::as_arr) {
                for c in cycles {
                    if let Some(nodes) = c.get("nodes").and_then(JsonVal::as_arr) {
                        for n in nodes {
                            if let Some(f) = n.as_str() {
                                push_unique_path(&mut out, &mut seen, f);
                            }
                        }
                    }
                }
            }
        }
        Subcommand::Symbol { .. } => {
            collect_object_file_field(payload, "definitions", "file", &mut out, &mut seen);
            collect_string_array(payload, "exportedBy", &mut out, &mut seen);
            collect_string_array(payload, "referencedIn", &mut out, &mut seen);
        }
        Subcommand::Symbols => {
            collect_object_file_field(payload, "symbols", "file", &mut out, &mut seen);
        }
        Subcommand::Orphans => {
            collect_object_file_field(payload, "orphans", "file", &mut out, &mut seen);
        }
        Subcommand::DeadExports => {
            collect_object_file_field(payload, "deadExports", "file", &mut out, &mut seen);
        }
        Subcommand::Overlap { .. } => {
            collect_string_array(payload, "sharedFiles", &mut out, &mut seen);
            collect_string_array(payload, "sharedUpstream", &mut out, &mut seen);
            collect_string_array(payload, "sharedDownstream", &mut out, &mut seen);
            collect_object_file_field(payload, "sharedBlastRadius", "file", &mut out, &mut seen);
        }
        Subcommand::Subgraph { .. } => {
            collect_object_file_field(payload, "nodes", "file", &mut out, &mut seen);
        }
        Subcommand::Externals { .. } => {
            if let Some(pkgs) = payload.get("packages").and_then(JsonVal::as_arr) {
                for p in pkgs {
                    if let Some(files) = p.get("files").and_then(JsonVal::as_arr) {
                        for f in files {
                            if let Some(path) = f.as_str() {
                                push_unique_path(&mut out, &mut seen, path);
                            }
                        }
                    }
                }
            }
        }
        Subcommand::Unresolved { .. } => {
            collect_object_file_field(payload, "unresolved", "file", &mut out, &mut seen);
        }
        Subcommand::Stores => {
            collect_object_file_field(payload, "sinks", "file", &mut out, &mut seen);
            collect_object_file_field(payload, "wrappers", "file", &mut out, &mut seen);
        }
        Subcommand::Dataflow { .. } => {
            collect_object_file_field(payload, "origins", "file", &mut out, &mut seen);
            collect_object_file_field(payload, "forward", "file", &mut out, &mut seen);
            collect_object_file_field(payload, "sinks", "file", &mut out, &mut seen);
            collect_object_file_field(payload, "backward", "file", &mut out, &mut seen);
            collect_object_file_field(payload, "sources", "file", &mut out, &mut seen);
        }
        Subcommand::Match { .. } => {
            collect_object_file_field(payload, "matches", "file", &mut out, &mut seen);
        }
        Subcommand::Taint => {
            collect_object_file_field(payload, "leads", "sinkFile", &mut out, &mut seen);
            collect_object_file_field(payload, "leads", "sourceFile", &mut out, &mut seen);
        }
        Subcommand::Build
        | Subcommand::Outline { .. }
        | Subcommand::Modules
        | Subcommand::Stats
        | Subcommand::Diff { .. }
        | Subcommand::Batch
        | Subcommand::Export { .. } => {}
    }

    if let Some(limit) = top {
        out.truncate(limit);
    }
    out
}

fn format_paths_output(paths: &[String], null_delim: bool) -> String {
    if paths.is_empty() {
        return String::new();
    }
    if null_delim {
        let mut s = String::new();
        for p in paths {
            s.push_str(p);
            s.push('\0');
        }
        s
    } else {
        paths.join("\n")
    }
}

/// Attach `builtAt`, `stale`, and `staleFiles` metadata to a query response envelope.
pub fn attach_freshness_meta(
    payload: &mut JsonVal,
    graph: &CodeGraph,
    staleness: Option<&StalenessReport>,
) {
    if let Some(obj) = payload.as_obj_mut() {
        obj.insert("builtAt".to_string(), JsonVal::from(graph.built_at));
        let (stale, stale_files) = match staleness {
            Some(report) => (report.stale, report.stale_files),
            None => (false, 0),
        };
        obj.insert("stale".to_string(), JsonVal::from(stale));
        obj.insert("staleFiles".to_string(), JsonVal::from(stale_files));
    }
}

pub fn build_payload(graph: &CodeGraph) -> JsonVal {
    let mut m = base_envelope("build");
    m.insert("graphPath".to_string(), JsonVal::from(GRAPH_REL_PATH));
    m.insert("cachePath".to_string(), JsonVal::from(GRAPH_CACHE_REL_PATH));
    m.insert("owner".to_string(), JsonVal::from(graph.owner.as_str()));
    insert_core_stats(&mut m, graph);
    JsonVal::Obj(m)
}

fn edge_entry_json(
    graph: &CodeGraph,
    file: &str,
    relation: &str,
    weight: usize,
    symbols: &[String],
    lines: &[usize],
    guard: Option<&str>,
) -> JsonVal {
    let mut em = BTreeMap::new();
    em.insert("file".to_string(), JsonVal::from(file));
    em.insert("relation".to_string(), JsonVal::from(relation));
    em.insert("weight".to_string(), JsonVal::from(weight));
    em.insert(
        "symbols".to_string(),
        JsonVal::Arr(symbols.iter().map(|s| JsonVal::from(s.as_str())).collect()),
    );
    em.insert(
        "lines".to_string(),
        JsonVal::Arr(lines.iter().map(|&l| JsonVal::from(l)).collect()),
    );
    if let Some(g) = guard {
        em.insert("guard".to_string(), JsonVal::from(g));
    }
    if let Some(node) = graph.node(file) {
        em.insert(
            "language".to_string(),
            JsonVal::from(node.language.as_str()),
        );
        em.insert("fanIn".to_string(), JsonVal::from(node.fan_in));
        em.insert("fanOut".to_string(), JsonVal::from(node.fan_out));
        em.insert("instability".to_string(), JsonVal::from(node.instability));
        em.insert("isTest".to_string(), JsonVal::from(node.is_test));
        if let Some(ref ng) = node.guard {
            if guard.is_none() {
                em.insert("guard".to_string(), JsonVal::from(ng.as_str()));
            }
        }
    }
    JsonVal::Obj(em)
}

fn blast_hop_json(h: &BlastHop) -> JsonVal {
    let mut hm = BTreeMap::new();
    hm.insert("file".to_string(), JsonVal::from(h.file.as_str()));
    hm.insert("hop".to_string(), JsonVal::from(h.hop));
    hm.insert("via".to_string(), JsonVal::from(h.via.as_str()));
    hm.insert("language".to_string(), JsonVal::from(h.language.as_str()));
    hm.insert("instability".to_string(), JsonVal::from(h.instability));
    hm.insert("isTest".to_string(), JsonVal::from(h.is_test));
    JsonVal::Obj(hm)
}

fn path_step_json(step: &PathEdgeStep) -> JsonVal {
    let mut sm = BTreeMap::new();
    sm.insert("from".to_string(), JsonVal::from(step.from.as_str()));
    sm.insert("to".to_string(), JsonVal::from(step.to.as_str()));
    sm.insert("relation".to_string(), JsonVal::from(step.relation.as_str()));
    sm.insert(
        "symbols".to_string(),
        JsonVal::Arr(
            step.symbols
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    sm.insert(
        "lines".to_string(),
        JsonVal::Arr(step.lines.iter().map(|&l| JsonVal::from(l)).collect()),
    );
    if let Some(ref g) = step.guard {
        sm.insert("guard".to_string(), JsonVal::from(g.as_str()));
    }
    JsonVal::Obj(sm)
}

fn import_kind_as_str(kind: &ImportKind) -> &'static str {
    kind.as_str()
}

pub fn deps_payload(graph: &CodeGraph, target_rel: &str) -> JsonVal {
    deps_payload_filtered(graph, target_rel, &QueryFilters::default())
}

pub fn deps_payload_filtered(
    graph: &CodeGraph,
    target_rel: &str,
    filters: &QueryFilters,
) -> JsonVal {
    let node_opt = graph.node(target_rel);
    let edges = graph.direct_deps_with_relation(target_rel, filters.relation);
    let deps_arr: Vec<JsonVal> = edges
        .into_iter()
        .filter(|edge| filters.matches_graph_file(graph, &edge.to))
        .skip(filters.offset)
        .map(|edge| {
            edge_entry_json(
                graph,
                &edge.to,
                &edge.relation,
                edge.weight,
                &edge.symbols,
                &edge.lines,
                edge.guard.as_deref(),
            )
        })
        .collect();

    let mut m = base_envelope("deps");
    m.insert("target".to_string(), JsonVal::from(target_rel));
    m.insert("found".to_string(), JsonVal::from(node_opt.is_some()));
    if filters.relation != EdgeRelationFilter::All {
        m.insert(
            "relation".to_string(),
            JsonVal::from(filters.relation.as_str()),
        );
    }
    if let Some(n) = node_opt {
        m.insert("language".to_string(), JsonVal::from(n.language.as_str()));
        m.insert("fanIn".to_string(), JsonVal::from(n.fan_in));
        m.insert("fanOut".to_string(), JsonVal::from(n.fan_out));
        m.insert("instability".to_string(), JsonVal::from(n.instability));
    } else {
        m.insert("language".to_string(), JsonVal::Null);
        m.insert("fanIn".to_string(), JsonVal::from(0usize));
        m.insert("fanOut".to_string(), JsonVal::from(0usize));
        m.insert("instability".to_string(), JsonVal::from(0.0));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("count".to_string(), JsonVal::from(deps_arr.len()));
    m.insert("dependencies".to_string(), JsonVal::Arr(deps_arr));
    JsonVal::Obj(m)
}

pub fn multi_deps_payload_filtered(
    graph: &CodeGraph,
    targets: &[String],
    filters: &QueryFilters,
) -> JsonVal {
    let mut found_targets = Vec::new();
    let mut missing_targets = Vec::new();
    let mut agg: BTreeMap<&str, (&str, usize, BTreeSet<&str>, BTreeSet<usize>, Option<&str>)> =
        BTreeMap::new();

    for target in targets {
        if graph.node(target).is_some() {
            found_targets.push(target.as_str());
        } else {
            missing_targets.push(target.as_str());
        }
        for edge in graph.direct_deps_with_relation(target, filters.relation) {
            let entry = agg.entry(edge.to.as_str()).or_insert_with(|| {
                (
                    edge.relation.as_str(),
                    0,
                    BTreeSet::new(),
                    BTreeSet::new(),
                    edge.guard.as_deref(),
                )
            });
            entry.1 += edge.weight;
            for s in &edge.symbols {
                entry.2.insert(s.as_str());
            }
            for &line in &edge.lines {
                entry.3.insert(line);
            }
        }
    }

    let deps_arr: Vec<JsonVal> = agg
        .into_iter()
        .filter(|(file, _)| filters.matches_graph_file(graph, file))
        .skip(filters.offset)
        .map(|(file, (rel, weight, syms, lines, guard))| {
            let sym_vec: Vec<String> = syms.into_iter().map(String::from).collect();
            let line_vec: Vec<usize> = lines.into_iter().collect();
            edge_entry_json(graph, file, rel, weight, &sym_vec, &line_vec, guard)
        })
        .collect();

    let mut m = base_envelope("deps");
    m.insert(
        "targets".to_string(),
        JsonVal::Arr(targets.iter().map(|s| JsonVal::from(s.as_str())).collect()),
    );
    m.insert(
        "foundTargets".to_string(),
        JsonVal::Arr(found_targets.iter().map(|&s| JsonVal::from(s)).collect()),
    );
    m.insert(
        "missingTargets".to_string(),
        JsonVal::Arr(missing_targets.iter().map(|&s| JsonVal::from(s)).collect()),
    );
    m.insert("found".to_string(), JsonVal::from(!found_targets.is_empty()));
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("count".to_string(), JsonVal::from(deps_arr.len()));
    m.insert("dependencies".to_string(), JsonVal::Arr(deps_arr));
    JsonVal::Obj(m)
}

pub fn rdeps_payload(graph: &CodeGraph, target_rel: &str) -> JsonVal {
    rdeps_payload_filtered(graph, target_rel, &QueryFilters::default())
}

pub fn rdeps_payload_filtered(
    graph: &CodeGraph,
    target_rel: &str,
    filters: &QueryFilters,
) -> JsonVal {
    let node_opt = graph.node(target_rel);
    let edges = graph.direct_rdeps_with_relation(target_rel, filters.relation);
    let rdeps_arr: Vec<JsonVal> = edges
        .into_iter()
        .filter(|edge| filters.matches_graph_file(graph, &edge.from))
        .skip(filters.offset)
        .map(|edge| {
            edge_entry_json(
                graph,
                &edge.from,
                &edge.relation,
                edge.weight,
                &edge.symbols,
                &edge.lines,
                edge.guard.as_deref(),
            )
        })
        .collect();

    let mut m = base_envelope("rdeps");
    m.insert("target".to_string(), JsonVal::from(target_rel));
    m.insert("found".to_string(), JsonVal::from(node_opt.is_some()));
    if filters.relation != EdgeRelationFilter::All {
        m.insert(
            "relation".to_string(),
            JsonVal::from(filters.relation.as_str()),
        );
    }
    if let Some(n) = node_opt {
        m.insert("language".to_string(), JsonVal::from(n.language.as_str()));
        m.insert("fanIn".to_string(), JsonVal::from(n.fan_in));
        m.insert("fanOut".to_string(), JsonVal::from(n.fan_out));
        m.insert("instability".to_string(), JsonVal::from(n.instability));
    } else {
        m.insert("language".to_string(), JsonVal::Null);
        m.insert("fanIn".to_string(), JsonVal::from(0usize));
        m.insert("fanOut".to_string(), JsonVal::from(0usize));
        m.insert("instability".to_string(), JsonVal::from(0.0));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("count".to_string(), JsonVal::from(rdeps_arr.len()));
    m.insert("dependents".to_string(), JsonVal::Arr(rdeps_arr));
    JsonVal::Obj(m)
}

pub fn multi_rdeps_payload_filtered(
    graph: &CodeGraph,
    targets: &[String],
    filters: &QueryFilters,
) -> JsonVal {
    let mut found_targets = Vec::new();
    let mut missing_targets = Vec::new();
    let mut agg: BTreeMap<&str, (&str, usize, BTreeSet<&str>, BTreeSet<usize>, Option<&str>)> =
        BTreeMap::new();

    for target in targets {
        if graph.node(target).is_some() {
            found_targets.push(target.as_str());
        } else {
            missing_targets.push(target.as_str());
        }
        for edge in graph.direct_rdeps_with_relation(target, filters.relation) {
            let entry = agg.entry(edge.from.as_str()).or_insert_with(|| {
                (
                    edge.relation.as_str(),
                    0,
                    BTreeSet::new(),
                    BTreeSet::new(),
                    edge.guard.as_deref(),
                )
            });
            entry.1 += edge.weight;
            for s in &edge.symbols {
                entry.2.insert(s.as_str());
            }
            for &line in &edge.lines {
                entry.3.insert(line);
            }
        }
    }

    let rdeps_arr: Vec<JsonVal> = agg
        .into_iter()
        .filter(|(file, _)| filters.matches_graph_file(graph, file))
        .skip(filters.offset)
        .map(|(file, (rel, weight, syms, lines, guard))| {
            let sym_vec: Vec<String> = syms.into_iter().map(String::from).collect();
            let line_vec: Vec<usize> = lines.into_iter().collect();
            edge_entry_json(graph, file, rel, weight, &sym_vec, &line_vec, guard)
        })
        .collect();

    let mut m = base_envelope("rdeps");
    m.insert(
        "targets".to_string(),
        JsonVal::Arr(targets.iter().map(|s| JsonVal::from(s.as_str())).collect()),
    );
    m.insert(
        "foundTargets".to_string(),
        JsonVal::Arr(found_targets.iter().map(|&s| JsonVal::from(s)).collect()),
    );
    m.insert(
        "missingTargets".to_string(),
        JsonVal::Arr(missing_targets.iter().map(|&s| JsonVal::from(s)).collect()),
    );
    m.insert("found".to_string(), JsonVal::from(!found_targets.is_empty()));
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("count".to_string(), JsonVal::from(rdeps_arr.len()));
    m.insert("dependents".to_string(), JsonVal::Arr(rdeps_arr));
    JsonVal::Obj(m)
}

pub fn blast_radius_payload(graph: &CodeGraph, target_rel: &str, max_depth: usize) -> JsonVal {
    blast_radius_payload_filtered(graph, target_rel, max_depth, &QueryFilters::default())
}

pub fn blast_radius_payload_filtered(
    graph: &CodeGraph,
    target_rel: &str,
    max_depth: usize,
    filters: &QueryFilters,
) -> JsonVal {
    let br = graph.blast_radius_with_relation(target_rel, max_depth, filters.relation);

    let include_upstream = matches!(
        filters.direction,
        BlastDirection::Upstream | BlastDirection::Both
    );
    let include_downstream = matches!(
        filters.direction,
        BlastDirection::Downstream | BlastDirection::Both
    );

    let filtered_upstream: Vec<_> = if include_upstream {
        br.upstream
            .iter()
            .filter(|h| filters.matches_file(&h.file, Some(h.language.as_str()), h.is_test))
            .skip(filters.offset)
            .collect()
    } else {
        Vec::new()
    };

    let filtered_downstream: Vec<_> = if include_downstream {
        br.downstream
            .iter()
            .filter(|h| filters.matches_file(&h.file, Some(h.language.as_str()), h.is_test))
            .skip(filters.offset)
            .collect()
    } else {
        Vec::new()
    };

    let mut distinct = BTreeSet::new();
    for h in &filtered_upstream {
        distinct.insert(h.file.as_str());
    }
    for h in &filtered_downstream {
        distinct.insert(h.file.as_str());
    }
    let impacted_count = distinct.len();

    let upstream_arr: Vec<JsonVal> = filtered_upstream.into_iter().map(blast_hop_json).collect();
    let downstream_arr: Vec<JsonVal> = filtered_downstream
        .into_iter()
        .map(blast_hop_json)
        .collect();

    let mut m = base_envelope("blast-radius");
    m.insert("target".to_string(), JsonVal::from(br.target.as_str()));
    m.insert("found".to_string(), JsonVal::from(br.found));
    m.insert("maxDepth".to_string(), JsonVal::from(br.max_depth));
    m.insert(
        "direction".to_string(),
        JsonVal::from(filters.direction.as_str()),
    );
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert(
        "upstreamCount".to_string(),
        JsonVal::from(upstream_arr.len()),
    );
    m.insert(
        "downstreamCount".to_string(),
        JsonVal::from(downstream_arr.len()),
    );
    m.insert("impactedCount".to_string(), JsonVal::from(impacted_count));
    m.insert("upstream".to_string(), JsonVal::Arr(upstream_arr));
    m.insert("downstream".to_string(), JsonVal::Arr(downstream_arr));
    JsonVal::Obj(m)
}

pub fn multi_blast_radius_payload_filtered(
    graph: &CodeGraph,
    targets: &[String],
    max_depth: usize,
    filters: &QueryFilters,
) -> JsonVal {
    let br = graph.multi_blast_radius_with_relation(targets, max_depth, filters.relation);

    let include_upstream = matches!(
        filters.direction,
        BlastDirection::Upstream | BlastDirection::Both
    );
    let include_downstream = matches!(
        filters.direction,
        BlastDirection::Downstream | BlastDirection::Both
    );

    let filtered_upstream: Vec<_> = if include_upstream {
        br.upstream
            .iter()
            .filter(|h| filters.matches_file(&h.file, Some(h.language.as_str()), h.is_test))
            .skip(filters.offset)
            .collect()
    } else {
        Vec::new()
    };

    let filtered_downstream: Vec<_> = if include_downstream {
        br.downstream
            .iter()
            .filter(|h| filters.matches_file(&h.file, Some(h.language.as_str()), h.is_test))
            .skip(filters.offset)
            .collect()
    } else {
        Vec::new()
    };

    let mut distinct = BTreeSet::new();
    for h in &filtered_upstream {
        distinct.insert(h.file.as_str());
    }
    for h in &filtered_downstream {
        distinct.insert(h.file.as_str());
    }
    let impacted_count = distinct.len();

    let upstream_arr: Vec<JsonVal> = filtered_upstream.into_iter().map(blast_hop_json).collect();
    let downstream_arr: Vec<JsonVal> = filtered_downstream
        .into_iter()
        .map(blast_hop_json)
        .collect();

    let mut m = base_envelope("blast-radius");
    m.insert(
        "targets".to_string(),
        JsonVal::Arr(
            br.targets
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "foundTargets".to_string(),
        JsonVal::Arr(
            br.found_targets
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "missingTargets".to_string(),
        JsonVal::Arr(
            br.missing_targets
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert("found".to_string(), JsonVal::from(br.found));
    m.insert("maxDepth".to_string(), JsonVal::from(br.max_depth));
    m.insert(
        "direction".to_string(),
        JsonVal::from(filters.direction.as_str()),
    );
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert(
        "upstreamCount".to_string(),
        JsonVal::from(upstream_arr.len()),
    );
    m.insert(
        "downstreamCount".to_string(),
        JsonVal::from(downstream_arr.len()),
    );
    m.insert("impactedCount".to_string(), JsonVal::from(impacted_count));
    m.insert("upstream".to_string(), JsonVal::Arr(upstream_arr));
    m.insert("downstream".to_string(), JsonVal::Arr(downstream_arr));
    JsonVal::Obj(m)
}

pub fn path_payload(
    graph: &CodeGraph,
    from_rel: &str,
    to_rel: &str,
    max_paths: usize,
) -> JsonVal {
    path_payload_filtered(graph, from_rel, to_rel, max_paths, EdgeRelationFilter::All)
}

pub fn path_payload_filtered(
    graph: &CodeGraph,
    from_rel: &str,
    to_rel: &str,
    max_paths: usize,
    rel_filter: EdgeRelationFilter,
) -> JsonVal {
    let res = graph.shortest_path_with_relation(from_rel, to_rel, max_paths, rel_filter);

    let path_arr: Vec<JsonVal> = res.path.iter().map(|s| JsonVal::from(s.as_str())).collect();
    let steps_arr: Vec<JsonVal> = res.steps.iter().map(path_step_json).collect();

    let mut m = base_envelope("path");
    m.insert("from".to_string(), JsonVal::from(res.from.as_str()));
    m.insert("to".to_string(), JsonVal::from(res.to.as_str()));
    if rel_filter != EdgeRelationFilter::All {
        m.insert("relation".to_string(), JsonVal::from(rel_filter.as_str()));
    }
    m.insert("fromFound".to_string(), JsonVal::from(res.from_found));
    m.insert("toFound".to_string(), JsonVal::from(res.to_found));
    m.insert("found".to_string(), JsonVal::from(res.found));
    m.insert("hopCount".to_string(), JsonVal::from(res.hop_count));
    m.insert("path".to_string(), JsonVal::Arr(path_arr));
    m.insert("steps".to_string(), JsonVal::Arr(steps_arr));
    if max_paths > 1 || res.paths.len() > 1 {
        let paths_arr: Vec<JsonVal> = res
            .paths
            .iter()
            .map(|p| {
                let mut pm = BTreeMap::new();
                pm.insert(
                    "path".to_string(),
                    JsonVal::Arr(p.nodes.iter().map(|s| JsonVal::from(s.as_str())).collect()),
                );
                pm.insert(
                    "steps".to_string(),
                    JsonVal::Arr(p.steps.iter().map(path_step_json).collect()),
                );
                JsonVal::Obj(pm)
            })
            .collect();
        m.insert("pathCount".to_string(), JsonVal::from(paths_arr.len()));
        m.insert("paths".to_string(), JsonVal::Arr(paths_arr));
    }
    JsonVal::Obj(m)
}

pub fn function_path_payload(res: &FunctionPathResult) -> JsonVal {
    let path_arr: Vec<JsonVal> = res.path.iter().map(|s| JsonVal::from(s.as_str())).collect();
    let steps_arr: Vec<JsonVal> = res
        .steps
        .iter()
        .map(|s| {
            let mut sm = BTreeMap::new();
            sm.insert("fromFile".to_string(), JsonVal::from(s.from_file.as_str()));
            sm.insert(
                "fromFunction".to_string(),
                JsonVal::from(s.from_function.as_str()),
            );
            sm.insert("toFile".to_string(), JsonVal::from(s.to_file.as_str()));
            sm.insert(
                "toFunction".to_string(),
                JsonVal::from(s.to_function.as_str()),
            );
            sm.insert("callLine".to_string(), JsonVal::from(s.call_line));
            sm.insert(
                "confidence".to_string(),
                JsonVal::from(s.confidence.as_str()),
            );
            sm.insert(
                "relation".to_string(),
                JsonVal::from(if s.indirect { "indirect-calls" } else { "calls" }),
            );
            JsonVal::Obj(sm)
        })
        .collect();

    let mut m = base_envelope("path");
    m.insert("mode".to_string(), JsonVal::from("function"));
    m.insert("from".to_string(), JsonVal::from(res.from.as_str()));
    m.insert("to".to_string(), JsonVal::from(res.to.as_str()));
    m.insert("fromFound".to_string(), JsonVal::from(res.from_found));
    m.insert("toFound".to_string(), JsonVal::from(res.to_found));
    m.insert("found".to_string(), JsonVal::from(res.found));
    m.insert("hopCount".to_string(), JsonVal::from(res.hop_count));
    m.insert("path".to_string(), JsonVal::Arr(path_arr));
    m.insert("steps".to_string(), JsonVal::Arr(steps_arr));
    JsonVal::Obj(m)
}

pub fn outline_payload(graph: &CodeGraph, target_rel: &str) -> JsonVal {
    let node_opt = graph.node(target_rel);
    let cached_opt = graph.file_cache.get(target_rel);
    let found = node_opt.is_some() || cached_opt.is_some();

    let mut m = base_envelope("outline");
    m.insert("file".to_string(), JsonVal::from(target_rel));
    m.insert("found".to_string(), JsonVal::from(found));

    if !found {
        m.insert("language".to_string(), JsonVal::Null);
        m.insert("isTest".to_string(), JsonVal::from(is_test_path(target_rel)));
        m.insert("fanIn".to_string(), JsonVal::from(0usize));
        m.insert("fanOut".to_string(), JsonVal::from(0usize));
        m.insert("instability".to_string(), JsonVal::from(0.0));
        m.insert("exports".to_string(), JsonVal::Arr(Vec::new()));
        m.insert("definitions".to_string(), JsonVal::Arr(Vec::new()));
        m.insert("imports".to_string(), JsonVal::Arr(Vec::new()));
        return JsonVal::Obj(m);
    }

    let language = node_opt
        .map(|n| n.language)
        .or_else(|| cached_opt.map(|c| c.language));
    m.insert(
        "language".to_string(),
        match language {
            Some(lang) => JsonVal::from(lang.as_str()),
            None => JsonVal::Null,
        },
    );
    m.insert(
        "isTest".to_string(),
        JsonVal::from(node_opt.map_or_else(|| is_test_path(target_rel), |n| n.is_test)),
    );
    m.insert(
        "fanIn".to_string(),
        JsonVal::from(node_opt.map_or(0usize, |n| n.fan_in)),
    );
    m.insert(
        "fanOut".to_string(),
        JsonVal::from(node_opt.map_or(0usize, |n| n.fan_out)),
    );
    m.insert(
        "instability".to_string(),
        JsonVal::from(node_opt.map_or(0.0, |n| n.instability)),
    );

    let exports_arr: Vec<JsonVal> = if let Some(cached) = cached_opt {
        cached
            .scanned
            .exports
            .iter()
            .map(|s| JsonVal::from(s.as_str()))
            .collect()
    } else if let Some(node) = node_opt {
        node.exports
            .iter()
            .map(|s| JsonVal::from(s.as_str()))
            .collect()
    } else {
        Vec::new()
    };

    let defs_arr: Vec<JsonVal> = cached_opt
        .map(|cached| {
            cached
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
                .collect()
        })
        .unwrap_or_default();

    let imports_arr: Vec<JsonVal> = if let Some(cached) = cached_opt {
        let resolver = LocalResolver::from_paths(graph.nodes.iter().map(|n| n.file.as_str()));
        let direct_edges = graph.direct_deps(target_rel);
        cached
            .scanned
            .imports
            .iter()
            .map(|spec| {
                let mut resolved_targets =
                    resolver.resolve_import(target_rel, cached.language, spec);
                if resolved_targets.is_empty() {
                    for edge in &direct_edges {
                        if edge.lines.binary_search(&spec.line).is_ok() {
                            resolved_targets.push(edge.to.clone());
                        }
                    }
                    resolved_targets.sort();
                    resolved_targets.dedup();
                }
                let resolved_val = match resolved_targets.len() {
                    0 => JsonVal::Null,
                    1 => JsonVal::from(resolved_targets[0].as_str()),
                    _ => JsonVal::Arr(
                        resolved_targets
                            .iter()
                            .map(|s| JsonVal::from(s.as_str()))
                            .collect(),
                    ),
                };

                let mut im = BTreeMap::new();
                im.insert("raw".to_string(), JsonVal::from(spec.raw.as_str()));
                im.insert(
                    "kind".to_string(),
                    JsonVal::from(import_kind_as_str(&spec.kind)),
                );
                im.insert("line".to_string(), JsonVal::from(spec.line));
                im.insert(
                    "symbols".to_string(),
                    JsonVal::Arr(
                        spec.symbols
                            .iter()
                            .map(|s| JsonVal::from(s.as_str()))
                            .collect(),
                    ),
                );
                im.insert("resolved".to_string(), resolved_val);
                JsonVal::Obj(im)
            })
            .collect()
    } else {
        Vec::new()
    };

    m.insert("exports".to_string(), JsonVal::Arr(exports_arr));
    m.insert("definitions".to_string(), JsonVal::Arr(defs_arr));
    m.insert("imports".to_string(), JsonVal::Arr(imports_arr));
    JsonVal::Obj(m)
}

pub fn cycles_payload(graph: &CodeGraph) -> JsonVal {
    cycles_payload_filtered(graph, &QueryFilters::default())
}

pub fn cycles_payload_filtered(graph: &CodeGraph, filters: &QueryFilters) -> JsonVal {
    let cycles = graph.find_cycles();
    let cycles_arr: Vec<JsonVal> = cycles
        .iter()
        .filter(|c| {
            !filters.has_item_filter()
                || c.nodes
                    .iter()
                    .any(|node_file| filters.matches_graph_file(graph, node_file))
        })
        .skip(filters.offset)
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert("kind".to_string(), JsonVal::from(c.kind.as_str()));
            cm.insert("size".to_string(), JsonVal::from(c.size));
            cm.insert(
                "nodes".to_string(),
                JsonVal::Arr(c.nodes.iter().map(|n| JsonVal::from(n.as_str())).collect()),
            );
            JsonVal::Obj(cm)
        })
        .collect();

    let mut m = base_envelope("cycles");
    m.insert(
        "nodeCount".to_string(),
        JsonVal::from(graph.stats.node_count),
    );
    m.insert(
        "edgeCount".to_string(),
        JsonVal::from(graph.stats.edge_count),
    );
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("cycleCount".to_string(), JsonVal::from(cycles_arr.len()));
    m.insert("cycles".to_string(), JsonVal::Arr(cycles_arr));
    JsonVal::Obj(m)
}

pub fn symbol_payload(graph: &CodeGraph, name: &str) -> JsonVal {
    symbol_payload_filtered(graph, name, &QueryFilters::default())
}

pub fn symbol_payload_filtered(
    graph: &CodeGraph,
    name: &str,
    filters: &QueryFilters,
) -> JsonVal {
    let mut defs_arr: Vec<JsonVal> = Vec::new();
    let mut exported_by_set: BTreeSet<String> = BTreeSet::new();

    if let Some(entry) = graph.symbols.get(name) {
        for d in &entry.definitions {
            if !filters.matches_graph_file(graph, &d.file) {
                continue;
            }
            if let Some(want_kind) = filters.kind {
                if d.kind != want_kind {
                    continue;
                }
            }
            if filters.exported_only && !d.exported {
                continue;
            }
            let mut dm = BTreeMap::new();
            dm.insert("file".to_string(), JsonVal::from(d.file.as_str()));
            dm.insert("name".to_string(), JsonVal::from(d.name.as_str()));
            dm.insert("kind".to_string(), JsonVal::from(d.kind.as_str()));
            dm.insert("line".to_string(), JsonVal::from(d.line));
            dm.insert("exported".to_string(), JsonVal::from(d.exported));
            defs_arr.push(JsonVal::Obj(dm));
            if d.exported {
                exported_by_set.insert(d.file.clone());
            }
        }
    }

    // Also inspect per-file exports in `file_cache` and `nodes` (captures re-exports).
    if filters.kind.is_none() {
        for node in &graph.nodes {
            if !filters.matches_graph_file(graph, &node.file) {
                continue;
            }
            if node.exports.iter().any(|s| s == name) {
                exported_by_set.insert(node.file.clone());
            }
        }
        for (rel_path, cached) in &graph.file_cache {
            if !filters.matches_graph_file(graph, rel_path) {
                continue;
            }
            if cached
                .scanned
                .exports
                .binary_search_by(|s| s.as_str().cmp(name))
                .is_ok()
                || cached.scanned.exports.iter().any(|s| s == name)
            {
                exported_by_set.insert(rel_path.clone());
            }
        }
    }

    let classified =
        graph.classify_symbol_references_filtered(name, filters.kind, filters.exported_only);
    let confirmed_filtered: Vec<String> = classified
        .confirmed
        .into_iter()
        .filter(|r| filters.matches_graph_file(graph, r))
        .collect();
    let lexical_filtered: Vec<String> = classified
        .lexical
        .into_iter()
        .filter(|r| filters.matches_graph_file(graph, r))
        .collect();

    let referenced_filtered: Vec<String> = if filters.strict {
        confirmed_filtered.clone()
    } else {
        let mut union_set: BTreeSet<String> = BTreeSet::new();
        for f in &confirmed_filtered {
            union_set.insert(f.clone());
        }
        for f in &lexical_filtered {
            union_set.insert(f.clone());
        }
        union_set.into_iter().collect()
    };

    let needle_lower = name.to_ascii_lowercase();
    let mut partial_matches: Vec<JsonVal> = Vec::new();
    for sym_key in graph.symbols.keys() {
        if sym_key == name {
            continue;
        }
        if sym_key.to_ascii_lowercase().contains(&needle_lower) {
            partial_matches.push(JsonVal::from(sym_key.as_str()));
            if partial_matches.len() >= 25 {
                break;
            }
        }
    }

    let defs_arr: Vec<JsonVal> = defs_arr.into_iter().skip(filters.offset).collect();
    let exported_by: Vec<JsonVal> = exported_by_set
        .iter()
        .skip(filters.offset)
        .map(|s| JsonVal::from(s.as_str()))
        .collect();
    let confirmed_arr: Vec<JsonVal> = confirmed_filtered
        .iter()
        .skip(filters.offset)
        .map(|s| JsonVal::from(s.as_str()))
        .collect();
    let lexical_arr: Vec<JsonVal> = lexical_filtered
        .iter()
        .skip(filters.offset)
        .map(|s| JsonVal::from(s.as_str()))
        .collect();
    let referenced_in: Vec<JsonVal> = referenced_filtered
        .iter()
        .skip(filters.offset)
        .map(|s| JsonVal::from(s.as_str()))
        .collect();

    let mut m = base_envelope("symbol");
    m.insert("symbol".to_string(), JsonVal::from(name));
    m.insert("strict".to_string(), JsonVal::from(filters.strict));
    if let Some(want_kind) = filters.kind {
        m.insert("kind".to_string(), JsonVal::from(want_kind.as_str()));
    }
    if filters.exported_only {
        m.insert("exportedOnly".to_string(), JsonVal::from(true));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert(
        "definitionCount".to_string(),
        JsonVal::from(defs_arr.len()),
    );
    m.insert(
        "referenceFileCount".to_string(),
        JsonVal::from(referenced_in.len()),
    );
    m.insert(
        "confirmedCount".to_string(),
        JsonVal::from(confirmed_arr.len()),
    );
    m.insert("lexicalCount".to_string(), JsonVal::from(lexical_arr.len()));
    m.insert("definitions".to_string(), JsonVal::Arr(defs_arr));
    m.insert("exportedBy".to_string(), JsonVal::Arr(exported_by));
    m.insert(
        "confirmedReferences".to_string(),
        JsonVal::Arr(confirmed_arr),
    );
    m.insert("lexicalReferences".to_string(), JsonVal::Arr(lexical_arr));
    m.insert("referencedIn".to_string(), JsonVal::Arr(referenced_in));
    m.insert("partialMatches".to_string(), JsonVal::Arr(partial_matches));
    JsonVal::Obj(m)
}

pub fn symbols_payload(
    graph: &CodeGraph,
    name_prefix: Option<&str>,
    file_filter: Option<&str>,
) -> JsonVal {
    symbols_payload_filtered(graph, name_prefix, file_filter, &QueryFilters::default())
}

pub fn symbols_payload_filtered(
    graph: &CodeGraph,
    name_prefix: Option<&str>,
    file_filter: Option<&str>,
    filters: &QueryFilters,
) -> JsonVal {
    let mut matched: Vec<JsonVal> = Vec::new();

    for (sym_name, entry) in &graph.symbols {
        if let Some(pref) = name_prefix {
            if !sym_name.starts_with(pref) {
                continue;
            }
        }

        let matching_defs: Vec<_> = entry
            .definitions
            .iter()
            .filter(|d| {
                if let Some(target_file) = file_filter {
                    if d.file != target_file {
                        return false;
                    }
                }
                if let Some(want_kind) = filters.kind {
                    if d.kind != want_kind {
                        return false;
                    }
                }
                if filters.exported_only && !d.exported {
                    return false;
                }
                filters.matches_graph_file(graph, &d.file)
            })
            .collect();

        if matching_defs.is_empty() {
            continue;
        }

        let classified = graph.classify_symbol_references(sym_name);
        let confirmed_count = classified.confirmed.len();
        let ref_count = if filters.strict {
            confirmed_count
        } else {
            confirmed_count + classified.lexical.len()
        };

        for d in matching_defs {
            let mut sm = BTreeMap::new();
            sm.insert("name".to_string(), JsonVal::from(d.name.as_str()));
            sm.insert("kind".to_string(), JsonVal::from(d.kind.as_str()));
            sm.insert("file".to_string(), JsonVal::from(d.file.as_str()));
            sm.insert("line".to_string(), JsonVal::from(d.line));
            sm.insert("exported".to_string(), JsonVal::from(d.exported));
            sm.insert(
                "confirmedReferenceCount".to_string(),
                JsonVal::from(confirmed_count),
            );
            sm.insert("referenceCount".to_string(), JsonVal::from(ref_count));
            matched.push(JsonVal::Obj(sm));
        }
    }

    let total_matched = matched.len();
    let symbols_arr: Vec<JsonVal> = matched.into_iter().skip(filters.offset).collect();

    let mut m = base_envelope("symbols");
    if let Some(pref) = name_prefix {
        m.insert("prefix".to_string(), JsonVal::from(pref));
    }
    if let Some(target_file) = file_filter {
        m.insert("file".to_string(), JsonVal::from(target_file));
    }
    if let Some(want_kind) = filters.kind {
        m.insert("kind".to_string(), JsonVal::from(want_kind.as_str()));
    }
    if filters.exported_only {
        m.insert("exportedOnly".to_string(), JsonVal::from(true));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("totalMatched".to_string(), JsonVal::from(total_matched));
    m.insert("count".to_string(), JsonVal::from(symbols_arr.len()));
    m.insert("symbols".to_string(), JsonVal::Arr(symbols_arr));
    JsonVal::Obj(m)
}

pub fn modules_payload(graph: &CodeGraph, level: usize) -> JsonVal {
    modules_payload_filtered(graph, level, &QueryFilters::default())
}

pub fn modules_payload_filtered(
    graph: &CodeGraph,
    level: usize,
    filters: &QueryFilters,
) -> JsonVal {
    let rollup = graph.module_rollup(level);

    let matches_module = |mod_name: &str, langs: &[String]| -> bool {
        if let Some(want_lang) = filters.lang {
            if !langs.iter().any(|l| l == want_lang.as_str()) {
                return false;
            }
        }
        if let Some(ref pref) = filters.prefix {
            let matches_pref = mod_name == pref.as_str()
                || (mod_name.len() > pref.len()
                    && mod_name.starts_with(pref.as_str())
                    && mod_name.as_bytes()[pref.len()] == b'/')
                || (pref.len() > mod_name.len()
                    && pref.starts_with(mod_name)
                    && pref.as_bytes()[mod_name.len()] == b'/');
            if !matches_pref {
                return false;
            }
        }
        true
    };

    let retained_modules: Vec<_> = rollup
        .modules
        .iter()
        .filter(|m| matches_module(&m.module, &m.languages))
        .collect();
    let retained_set: BTreeSet<&str> = retained_modules.iter().map(|m| m.module.as_str()).collect();
    let has_mod_filter = filters.lang.is_some() || filters.prefix.is_some();

    let modules_arr: Vec<JsonVal> = retained_modules
        .into_iter()
        .skip(filters.offset)
        .map(|mr| {
            let mut mm = BTreeMap::new();
            mm.insert("module".to_string(), JsonVal::from(mr.module.as_str()));
            mm.insert("fileCount".to_string(), JsonVal::from(mr.file_count));
            mm.insert(
                "languages".to_string(),
                JsonVal::Arr(
                    mr.languages
                        .iter()
                        .map(|l| JsonVal::from(l.as_str()))
                        .collect(),
                ),
            );
            mm.insert(
                "internalEdges".to_string(),
                JsonVal::from(mr.internal_edges),
            );
            mm.insert("fanIn".to_string(), JsonVal::from(mr.fan_in));
            mm.insert("fanOut".to_string(), JsonVal::from(mr.fan_out));
            mm.insert("instability".to_string(), JsonVal::from(mr.instability));
            JsonVal::Obj(mm)
        })
        .collect();

    let edges_arr: Vec<JsonVal> = rollup
        .edges
        .iter()
        .filter(|e| {
            !has_mod_filter
                || retained_set.contains(e.from.as_str())
                || retained_set.contains(e.to.as_str())
        })
        .skip(filters.offset)
        .map(|e| {
            let mut em = BTreeMap::new();
            em.insert("from".to_string(), JsonVal::from(e.from.as_str()));
            em.insert("to".to_string(), JsonVal::from(e.to.as_str()));
            em.insert("weight".to_string(), JsonVal::from(e.weight));
            JsonVal::Obj(em)
        })
        .collect();

    let cycles_arr: Vec<JsonVal> = rollup
        .cycles
        .iter()
        .filter(|c| {
            !has_mod_filter || c.nodes.iter().any(|n| retained_set.contains(n.as_str()))
        })
        .skip(filters.offset)
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert("kind".to_string(), JsonVal::from(c.kind.as_str()));
            cm.insert("size".to_string(), JsonVal::from(c.size));
            cm.insert(
                "nodes".to_string(),
                JsonVal::Arr(c.nodes.iter().map(|n| JsonVal::from(n.as_str())).collect()),
            );
            JsonVal::Obj(cm)
        })
        .collect();

    let mut m = base_envelope("modules");
    m.insert("level".to_string(), JsonVal::from(rollup.level));
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("moduleCount".to_string(), JsonVal::from(modules_arr.len()));
    m.insert("edgeCount".to_string(), JsonVal::from(edges_arr.len()));
    m.insert("cycleCount".to_string(), JsonVal::from(cycles_arr.len()));
    m.insert("modules".to_string(), JsonVal::Arr(modules_arr));
    m.insert("edges".to_string(), JsonVal::Arr(edges_arr));
    m.insert("cycles".to_string(), JsonVal::Arr(cycles_arr));
    JsonVal::Obj(m)
}

pub fn orphans_payload(graph: &CodeGraph) -> JsonVal {
    orphans_payload_filtered(graph, &QueryFilters::default())
}

pub fn orphans_payload_filtered(graph: &CodeGraph, filters: &QueryFilters) -> JsonVal {
    let report = graph.find_orphans_and_entrypoints();
    let orphan_file_json = |item: &crate::graph::OrphanFile| -> JsonVal {
        let mut om = BTreeMap::new();
        om.insert("file".to_string(), JsonVal::from(item.file.as_str()));
        om.insert(
            "language".to_string(),
            JsonVal::from(item.language.as_str()),
        );
        om.insert("fanOut".to_string(), JsonVal::from(item.fan_out));
        om.insert("exports".to_string(), JsonVal::from(item.exports));
        om.insert("definitions".to_string(), JsonVal::from(item.definitions));
        if let Some(ref reason) = item.entrypoint_reason {
            om.insert("reason".to_string(), JsonVal::from(reason.as_str()));
        }
        JsonVal::Obj(om)
    };

    let entrypoints_arr: Vec<JsonVal> = report
        .entrypoints
        .iter()
        .filter(|f| filters.matches_file(&f.file, Some(f.language.as_str()), false))
        .skip(filters.offset)
        .map(orphan_file_json)
        .collect();

    let orphans_arr: Vec<JsonVal> = if filters.entrypoints_only {
        Vec::new()
    } else {
        report
            .orphans
            .iter()
            .filter(|f| filters.matches_file(&f.file, Some(f.language.as_str()), false))
            .skip(filters.offset)
            .map(orphan_file_json)
            .collect()
    };

    let mut m = base_envelope("orphans");
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    if filters.entrypoints_only {
        m.insert("entrypointsOnly".to_string(), JsonVal::from(true));
    }
    m.insert(
        "entrypointCount".to_string(),
        JsonVal::from(entrypoints_arr.len()),
    );
    m.insert("orphanCount".to_string(), JsonVal::from(orphans_arr.len()));
    m.insert("entrypoints".to_string(), JsonVal::Arr(entrypoints_arr));
    m.insert("orphans".to_string(), JsonVal::Arr(orphans_arr));
    JsonVal::Obj(m)
}

pub fn dead_exports_payload(graph: &CodeGraph) -> JsonVal {
    dead_exports_payload_filtered(graph, &QueryFilters::default())
}

pub fn dead_exports_payload_filtered(graph: &CodeGraph, filters: &QueryFilters) -> JsonVal {
    let dead = graph.find_dead_exports();
    let dead_arr: Vec<JsonVal> = dead
        .iter()
        .filter(|d| {
            if let Some(want_kind) = filters.kind {
                if d.kind != want_kind {
                    return false;
                }
            }
            filters.matches_graph_file(graph, &d.file)
        })
        .skip(filters.offset)
        .map(|d| {
            let mut dm = BTreeMap::new();
            dm.insert("file".to_string(), JsonVal::from(d.file.as_str()));
            dm.insert("name".to_string(), JsonVal::from(d.name.as_str()));
            dm.insert("kind".to_string(), JsonVal::from(d.kind.as_str()));
            dm.insert("line".to_string(), JsonVal::from(d.line));
            if let Some(node) = graph.node(&d.file) {
                dm.insert(
                    "language".to_string(),
                    JsonVal::from(node.language.as_str()),
                );
            }
            JsonVal::Obj(dm)
        })
        .collect();

    let mut m = base_envelope("dead-exports");
    if let Some(ref pref) = filters.prefix {
        m.insert("prefix".to_string(), JsonVal::from(pref.as_str()));
    }
    if let Some(want_kind) = filters.kind {
        m.insert("kind".to_string(), JsonVal::from(want_kind.as_str()));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("count".to_string(), JsonVal::from(dead_arr.len()));
    m.insert("deadExports".to_string(), JsonVal::Arr(dead_arr));
    JsonVal::Obj(m)
}

pub fn externals_payload(
    graph: &CodeGraph,
    file: Option<&str>,
    package: Option<&str>,
) -> JsonVal {
    externals_payload_filtered(graph, file, package, &QueryFilters::default())
}

pub fn externals_payload_filtered(
    graph: &CodeGraph,
    file: Option<&str>,
    package: Option<&str>,
    filters: &QueryFilters,
) -> JsonVal {
    let mut pkg_to_files: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (file_path, pkgs) in &graph.externals {
        if let Some(target_file) = file {
            if file_path.as_str() != target_file {
                continue;
            }
        }
        if !filters.matches_graph_file(graph, file_path) {
            continue;
        }
        for pkg in pkgs {
            if let Some(want_pkg) = package {
                if pkg.as_str() != want_pkg {
                    continue;
                }
            }
            pkg_to_files
                .entry(pkg.as_str())
                .or_default()
                .insert(file_path.as_str());
        }
    }

    let mut ranked: Vec<(&str, Vec<&str>)> = pkg_to_files
        .into_iter()
        .map(|(pkg, files)| (pkg, files.into_iter().collect()))
        .collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));

    let total_usages: usize = ranked.iter().map(|(_, files)| files.len()).sum();
    let packages_arr: Vec<JsonVal> = ranked
        .into_iter()
        .skip(filters.offset)
        .map(|(pkg, files)| {
            let mut pm = BTreeMap::new();
            pm.insert("package".to_string(), JsonVal::from(pkg));
            pm.insert("count".to_string(), JsonVal::from(files.len()));
            pm.insert(
                "files".to_string(),
                JsonVal::Arr(files.into_iter().map(JsonVal::from).collect()),
            );
            JsonVal::Obj(pm)
        })
        .collect();

    let mut m = base_envelope("externals");
    if let Some(target_file) = file {
        m.insert("file".to_string(), JsonVal::from(target_file));
        m.insert(
            "found".to_string(),
            JsonVal::from(graph.node(target_file).is_some()),
        );
    }
    if let Some(want_pkg) = package {
        m.insert("package".to_string(), JsonVal::from(want_pkg));
    }
    if let Some(ref pref) = filters.prefix {
        m.insert("prefix".to_string(), JsonVal::from(pref.as_str()));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("packageCount".to_string(), JsonVal::from(packages_arr.len()));
    m.insert("usageCount".to_string(), JsonVal::from(total_usages));
    m.insert("packages".to_string(), JsonVal::Arr(packages_arr));
    JsonVal::Obj(m)
}

pub fn unresolved_payload(graph: &CodeGraph, file: Option<&str>) -> JsonVal {
    unresolved_payload_filtered(graph, file, &QueryFilters::default())
}

pub fn unresolved_payload_filtered(
    graph: &CodeGraph,
    file: Option<&str>,
    filters: &QueryFilters,
) -> JsonVal {
    let items: Vec<JsonVal> = graph
        .unresolved
        .iter()
        .filter(|u| {
            if let Some(target_file) = file {
                if u.file.as_str() != target_file {
                    return false;
                }
            }
            filters.matches_graph_file(graph, &u.file)
        })
        .skip(filters.offset)
        .map(|u| {
            let mut um = BTreeMap::new();
            um.insert("file".to_string(), JsonVal::from(u.file.as_str()));
            um.insert("line".to_string(), JsonVal::from(u.line));
            um.insert("raw".to_string(), JsonVal::from(u.raw.as_str()));
            um.insert("kind".to_string(), JsonVal::from(u.kind.as_str()));
            JsonVal::Obj(um)
        })
        .collect();

    let mut m = base_envelope("unresolved");
    if let Some(target_file) = file {
        m.insert("file".to_string(), JsonVal::from(target_file));
        m.insert(
            "found".to_string(),
            JsonVal::from(graph.node(target_file).is_some()),
        );
    }
    if let Some(ref pref) = filters.prefix {
        m.insert("prefix".to_string(), JsonVal::from(pref.as_str()));
    }
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("count".to_string(), JsonVal::from(items.len()));
    m.insert("unresolved".to_string(), JsonVal::Arr(items));
    JsonVal::Obj(m)
}

fn sink_site_json(site: &SinkSite) -> JsonVal {
    let mut sm = BTreeMap::new();
    sm.insert("file".to_string(), JsonVal::from(site.file.as_str()));
    if let Some(ref func) = site.function {
        sm.insert("function".to_string(), JsonVal::from(func.as_str()));
    }
    sm.insert("line".to_string(), JsonVal::from(site.line));
    sm.insert("kind".to_string(), JsonVal::from(site.kind.as_str()));
    sm.insert("api".to_string(), JsonVal::from(site.api.as_str()));
    sm.insert(
        "confidence".to_string(),
        JsonVal::from(site.confidence.as_str()),
    );
    if !site.detail.is_empty() {
        sm.insert("detail".to_string(), JsonVal::from(site.detail.as_str()));
    }
    if let Some(ref g) = site.guard {
        sm.insert("guard".to_string(), JsonVal::from(g.as_str()));
    }
    if site.length_from_param {
        sm.insert("lengthFromParam".to_string(), JsonVal::from(true));
    }
    if site.source_tainted {
        sm.insert("sourceTainted".to_string(), JsonVal::from(true));
    }
    if !site.tainted_args.is_empty() {
        sm.insert(
            "taintedArgs".to_string(),
            JsonVal::Arr(
                site.tainted_args
                    .iter()
                    .map(|&(a, p)| JsonVal::Arr(vec![JsonVal::from(a), JsonVal::from(p)]))
                    .collect(),
            ),
        );
    }
    JsonVal::Obj(sm)
}

fn taint_lead_json(lead: &TaintLead) -> JsonVal {
    let mut lm = BTreeMap::new();
    lm.insert("sourceFile".to_string(), JsonVal::from(lead.source_file.as_str()));
    lm.insert(
        "sourceFunction".to_string(),
        JsonVal::from(lead.source_function.as_str()),
    );
    lm.insert("sourceLine".to_string(), JsonVal::from(lead.source_line));
    lm.insert("sourceKind".to_string(), JsonVal::from(lead.source_kind.as_str()));
    lm.insert("sourceApi".to_string(), JsonVal::from(lead.source_api.as_str()));
    lm.insert("sinkFile".to_string(), JsonVal::from(lead.sink_file.as_str()));
    if let Some(ref sf) = lead.sink_function {
        lm.insert("sinkFunction".to_string(), JsonVal::from(sf.as_str()));
    }
    lm.insert("sinkLine".to_string(), JsonVal::from(lead.sink_line));
    lm.insert("sinkKind".to_string(), JsonVal::from(lead.sink_kind.as_str()));
    lm.insert("sinkApi".to_string(), JsonVal::from(lead.sink_api.as_str()));
    if !lead.sink_detail.is_empty() {
        lm.insert("sinkDetail".to_string(), JsonVal::from(lead.sink_detail.as_str()));
    }
    lm.insert(
        "lengthFromParam".to_string(),
        JsonVal::from(lead.length_from_param),
    );
    lm.insert(
        "sourceTainted".to_string(),
        JsonVal::from(lead.source_tainted),
    );
    lm.insert("hop".to_string(), JsonVal::from(lead.hop));
    lm.insert(
        "via".to_string(),
        JsonVal::Arr(lead.via.iter().map(|v| JsonVal::from(v.as_str())).collect()),
    );
    lm.insert(
        "confidence".to_string(),
        JsonVal::from(lead.confidence.as_str()),
    );
    if let Some(ref g) = lead.guard {
        lm.insert("guard".to_string(), JsonVal::from(g.as_str()));
    }
    if lead.primitive_sink {
        lm.insert("primitiveSink".to_string(), JsonVal::from(true));
        if let (Some(ref af), Some(ref afn)) = (&lead.attributed_file, &lead.attributed_function) {
            let mut cm = BTreeMap::new();
            cm.insert("file".to_string(), JsonVal::from(af.as_str()));
            cm.insert("function".to_string(), JsonVal::from(afn.as_str()));
            if let Some(al) = lead.attributed_line {
                cm.insert("line".to_string(), JsonVal::from(al));
            }
            lm.insert("attributedCaller".to_string(), JsonVal::Obj(cm));
        }
    }
    JsonVal::Obj(lm)
}

pub fn taint_payload_filtered(
    graph: &CodeGraph,
    filter_kind: Option<SinkKind>,
    max_depth: usize,
    filters: &QueryFilters,
) -> JsonVal {
    let report = graph.query_taint(filter_kind, filters.prefix.as_deref(), max_depth);
    let extra_file_filter = filters.lang.is_some() || filters.tests_only || filters.exclude_tests;
    let filtered_leads: Vec<&TaintLead> = report
        .leads
        .iter()
        .filter(|l| !extra_file_filter || filters.matches_graph_file(graph, &l.sink_file))
        .collect();

    let mut by_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
    for l in &filtered_leads {
        *by_kind_counts
            .entry(l.sink_kind.as_str().to_string())
            .or_insert(0) += 1;
    }

    let leads_arr: Vec<JsonVal> = filtered_leads
        .into_iter()
        .skip(filters.offset)
        .map(taint_lead_json)
        .collect();
    let by_kind_obj: BTreeMap<String, JsonVal> = by_kind_counts
        .into_iter()
        .map(|(k, v)| (k, JsonVal::from(v)))
        .collect();

    let mut m = base_envelope("taint");
    if let Some(kind) = filter_kind {
        m.insert("sink".to_string(), JsonVal::from(kind.as_str()));
    }
    if let Some(ref pref) = filters.prefix {
        m.insert("prefix".to_string(), JsonVal::from(pref.as_str()));
    }
    m.insert("maxDepth".to_string(), JsonVal::from(report.max_depth));
    m.insert("sourceCount".to_string(), JsonVal::from(report.source_count));
    m.insert("leadCount".to_string(), JsonVal::from(leads_arr.len()));
    m.insert("byKind".to_string(), JsonVal::Obj(by_kind_obj));
    m.insert("leads".to_string(), JsonVal::Arr(leads_arr));
    JsonVal::Obj(m)
}

fn wrapper_sink_json(wrapper: &WrapperSink) -> JsonVal {
    let mut wm = BTreeMap::new();
    wm.insert("file".to_string(), JsonVal::from(wrapper.file.as_str()));
    wm.insert(
        "function".to_string(),
        JsonVal::from(wrapper.function.as_str()),
    );
    wm.insert("line".to_string(), JsonVal::from(wrapper.line));
    wm.insert("kind".to_string(), JsonVal::from(wrapper.kind.as_str()));
    wm.insert("api".to_string(), JsonVal::from(wrapper.api.as_str()));
    wm.insert(
        "confidence".to_string(),
        JsonVal::from(wrapper.confidence.as_str()),
    );
    wm.insert("hop".to_string(), JsonVal::from(wrapper.hop));
    wm.insert(
        "via".to_string(),
        JsonVal::Arr(
            wrapper
                .via
                .iter()
                .map(|v| JsonVal::from(v.as_str()))
                .collect(),
        ),
    );
    wm.insert(
        "sinkFile".to_string(),
        JsonVal::from(wrapper.sink_file.as_str()),
    );
    if let Some(ref sf) = wrapper.sink_function {
        wm.insert("sinkFunction".to_string(), JsonVal::from(sf.as_str()));
    }
    wm.insert("sinkLine".to_string(), JsonVal::from(wrapper.sink_line));
    JsonVal::Obj(wm)
}

pub fn stores_payload(
    graph: &CodeGraph,
    filter_kind: Option<SinkKind>,
    include_wrappers: bool,
) -> JsonVal {
    stores_payload_filtered(graph, filter_kind, include_wrappers, &QueryFilters::default())
}

pub fn stores_payload_filtered(
    graph: &CodeGraph,
    filter_kind: Option<SinkKind>,
    include_wrappers: bool,
    filters: &QueryFilters,
) -> JsonVal {
    let report = graph.query_stores(filter_kind, filters.prefix.as_deref(), include_wrappers);

    let extra_file_filter = filters.lang.is_some() || filters.tests_only || filters.exclude_tests;
    let filtered_sinks: Vec<&SinkSite> = report
        .sinks
        .iter()
        .filter(|s| !extra_file_filter || filters.matches_graph_file(graph, &s.file))
        .collect();
    let filtered_wrappers: Vec<&WrapperSink> = report
        .wrappers
        .iter()
        .filter(|w| !extra_file_filter || filters.matches_graph_file(graph, &w.file))
        .collect();

    let mut by_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
    for s in &filtered_sinks {
        *by_kind_counts
            .entry(s.kind.as_str().to_string())
            .or_insert(0) += 1;
    }

    let sinks_arr: Vec<JsonVal> = filtered_sinks
        .into_iter()
        .skip(filters.offset)
        .map(sink_site_json)
        .collect();
    let wrappers_arr: Vec<JsonVal> = filtered_wrappers
        .into_iter()
        .skip(filters.offset)
        .map(wrapper_sink_json)
        .collect();

    let by_kind_obj: BTreeMap<String, JsonVal> = by_kind_counts
        .into_iter()
        .map(|(k, v)| (k, JsonVal::from(v)))
        .collect();

    let mut m = base_envelope("stores");
    if let Some(kind) = filter_kind {
        m.insert("sink".to_string(), JsonVal::from(kind.as_str()));
    }
    if let Some(ref pref) = filters.prefix {
        m.insert("prefix".to_string(), JsonVal::from(pref.as_str()));
    }
    m.insert(
        "includeWrappers".to_string(),
        JsonVal::from(include_wrappers),
    );
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    m.insert("sinkCount".to_string(), JsonVal::from(sinks_arr.len()));
    m.insert(
        "wrapperCount".to_string(),
        JsonVal::from(wrappers_arr.len()),
    );
    m.insert("byKind".to_string(), JsonVal::Obj(by_kind_obj));
    m.insert("sinks".to_string(), JsonVal::Arr(sinks_arr));
    m.insert("wrappers".to_string(), JsonVal::Arr(wrappers_arr));
    JsonVal::Obj(m)
}

fn dataflow_origin_json(o: &DataflowOrigin) -> JsonVal {
    let mut om = BTreeMap::new();
    om.insert("file".to_string(), JsonVal::from(o.file.as_str()));
    om.insert("name".to_string(), JsonVal::from(o.name.as_str()));
    om.insert("line".to_string(), JsonVal::from(o.line));
    om.insert("endLine".to_string(), JsonVal::from(o.end_line));
    om.insert(
        "params".to_string(),
        JsonVal::Arr(o.params.iter().map(|p| JsonVal::from(p.as_str())).collect()),
    );
    om.insert(
        "returnsParams".to_string(),
        JsonVal::Arr(o.returns_params.iter().copied().map(JsonVal::from).collect()),
    );
    om.insert(
        "mutatesState".to_string(),
        JsonVal::Arr(
            o.mutates_state
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    om.insert("isEntrypoint".to_string(), JsonVal::from(o.is_entrypoint));
    JsonVal::Obj(om)
}

fn dataflow_hop_json(h: &DataflowHop) -> JsonVal {
    let mut hm = BTreeMap::new();
    hm.insert("file".to_string(), JsonVal::from(h.file.as_str()));
    hm.insert("function".to_string(), JsonVal::from(h.function.as_str()));
    hm.insert("line".to_string(), JsonVal::from(h.line));
    hm.insert("callLine".to_string(), JsonVal::from(h.call_line));
    hm.insert("hop".to_string(), JsonVal::from(h.hop));
    hm.insert(
        "via".to_string(),
        JsonVal::Arr(h.via.iter().map(|v| JsonVal::from(v.as_str())).collect()),
    );
    hm.insert(
        "argParamIndices".to_string(),
        JsonVal::Arr(
            h.arg_param_indices
                .iter()
                .map(|(arg_idx, param_idx)| {
                    JsonVal::Arr(vec![JsonVal::from(*arg_idx), JsonVal::from(*param_idx)])
                })
                .collect(),
        ),
    );
    hm.insert(
        "confidence".to_string(),
        JsonVal::from(h.confidence.as_str()),
    );
    hm.insert("isEntrypoint".to_string(), JsonVal::from(h.is_entrypoint));
    if !h.mutates_state.is_empty() {
        hm.insert(
            "mutatesState".to_string(),
            JsonVal::Arr(
                h.mutates_state
                    .iter()
                    .map(|s| JsonVal::from(s.as_str()))
                    .collect(),
            ),
        );
    }
    JsonVal::Obj(hm)
}

fn dataflow_boundary_json(b: &DataflowBoundary) -> JsonVal {
    let mut bm = BTreeMap::new();
    bm.insert("file".to_string(), JsonVal::from(b.file.as_str()));
    if let Some(ref func) = b.function {
        bm.insert("function".to_string(), JsonVal::from(func.as_str()));
    }
    bm.insert("line".to_string(), JsonVal::from(b.line));
    bm.insert("kind".to_string(), JsonVal::from(b.kind.as_str()));
    bm.insert("api".to_string(), JsonVal::from(b.api.as_str()));
    if !b.detail.is_empty() {
        bm.insert("detail".to_string(), JsonVal::from(b.detail.as_str()));
    }
    bm.insert("hop".to_string(), JsonVal::from(b.hop));
    bm.insert(
        "via".to_string(),
        JsonVal::Arr(b.via.iter().map(|v| JsonVal::from(v.as_str())).collect()),
    );
    bm.insert(
        "confidence".to_string(),
        JsonVal::from(b.confidence.as_str()),
    );
    JsonVal::Obj(bm)
}

pub fn dataflow_payload(
    graph: &CodeGraph,
    symbol: &str,
    file: Option<&str>,
    direction: FlowDirection,
    max_depth: usize,
) -> JsonVal {
    let trace = graph.trace_dataflow(symbol, file, direction, max_depth);

    let mut m = base_envelope("dataflow");
    m.insert("symbol".to_string(), JsonVal::from(trace.symbol.as_str()));
    if let Some(ref f) = trace.file_filter {
        m.insert("file".to_string(), JsonVal::from(f.as_str()));
    }
    m.insert(
        "direction".to_string(),
        JsonVal::from(trace.direction.as_str()),
    );
    m.insert("maxDepth".to_string(), JsonVal::from(trace.max_depth));
    m.insert("found".to_string(), JsonVal::from(trace.found));
    m.insert(
        "originCount".to_string(),
        JsonVal::from(trace.origins.len()),
    );
    m.insert(
        "forwardCount".to_string(),
        JsonVal::from(trace.forward.len()),
    );
    m.insert("sinkCount".to_string(), JsonVal::from(trace.sinks.len()));
    m.insert(
        "backwardCount".to_string(),
        JsonVal::from(trace.backward.len()),
    );
    m.insert(
        "sourceCount".to_string(),
        JsonVal::from(trace.sources.len()),
    );
    m.insert(
        "origins".to_string(),
        JsonVal::Arr(trace.origins.iter().map(dataflow_origin_json).collect()),
    );
    m.insert(
        "forward".to_string(),
        JsonVal::Arr(trace.forward.iter().map(dataflow_hop_json).collect()),
    );
    m.insert(
        "sinks".to_string(),
        JsonVal::Arr(trace.sinks.iter().map(dataflow_boundary_json).collect()),
    );
    m.insert(
        "backward".to_string(),
        JsonVal::Arr(trace.backward.iter().map(dataflow_hop_json).collect()),
    );
    m.insert(
        "sources".to_string(),
        JsonVal::Arr(trace.sources.iter().map(dataflow_boundary_json).collect()),
    );
    JsonVal::Obj(m)
}

pub fn stats_payload(graph: &CodeGraph) -> JsonVal {
    stats_payload_filtered(graph, &QueryFilters::default())
}

pub fn stats_payload_filtered(graph: &CodeGraph, filters: &QueryFilters) -> JsonVal {
    let mut hotspots: Vec<_> = graph
        .nodes
        .iter()
        .filter(|n| {
            n.fan_in + n.fan_out > 0
                && filters.matches_file(&n.file, Some(n.language.as_str()), n.is_test)
        })
        .collect();
    hotspots.sort_by(|a, b| {
        let deg_a = a.fan_in + a.fan_out;
        let deg_b = b.fan_in + b.fan_out;
        deg_b
            .cmp(&deg_a)
            .then_with(|| b.fan_in.cmp(&a.fan_in))
            .then_with(|| a.file.cmp(&b.file))
    });

    let hotspots_arr: Vec<JsonVal> = hotspots
        .into_iter()
        .skip(filters.offset)
        .take(50)
        .map(|n| {
            let mut hm = BTreeMap::new();
            hm.insert("file".to_string(), JsonVal::from(n.file.as_str()));
            hm.insert("language".to_string(), JsonVal::from(n.language.as_str()));
            hm.insert("fanIn".to_string(), JsonVal::from(n.fan_in));
            hm.insert("fanOut".to_string(), JsonVal::from(n.fan_out));
            hm.insert("degree".to_string(), JsonVal::from(n.fan_in + n.fan_out));
            hm.insert("instability".to_string(), JsonVal::from(n.instability));
            hm.insert("isTest".to_string(), JsonVal::from(n.is_test));
            JsonVal::Obj(hm)
        })
        .collect();

    let mut m = base_envelope("stats");
    m.insert("graphPath".to_string(), JsonVal::from(GRAPH_REL_PATH));
    m.insert("owner".to_string(), JsonVal::from(graph.owner.as_str()));
    if filters.offset > 0 {
        m.insert("offset".to_string(), JsonVal::from(filters.offset));
    }
    insert_core_stats(&mut m, graph);
    m.insert("hotspots".to_string(), JsonVal::Arr(hotspots_arr));
    JsonVal::Obj(m)
}

fn resolve_path_list(
    resolved_root: &Path,
    raw_files: &[String],
) -> Result<Vec<String>, CliError> {
    let mut resolved = Vec::with_capacity(raw_files.len());
    let mut seen = BTreeSet::new();
    for raw in raw_files {
        let rel = resolve_path_within_root(resolved_root, raw).map_err(GraphError::from)?;
        if seen.insert(rel.clone()) {
            resolved.push(rel);
        }
    }
    Ok(resolved)
}

fn edge_record_json(edge: &EdgeRecord) -> JsonVal {
    let mut em = BTreeMap::new();
    em.insert("from".to_string(), JsonVal::from(edge.from.as_str()));
    em.insert("to".to_string(), JsonVal::from(edge.to.as_str()));
    em.insert("relation".to_string(), JsonVal::from(edge.relation.as_str()));
    em.insert("weight".to_string(), JsonVal::from(edge.weight));
    em.insert(
        "symbols".to_string(),
        JsonVal::Arr(
            edge.symbols
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    em.insert(
        "lines".to_string(),
        JsonVal::Arr(edge.lines.iter().map(|&l| JsonVal::from(l)).collect()),
    );
    if let Some(ref g) = edge.guard {
        em.insert("guard".to_string(), JsonVal::from(g.as_str()));
    }
    JsonVal::Obj(em)
}

fn load_graph_snapshot(
    resolved_root: &Path,
    raw_against: &str,
) -> Result<(String, CodeGraph), CliError> {
    let rel = resolve_path_within_root(resolved_root, raw_against).map_err(GraphError::from)?;
    let bytes = read_regular_file_bounded(resolved_root, &rel, MAX_GRAPH_READ_BYTES)
        .map_err(GraphError::from)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| GraphError::InvalidSchema("baseline graph file is not valid UTF-8".into()))?;
    let parsed = crate::json::parse_json(text).map_err(GraphError::from)?;
    let baseline = CodeGraph::from_json_val(&parsed)?;
    Ok((rel, baseline))
}

pub fn overlap_payload(
    graph: &CodeGraph,
    set_a: &[String],
    set_b: &[String],
    max_depth: usize,
) -> JsonVal {
    let report = graph.compute_overlap(set_a, set_b, max_depth);

    let blast_arr: Vec<JsonVal> = report
        .shared_blast_radius
        .iter()
        .map(|entry| {
            let mut bm = BTreeMap::new();
            bm.insert("file".to_string(), JsonVal::from(entry.file.as_str()));
            bm.insert("hopA".to_string(), JsonVal::from(entry.hop_a));
            bm.insert("hopB".to_string(), JsonVal::from(entry.hop_b));
            bm.insert(
                "relationA".to_string(),
                JsonVal::from(entry.relation_a.as_str()),
            );
            bm.insert(
                "relationB".to_string(),
                JsonVal::from(entry.relation_b.as_str()),
            );
            JsonVal::Obj(bm)
        })
        .collect();

    let boundary_arr: Vec<JsonVal> = report.boundary_edges.iter().map(edge_record_json).collect();

    let mut m = base_envelope("overlap");
    m.insert(
        "setA".to_string(),
        JsonVal::Arr(
            report
                .set_a
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "setB".to_string(),
        JsonVal::Arr(
            report
                .set_b
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "foundA".to_string(),
        JsonVal::Arr(
            report
                .found_a
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "missingA".to_string(),
        JsonVal::Arr(
            report
                .missing_a
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "foundB".to_string(),
        JsonVal::Arr(
            report
                .found_b
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "missingB".to_string(),
        JsonVal::Arr(
            report
                .missing_b
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert("maxDepth".to_string(), JsonVal::from(report.max_depth));
    m.insert("conflicts".to_string(), JsonVal::from(report.conflicts));
    m.insert(
        "sharedFileCount".to_string(),
        JsonVal::from(report.shared_files.len()),
    );
    m.insert(
        "sharedFiles".to_string(),
        JsonVal::Arr(
            report
                .shared_files
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "sharedUpstream".to_string(),
        JsonVal::Arr(
            report
                .shared_upstream
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "sharedDownstream".to_string(),
        JsonVal::Arr(
            report
                .shared_downstream
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert("sharedBlastCount".to_string(), JsonVal::from(blast_arr.len()));
    m.insert("sharedBlastRadius".to_string(), JsonVal::Arr(blast_arr));
    m.insert(
        "boundaryEdgeCount".to_string(),
        JsonVal::from(boundary_arr.len()),
    );
    m.insert("boundaryEdges".to_string(), JsonVal::Arr(boundary_arr));
    JsonVal::Obj(m)
}

pub fn subgraph_payload(
    graph: &CodeGraph,
    seed_files: &[String],
    max_depth: usize,
) -> JsonVal {
    subgraph_payload_filtered(graph, seed_files, max_depth, EdgeRelationFilter::All)
}

pub fn subgraph_payload_filtered(
    graph: &CodeGraph,
    seed_files: &[String],
    max_depth: usize,
    rel_filter: EdgeRelationFilter,
) -> JsonVal {
    let report = graph.extract_subgraph_with_relation(seed_files, max_depth, rel_filter);

    let nodes_arr: Vec<JsonVal> = report
        .nodes
        .iter()
        .map(|n| {
            let mut nm = BTreeMap::new();
            nm.insert("file".to_string(), JsonVal::from(n.file.as_str()));
            nm.insert("language".to_string(), JsonVal::from(n.language.as_str()));
            nm.insert("fanIn".to_string(), JsonVal::from(n.fan_in));
            nm.insert("fanOut".to_string(), JsonVal::from(n.fan_out));
            nm.insert("instability".to_string(), JsonVal::from(n.instability));
            nm.insert("isTest".to_string(), JsonVal::from(n.is_test));
            nm.insert(
                "exports".to_string(),
                JsonVal::Arr(
                    n.exports
                        .iter()
                        .map(|e| JsonVal::from(e.as_str()))
                        .collect(),
                ),
            );
            JsonVal::Obj(nm)
        })
        .collect();

    let internal_arr: Vec<JsonVal> = report.internal_edges.iter().map(edge_record_json).collect();
    let inbound_arr: Vec<JsonVal> = report
        .boundary_inbound
        .iter()
        .map(edge_record_json)
        .collect();
    let outbound_arr: Vec<JsonVal> = report
        .boundary_outbound
        .iter()
        .map(edge_record_json)
        .collect();

    let mut m = base_envelope("subgraph");
    m.insert(
        "seedFiles".to_string(),
        JsonVal::Arr(
            report
                .seed_files
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "foundSeeds".to_string(),
        JsonVal::Arr(
            report
                .found_seeds
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "missingSeeds".to_string(),
        JsonVal::Arr(
            report
                .missing_seeds
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert("found".to_string(), JsonVal::from(report.found));
    m.insert("maxDepth".to_string(), JsonVal::from(report.max_depth));
    m.insert("nodeCount".to_string(), JsonVal::from(nodes_arr.len()));
    m.insert("nodes".to_string(), JsonVal::Arr(nodes_arr));
    m.insert(
        "internalEdgeCount".to_string(),
        JsonVal::from(internal_arr.len()),
    );
    m.insert("internalEdges".to_string(), JsonVal::Arr(internal_arr));
    m.insert(
        "boundaryInboundCount".to_string(),
        JsonVal::from(inbound_arr.len()),
    );
    m.insert("boundaryInbound".to_string(), JsonVal::Arr(inbound_arr));
    m.insert(
        "boundaryOutboundCount".to_string(),
        JsonVal::from(outbound_arr.len()),
    );
    m.insert("boundaryOutbound".to_string(), JsonVal::Arr(outbound_arr));
    JsonVal::Obj(m)
}

pub fn diff_payload(baseline: &CodeGraph, current: &CodeGraph, against_rel: &str) -> JsonVal {
    let diff = diff_graphs(baseline, current);

    let added_edges: Vec<JsonVal> = diff.added_edges.iter().map(edge_record_json).collect();
    let removed_edges: Vec<JsonVal> = diff.removed_edges.iter().map(edge_record_json).collect();

    let cycle_to_json = |c: &crate::graph::CycleRecord| -> JsonVal {
        let mut cm = BTreeMap::new();
        cm.insert("kind".to_string(), JsonVal::from(c.kind.as_str()));
        cm.insert("size".to_string(), JsonVal::from(c.size));
        cm.insert(
            "nodes".to_string(),
            JsonVal::Arr(c.nodes.iter().map(|n| JsonVal::from(n.as_str())).collect()),
        );
        JsonVal::Obj(cm)
    };

    let new_cycles: Vec<JsonVal> = diff.new_cycles.iter().map(cycle_to_json).collect();
    let resolved_cycles: Vec<JsonVal> = diff.resolved_cycles.iter().map(cycle_to_json).collect();

    let removed_exports: Vec<JsonVal> = diff
        .removed_exports
        .iter()
        .map(|re| {
            let mut rm = BTreeMap::new();
            rm.insert("file".to_string(), JsonVal::from(re.file.as_str()));
            rm.insert("name".to_string(), JsonVal::from(re.name.as_str()));
            if let Some(kind) = re.kind {
                rm.insert("kind".to_string(), JsonVal::from(kind.as_str()));
            }
            rm.insert("fileRemoved".to_string(), JsonVal::from(re.file_removed));
            JsonVal::Obj(rm)
        })
        .collect();

    let instability_deltas: Vec<JsonVal> = diff
        .instability_deltas
        .iter()
        .map(|d| {
            let mut dm = BTreeMap::new();
            dm.insert("file".to_string(), JsonVal::from(d.file.as_str()));
            dm.insert("before".to_string(), JsonVal::from(d.before));
            dm.insert("after".to_string(), JsonVal::from(d.after));
            dm.insert("delta".to_string(), JsonVal::from(d.delta));
            JsonVal::Obj(dm)
        })
        .collect();

    let mut m = base_envelope("diff");
    m.insert("against".to_string(), JsonVal::from(against_rel));
    m.insert("hasChanges".to_string(), JsonVal::from(diff.has_changes()));
    m.insert(
        "addedNodeCount".to_string(),
        JsonVal::from(diff.added_nodes.len()),
    );
    m.insert(
        "addedNodes".to_string(),
        JsonVal::Arr(
            diff.added_nodes
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "removedNodeCount".to_string(),
        JsonVal::from(diff.removed_nodes.len()),
    );
    m.insert(
        "removedNodes".to_string(),
        JsonVal::Arr(
            diff.removed_nodes
                .iter()
                .map(|s| JsonVal::from(s.as_str()))
                .collect(),
        ),
    );
    m.insert(
        "addedEdgeCount".to_string(),
        JsonVal::from(added_edges.len()),
    );
    m.insert("addedEdges".to_string(), JsonVal::Arr(added_edges));
    m.insert(
        "removedEdgeCount".to_string(),
        JsonVal::from(removed_edges.len()),
    );
    m.insert("removedEdges".to_string(), JsonVal::Arr(removed_edges));
    m.insert(
        "newCycleCount".to_string(),
        JsonVal::from(new_cycles.len()),
    );
    m.insert("newCycles".to_string(), JsonVal::Arr(new_cycles));
    m.insert(
        "resolvedCycleCount".to_string(),
        JsonVal::from(resolved_cycles.len()),
    );
    m.insert("resolvedCycles".to_string(), JsonVal::Arr(resolved_cycles));
    m.insert(
        "removedExportCount".to_string(),
        JsonVal::from(removed_exports.len()),
    );
    m.insert("removedExports".to_string(), JsonVal::Arr(removed_exports));
    m.insert(
        "instabilityDeltaCount".to_string(),
        JsonVal::from(instability_deltas.len()),
    );
    m.insert(
        "instabilityDeltas".to_string(),
        JsonVal::Arr(instability_deltas),
    );
    JsonVal::Obj(m)
}

fn execute_batch<R: Read>(
    resolved_root: &Path,
    graph: &CodeGraph,
    staleness: Option<&StalenessReport>,
    req: &CliRequest,
    base_filters: &QueryFilters,
    mut stdin_reader: R,
    out_rel: Option<&str>,
) -> Result<String, CliError> {
    let mut buf = Vec::new();
    stdin_reader
        .by_ref()
        .take((MAX_STDIN_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| CliError::Usage(format!("failed to read batch queries from stdin: {err}")))?;
    if buf.len() > MAX_STDIN_BYTES {
        return Err(CliError::Usage(format!(
            "batch stdin input exceeds maximum allowed size of {MAX_STDIN_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| CliError::Usage("batch stdin input must be valid UTF-8".into()))?;

    let raw_lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if raw_lines.len() > MAX_BATCH_QUERIES {
        return Err(CliError::Usage(format!(
            "batch mode accepts at most {MAX_BATCH_QUERIES} queries per invocation (got {})",
            raw_lines.len()
        )));
    }

    let mut output_lines = Vec::with_capacity(raw_lines.len());
    let mut ok_count = 0usize;
    let mut err_count = 0usize;

    for line in raw_lines {
        match execute_batch_line(resolved_root, graph, req, base_filters, line) {
            Ok((mut payload, item_top, item_id)) => {
                attach_freshness_meta(&mut payload, graph, staleness);
                if let (Some(id_val), Some(obj)) = (item_id, payload.as_obj_mut()) {
                    obj.insert("id".to_string(), id_val);
                }
                match compact_json_payload(
                    &payload,
                    &CompactOptions {
                        max_bytes: MAX_OUTPUT_BYTES,
                        top: item_top,
                        trailing_newline: true,
                        resolved_root: None,
                        out_rel_path: None,
                    },
                ) {
                    Ok(compacted) => {
                        ok_count += 1;
                        output_lines.push(compacted.json);
                    }
                    Err(err) => {
                        err_count += 1;
                        output_lines.push(format_error_json(&CliError::Graph(err)));
                    }
                }
            }
            Err(err) => {
                err_count += 1;
                output_lines.push(format_error_json(&err));
            }
        }
    }

    let joined = output_lines.join("\n");
    if let Some(rel) = out_rel {
        let mut bytes = joined.as_bytes().to_vec();
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        write_atomic_within_root(resolved_root, rel, &bytes)?;
    }

    if req.json {
        Ok(joined)
    } else {
        let mut summary = base_envelope("batch");
        summary.insert("queryCount".to_string(), JsonVal::from(output_lines.len()));
        summary.insert("okCount".to_string(), JsonVal::from(ok_count));
        summary.insert("errorCount".to_string(), JsonVal::from(err_count));
        let summary_val = JsonVal::Obj(summary);
        let compacted = CompactedJson {
            json: String::new(),
            truncated: false,
            omitted: 0,
            full_report_path: out_rel.map(String::from),
        };
        Ok(format_human_summary(
            &Subcommand::Batch,
            graph,
            &summary_val,
            &compacted,
            false,
            None,
        ))
    }
}

fn batch_extract_files(
    resolved_root: &Path,
    obj: &BTreeMap<String, JsonVal>,
    cmd: &str,
) -> Result<Vec<String>, CliError> {
    let mut raw_files = Vec::new();
    if let Some(arr) = obj.get("files").and_then(JsonVal::as_arr) {
        for item in arr {
            let s = item.as_str().ok_or_else(|| {
                CliError::Usage(format!("batch '{cmd}': 'files' entries must be strings"))
            })?;
            raw_files.push(s.to_string());
        }
    } else if let Some(single) = obj.get("file").and_then(JsonVal::as_str) {
        raw_files.push(single.to_string());
    }
    if raw_files.is_empty() {
        return Err(CliError::Usage(format!(
            "batch '{cmd}': requires non-empty 'files' array or 'file' string"
        )));
    }
    resolve_path_list(resolved_root, &raw_files)
}

fn batch_extract_string_array(
    resolved_root: &Path,
    obj: &BTreeMap<String, JsonVal>,
    cmd: &str,
    primary_key: &str,
    alt_key: &str,
) -> Result<Vec<String>, CliError> {
    let arr_val = obj.get(primary_key).or_else(|| obj.get(alt_key));
    let Some(arr) = arr_val.and_then(JsonVal::as_arr) else {
        return Err(CliError::Usage(format!(
            "batch '{cmd}': requires non-empty '{primary_key}' string array"
        )));
    };
    let mut raw_files = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            CliError::Usage(format!(
                "batch '{cmd}': '{primary_key}' entries must be strings"
            ))
        })?;
        raw_files.push(s.to_string());
    }
    if raw_files.is_empty() {
        return Err(CliError::Usage(format!(
            "batch '{cmd}': '{primary_key}' must not be empty"
        )));
    }
    resolve_path_list(resolved_root, &raw_files)
}

fn execute_batch_line(
    resolved_root: &Path,
    graph: &CodeGraph,
    req: &CliRequest,
    base_filters: &QueryFilters,
    line: &str,
) -> Result<(JsonVal, Option<usize>, Option<JsonVal>), CliError> {
    let parsed = crate::json::parse_json(line)
        .map_err(|err| CliError::Usage(format!("malformed batch JSON: {err}")))?;
    let Some(obj) = parsed.as_obj() else {
        return Err(CliError::Usage(
            "batch query line must be a JSON object".into(),
        ));
    };
    let item_id = obj.get("id").and_then(|v| match v {
        JsonVal::Str(_) | JsonVal::Int(_) => Some(v.clone()),
        _ => None,
    });
    let cmd = obj
        .get("cmd")
        .or_else(|| obj.get("command"))
        .and_then(JsonVal::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::Usage("batch query object requires non-empty 'cmd' string".into()))?;

    let mut filters = base_filters.clone();
    if let Some(raw_dir) = obj.get("direction").and_then(JsonVal::as_str) {
        filters.direction = parse_direction_flag(raw_dir)?;
    }
    if let Some(raw_lang) = obj.get("lang").and_then(JsonVal::as_str) {
        filters.lang = Some(parse_lang_flag(raw_lang)?);
    }
    if let Some(raw_kind) = obj.get("kind").and_then(JsonVal::as_str) {
        filters.kind = Some(parse_kind_flag(raw_kind)?);
    }
    if let Some(off) = obj.get("offset").and_then(JsonVal::as_usize) {
        filters.offset = off;
    }
    if let Some(v) = obj
        .get("testsOnly")
        .or_else(|| obj.get("tests_only"))
        .and_then(JsonVal::as_bool)
    {
        filters.tests_only = v;
    }
    if let Some(v) = obj
        .get("excludeTests")
        .or_else(|| obj.get("exclude_tests"))
        .and_then(JsonVal::as_bool)
    {
        filters.exclude_tests = v;
    }
    if filters.tests_only && filters.exclude_tests {
        return Err(CliError::Usage(
            "batch query cannot set both testsOnly and excludeTests".into(),
        ));
    }
    if let Some(v) = obj.get("strict").and_then(JsonVal::as_bool) {
        filters.strict = v;
    }
    if let Some(v) = obj
        .get("exportedOnly")
        .or_else(|| obj.get("exported_only"))
        .and_then(JsonVal::as_bool)
    {
        filters.exported_only = v;
    }

    let raw_prefix = obj.get("prefix").and_then(JsonVal::as_str);
    if let Some(raw_p) = raw_prefix {
        if cmd != "symbols" {
            filters.prefix = Some(parse_prefix_flag(raw_p)?);
        }
    }

    let item_top = obj.get("top").and_then(JsonVal::as_usize).or(req.top);
    let depth = obj
        .get("depth")
        .and_then(JsonVal::as_usize)
        .unwrap_or(req.depth)
        .min(MAX_BLAST_DEPTH);
    let level = obj
        .get("level")
        .and_then(JsonVal::as_usize)
        .unwrap_or(req.level)
        .clamp(MIN_MODULE_LEVEL, MAX_MODULE_LEVEL);

    let (payload, compact_top) = match cmd {
        "deps" => {
            let targets = batch_extract_files(resolved_root, obj, "deps")?;
            let p = if targets.len() == 1 {
                deps_payload_filtered(graph, &targets[0], &filters)
            } else {
                multi_deps_payload_filtered(graph, &targets, &filters)
            };
            (p, item_top)
        }
        "rdeps" => {
            let targets = batch_extract_files(resolved_root, obj, "rdeps")?;
            let p = if targets.len() == 1 {
                rdeps_payload_filtered(graph, &targets[0], &filters)
            } else {
                multi_rdeps_payload_filtered(graph, &targets, &filters)
            };
            (p, item_top)
        }
        "blast-radius" => {
            let targets = batch_extract_files(resolved_root, obj, "blast-radius")?;
            let p = if targets.len() == 1 {
                blast_radius_payload_filtered(graph, &targets[0], depth, &filters)
            } else {
                multi_blast_radius_payload_filtered(graph, &targets, depth, &filters)
            };
            (p, item_top)
        }
        "path" => {
            let raw_from = obj
                .get("from")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| CliError::Usage("batch 'path': requires 'from' string".into()))?;
            let raw_to = obj
                .get("to")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| CliError::Usage("batch 'path': requires 'to' string".into()))?;
            let from_rel =
                resolve_path_within_root(resolved_root, raw_from).map_err(GraphError::from)?;
            let to_rel =
                resolve_path_within_root(resolved_root, raw_to).map_err(GraphError::from)?;
            let max_paths = item_top.unwrap_or(1).max(1);
            (path_payload(graph, &from_rel, &to_rel, max_paths), None)
        }
        "outline" => {
            let raw_file = obj
                .get("file")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| CliError::Usage("batch 'outline': requires 'file' string".into()))?;
            let rel =
                resolve_path_within_root(resolved_root, raw_file).map_err(GraphError::from)?;
            (outline_payload(graph, &rel), item_top)
        }
        "cycles" => (cycles_payload_filtered(graph, &filters), item_top),
        "symbol" => {
            let name = obj
                .get("name")
                .and_then(JsonVal::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::Usage("batch 'symbol': requires non-empty 'name' string".into())
                })?;
            (symbol_payload_filtered(graph, name, &filters), item_top)
        }
        "symbols" => {
            let sym_prefix = match raw_prefix {
                Some(raw_p) => Some(parse_symbol_prefix_flag(raw_p)?),
                None => None,
            };
            let target_file = match obj.get("file").and_then(JsonVal::as_str) {
                Some(raw_f) => {
                    Some(resolve_path_within_root(resolved_root, raw_f).map_err(GraphError::from)?)
                }
                None => None,
            };
            let mut sym_filters = filters.clone();
            sym_filters.prefix = None;
            (
                symbols_payload_filtered(
                    graph,
                    sym_prefix.as_deref(),
                    target_file.as_deref(),
                    &sym_filters,
                ),
                item_top,
            )
        }
        "modules" => (modules_payload_filtered(graph, level, &filters), item_top),
        "orphans" => (orphans_payload_filtered(graph, &filters), item_top),
        "dead-exports" => (dead_exports_payload_filtered(graph, &filters), item_top),
        "stats" => (stats_payload_filtered(graph, &filters), item_top),
        "overlap" => {
            let set_a = batch_extract_string_array(resolved_root, obj, "overlap", "setA", "set_a")?;
            let set_b = batch_extract_string_array(resolved_root, obj, "overlap", "setB", "set_b")?;
            (overlap_payload(graph, &set_a, &set_b, depth), item_top)
        }
        "subgraph" => {
            let targets = batch_extract_files(resolved_root, obj, "subgraph")?;
            (subgraph_payload(graph, &targets, depth), item_top)
        }
        "diff" => {
            let raw_against = obj
                .get("against")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| {
                    CliError::Usage("batch 'diff': requires 'against' string path".into())
                })?;
            let (against_rel, baseline) = load_graph_snapshot(resolved_root, raw_against)?;
            (diff_payload(&baseline, graph, &against_rel), item_top)
        }
        "export" => {
            let raw_fmt = obj
                .get("format")
                .and_then(JsonVal::as_str)
                .unwrap_or("mermaid");
            let fmt = parse_export_format_flag(raw_fmt)?;
            let target_rel = match obj.get("target").and_then(JsonVal::as_str) {
                Some(raw_t) => {
                    Some(resolve_path_within_root(resolved_root, raw_t).map_err(GraphError::from)?)
                }
                None => None,
            };
            (
                export_payload_filtered(
                    graph,
                    fmt,
                    target_rel.as_deref(),
                    depth,
                    level,
                    item_top,
                    &filters,
                ),
                None,
            )
        }
        "externals" => {
            let file_rel = match obj.get("file").and_then(JsonVal::as_str) {
                Some(raw_f) => {
                    Some(resolve_path_within_root(resolved_root, raw_f).map_err(GraphError::from)?)
                }
                None => None,
            };
            let pkg = obj
                .get("package")
                .and_then(JsonVal::as_str)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            (
                externals_payload_filtered(graph, file_rel.as_deref(), pkg, &filters),
                item_top,
            )
        }
        "unresolved" => {
            let file_rel = match obj.get("file").and_then(JsonVal::as_str) {
                Some(raw_f) => {
                    Some(resolve_path_within_root(resolved_root, raw_f).map_err(GraphError::from)?)
                }
                None => None,
            };
            (
                unresolved_payload_filtered(graph, file_rel.as_deref(), &filters),
                item_top,
            )
        }
        "stores" => {
            let filter_kind = match obj.get("sink").and_then(JsonVal::as_str) {
                Some(raw_s) => Some(parse_sink_flag(raw_s)?),
                None => None,
            };
            let direct_only = obj
                .get("directOnly")
                .or_else(|| obj.get("direct_only"))
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            (
                stores_payload_filtered(graph, filter_kind, !direct_only, &filters),
                item_top,
            )
        }
        "taint" => {
            let filter_kind = match obj.get("sink").and_then(JsonVal::as_str) {
                Some(raw_s) => Some(parse_sink_flag(raw_s)?),
                None => None,
            };
            let taint_depth = obj
                .get("depth")
                .and_then(JsonVal::as_usize)
                .unwrap_or(DEFAULT_DATAFLOW_DEPTH)
                .min(MAX_DATAFLOW_DEPTH);
            (
                taint_payload_filtered(graph, filter_kind, taint_depth, &filters),
                item_top,
            )
        }
        "dataflow" => {
            let sym = obj
                .get("symbol")
                .and_then(JsonVal::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::Usage("batch 'dataflow': requires non-empty 'symbol' string".into())
                })?;
            let file_rel = match obj.get("file").and_then(JsonVal::as_str) {
                Some(raw_f) => {
                    Some(resolve_path_within_root(resolved_root, raw_f).map_err(GraphError::from)?)
                }
                None => None,
            };
            let flow_dir = match obj.get("direction").and_then(JsonVal::as_str) {
                Some(raw_d) => parse_flow_direction_flag(raw_d)?,
                None => FlowDirection::Both,
            };
            let flow_depth = obj
                .get("depth")
                .and_then(JsonVal::as_usize)
                .unwrap_or(DEFAULT_DATAFLOW_DEPTH)
                .min(MAX_DATAFLOW_DEPTH);
            (
                dataflow_payload(graph, sym, file_rel.as_deref(), flow_dir, flow_depth),
                item_top,
            )
        }
        "match" => {
            let pat = obj
                .get("pattern")
                .and_then(JsonVal::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CliError::Usage("batch 'match': requires non-empty 'pattern' string".into())
                })?;
            let file_rel = match obj.get("file").and_then(JsonVal::as_str) {
                Some(raw_f) => {
                    Some(resolve_path_within_root(resolved_root, raw_f).map_err(GraphError::from)?)
                }
                None => None,
            };
            let blast_seed_rel = match obj
                .get("inBlastRadius")
                .or_else(|| obj.get("in_blast_radius"))
                .and_then(JsonVal::as_str)
            {
                Some(raw_s) => {
                    Some(resolve_path_within_root(resolved_root, raw_s).map_err(GraphError::from)?)
                }
                None => None,
            };
            let walk_limits = walk_limits_from_request(req);
            let p = match_payload_filtered(
                resolved_root,
                graph,
                pat,
                file_rel.as_deref(),
                blast_seed_rel.as_deref(),
                depth,
                &filters,
                walk_limits,
                req.jobs,
            )?;
            (p, item_top)
        }
        other => {
            return Err(CliError::Usage(format!(
                "unknown batch command '{other}'"
            )));
        }
    };

    Ok((payload, compact_top, item_id))
}

/// Sanitize a label for safe inclusion inside a Mermaid `id["label"]` node definition.
pub fn sanitize_mermaid_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            out.push(' ');
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '#' => out.push_str("&#35;"),
            ';' => out.push_str("&#59;"),
            '[' => out.push_str("&#91;"),
            ']' => out.push_str("&#93;"),
            '{' => out.push_str("&#123;"),
            '}' => out.push_str("&#125;"),
            '(' => out.push_str("&#40;"),
            ')' => out.push_str("&#41;"),
            '|' => out.push_str("&#124;"),
            '`' => out.push_str("&#96;"),
            '\\' => out.push_str("&#92;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Sanitize a label for safe inclusion inside a Graphviz DOT double-quoted string.
pub fn sanitize_dot_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            out.push(' ');
            continue;
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

fn render_mermaid(
    nodes: &[(String, String)],
    edges: &[(usize, usize, usize)],
    omitted_nodes: usize,
    omitted_edges: usize,
) -> String {
    let mut lines = Vec::with_capacity(nodes.len() + edges.len() + 2);
    lines.push("flowchart LR".to_string());
    for (idx, (_key, label)) in nodes.iter().enumerate() {
        let safe = sanitize_mermaid_label(label);
        lines.push(format!("  n{idx}[\"{safe}\"]"));
    }
    for &(from_idx, to_idx, weight) in edges {
        if weight > 1 {
            lines.push(format!("  n{from_idx} -->|{weight}| n{to_idx}"));
        } else {
            lines.push(format!("  n{from_idx} --> n{to_idx}"));
        }
    }
    if omitted_nodes > 0 || omitted_edges > 0 {
        lines.push(format!(
            "  %% truncated: {omitted_nodes} nodes, {omitted_edges} edges omitted"
        ));
    }
    lines.join("\n")
}

fn render_dot(
    nodes: &[(String, String)],
    edges: &[(usize, usize, usize)],
    omitted_nodes: usize,
    omitted_edges: usize,
) -> String {
    let mut lines = Vec::with_capacity(nodes.len() + edges.len() + 4);
    lines.push("digraph crew_graph {".to_string());
    lines.push("  rankdir=LR;".to_string());
    for (idx, (_key, label)) in nodes.iter().enumerate() {
        let safe = sanitize_dot_label(label);
        lines.push(format!("  n{idx} [label=\"{safe}\"];"));
    }
    for &(from_idx, to_idx, weight) in edges {
        if weight > 1 {
            lines.push(format!("  n{from_idx} -> n{to_idx} [label=\"{weight}\"];"));
        } else {
            lines.push(format!("  n{from_idx} -> n{to_idx};"));
        }
    }
    if omitted_nodes > 0 || omitted_edges > 0 {
        lines.push(format!(
            "  // truncated: {omitted_nodes} nodes, {omitted_edges} edges omitted"
        ));
    }
    lines.push("}".to_string());
    lines.join("\n")
}

pub fn export_payload_filtered(
    graph: &CodeGraph,
    format: ExportFormat,
    target_rel: Option<&str>,
    max_depth: usize,
    level: usize,
    top: Option<usize>,
    filters: &QueryFilters,
) -> JsonVal {
    let max_nodes = top.unwrap_or(DEFAULT_EXPORT_MAX_NODES).max(1);
    let max_edges = DEFAULT_EXPORT_MAX_EDGES.max(max_nodes.saturating_mul(3));

    let (scope, found, all_nodes, all_edges): (
        &'static str,
        bool,
        Vec<(String, String)>,
        Vec<(String, String, usize)>,
    ) = match target_rel {
        None => {
            let rollup = graph.module_rollup(level);
            let mut mod_nodes: Vec<(String, String)> = rollup
                .modules
                .iter()
                .filter(|mr| {
                    if let Some(ref pref) = filters.prefix {
                        let matches_pref = mr.module == pref.as_str()
                            || mr.module.starts_with(&format!("{pref}/"))
                            || pref.starts_with(&format!("{}/", mr.module));
                        if !matches_pref {
                            return false;
                        }
                    }
                    if let Some(want_lang) = filters.lang {
                        if !mr.languages.iter().any(|l| l == want_lang.as_str()) {
                            return false;
                        }
                    }
                    true
                })
                .map(|mr| (mr.module.clone(), mr.module.clone()))
                .collect();
            mod_nodes.sort_by(|a, b| a.0.cmp(&b.0));
            let mod_set: BTreeSet<&str> = mod_nodes.iter().map(|(k, _)| k.as_str()).collect();
            let mut mod_edges: Vec<(String, String, usize)> = rollup
                .edges
                .iter()
                .filter(|e| mod_set.contains(e.from.as_str()) && mod_set.contains(e.to.as_str()))
                .map(|e| (e.from.clone(), e.to.clone(), e.weight))
                .collect();
            mod_edges.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            ("modules", !mod_nodes.is_empty(), mod_nodes, mod_edges)
        }
        Some(target) if graph.node(target).is_some() => {
            let sub = graph.extract_subgraph(&[target.to_string()], max_depth);
            let mut file_nodes: Vec<(String, String)> = sub
                .nodes
                .iter()
                .filter(|n| {
                    n.file == target
                        || filters.matches_file(&n.file, Some(n.language.as_str()), n.is_test)
                })
                .map(|n| (n.file.clone(), n.file.clone()))
                .collect();
            file_nodes.sort_by(|a, b| a.0.cmp(&b.0));
            let node_set: BTreeSet<&str> = file_nodes.iter().map(|(k, _)| k.as_str()).collect();
            let mut file_edges: Vec<(String, String, usize)> = sub
                .internal_edges
                .iter()
                .filter(|e| node_set.contains(e.from.as_str()) && node_set.contains(e.to.as_str()))
                .map(|e| (e.from.clone(), e.to.clone(), e.weight))
                .collect();
            file_edges.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            ("neighborhood", sub.found, file_nodes, file_edges)
        }
        Some(dir_prefix) => {
            let prefix_slash = format!("{dir_prefix}/");
            let mut dir_nodes: Vec<(String, String)> = graph
                .nodes
                .iter()
                .filter(|n| {
                    (n.file == dir_prefix || n.file.starts_with(&prefix_slash))
                        && filters.matches_file(&n.file, Some(n.language.as_str()), n.is_test)
                })
                .map(|n| (n.file.clone(), n.file.clone()))
                .collect();
            dir_nodes.sort_by(|a, b| a.0.cmp(&b.0));
            let node_set: BTreeSet<&str> = dir_nodes.iter().map(|(k, _)| k.as_str()).collect();
            let mut dir_edges: Vec<(String, String, usize)> = graph
                .edges
                .iter()
                .filter(|e| node_set.contains(e.from.as_str()) && node_set.contains(e.to.as_str()))
                .map(|e| (e.from.clone(), e.to.clone(), e.weight))
                .collect();
            dir_edges.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            ("directory", !dir_nodes.is_empty(), dir_nodes, dir_edges)
        }
    };

    let total_nodes = all_nodes.len();
    let omitted_nodes = total_nodes.saturating_sub(max_nodes);
    let kept_nodes: Vec<(String, String)> = all_nodes.into_iter().take(max_nodes).collect();

    let id_map: BTreeMap<&str, usize> = kept_nodes
        .iter()
        .enumerate()
        .map(|(idx, (key, _))| (key.as_str(), idx))
        .collect();

    let mapped_edges: Vec<(usize, usize, usize)> = all_edges
        .iter()
        .filter_map(|(from, to, weight)| {
            let &f_idx = id_map.get(from.as_str())?;
            let &t_idx = id_map.get(to.as_str())?;
            Some((f_idx, t_idx, *weight))
        })
        .collect();
    let total_edges = mapped_edges.len();
    let omitted_edges = total_edges.saturating_sub(max_edges);
    let kept_edges: Vec<(usize, usize, usize)> = mapped_edges.into_iter().take(max_edges).collect();

    let diagram = match format {
        ExportFormat::Mermaid => {
            render_mermaid(&kept_nodes, &kept_edges, omitted_nodes, omitted_edges)
        }
        ExportFormat::Dot => render_dot(&kept_nodes, &kept_edges, omitted_nodes, omitted_edges),
    };

    let mut m = base_envelope("export");
    m.insert("format".to_string(), JsonVal::from(format.as_str()));
    m.insert("scope".to_string(), JsonVal::from(scope));
    if let Some(t) = target_rel {
        m.insert("target".to_string(), JsonVal::from(t));
    }
    if target_rel.is_none() {
        m.insert("level".to_string(), JsonVal::from(level));
    } else if scope == "neighborhood" {
        m.insert("maxDepth".to_string(), JsonVal::from(max_depth));
    }
    m.insert("found".to_string(), JsonVal::from(found));
    m.insert("nodeCount".to_string(), JsonVal::from(kept_nodes.len()));
    m.insert("edgeCount".to_string(), JsonVal::from(kept_edges.len()));
    m.insert(
        "truncated".to_string(),
        JsonVal::from(omitted_nodes > 0 || omitted_edges > 0),
    );
    m.insert(
        "omitted".to_string(),
        JsonVal::from(omitted_nodes + omitted_edges),
    );
    m.insert("diagram".to_string(), JsonVal::from(diagram));
    JsonVal::Obj(m)
}

fn base_envelope(cmd: &str) -> BTreeMap<String, JsonVal> {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonVal::from(true));
    m.insert("schema".to_string(), JsonVal::from(QUERY_SCHEMA));
    m.insert("command".to_string(), JsonVal::from(cmd));
    m
}

fn insert_core_stats(m: &mut BTreeMap<String, JsonVal>, graph: &CodeGraph) {
    m.insert(
        "nodeCount".to_string(),
        JsonVal::from(graph.stats.node_count),
    );
    m.insert(
        "edgeCount".to_string(),
        JsonVal::from(graph.stats.edge_count),
    );
    m.insert(
        "cycleCount".to_string(),
        JsonVal::from(graph.stats.cycle_count),
    );
    m.insert(
        "symbolCount".to_string(),
        JsonVal::from(graph.stats.symbol_count),
    );
    m.insert(
        "cacheHits".to_string(),
        JsonVal::from(graph.stats.cache_hits),
    );
    m.insert(
        "rescanned".to_string(),
        JsonVal::from(graph.stats.rescanned),
    );

    let mut lang_map = BTreeMap::new();
    for (lang, count) in &graph.stats.by_language {
        lang_map.insert(lang.clone(), JsonVal::from(*count));
    }
    m.insert("byLanguage".to_string(), JsonVal::Obj(lang_map));

    let mut walk_map = BTreeMap::new();
    walk_map.insert(
        "skippedSymlinks".to_string(),
        JsonVal::from(graph.stats.walk.skipped_symlinks),
    );
    walk_map.insert(
        "skippedIgnoredDirs".to_string(),
        JsonVal::from(graph.stats.walk.skipped_ignored_dirs),
    );
    walk_map.insert(
        "skippedIgnoredFiles".to_string(),
        JsonVal::from(graph.stats.walk.skipped_ignored_files),
    );
    walk_map.insert(
        "skippedUnsupported".to_string(),
        JsonVal::from(graph.stats.walk.skipped_unsupported),
    );
    walk_map.insert(
        "skippedOversized".to_string(),
        JsonVal::from(graph.stats.walk.skipped_oversized),
    );
    walk_map.insert(
        "skippedOverLimit".to_string(),
        JsonVal::from(graph.stats.walk.skipped_over_limit),
    );
    walk_map.insert(
        "truncatedByMaxFiles".to_string(),
        JsonVal::from(graph.stats.walk.truncated_by_max_files),
    );
    walk_map.insert(
        "truncatedByBytes".to_string(),
        JsonVal::from(graph.stats.walk.truncated_by_bytes),
    );
    walk_map.insert(
        "strippedEmbeddedDataFiles".to_string(),
        JsonVal::from(graph.stats.walk.stripped_embedded_data_files),
    );
    m.insert("walk".to_string(), JsonVal::Obj(walk_map));

    if !graph.stats.walk.skipped_oversized_files.is_empty() {
        let reports: Vec<JsonVal> = graph
            .stats
            .walk
            .skipped_oversized_files
            .iter()
            .map(oversized_file_report_to_json)
            .collect();
        let warnings: Vec<JsonVal> = graph
            .stats
            .walk
            .skipped_oversized_files
            .iter()
            .map(|r| {
                JsonVal::from(format!(
                    "skipped oversized {}: {} — {}",
                    r.file, r.reason, r.hint
                ))
            })
            .collect();
        m.insert("skippedOversizedFiles".to_string(), JsonVal::Arr(reports));
        m.insert("warnings".to_string(), JsonVal::Arr(warnings));
    }
}

/// Deterministically compact `payload` so the UTF-8 JSON output (including trailing newline when
/// `options.trailing_newline` is set) never exceeds `options.max_bytes` (`8192` bytes by default).
pub fn compact_json_payload(
    payload: &JsonVal,
    options: &CompactOptions<'_>,
) -> Result<CompactedJson, GraphError> {
    let max_bytes = options.max_bytes.max(128);
    let budget = if options.trailing_newline {
        max_bytes.saturating_sub(1)
    } else {
        max_bytes
    };

    let mut full_report_path: Option<String> = None;
    if let (Some(root), Some(out_rel)) = (options.resolved_root, options.out_rel_path) {
        let mut full_text = payload.to_pretty_string();
        full_text.push('\n');
        write_atomic_within_root(root, out_rel, full_text.as_bytes())?;
        full_report_path = Some(out_rel.to_string());
    }

    let mut working = payload.clone();
    let mut truncated = false;
    let mut omitted = 0usize;

    // Stage A: apply explicit `--top <n>` cap across arrays.
    if let Some(top_limit) = options.top {
        cap_arrays_recursive(&mut working, top_limit, &mut truncated, &mut omitted);
    }

    let mut serialized =
        serialize_with_truncation_meta(&working, truncated, omitted, full_report_path.as_deref());

    // Stage B: progressively halve largest arrays until `serialized.len() <= budget`.
    while serialized.len() > budget {
        let mut candidates: Vec<(usize, Vec<PathStep>)> = Vec::new();
        collect_non_empty_arrays(&working, &mut Vec::new(), &mut candidates);
        if candidates.is_empty() {
            break;
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let target_path = &candidates[0].1;
        if let Some(arr) = get_mut_at_path(&mut working, target_path).and_then(JsonVal::as_arr_mut) {
            let old_len = arr.len();
            let next_len = if old_len > 2 { old_len / 2 } else { old_len - 1 };
            omitted += old_len - next_len;
            arr.truncate(next_len);
            truncated = true;
        } else {
            break;
        }
        serialized = serialize_with_truncation_meta(
            &working,
            truncated,
            omitted,
            full_report_path.as_deref(),
        );
    }

    // Stage C: shrink nested multi-entry maps if still over budget.
    while serialized.len() > budget {
        let mut map_candidates: Vec<(usize, Vec<PathStep>)> = Vec::new();
        collect_nested_objects(&working, &mut Vec::new(), &mut map_candidates);
        if map_candidates.is_empty() {
            break;
        }
        map_candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let target_path = &map_candidates[0].1;
        if let Some(obj) = get_mut_at_path(&mut working, target_path).and_then(JsonVal::as_obj_mut) {
            let old_len = obj.len();
            let next_len = if old_len > 2 { old_len / 2 } else { old_len - 1 };
            let keep_keys: Vec<String> = obj.keys().take(next_len).cloned().collect();
            let keep_set: BTreeSet<String> = keep_keys.into_iter().collect();
            obj.retain(|k, _| keep_set.contains(k));
            omitted += old_len - next_len;
            truncated = true;
        } else {
            break;
        }
        serialized = serialize_with_truncation_meta(
            &working,
            truncated,
            omitted,
            full_report_path.as_deref(),
        );
    }

    // Stage D: clamp long strings if still over budget.
    if serialized.len() > budget {
        let mut str_limit = 256usize;
        while serialized.len() > budget && str_limit >= 32 {
            clamp_strings_recursive(&mut working, str_limit, None, &mut truncated);
            serialized = serialize_with_truncation_meta(
                &working,
                truncated,
                omitted,
                full_report_path.as_deref(),
            );
            if str_limit == 32 {
                break;
            }
            str_limit = (str_limit / 2).max(32);
        }
    }

    // Stage E: prune non-meta top-level fields largest-first via binary search if still over budget.
    if serialized.len() > budget {
        let meta_keys = [
            "ok",
            "schema",
            "command",
            "builtAt",
            "stale",
            "staleFiles",
            "offset",
            "truncated",
            "omitted",
            "fullReportPath",
        ];
        let mut removable: Vec<(usize, String)> = working
            .as_obj()
            .map(|root_obj| {
                root_obj
                    .iter()
                    .filter(|(k, _)| !meta_keys.contains(&k.as_str()))
                    .map(|(k, v)| (v.to_compact_string().len(), k.clone()))
                    .collect()
            })
            .unwrap_or_default();
        removable.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        if !removable.is_empty() {
            let mut low = 1usize;
            let mut high = removable.len();
            let mut best_k = removable.len();
            while low <= high {
                let mid = low + (high - low) / 2;
                let mut candidate = working.clone();
                if let Some(root_obj) = candidate.as_obj_mut() {
                    for (_, key) in &removable[..mid] {
                        root_obj.remove(key);
                    }
                }
                let candidate_serialized = serialize_with_truncation_meta(
                    &candidate,
                    true,
                    omitted + mid,
                    full_report_path.as_deref(),
                );
                if candidate_serialized.len() <= budget {
                    best_k = mid;
                    high = mid - 1;
                } else {
                    low = mid + 1;
                }
            }
            if let Some(root_obj) = working.as_obj_mut() {
                for (_, key) in &removable[..best_k] {
                    root_obj.remove(key);
                }
            }
            omitted += best_k;
            truncated = true;
            serialized = serialize_with_truncation_meta(
                &working,
                truncated,
                omitted,
                full_report_path.as_deref(),
            );
        }
    }

    if serialized.len() > budget {
        truncated = true;
        let mut minimal = BTreeMap::new();
        minimal.insert("ok".to_string(), JsonVal::from(true));
        minimal.insert("truncated".to_string(), JsonVal::from(true));
        minimal.insert("omitted".to_string(), JsonVal::from(omitted));
        minimal.insert(
            "fullReportPath".to_string(),
            match &full_report_path {
                Some(p) => JsonVal::from(p.as_str()),
                None => JsonVal::Null,
            },
        );
        serialized = JsonVal::Obj(minimal).to_compact_string();
        if serialized.len() > budget {
            let mut bare = BTreeMap::new();
            bare.insert("omitted".to_string(), JsonVal::from(omitted));
            bare.insert("truncated".to_string(), JsonVal::from(true));
            serialized = JsonVal::Obj(bare).to_compact_string();
        }
    }

    Ok(CompactedJson {
        json: serialized,
        truncated,
        omitted,
        full_report_path,
    })
}

fn serialize_with_truncation_meta(
    working: &JsonVal,
    truncated: bool,
    omitted: usize,
    full_report_path: Option<&str>,
) -> String {
    let mut out = match working {
        JsonVal::Obj(m) => m.clone(),
        other => {
            let mut m = BTreeMap::new();
            m.insert("items".to_string(), other.clone());
            m
        }
    };

    if truncated {
        out.insert("truncated".to_string(), JsonVal::from(true));
        out.insert("omitted".to_string(), JsonVal::from(omitted));
        out.insert(
            "fullReportPath".to_string(),
            match full_report_path {
                Some(p) => JsonVal::from(p),
                None => JsonVal::Null,
            },
        );
    } else if let Some(p) = full_report_path {
        out.insert("fullReportPath".to_string(), JsonVal::from(p));
    }

    JsonVal::Obj(out).to_compact_string()
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum PathStep {
    Key(String),
    Index(usize),
}

fn cap_arrays_recursive(
    node: &mut JsonVal,
    limit: usize,
    truncated: &mut bool,
    omitted: &mut usize,
) {
    match node {
        JsonVal::Arr(items) => {
            if items.len() > limit {
                *omitted += items.len() - limit;
                *truncated = true;
                items.truncate(limit);
            }
            for item in items.iter_mut() {
                cap_arrays_recursive(item, limit, truncated, omitted);
            }
        }
        JsonVal::Obj(map) => {
            for val in map.values_mut() {
                cap_arrays_recursive(val, limit, truncated, omitted);
            }
        }
        _ => {}
    }
}

fn collect_non_empty_arrays(
    node: &JsonVal,
    cur_path: &mut Vec<PathStep>,
    out: &mut Vec<(usize, Vec<PathStep>)>,
) {
    match node {
        JsonVal::Arr(items) => {
            if !items.is_empty() {
                out.push((node.to_compact_string().len(), cur_path.clone()));
            }
            for (idx, item) in items.iter().enumerate() {
                cur_path.push(PathStep::Index(idx));
                collect_non_empty_arrays(item, cur_path, out);
                cur_path.pop();
            }
        }
        JsonVal::Obj(map) => {
            for (k, v) in map {
                cur_path.push(PathStep::Key(k.clone()));
                collect_non_empty_arrays(v, cur_path, out);
                cur_path.pop();
            }
        }
        _ => {}
    }
}

fn collect_nested_objects(
    node: &JsonVal,
    cur_path: &mut Vec<PathStep>,
    out: &mut Vec<(usize, Vec<PathStep>)>,
) {
    if let JsonVal::Obj(map) = node {
        if !cur_path.is_empty() && !map.is_empty() {
            out.push((node.to_compact_string().len(), cur_path.clone()));
        }
        for (k, v) in map {
            cur_path.push(PathStep::Key(k.clone()));
            collect_nested_objects(v, cur_path, out);
            cur_path.pop();
        }
    }
}

fn get_mut_at_path<'a>(mut cur: &'a mut JsonVal, path: &[PathStep]) -> Option<&'a mut JsonVal> {
    for step in path {
        match step {
            PathStep::Key(k) => {
                cur = cur.as_obj_mut()?.get_mut(k)?;
            }
            PathStep::Index(idx) => {
                cur = cur.as_arr_mut()?.get_mut(*idx)?;
            }
        }
    }
    Some(cur)
}

fn clamp_strings_recursive(
    node: &mut JsonVal,
    max_chars: usize,
    parent_key: Option<&str>,
    truncated: &mut bool,
) {
    let protected = matches!(parent_key, Some("fullReportPath" | "schema" | "command"));
    match node {
        JsonVal::Str(s) if !protected => {
            let count = s.chars().count();
            if count > max_chars {
                let prefix: String = s.chars().take(max_chars).collect();
                *s = format!("{prefix}...");
                *truncated = true;
            }
        }
        JsonVal::Arr(items) => {
            for item in items.iter_mut() {
                clamp_strings_recursive(item, max_chars, None, truncated);
            }
        }
        JsonVal::Obj(map) => {
            for (k, v) in map.iter_mut() {
                clamp_strings_recursive(v, max_chars, Some(k.as_str()), truncated);
            }
        }
        _ => {}
    }
}

fn format_targets_label(payload: &JsonVal, fallback_files: &[String]) -> String {
    if let Some(target) = payload.get("target").and_then(JsonVal::as_str) {
        return target.to_string();
    }
    if let Some(targets) = payload.get("targets").and_then(JsonVal::as_arr) {
        let names: Vec<&str> = targets.iter().filter_map(JsonVal::as_str).collect();
        if !names.is_empty() {
            return names.join(", ");
        }
    }
    fallback_files.join(", ")
}

fn append_oversized_and_embedded_notes(lines: &mut Vec<String>, graph: &CodeGraph) {
    if graph.stats.walk.stripped_embedded_data_files > 0 {
        lines.push(format!(
            "note: stripped embedded data blobs from {} file(s) and analyzed their code portions",
            graph.stats.walk.stripped_embedded_data_files
        ));
    }
    if !graph.stats.walk.skipped_oversized_files.is_empty() {
        lines.push(format!(
            "warning: skipped {} oversized file(s) — analyze why each file is large and pass --max-file-bytes <n> if warranted:",
            graph.stats.walk.skipped_oversized
        ));
        for rep in graph.stats.walk.skipped_oversized_files.iter().take(20) {
            lines.push(format!(
                "  - {}: {} ({} lines, {}, {}% code / {}% data). {}",
                rep.file, rep.reason, rep.lines, rep.classification, rep.code_pct, rep.data_pct, rep.hint
            ));
        }
        if graph.stats.walk.skipped_oversized > 20 {
            lines.push(format!(
                "  ... and {} more oversized file(s) (use --json --out <path> for full list)",
                graph.stats.walk.skipped_oversized - 20
            ));
        }
    }
}

fn format_human_summary(
    cmd: &Subcommand,
    graph: &CodeGraph,
    payload: &JsonVal,
    compacted: &CompactedJson,
    list_all: bool,
    top_opt: Option<usize>,
) -> String {
    let mut lines = Vec::new();
    match cmd {
        Subcommand::Build => {
            lines.push(format!(
                "crew-graph build: {} nodes, {} edges, {} cycles, {} symbols (cache hits: {}, rescanned: {}) -> {}",
                graph.stats.node_count,
                graph.stats.edge_count,
                graph.stats.cycle_count,
                graph.stats.symbol_count,
                graph.stats.cache_hits,
                graph.stats.rescanned,
                GRAPH_REL_PATH
            ));
            append_oversized_and_embedded_notes(&mut lines, graph);
        }
        Subcommand::Stats => {
            lines.push(format!(
                "crew-graph stats: {} nodes, {} edges, {} cycles, {} symbols",
                graph.stats.node_count,
                graph.stats.edge_count,
                graph.stats.cycle_count,
                graph.stats.symbol_count
            ));
            if !graph.stats.by_language.is_empty() {
                let langs: Vec<String> = graph
                    .stats
                    .by_language
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                lines.push(format!("languages: {}", langs.join(", ")));
            }
            append_oversized_and_embedded_notes(&mut lines, graph);
        }
        Subcommand::Deps { files } => {
            let label = format_targets_label(payload, files);
            let deps = payload
                .get("dependencies")
                .and_then(JsonVal::as_arr)
                .map_or(&[][..], |v| v);
            lines.push(format!("deps ({label}): {} outgoing", deps.len()));
            for item in deps.iter().take(50) {
                if let Some(f) = item.get("file").and_then(JsonVal::as_str) {
                    let rel = item
                        .get("relation")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("imports");
                    let rel_tag = if rel != "imports" {
                        format!(" [{rel}]")
                    } else {
                        String::new()
                    };
                    let guard_tag = item
                        .get("guard")
                        .and_then(JsonVal::as_str)
                        .map(format_guard_tag)
                        .unwrap_or_default();
                    lines.push(format!("  -> {f}{rel_tag}{guard_tag}"));
                }
            }
        }
        Subcommand::Rdeps { files } => {
            let label = format_targets_label(payload, files);
            let rdeps = payload
                .get("dependents")
                .and_then(JsonVal::as_arr)
                .map_or(&[][..], |v| v);
            lines.push(format!("rdeps ({label}): {} incoming", rdeps.len()));
            for item in rdeps.iter().take(50) {
                if let Some(f) = item.get("file").and_then(JsonVal::as_str) {
                    let rel = item
                        .get("relation")
                        .and_then(JsonVal::as_str)
                        .unwrap_or("imports");
                    let rel_tag = if rel != "imports" {
                        format!(" [{rel}]")
                    } else {
                        String::new()
                    };
                    let guard_tag = item
                        .get("guard")
                        .and_then(JsonVal::as_str)
                        .map(format_guard_tag)
                        .unwrap_or_default();
                    lines.push(format!("  <- {f}{rel_tag}{guard_tag}"));
                }
            }
        }
        Subcommand::BlastRadius { files } => {
            let label = format_targets_label(payload, files);
            let up = payload
                .get("upstreamCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let down = payload
                .get("downstreamCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let total = payload
                .get("impactedCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "blast-radius ({label}): {total} impacted ({up} upstream, {down} downstream)"
            ));
            let br_cap = if list_all {
                top_opt.unwrap_or(usize::MAX)
            } else {
                top_opt.unwrap_or(50)
            };
            if let Some(uarr) = payload.get("upstream").and_then(JsonVal::as_arr) {
                if !uarr.is_empty() {
                    lines.push(format!("  upstream ({up}):"));
                    for h in uarr.iter().take(br_cap) {
                        let f = h.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                        let hop = h.get("hop").and_then(JsonVal::as_usize).unwrap_or(0);
                        let via = h.get("via").and_then(JsonVal::as_str).unwrap_or("?");
                        lines.push(format!("    [hop {hop}] {f} (via {via})"));
                    }
                    if uarr.len() > br_cap {
                        lines.push(format!("    ... and {} more upstream (use --list for full list)", uarr.len() - br_cap));
                    }
                }
            }
            if let Some(darr) = payload.get("downstream").and_then(JsonVal::as_arr) {
                if !darr.is_empty() {
                    lines.push(format!("  downstream ({down}):"));
                    for h in darr.iter().take(br_cap) {
                        let f = h.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                        let hop = h.get("hop").and_then(JsonVal::as_usize).unwrap_or(0);
                        let via = h.get("via").and_then(JsonVal::as_str).unwrap_or("?");
                        lines.push(format!("    [hop {hop}] {f} (via {via})"));
                    }
                    if darr.len() > br_cap {
                        lines.push(format!("    ... and {} more downstream (use --list for full list)", darr.len() - br_cap));
                    }
                }
            }
        }
        Subcommand::Path { from, to } => {
            let from_s = payload.get("from").and_then(JsonVal::as_str).unwrap_or(from);
            let to_s = payload.get("to").and_then(JsonVal::as_str).unwrap_or(to);
            let found = payload
                .get("found")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            if found {
                let hops = payload
                    .get("hopCount")
                    .and_then(JsonVal::as_usize)
                    .unwrap_or(0);
                lines.push(format!("path ({from_s} -> {to_s}): {hops} hops"));
                if let Some(path_arr) = payload.get("path").and_then(JsonVal::as_arr) {
                    let chain: Vec<&str> = path_arr.iter().filter_map(JsonVal::as_str).collect();
                    if !chain.is_empty() {
                        lines.push(format!("  {}", chain.join(" -> ")));
                    }
                }
            } else {
                lines.push(format!("path ({from_s} -> {to_s}): no path found"));
            }
        }
        Subcommand::Outline { file } => {
            let file_s = payload.get("file").and_then(JsonVal::as_str).unwrap_or(file);
            let found = payload
                .get("found")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            if found {
                let lang = payload
                    .get("language")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("unknown");
                let exports_len = payload
                    .get("exports")
                    .and_then(JsonVal::as_arr)
                    .map_or(0, |v| v.len());
                let defs = payload
                    .get("definitions")
                    .and_then(JsonVal::as_arr)
                    .map_or(&[][..], |v| v);
                let imports = payload
                    .get("imports")
                    .and_then(JsonVal::as_arr)
                    .map_or(&[][..], |v| v);
                lines.push(format!(
                    "outline ({file_s}): {lang}, {exports_len} exports, {} definitions, {} imports",
                    defs.len(),
                    imports.len()
                ));
                for d in defs.iter().take(30) {
                    let n = d.get("name").and_then(JsonVal::as_str).unwrap_or("?");
                    let k = d.get("kind").and_then(JsonVal::as_str).unwrap_or("symbol");
                    let l = d.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    lines.push(format!("  def L{l} ({k}): {n}"));
                }
                for imp in imports.iter().take(30) {
                    let raw = imp.get("raw").and_then(JsonVal::as_str).unwrap_or("?");
                    let l = imp.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    lines.push(format!("  imp L{l}: {raw}"));
                }
            } else {
                lines.push(format!("outline ({file_s}): not found"));
            }
        }
        Subcommand::Cycles => {
            let cycles = graph.find_cycles();
            lines.push(format!("cycles: {}", cycles.len()));
            for c in cycles.iter().take(25) {
                lines.push(format!(
                    "  [{} size={}] {}",
                    c.kind,
                    c.size,
                    c.nodes.join(" <-> ")
                ));
            }
        }
        Subcommand::Symbol { name } => {
            let defs = payload
                .get("definitionCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let refs = payload
                .get("referenceFileCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let confirmed = payload
                .get("confirmedCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let lexical = payload
                .get("lexicalCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "symbol ({name}): {defs} definitions, {refs} referencing files ({confirmed} confirmed, {lexical} lexical)"
            ));
            if let Some(darr) = payload.get("definitions").and_then(JsonVal::as_arr) {
                for d in darr.iter().take(30) {
                    let f = d.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let l = d.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let k = d.get("kind").and_then(JsonVal::as_str).unwrap_or("symbol");
                    lines.push(format!("  {f}:{l} ({k})"));
                }
            }
        }
        Subcommand::Symbols => {
            let count = payload
                .get("count")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let total = payload
                .get("totalMatched")
                .and_then(JsonVal::as_usize)
                .unwrap_or(count);
            lines.push(format!("symbols: {count} shown ({total} matched)"));
            if let Some(sarr) = payload.get("symbols").and_then(JsonVal::as_arr) {
                for s in sarr.iter().take(40) {
                    let name = s.get("name").and_then(JsonVal::as_str).unwrap_or("?");
                    let kind = s.get("kind").and_then(JsonVal::as_str).unwrap_or("symbol");
                    let file = s.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = s.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let exported = s
                        .get("exported")
                        .and_then(JsonVal::as_bool)
                        .unwrap_or(false);
                    let exp_tag = if exported { "exported" } else { "internal" };
                    lines.push(format!("  {name} ({kind}, {exp_tag}) -> {file}:{line}"));
                }
            }
        }
        Subcommand::Modules => {
            let level = payload
                .get("level")
                .and_then(JsonVal::as_usize)
                .unwrap_or(DEFAULT_MODULE_LEVEL);
            let mod_count = payload
                .get("moduleCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let edge_count = payload
                .get("edgeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let cyc_count = payload
                .get("cycleCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "modules (level={level}): {mod_count} modules, {edge_count} inter-module edges, {cyc_count} module cycles"
            ));
            if let Some(marr) = payload.get("modules").and_then(JsonVal::as_arr) {
                for mr in marr.iter().take(30) {
                    let name = mr.get("module").and_then(JsonVal::as_str).unwrap_or("?");
                    let files = mr.get("fileCount").and_then(JsonVal::as_usize).unwrap_or(0);
                    let fan_in = mr.get("fanIn").and_then(JsonVal::as_usize).unwrap_or(0);
                    let fan_out = mr.get("fanOut").and_then(JsonVal::as_usize).unwrap_or(0);
                    let instab = mr
                        .get("instability")
                        .and_then(JsonVal::as_f64)
                        .unwrap_or(0.0);
                    lines.push(format!(
                        "  {name}: {files} files, fanIn={fan_in}, fanOut={fan_out}, I={instab:.3}"
                    ));
                }
            }
        }
        Subcommand::Orphans => {
            let ep_count = payload
                .get("entrypointCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let or_count = payload
                .get("orphanCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "orphans: {or_count} orphans, {ep_count} entrypoints"
            ));
            if let Some(oarr) = payload.get("orphans").and_then(JsonVal::as_arr) {
                for o in oarr.iter().take(40) {
                    if let Some(f) = o.get("file").and_then(JsonVal::as_str) {
                        lines.push(format!("  orphan: {f}"));
                    }
                }
            }
            if let Some(earr) = payload.get("entrypoints").and_then(JsonVal::as_arr) {
                for e in earr.iter().take(40) {
                    if let Some(f) = e.get("file").and_then(JsonVal::as_str) {
                        let reason_part = e
                            .get("reason")
                            .and_then(JsonVal::as_str)
                            .map(|r| format!(" ({r})"))
                            .unwrap_or_default();
                        lines.push(format!("  entrypoint: {f}{reason_part}"));
                    }
                }
            }
        }
        Subcommand::DeadExports => {
            let count = payload
                .get("count")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!("dead-exports: {count} unused exported symbols"));
            if let Some(darr) = payload.get("deadExports").and_then(JsonVal::as_arr) {
                for d in darr.iter().take(40) {
                    let file = d.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = d.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let name = d.get("name").and_then(JsonVal::as_str).unwrap_or("?");
                    let kind = d.get("kind").and_then(JsonVal::as_str).unwrap_or("symbol");
                    lines.push(format!("  {file}:{line} {name} ({kind})"));
                }
            }
        }
        Subcommand::Overlap { .. } => {
            let conflicts = payload
                .get("conflicts")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            let shared_files = payload
                .get("sharedFileCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let shared_blast = payload
                .get("sharedBlastCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let boundary = payload
                .get("boundaryEdgeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "overlap: conflicts={conflicts}, {shared_files} shared files, {shared_blast} shared blast-radius files, {boundary} boundary edges"
            ));
            if let Some(sarr) = payload.get("sharedFiles").and_then(JsonVal::as_arr) {
                for s in sarr.iter().take(20) {
                    if let Some(f) = s.as_str() {
                        lines.push(format!("  shared: {f}"));
                    }
                }
            }
            if let Some(barr) = payload.get("boundaryEdges").and_then(JsonVal::as_arr) {
                for e in barr.iter().take(20) {
                    let from = e.get("from").and_then(JsonVal::as_str).unwrap_or("?");
                    let to = e.get("to").and_then(JsonVal::as_str).unwrap_or("?");
                    lines.push(format!("  boundary: {from} -> {to}"));
                }
            }
        }
        Subcommand::Subgraph { .. } => {
            let nodes = payload
                .get("nodeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let internal = payload
                .get("internalEdgeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let inbound = payload
                .get("boundaryInboundCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let outbound = payload
                .get("boundaryOutboundCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "subgraph: {nodes} nodes, {internal} internal edges, {inbound} inbound boundary edges, {outbound} outbound boundary edges"
            ));
            if let Some(narr) = payload.get("nodes").and_then(JsonVal::as_arr) {
                for n in narr.iter().take(30) {
                    if let Some(f) = n.get("file").and_then(JsonVal::as_str) {
                        lines.push(format!("  node: {f}"));
                    }
                }
            }
        }
        Subcommand::Diff { against } => {
            let against_s = payload
                .get("against")
                .and_then(JsonVal::as_str)
                .unwrap_or(against);
            let added_n = payload
                .get("addedNodeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let removed_n = payload
                .get("removedNodeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let added_e = payload
                .get("addedEdgeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let removed_e = payload
                .get("removedEdgeCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let new_c = payload
                .get("newCycleCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let res_c = payload
                .get("resolvedCycleCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let rem_exp = payload
                .get("removedExportCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let instab = payload
                .get("instabilityDeltaCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "diff (against {against_s}): +{added_n}/-{removed_n} nodes, +{added_e}/-{removed_e} edges, +{new_c}/-{res_c} cycles, {rem_exp} removed exports, {instab} instability deltas"
            ));
        }
        Subcommand::Batch => {
            let total = payload
                .get("queryCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let ok = payload
                .get("okCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let errs = payload
                .get("errorCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "batch: {total} queries executed ({ok} ok, {errs} errors)"
            ));
        }
        Subcommand::Export { .. } => {
            if let Some(diagram) = payload.get("diagram").and_then(JsonVal::as_str) {
                lines.push(diagram.to_string());
            } else {
                lines.push("export: empty diagram".to_string());
            }
        }
        Subcommand::Externals { .. } => {
            let pkg_count = payload
                .get("packageCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let usage_count = payload
                .get("usageCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "externals: {pkg_count} packages ({usage_count} file imports)"
            ));
            if let Some(parr) = payload.get("packages").and_then(JsonVal::as_arr) {
                for p in parr.iter().take(40) {
                    let pkg = p.get("package").and_then(JsonVal::as_str).unwrap_or("?");
                    let cnt = p.get("count").and_then(JsonVal::as_usize).unwrap_or(0);
                    let files_preview: Vec<&str> = p
                        .get("files")
                        .and_then(JsonVal::as_arr)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(JsonVal::as_str)
                                .take(5)
                                .collect()
                        })
                        .unwrap_or_default();
                    let suffix = if cnt > files_preview.len() {
                        format!(", +{} more", cnt - files_preview.len())
                    } else {
                        String::new()
                    };
                    lines.push(format!(
                        "  {pkg} ({cnt}): {}{suffix}",
                        files_preview.join(", ")
                    ));
                }
            }
        }
        Subcommand::Unresolved { .. } => {
            let count = payload
                .get("count")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!("unresolved: {count} unresolved local imports"));
            if let Some(uarr) = payload.get("unresolved").and_then(JsonVal::as_arr) {
                for u in uarr.iter().take(40) {
                    let file = u.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = u.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let raw = u.get("raw").and_then(JsonVal::as_str).unwrap_or("?");
                    let kind = u.get("kind").and_then(JsonVal::as_str).unwrap_or("?");
                    lines.push(format!("  {file}:{line} {raw} ({kind})"));
                }
            }
        }
        Subcommand::Stores => {
            let sink_count = payload
                .get("sinkCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let wrapper_count = payload
                .get("wrapperCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let kind_summary = payload
                .get("byKind")
                .and_then(JsonVal::as_obj)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_usize().map(|n| format!("{k}={n}")))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            if kind_summary.is_empty() {
                lines.push(format!(
                    "stores: {sink_count} direct sinks, {wrapper_count} wrappers"
                ));
            } else {
                lines.push(format!(
                    "stores: {sink_count} direct sinks ({kind_summary}), {wrapper_count} wrappers"
                ));
            }
            if let Some(sarr) = payload.get("sinks").and_then(JsonVal::as_arr) {
                let cap = top_opt.unwrap_or(30);
                for s in sarr.iter().take(cap) {
                    let file = s.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = s.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let kind = s.get("kind").and_then(JsonVal::as_str).unwrap_or("?");
                    let api = s.get("api").and_then(JsonVal::as_str).unwrap_or("?");
                    let conf = s.get("confidence").and_then(JsonVal::as_str).unwrap_or("?");
                    let func_part = s
                        .get("function")
                        .and_then(JsonVal::as_str)
                        .map(|f| format!(" in {f}"))
                        .unwrap_or_default();
                    let mut tags = String::new();
                    if s.get("sourceTainted").and_then(JsonVal::as_bool) == Some(true) {
                        tags.push_str(" [tainted]");
                    }
                    if s.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true) {
                        tags.push_str(" [len<-param]");
                    }
                    if let Some(g) = s.get("guard").and_then(JsonVal::as_str) {
                        tags.push_str(&format_guard_tag(g));
                    }
                    lines.push(format!(
                        "  [{conf}] {kind} {file}:{line}{func_part} ({api}){tags}"
                    ));
                }
            }
            if let Some(warr) = payload.get("wrappers").and_then(JsonVal::as_arr) {
                if !warr.is_empty() {
                    lines.push("wrappers:".to_string());
                    for w in warr.iter().take(20) {
                        let file = w.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                        let line = w.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                        let func = w.get("function").and_then(JsonVal::as_str).unwrap_or("?");
                        let kind = w.get("kind").and_then(JsonVal::as_str).unwrap_or("?");
                        let conf = w.get("confidence").and_then(JsonVal::as_str).unwrap_or("?");
                        let sink_file = w.get("sinkFile").and_then(JsonVal::as_str).unwrap_or("?");
                        let sink_line = w.get("sinkLine").and_then(JsonVal::as_usize).unwrap_or(0);
                        let via: Vec<&str> = w
                            .get("via")
                            .and_then(JsonVal::as_arr)
                            .map(|arr| arr.iter().filter_map(JsonVal::as_str).collect())
                            .unwrap_or_default();
                        lines.push(format!(
                            "  [{conf}] {kind} {file}:{line} {func} via [{}] -> {sink_file}:{sink_line}",
                            via.join(" -> ")
                        ));
                    }
                }
            }
        }
        Subcommand::Dataflow { symbol, .. } => {
            let dir = payload
                .get("direction")
                .and_then(JsonVal::as_str)
                .unwrap_or("both");
            let depth = payload
                .get("maxDepth")
                .and_then(JsonVal::as_usize)
                .unwrap_or(DEFAULT_DATAFLOW_DEPTH);
            let found = payload
                .get("found")
                .and_then(JsonVal::as_bool)
                .unwrap_or(false);
            let fwd_cnt = payload
                .get("forwardCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let sink_cnt = payload
                .get("sinkCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let bwd_cnt = payload
                .get("backwardCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let src_cnt = payload
                .get("sourceCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "dataflow({symbol}, direction={dir}, depth={depth}): found={found}, forward={fwd_cnt}, sinks={sink_cnt}, backward={bwd_cnt}, sources={src_cnt}"
            ));
            if let Some(oarr) = payload.get("origins").and_then(JsonVal::as_arr) {
                for o in oarr.iter().take(10) {
                    let file = o.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let name = o.get("name").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = o.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    lines.push(format!("  origin: {file}:{line} {name}"));
                }
            }
            if let Some(farr) = payload.get("forward").and_then(JsonVal::as_arr) {
                for h in farr.iter().take(15) {
                    let file = h.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let func = h.get("function").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = h.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let hop = h.get("hop").and_then(JsonVal::as_usize).unwrap_or(0);
                    let conf = h.get("confidence").and_then(JsonVal::as_str).unwrap_or("?");
                    lines.push(format!("  out[{hop}] [{conf}] {file}:{line} {func}"));
                }
            }
            if let Some(sarr) = payload.get("sinks").and_then(JsonVal::as_arr) {
                for s in sarr.iter().take(15) {
                    let file = s.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = s.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let kind = s.get("kind").and_then(JsonVal::as_str).unwrap_or("?");
                    let api = s.get("api").and_then(JsonVal::as_str).unwrap_or("?");
                    let hop = s.get("hop").and_then(JsonVal::as_usize).unwrap_or(0);
                    let conf = s.get("confidence").and_then(JsonVal::as_str).unwrap_or("?");
                    lines.push(format!("  sink[{hop}] [{conf}] {kind} {file}:{line} ({api})"));
                }
            }
            if let Some(barr) = payload.get("backward").and_then(JsonVal::as_arr) {
                for h in barr.iter().take(15) {
                    let file = h.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let func = h.get("function").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = h.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let hop = h.get("hop").and_then(JsonVal::as_usize).unwrap_or(0);
                    let conf = h.get("confidence").and_then(JsonVal::as_str).unwrap_or("?");
                    lines.push(format!("  in[{hop}] [{conf}] {file}:{line} {func}"));
                }
            }
            if let Some(srcarr) = payload.get("sources").and_then(JsonVal::as_arr) {
                for s in srcarr.iter().take(15) {
                    let file = s.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = s.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let kind = s.get("kind").and_then(JsonVal::as_str).unwrap_or("?");
                    let api = s.get("api").and_then(JsonVal::as_str).unwrap_or("?");
                    let hop = s.get("hop").and_then(JsonVal::as_usize).unwrap_or(0);
                    let conf = s.get("confidence").and_then(JsonVal::as_str).unwrap_or("?");
                    lines.push(format!("  source[{hop}] [{conf}] {kind} {file}:{line} ({api})"));
                }
            }
        }
        Subcommand::Match { pattern } => {
            let total = payload
                .get("totalMatches")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let matched_files = payload
                .get("matchedFileCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let candidates = payload
                .get("candidateFileCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            lines.push(format!(
                "match ({pattern}): {total} matches across {matched_files}/{candidates} files"
            ));
            if let Some(marr) = payload.get("matches").and_then(JsonVal::as_arr) {
                for m in marr.iter().take(40) {
                    let file = m.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                    let line = m.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                    let col = m.get("column").and_then(JsonVal::as_usize).unwrap_or(0);
                    let func_part = m
                        .get("function")
                        .and_then(JsonVal::as_str)
                        .map(|f| format!(" [{f}]"))
                        .unwrap_or_default();
                    let snippet = m.get("snippet").and_then(JsonVal::as_str).unwrap_or("");
                    lines.push(format!("  {file}:{line}:{col}{func_part}: {snippet}"));
                }
            }
        }
        Subcommand::Taint => {
            let lead_count = payload
                .get("leadCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let src_count = payload
                .get("sourceCount")
                .and_then(JsonVal::as_usize)
                .unwrap_or(0);
            let kind_summary = payload
                .get("byKind")
                .and_then(JsonVal::as_obj)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_usize().map(|n| format!("{k}={n}")))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            if kind_summary.is_empty() {
                lines.push(format!(
                    "taint: {lead_count} leads from {src_count} sources/entrypoints"
                ));
            } else {
                lines.push(format!(
                    "taint: {lead_count} leads ({kind_summary}) from {src_count} sources/entrypoints"
                ));
            }
            if let Some(larr) = payload.get("leads").and_then(JsonVal::as_arr) {
                let cap = top_opt.unwrap_or(35);
                for l in larr.iter().take(cap) {
                    let sfile = l.get("sinkFile").and_then(JsonVal::as_str).unwrap_or("?");
                    let sline = l.get("sinkLine").and_then(JsonVal::as_usize).unwrap_or(0);
                    let skind = l.get("sinkKind").and_then(JsonVal::as_str).unwrap_or("?");
                    let sapi = l.get("sinkApi").and_then(JsonVal::as_str).unwrap_or("?");
                    let src_kind = l.get("sourceKind").and_then(JsonVal::as_str).unwrap_or("?");
                    let via: Vec<&str> = l
                        .get("via")
                        .and_then(JsonVal::as_arr)
                        .map(|arr| arr.iter().filter_map(JsonVal::as_str).collect())
                        .unwrap_or_default();
                    let mut tags = String::new();
                    if l.get("sourceTainted").and_then(JsonVal::as_bool) == Some(true) {
                        tags.push_str("[tainted]");
                    }
                    if l.get("lengthFromParam").and_then(JsonVal::as_bool) == Some(true) {
                        tags.push_str("[len<-param]");
                    }
                    let attr_tag = if l.get("primitiveSink").and_then(JsonVal::as_bool) == Some(true)
                    {
                        if let Some(caller) = l.get("attributedCaller").and_then(JsonVal::as_obj) {
                            let cf = caller.get("file").and_then(JsonVal::as_str).unwrap_or("?");
                            let cfn = caller
                                .get("function")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("?");
                            let cl = caller.get("line").and_then(JsonVal::as_usize).unwrap_or(0);
                            format!(" [primitive -> caller {cf}:{cl} {cfn}]")
                        } else {
                            " [primitive]".to_string()
                        }
                    } else {
                        String::new()
                    };
                    let guard_tag = l
                        .get("guard")
                        .and_then(JsonVal::as_str)
                        .map(format_guard_tag)
                        .unwrap_or_default();
                    lines.push(format!(
                        "  {tags} {skind} {sfile}:{sline} ({sapi}){attr_tag} <- {src_kind} [{}]{guard_tag}",
                        via.join(" -> ")
                    ));
                }
            }
        }
    }

    if let Some(ref out_rel) = compacted.full_report_path {
        lines.push(format!("full report: {out_rel}"));
    }

    let mut joined = lines.join("\n");
    if !(list_all && matches!(cmd, Subcommand::BlastRadius { .. })) {
        let budget = MAX_OUTPUT_BYTES.saturating_sub(1);
        if joined.len() > budget {
            let mut end = budget.saturating_sub(16);
            while end > 0 && !joined.is_char_boundary(end) {
                end -= 1;
            }
            joined.truncate(end);
            joined.push_str("\n...[truncated]");
        }
    }
    joined
}

fn format_guard_tag(g: &str) -> String {
    if g.starts_with("cfg(") {
        format!(" #[{g}]")
    } else if g.contains("NODE_ENV")
        || g.contains("__DEV__")
        || g.contains("__PROD__")
        || g.contains("typeof")
    {
        format!(" [env: {g}]")
    } else {
        format!(" [#ifdef {g}]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_json_enforces_8kib_budget_on_huge_arrays() {
        let mut items = Vec::new();
        for idx in 0..1000 {
            let mut m = BTreeMap::new();
            m.insert(
                "file".to_string(),
                JsonVal::from(format!("packages/module_{idx:04}/src/deep/component_{idx:04}.ts")),
            );
            m.insert("instability".to_string(), JsonVal::from(0.5));
            items.push(JsonVal::Obj(m));
        }

        let mut root = base_envelope("stats");
        root.insert("hotspots".to_string(), JsonVal::Arr(items));
        let payload = JsonVal::Obj(root);

        let res = compact_json_payload(&payload, &CompactOptions::default()).expect("compact");
        assert!(res.truncated);
        assert!(res.omitted > 0);
        assert!(res.json.len() + 1 <= MAX_OUTPUT_BYTES);

        let parsed = crate::json::parse_json(&res.json).expect("valid json");
        assert_eq!(parsed.get("truncated").and_then(JsonVal::as_bool), Some(true));
        assert!(parsed.get("omitted").and_then(JsonVal::as_usize).unwrap_or(0) > 0);
    }

    #[test]
    fn cli_parser_supports_flags_before_and_after_subcommands() {
        let action = parse_cli_args([
            "--root",
            "my-proj",
            "blast-radius",
            "src/core.rs",
            "--depth=4",
            "--top",
            "10",
            "--json",
            "--force",
            "--out",
            "reports/blast.json",
        ])
        .expect("parse");

        assert_eq!(
            action,
            CliAction::Run(CliRequest {
                command: Subcommand::BlastRadius {
                    files: vec!["src/core.rs".to_string()]
                },
                root: PathBuf::from("my-proj"),
                top: Some(10),
                depth: 4,
                level: DEFAULT_MODULE_LEVEL,
                direction: BlastDirection::Both,
                flow_direction: FlowDirection::Both,
                relation: EdgeRelationFilter::All,
                sink: None,
                direct_only: false,
                entrypoints_only: false,
                list: false,
                lang: None,
                prefix: None,
                file: None,
                kind: None,
                exported_only: false,
                strict: false,
                offset: 0,
                tests_only: false,
                exclude_tests: false,
                refresh: false,
                stdin: false,
                out: Some("reports/blast.json".to_string()),
                owner: None,
                respect_owner: false,
                max_file_bytes: None,
                max_bytes: None,
                max_files: None,
                in_blast_radius: None,
                jobs: None,
                paths_only: false,
                null_delim: false,
                json: true,
                force: true,
            })
        );
    }

    #[test]
    fn execute_request_runs_all_subcommands_and_writes_out_atomically() {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = std::env::temp_dir().join(format!("crew-graph-query-{pid}-{nanos}"));
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::write(
            tmp.join("src/index.ts"),
            "import { compute } from './math';\nexport function run() { return compute(2); }\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("src/math.ts"),
            "export function compute(x: number) { return x * 2; }\n",
        )
        .unwrap();

        for args in [
            vec!["build", "--json"],
            vec!["deps", "src/index.ts", "--json"],
            vec!["rdeps", "src/math.ts", "--json"],
            vec!["blast-radius", "src/math.ts", "--depth", "2", "--json"],
            vec!["path", "src/index.ts", "src/math.ts", "--json"],
            vec!["outline", "src/index.ts", "--json"],
            vec!["cycles", "--json"],
            vec!["symbol", "compute", "--json"],
            vec!["symbol", "compute", "--strict", "--json"],
            vec!["symbols", "--prefix", "comp", "--kind", "function", "--exported-only", "--json"],
            vec!["modules", "--level", "2", "--json"],
            vec!["orphans", "--json"],
            vec!["dead-exports", "--json"],
            vec!["stats", "--json", "--out", "reports/full-stats.json"],
        ] {
            let mut full_args: Vec<String> = args.into_iter().map(String::from).collect();
            full_args.push("--root".to_string());
            full_args.push(tmp.to_string_lossy().into_owned());
            let CliAction::Run(req) = parse_cli_args(&full_args).expect("parse cli") else {
                panic!("expected Run");
            };
            let out = execute_request(&req).expect("execute");
            assert!(out.len() + 1 <= MAX_OUTPUT_BYTES);
            let parsed = crate::json::parse_json(&out).expect("valid json");
            assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(true));
        }

        assert!(tmp.join("reports/full-stats.json").is_file());

        // Traversal in `--out` must fail closed
        let bad_req = CliRequest {
            command: Subcommand::Stats,
            root: tmp.clone(),
            top: None,
            depth: 3,
            level: DEFAULT_MODULE_LEVEL,
            direction: BlastDirection::Both,
            flow_direction: FlowDirection::Both,
            relation: EdgeRelationFilter::All,
            sink: None,
            direct_only: false,
            entrypoints_only: false,
            list: false,
            lang: None,
            prefix: None,
            file: None,
            kind: None,
            exported_only: false,
            strict: false,
            offset: 0,
            tests_only: false,
            exclude_tests: false,
            refresh: false,
            stdin: false,
            out: Some("../escape.json".to_string()),
            owner: None,
            respect_owner: false,
            max_file_bytes: None,
            max_bytes: None,
            max_files: None,
            in_blast_radius: None,
            jobs: None,
            paths_only: false,
            null_delim: false,
            json: true,
            force: false,
        };
        assert!(execute_request(&bad_req).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn compact_stage_e_handles_many_top_level_keys_fast() {
        let mut obj = BTreeMap::new();
        obj.insert("ok".to_string(), JsonVal::Bool(true));
        obj.insert("schema".to_string(), JsonVal::from("test"));
        for i in 0..1000usize {
            obj.insert(format!("k_{i:04}"), JsonVal::from("x".repeat(24)));
        }
        let payload = JsonVal::Obj(obj);
        let opts = CompactOptions {
            max_bytes: 2048,
            top: None,
            resolved_root: None,
            out_rel_path: None,
            trailing_newline: false,
        };
        let start = std::time::Instant::now();
        let compacted = compact_json_payload(&payload, &opts).expect("compact succeeds");
        assert!(compacted.json.len() <= 2048);
        assert!(compacted.truncated);
        assert!(compacted.omitted > 900);
        assert!(start.elapsed().as_millis() < 250);
    }
}
