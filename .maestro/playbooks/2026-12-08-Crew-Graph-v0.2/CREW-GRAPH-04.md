# Crew-Graph v0.2 Phase 4: Multi-Agent Swarm Queries, Graph Diff, Batch Mode & Visual Exports

> Invariants for every task in this document: keep `[dependencies]` in `Cargo.toml` empty (pure Rust stdlib), preserve `.crew/graph.json` (`crew.code-graph.v1`) backward compatibility, preserve symlink-safe fail-closed I/O, preserve `--owner`/`--respect-owner`, and enforce the `<= 8192`-byte UTF-8 `--json` output cap.

<!-- MAESTRO:MODEL tier="high" effort="medium" reason="Designing multi-agent overlap detection, boundary-contract subgraph extraction, and structural graph diffing requires clean domain models and deterministic output ordering." -->

- [x] Implement `overlap`, `subgraph`, and `diff` graph operations in `src/graph.rs`:
  - Add `pub fn compute_overlap(&self, set_a: &[String], set_b: &[String], max_depth: usize) -> OverlapReport`: computes direct shared files, upstream/downstream blast-radius intersection within `max_depth`, shared boundary edges between `set_a` and `set_b`, and a boolean `conflicts` summary so parallel Crew agents (`PropellerHead`, `crew-flashmob`) can verify task slices do not collide.
  - Add `pub fn extract_subgraph(&self, seed_files: &[String], max_depth: usize) -> SubgraphReport`: returns the bounded neighborhood `nodes`, `internalEdges`, `boundaryInbound` (external callers into the slice with imported symbols), and `boundaryOutbound` (external dependencies leaving the slice with imported symbols) so a delegated worker receives its exact contract.
  - Add `pub fn diff_graphs(baseline: &CodeGraph, current: &CodeGraph) -> GraphDiff`: computes `addedNodes`, `removedNodes`, `addedEdges`, `removedEdges`, `newCycles`, `resolvedCycles`, `removedExports` (potential breaking API changes), and `instabilityDeltas` (files whose `|delta| >= 0.15`, sorted by largest absolute change).
  - Ensure `cargo check --locked` succeeds with zero warnings.

<!-- MAESTRO:MODEL tier="medium" effort="medium" reason="Wiring overlap, subgraph, diff, batch JSONL mode, and mermaid/dot export follows existing CLI patterns in src/query.rs." -->

- [x] Wire `overlap`, `subgraph`, `diff`, `batch`, and `export` subcommands in `src/query.rs`:
  - Add `Subcommand::Overlap { set_a: Vec<String>, set_b: Vec<String> }` parsed from `crew-graph overlap <files...> --vs <files...> [--depth <n>] --json`.
  - Add `Subcommand::Subgraph { files: Vec<String> }` parsed from `crew-graph subgraph <files...> [--depth <n>] --json`.
  - Add `Subcommand::Diff { against: String }` parsed from `crew-graph diff --against <rel-path-to-graph.json> --json`, validating `<against>` via `resolve_path_within_root` and reading via `read_regular_file_bounded(..., MAX_GRAPH_READ_BYTES)` (fail-closed on symlinks and traversal).
  - Add `Subcommand::Batch` parsed from `crew-graph batch --json`, which loads (or refreshes) `.crew/graph.json` ONCE and reads up to 256 newline-delimited JSON query objects (e.g. `{"cmd":"deps","files":["src/a.ts"]}` or `{"cmd":"symbol","name":"Foo"}`) from stdin (capped at 1 MiB), emitting one compacted `<= 8192`-byte JSON line per request so agents avoid repeated graph deserialization.
  - Add `Subcommand::Export { format: ExportFormat, target: Option<String> }` parsed from `crew-graph export --format <mermaid|dot> [file-or-dir] [--depth <n>] [--level <n>] [--out <path>]`, emitting a bounded Mermaid `flowchart LR` or Graphviz DOT graph (escaping node IDs/labels safely so no syntax injection or malformed Mermaid output can occur).
  - Update `format_human_summary` and `help_text()` for all five subcommands.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [ ] Add unit and integration tests for Phase 4 in `tests/graph_tests.rs`:
  - Test `overlap` on both disjoint and colliding file sets (verifying shared blast-radius files and boundary edges).
  - Test `subgraph` verifying `internalEdges`, `boundaryInbound`, and `boundaryOutbound`.
  - Test `diff --against <baseline.json>` detecting a newly introduced cycle, an added edge, a removed export, and rejecting symlinked or `..`-escaped `--against` paths.
  - Test `batch --json` executing multiple heterogeneous queries in a single invocation and returning valid JSONL lines each `<= 8192` bytes, plus graceful per-line error objects on malformed queries.
  - Test `export --format mermaid` and `--format dot` for both full module view and single-file neighborhood view, verifying label sanitization and `--out` atomic write.

<!-- MAESTRO:MODEL tier="low" effort="low" reason="Running cargo test is a mechanical verification step." -->

- [ ] Run `cargo test --locked` and verify all tests pass with zero warnings.
