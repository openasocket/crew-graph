# Crew-Graph v0.2 Phase 2: Multi-File Queries, Shortest Paths, Outline & Edge Symbols

> Invariants for every task in this document: keep `[dependencies]` in `Cargo.toml` empty (pure Rust stdlib), preserve `.crew/graph.json` (`crew.code-graph.v1`) backward compatibility, preserve symlink-safe fail-closed I/O, preserve `--owner`/`--respect-owner`, and enforce the `<= 8192`-byte UTF-8 `--json` output cap.

<!-- MAESTRO:MODEL tier="high" effort="medium" reason="Extending edge metadata, multi-source BFS with parent tracking, and shortest-path traversal impacts core graph algorithms and output schemas." -->

- [x] Enrich `EdgeRecord` and `BlastHop` in `src/graph.rs` with edge-level symbols/lines and `via` parent pointers:
  - Extend `EdgeRecord` with additive `pub symbols: Vec<String>` (sorted, deduplicated imported symbol names from `ImportSpec.symbols` on edges between `from` and `to`) and `pub lines: Vec<usize>` (sorted, deduplicated 1-based line numbers from `ImportSpec.line`).
  - Serialize `"symbols"` and `"lines"` in `CodeGraph::to_json_val` and default them to empty vectors in `CodeGraph::from_json_val` when reading older v1 graphs.
  - Extend `BlastHop` with `pub via: String` (the direct parent node that discovered this hop in BFS), populate it deterministically in `bfs_hops`, and add `pub fn multi_blast_radius(&self, targets: &[String], max_depth: usize) -> MultiBlastRadius` that computes the deduplicated union of upstream and downstream hops from all target files (preserving minimum hop distance and lexical tie-breaking on `via`).
  - Add `pub fn shortest_path(&self, from: &str, to: &str, max_paths: usize) -> PathQueryResult` in `src/graph.rs` using BFS over outgoing edges (returning the shortest hop chain, edge symbols along each step, and up to `max_paths` simple shortest paths when `max_paths > 1`).
  - Ensure `cargo check --locked` succeeds with zero warnings.

<!-- MAESTRO:MODEL tier="medium" effort="medium" reason="Wiring multi-file positionals, --stdin, path, and outline subcommands follows existing CLI patterns in src/query.rs." -->

- [x] Wire `path`, `outline`, `--stdin`, and multi-file targets in `src/query.rs`:
  - Update `Subcommand::Deps`, `Subcommand::Rdeps`, and `Subcommand::BlastRadius` to accept `files: Vec<String>` (1 or more positional paths, or 0 positionals when `--stdin` is passed to read newline-separated relative paths from stdin with a bounded 1 MiB read limit).
  - Keep single-file JSON output fields backward-compatible (`"target": "<file>"` when 1 file is queried) and add `"targets": [...]` when multiple files are queried.
  - Expose `"symbols"` and `"lines"` on edge entries in `deps_payload` and `rdeps_payload` (and `"via"` on every hop in `blast_radius_payload`).
  - Add `Subcommand::Path { from: String, to: String }` (`crew-graph path <from> <to> [--top <n>] --json`) returning `found`, `hopCount`, `path` (ordered node list), and `steps` (`[{from, to, symbols, lines}]`).
  - Add `Subcommand::Outline { file: String }` (`crew-graph outline <file> --json`) reading directly from `graph.file_cache[file]` to return `file`, `found`, `language`, `isTest`, `fanIn`, `fanOut`, `instability`, `exports`, `definitions` (`[{name, kind, line, exported}]`), and `imports` (`[{raw, kind, line, symbols, resolved}]`) without requiring agents to read the entire source file.
  - Update `format_human_summary` and `help_text()` for `path`, `outline`, `--stdin`, and multi-file queries.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [x] Add unit and integration tests for Phase 2 in `tests/graph_tests.rs`:
  - Test edge `symbols` and `lines` population across TypeScript, Rust, and Python imports, and verify backward-compatible load of v1 `graph.json` without those fields.
  - Test multi-file `deps`, `rdeps`, and `blast-radius` (both positional multi-args and `--stdin` parsing), verifying union deduplication, minimum hop distances, and `via` parent chain reconstruction.
  - Test `crew-graph path <from> <to>` for direct edges, multi-hop chains, disconnected files (`found: false`), and cyclic graphs (terminating without infinite loops).
  - Test `crew-graph outline <file>` for existing files, missing files (`found: false`), and path-traversal rejection.

<!-- MAESTRO:MODEL tier="low" effort="low" reason="Running cargo test is a mechanical verification step." -->

- [x] Run `cargo test --locked` and verify all tests pass with zero warnings.
