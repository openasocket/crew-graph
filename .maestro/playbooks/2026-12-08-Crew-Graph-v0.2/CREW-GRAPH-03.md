# Crew-Graph v0.2 Phase 3: Edge-Backed Symbol Precision, Architectural Rollups & Dead-Code Audits

> Invariants for every task in this document: keep `[dependencies]` in `Cargo.toml` empty (pure Rust stdlib), preserve `.crew/graph.json` (`crew.code-graph.v1`) backward compatibility, preserve symlink-safe fail-closed I/O, preserve `--owner`/`--respect-owner`, and enforce the `<= 8192`-byte UTF-8 `--json` output cap.

<!-- MAESTRO:MODEL tier="high" effort="medium" reason="Designing edge-confirmed vs lexical symbol reference separation, module rollup aggregation, and dead-export/orphan heuristics requires careful graph semantics to avoid false positives." -->

- [x] Implement graph-backed symbol precision and symbol listing in `src/graph.rs` and `src/query.rs`:
  - Add a helper on `CodeGraph` to classify each file in a symbol's `referenced_in` list into:
    - `confirmedReferences`: files that have a direct or re-exporting dependency edge (within 2 hops through files exporting the symbol) to a file defining or exporting the symbol, OR explicitly list the symbol in an `ImportSpec.symbols` edge targeting a defining/exporting file.
    - `lexicalReferences`: remaining files where the identifier token appeared without a backing dependency edge.
  - Update `symbol_payload` in `src/query.rs` to return `confirmedReferences`, `lexicalReferences`, and keep `referencedIn` populated (all references by default, or only `confirmedReferences` when `--strict` is passed).
  - Add `--strict`, `--kind <symbol-kind>` (validated against `SymbolKind::from_id`), and `--exported-only` flags to `CliRequest` and `parse_cli_args`.
  - Add `Subcommand::Symbols` (`crew-graph symbols [--prefix <str>] [--file <path>] [--kind <kind>] [--exported-only] [--offset <n>] [--top <n>] --json`) to list/search symbols across the codebase without requiring an exact name match.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [x] Implement directory/module rollups, entrypoints, orphans, and unused exports in `src/graph.rs` and `src/query.rs`:
  - Add `pub fn module_rollup(&self, level: usize) -> ModuleRollup` in `src/graph.rs` aggregating nodes and edges to directory prefix depth `level` (default `2`, clamped `1..=8`): per module report `module`, `fileCount`, `languages`, `internalEdges`, `fanIn`, `fanOut`, `instability`, and inter-module edges (`from`, `to`, `weight`), plus module-level cycles using Tarjan SCC.
  - Add `pub fn find_orphans_and_entrypoints(&self) -> OrphanReport` in `src/graph.rs` partitioning `fan_in == 0` non-test files into `entrypoints` (files matching entrypoint heuristics like `main.*`, `index.*`, `mod.rs`, `lib.rs`, `cli.*`, `bin/**`, `cmd/**`, `pages/**`, `app/**`, `routes/**`) and `orphans` (non-entrypoint, non-test files with zero incoming edges).
  - Add `pub fn find_dead_exports(&self) -> Vec<DeadExport>` in `src/graph.rs` finding exported symbols whose `confirmedReferences` (and cross-file `referenced_in` excluding the defining file) are empty, excluding known entrypoint files and `main`/`default` symbols.
  - Wire `Subcommand::Modules` (`crew-graph modules [--level <n>] --json`), `Subcommand::Orphans` (`crew-graph orphans --json`), and `Subcommand::DeadExports` (`crew-graph dead-exports [--prefix <dir>] --json`) in `src/query.rs` with `format_human_summary` and `help_text()` updates.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [x] Add unit and integration tests for Phase 3 in `tests/graph_tests.rs`:
  - Test `symbol --strict` distinguishing true edge-backed references from coincidental same-name identifiers in unrelated files (e.g., two modules with `parse` or `Config`).
  - Test `symbols` search with `--prefix`, `--file`, `--kind`, `--exported-only`, and `--offset`.
  - Test `modules --level 1` and `--level 2` rollups, verifying inter-module edge weights, instability calculation, and module-level cycle detection.
  - Test `orphans` (entrypoint vs. orphan split, excluding tests) and `dead-exports` (flagging unused exported functions while ignoring used exports and re-exported symbols).

<!-- MAESTRO:MODEL tier="low" effort="low" reason="Running cargo test is a mechanical verification step." -->

- [x] Run `cargo test --locked` and verify all tests pass with zero warnings.
