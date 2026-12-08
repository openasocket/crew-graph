# Crew-Graph v0.2 Phase 6: Lightweight Function Dataflow, Storage-Sink Analysis & Release Verification

> Invariants for every task in this document: keep `[dependencies]` in `Cargo.toml` empty (pure Rust stdlib), keep stripped release binary `<= 3 MB`, preserve `.crew/graph.json` (`crew.code-graph.v1`) backward compatibility, preserve symlink-safe fail-closed I/O, preserve `--owner`/`--respect-owner`, and enforce the `<= 8192`-byte UTF-8 `--json` output cap.

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Designing a zero-dependency multi-language function-summary dataflow and storage-sink analyzer requires careful lexical scoping, honest confidence tagging, and tight memory/JSON budgets." -->

- [x] Build the storage-sink and in-memory state classifier module `src/dataflow.rs` (exported from `src/lib.rs`):
  - Define compact, deterministic data types:
    - `SinkKind`: `DiskWrite`, `DiskRead`, `DbWrite`, `DbRead`, `MemoryStore`, `NetworkWrite`, `NetworkRead`, `ProcessExec`, `EnvRead`.
    - `FlowConfidence`: `Direct` (explicit local call/assignment in same function), `Summary` (composed via cross-function parameter->call/return summary), `Heuristic` (pattern/lexical match such as SQL string literal or global collection mutation).
    - `SinkSite { file: String, function: Option<String>, line: usize, kind: SinkKind, api: String, confidence: FlowConfidence, detail: String }`.
    - `FunctionSummary { file: String, name: String, line: usize, end_line: usize, params: Vec<String>, calls: Vec<CallFlow>, sinks: Vec<SinkSite>, returns_params: Vec<usize>, mutates_state: Vec<String> }`, where `CallFlow { callee: String, line: usize, arg_param_indices: Vec<(usize, usize)> }` captures which parameter indices (or local variables derived from them via 1..N local assignments) flow into which argument positions of `callee`.
  - Implement lexical block/function-body extraction reusing `crate::lang::strip::{strip_comments_and_strings, lex_tokens, line_for_offset}` for brace-delimited languages (Rust, JS/TS/Vue/Svelte/Astro, Go, Java/Kotlin/Scala, C/C++/ObjC, C#, Swift, Dart, PHP, Zig) and indent-scoped Python, with graceful file-level sink fallback for remaining languages.
  - Detect concrete sinks per language family without false positives in comments:
    - **Disk I/O:** Rust (`fs::write`, `fs::read`, `File::create`, `OpenOptions`, `fs::rename`, `fs::remove_file`), JS/TS (`writeFile*`, `appendFile*`, `readFile*`, `createWriteStream`, `fs.promises.*`), Python (`open(..., "w"|"a"|"wb")`, `Path.write_text`/`write_bytes`), Go (`os.WriteFile`, `os.Create`, `os.OpenFile`), Java/C#/Ruby/PHP equivalents.
    - **Database / KV / SQL:** string literals from `StrippedSource::literals` matching SQL DML/DDL statements (`INSERT INTO`, `UPDATE ... SET`, `DELETE FROM`, `CREATE TABLE`, `SELECT ... FROM`) alongside common ORM/driver calls (`.execute(`, `.query(`, `.put_item(`, `.insert_one(`, `.save(`, `.upsert(`, `redis.set`, `localStorage.setItem`, `indexedDB`).
    - **In-memory state stores:** module/top-level mutable globals (`static mut`, `LazyLock`, `OnceLock`, `Mutex`, `RwLock`, `DashMap`, `HashMap`/`BTreeMap`/`Vec` fields mutated via `.insert`/`.push`/`.set`/`.put`/`.delete`, JS/TS module-level `new Map`/`new Set`/`let` caches, Python module-level dicts/lists, Go package-level maps/`sync.Map`).
    - **Network & Process boundaries:** `fetch`, `axios`, `reqwest`, `http.Post`/`http.Get`, `Command::new`, `child_process.exec`/`spawn`, `subprocess.run`/`Popen`.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [ ] Integrate function summaries, transitive sink propagation, and cross-function flow tracing into `src/graph.rs`:
  - Persist extracted per-file `FunctionSummary` and `SinkSite` records inside `CachedFileEntry` (additive optional fields in `.crew/graph.json`, defaulting to empty when reading older v1 graphs) so incremental `(mtime_secs, size_bytes)` caching automatically avoids re-analyzing unchanged files.
  - Implement transitive sink propagation (`pub fn query_stores(&self, filter_kind: Option<SinkKind>, prefix: Option<&str>, include_wrappers: bool) -> StoresReport`):
    - Lists all direct `SinkSite` locations grouped/filterable by `SinkKind` (`disk-write`, `db-write`, `memory-store`, etc.).
    - When `include_wrappers` is true (default), propagates sink reachability up the function call/dependency graph (bounded depth, cycle-safe) so wrapper functions (e.g., `build_and_persist` -> `write_atomic_within_root` -> `OpenOptions`/`fs::rename`) are reported with `via` chains and `confidence: "summary"`.
  - Implement bidirectional dataflow tracing (`pub fn trace_dataflow(&self, symbol: &str, file: Option<&str>, direction: FlowDirection, max_depth: usize) -> DataflowTrace`):
    - **Forward (`out`):** Traces values from a function's parameters or return value through local assignments, callee arguments, returned values, and into terminal `SinkSite`s (`disk-write`, `db-write`, `memory-store`, `network-write`, etc.) across files using `LocalResolver` + `symbols` to disambiguate callees.
    - **Backward (`in`):** Traces upstream callers and sources (`env-read`, `disk-read`, `db-read`, `network-read`, entrypoints) that pass data into the target function or sink.
    - Include explicit `confidence` (`direct` / `summary` / `heuristic`) and `hop` + `via` metadata on every flow edge so agents can judge precision honestly.
  - Ensure `cargo check --locked` succeeds with zero warnings.

<!-- MAESTRO:MODEL tier="medium" effort="medium" reason="Exposing stores and dataflow CLI subcommands and human/JSON formatting follows existing patterns in src/query.rs." -->

- [ ] Expose `stores` and `dataflow` CLI subcommands in `src/query.rs`:
  - Add `Subcommand::Stores` (`crew-graph stores [--sink <disk-write|disk-read|db-write|db-read|memory-store|network-write|network-read|process-exec|env-read>] [--prefix <dir>] [--direct-only] [--top <n>] [--offset <n>] --json`).
  - Add `Subcommand::Dataflow { symbol: String, file: Option<String> }` (`crew-graph dataflow <function-or-symbol> [--file <rel-path>] [--direction <in|out|both>] [--depth <n>] [--top <n>] --json`).
  - Ensure both commands obey `--refresh`, `--respect-owner`, `--out`, and the hard `<= 8192`-byte UTF-8 stdout budget via `compact_json_payload`.
  - Update `format_human_summary` and `help_text()` in `src/query.rs`.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [ ] Add unit and integration tests for Phase 6 in `tests/graph_tests.rs`:
  - Test `stores` detecting disk writes, SQL/DB writes, in-memory map/cache mutations, and network/process sinks across Rust, TypeScript, Python, and Go fixtures, verifying comments containing fake sink calls (`// fs::write(...)`) are ignored.
  - Test transitive wrapper detection (e.g., `save_user()` -> `write_atomic()` -> `fs::write` reports `save_user` reaching `disk-write` via `write_atomic` with `confidence: "summary"`).
  - Test `dataflow` forward (`--direction out`) and backward (`--direction in`) tracing across a multi-file 3-hop chain (`handler(req)` -> `transform(data)` -> `persist(payload)` -> disk write + in-memory cache), verifying cycle termination on recursive functions and `<= 8192`-byte JSON compaction.
  - Test incremental cache hit preservation and backward-compatible load of older v1 `.crew/graph.json` without dataflow fields.

<!-- MAESTRO:MODEL tier="low" effort="low" reason="Updating README documentation and running final build, test, and binary-size checks are mechanical verification steps." -->

- [ ] Update `README.md` to document the new v0.2 commands (`outline`, `path`, `symbols`, `modules`, `orphans`, `dead-exports`, `overlap`, `subgraph`, `diff`, `batch`, `export`, `externals`, `unresolved`, `stores`, `dataflow`) and flags (`--refresh`, `--direction`, `--tests-only`, `--exclude-tests`, `--strict`, `--stdin`, structured `--json` errors).

- [ ] Run full verification gates required by `AGENTS.md`:
  - Confirm `[dependencies]` in `Cargo.toml` is still empty.
  - Run `cargo test --locked` and verify 100% pass rate with zero warnings.
  - Run `cargo build --release --locked` and verify the stripped binary `target/release/crew-graph` is `<= 3 MB` (`3,145,728` bytes).
  - Smoke-test `target/release/crew-graph build --json`, `stats --json`, `stores --json`, and `dataflow execute_request --json` against this repository itself and confirm every response is valid JSON `<= 8192` bytes.

## Manual Follow-Up (not executed by Auto Run)

- Review the generated v0.2 diff, bump `version` in `Cargo.toml` if ready to cut `v0.2.0`, and commit with a bulleted change + verification summary and plain-text `Crew:` trailer per `AGENTS.md`.
- Tag and publish the GitHub Release (placing the `Built with The Crew` badge only in the GitHub Release notes).
