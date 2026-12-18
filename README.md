# crew-graph

Pure-Rust, zero-dependency, 25-language code dependency graph indexer, graph-scoped structural matcher, and compact JSON query CLI for The Crew ecosystem (`AGPL-3.0-only`).

## Highlights

- **Zero external crate dependencies** (`[dependencies]` is empty) — fast compiles, **1.26 MiB** stripped binary, zero C/FFI supply-chain surface.
- **25 languages:** TypeScript, JavaScript, Rust, Python, Go, Java, Kotlin, Scala, C, C++, Objective-C, C#, Swift, PHP, Ruby, Elixir, Dart, Lua, Zig, Shell, Vue/Svelte/Astro SFCs, Protobuf, and Terraform.
- **C/C++, Rust, and JS/TS security-audit graph:** Cross-TU C/C++/ObjC, cross-crate/barrel Rust & JS/TS `calls` edges (`--relation calls`), function-pointer/vtable/trait-dispatch/router/event/dispatch-table `indirect-calls` edges (`--relation indirect-calls`), C `#define` & Rust `macro_rules!` call expansion, C `#ifdef` + `compile_commands.json` branch pruning, Rust `#[cfg(...)]` & JS/TS `NODE_ENV`/`__DEV__` guards, unified security sink taxonomy (`memory-copy`, `allocation`, `format-string`, `unsafe-op`, `code-eval`, `dom-xss`, `network-read`, `disk-*`, `db-*`, `process-exec`), semantic entrypoint seeding (`main`, fuzzers, FFI/WASM, `Cargo.toml`, `package.json`, Next.js/Express servers), and `taint` attacker-source-to-sink lead generation.
- **Zero-dep multi-core scanning:** Cold builds and `match` scans automatically parallelize across CPU cores via `std::thread::scope` (configurable with `-j` / `--jobs`), producing byte-for-byte deterministic graphs across worker counts.
- **Read-only graph-scoped structural `match`:** Comment- and string-immune, multiline-aware token pattern search with `$VAR`, `$_`, `$$$VAR`, and `$$$` metavariables, enclosing-function attribution, and native `--in-blast-radius` graph scoping.
- **Unix & `ast-grep` composability:** `--paths-only` and `-0` / `--null` emit deduplicated relative file lists (0 bytes on empty results) ready to pipe straight into `xargs sg`, `xargs -0 rg`, or custom scripts.
- **Canonical store:** Lean `.crew/graph.json` (`crew.code-graph.v1`, backward-compatible with legacy `propellerhead.code-graph.v1`) paired with sibling incremental cache `.crew/graph-cache.json` (`0600`, atomic, symlink-safe).
- **Bounded agent-safe output:** Every `--json` query obeys a hard `<= 8192`-byte UTF-8 stdout budget, with optional `--out <rel-path>` for full untruncated reports.
- **Fail-closed security:** Refuses symlinked roots, `.crew/` directories, and `graph.json` targets; blocks path traversal outside `--root`.
- **Solo-persona → CrewFlashMob ownership handoff:**
  - Any Crew persona installed solo can download & run `crew-graph build --owner <persona> --respect-owner`.
  - When **CrewFlashMob** is installed, it writes `$CREW_CONFIG_DIR/graph-owner.json` (`{"schemaVersion":1,"owner":"crew-flashmob"}`) and claims `.crew/graph.json` via `crew-graph build --owner crew-flashmob`.
  - Individual personas passing `--respect-owner` automatically yield writes to `crew-flashmob` while continuing to query `.crew/graph.json` read-only.

## Install

Prebuilt SHA-256-verified binaries are attached to every GitHub Release (`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`, `win32-x64`).

Or build from source with Cargo:

```bash
cargo install --git https://github.com/openasocket/crew-graph.git --locked crew-graph
```

## Usage

```bash
crew-graph build --json
crew-graph deps src/index.ts --json
crew-graph rdeps src/index.ts --json
crew-graph blast-radius src/index.ts --depth 3 --direction both --list
crew-graph path src/index.ts src/db.ts --relation calls --json
crew-graph path sshd-session.c:main sshkey_from_blob --json
crew-graph outline src/index.ts --json
crew-graph cycles --json
crew-graph symbol MySymbol --strict --json
crew-graph symbols --prefix My --exported-only --json
crew-graph modules --level 2 --json
crew-graph orphans --entrypoints --json
crew-graph dead-exports --json
crew-graph overlap src/a.ts --vs src/b.ts --json
crew-graph subgraph src/index.ts --depth 2 --json
crew-graph diff --against .crew/graph.baseline.json --json
crew-graph batch < queries.jsonl
crew-graph export --format mermaid src/index.ts --depth 2
crew-graph externals --package serde --json
crew-graph unresolved --json
crew-graph stores --sink memory-copy --json
crew-graph dataflow execute_request --direction both --depth 3 --json
crew-graph taint --sink memory-copy --depth 4 --json
crew-graph match 'verifyToken($TOK)' --in-blast-radius src/auth.ts --direction upstream --json
crew-graph stats --refresh --json
```

### Commands

| Command | Description |
| --- | --- |
| `build` | Scan source files (multi-core via `std::thread::scope`) and persist `.crew/graph.json` |
| `deps <file>...` | List direct outgoing dependencies of one or more files |
| `rdeps <file>...` | List direct incoming dependents of one or more files |
| `blast-radius <file>...` | Compute bounded N-hop upstream/downstream impact set |
| `path <from> <to>` | Find shortest file or function call path(s) from `<from>` to `<to>` (`file` or `func` / `file:func`) |
| `outline <file>` | Show cached exports, definitions, and imports for `<file>` |
| `cycles` | Detect circular dependencies (Tarjan SCC + self-loops) |
| `symbol <name>` | Locate definitions, exports, and references for `<name>` |
| `symbols` | List/search symbols by prefix, file, kind, or export status |
| `modules` | Aggregate directory/module coupling, edges, and module cycles |
| `orphans` | Partition zero-fan-in non-test files into entrypoints (`main`, fuzzers, daemons, public lib APIs, FFI/WASM, `Cargo.toml`/`package.json`, HTTP servers/routes) and orphans |
| `dead-exports` | Find exported symbols with zero confirmed or cross-file references |
| `stats` | Summarize nodes, edges, languages, cycles, and hotspots |
| `overlap <files> --vs <files>` | Detect direct/blast-radius collisions between two file sets |
| `subgraph <file>...` | Extract bounded neighborhood nodes and inbound/outbound boundary edges |
| `diff --against <path>` | Diff current graph against a baseline `graph.json` snapshot |
| `batch` | Execute up to 256 newline-delimited JSON queries from stdin |
| `export --format <fmt> [tgt]` | Export bounded Mermaid flowchart or Graphviz DOT diagram |
| `externals [file]` | List external/stdlib package dependencies and importing files |
| `unresolved [file]` | List unresolved local/relative import specifiers |
| `stores` | List detected storage/memory/allocation/format/unsafe/eval/XSS/network/process sinks and transitive wrappers |
| `dataflow <symbol>` | Trace forward/backward cross-function dataflow around `<symbol>` |
| `taint` | Trace attacker-source/entrypoint/dispatch-handler paths to dangerous sinks (`memory-copy`, `allocation`, `format-string`, `unsafe-op`, `code-eval`, `dom-xss`, `process-exec`, `disk-write`, `db-write`) |
| `match <pattern>` | Read-only token-aware structural search (`$VAR`, `$_`, `$$$`) scoped by graph |

### Key Flags

- `--refresh` — Incrementally refresh `.crew/graph.json` before running a query.
- `--relation <rel>` — Filter traversed edges for `deps`/`rdeps`/`blast-radius`/`path`/`subgraph` (`all`\|`imports`\|`calls`\|`indirect-calls`).
- `--list` — Print full `blast-radius` member file list in text mode.
- `--entrypoints` — Focus `orphans` output on detected entrypoints (`main`, fuzzers, daemon loops, public library APIs, FFI/WASM exports, `Cargo.toml`/`package.json`, HTTP servers/routes, CLI shebangs).
- `--sink <kind>` — Filter `stores` / `taint` by kind (`memory-copy`, `allocation`, `format-string`, `unsafe-op`, `code-eval`, `dom-xss`, `network-read`, `network-write`, `disk-write`, `disk-read`, `db-write`, `db-read`, `memory-store`, `process-exec`, `env-read`).
- `--direction <dir>` — Direction for `blast-radius` / `match` (`upstream`\|`downstream`\|`both`) or `dataflow` (`in`\|`out`\|`both`).
- `--in-blast-radius <file>` — Scope `match` strictly to `<file>` and its N-hop blast radius.
- `-j, --jobs <n>` — Worker thread count for parallel `build` and `match` (default: auto CPU cores).
- `--paths-only` — Emit deduplicated relative file paths (one per line; 0 bytes when empty) for piping into `sg`, `rg`, or `xargs`.
- `-0, --null` — Emit NUL-delimited relative file paths for safe `xargs -0` pipelines (handles spaces/special chars in filenames).
- `--tests-only` / `--exclude-tests` — Filter query results to only test files or exclude test files.
- `--strict` — Restrict `symbol` `referencedIn` results to edge-confirmed references.
- `--stdin` — Read newline-separated target file paths from stdin (`deps`, `rdeps`, `blast-radius`, `subgraph`).
- `--json` — Emit compact `<= 8192`-byte UTF-8 JSON, including structured JSON error objects on failure.
- `--out <path>` — Write full untruncated JSON report to a relative path inside `--root`.
- `--top <n>` / `--offset <n>` — Paginate/cap array lengths.
- `--owner <id>` / `--respect-owner` — Coordinate `.crew/graph.json` write ownership.
- `--max-file-bytes <n>` / `--max-bytes <n>` / `--max-files <n>` — Override default walk budgets (`10 MiB` pure-code cap per file with automatic embedded-data stripping, `256 MiB` total bytes, `25,000` files).

## Pairing with `ast-grep` (`sg`) & Structural Search

`crew-graph` and [`ast-grep`](https://github.com/ast-grep/ast-grep) (`sg`) are designed to complement each other rather than compete:

- **Use `crew-graph match`** for fast, zero-dependency, read-only structural queries when you want **graph scoping** (`--in-blast-radius`), **enclosing-function attribution**, **Vue/Svelte/Astro SFC script scoping**, and **hard `<= 8 KiB` JSON envelopes**:
  - `$VAR` / `$_`: matches any balanced expression (e.g., `req.headers["auth"]` or `getToken(ctx)`), enforcing token equality when repeated (`$A && $A()`). Lowercase `$foo` stays a literal identifier.
  - `$$$VAR` / `$$$`: matches 0 or more balanced tokens across arguments or chains (with automatic comma elision so `fetch($URL, $$$OPTS)` matches both `fetch(url)` and `fetch(url, opts)`).
  - Always ignores comments and string-literal interiors, and normalizes whitespace/newlines.
- **Pipe `crew-graph` into `ast-grep` (`sg`)** whenever you need full Tree-sitter CST precision, custom YAML lint rules, or **safe bulk AST rewrites (codemods)**:

```bash
# 1. Scope an ast-grep structural search to the upstream callers of src/auth.ts
crew-graph blast-radius src/auth.ts --direction upstream -0 \
  | xargs -0 sg -p 'verifyToken($TOK)' --json

# 2. Run a safe ast-grep codemod only across files touching disk-write sinks
crew-graph stores --sink disk-write -0 \
  | xargs -0 sg -p 'fs.writeFileSync($P, $D)' -r 'writeAtomic($P, $D)' --interactive

# 3. Combine crew-graph match with ripgrep or git
crew-graph match 'Command::new($BIN).$$$.output()' --exclude-tests --paths-only
```

## Benchmarks & Performance

Measured on an **Apple M5 Max (18 cores, macOS)** using the stripped release binary (`target/release/crew-graph`: **1.05 MiB** / `1,102,848` bytes, zero external crates). All timings are medians across repeated CLI process invocations (including startup, I/O, and JSON serialization). See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full methodology and store sizes.

| Operation | `crew-graph` repo (29 files, 94 edges) | 1,000-file TS repo (82k LOC, 2.71 MiB) | 5,000-file TS repo (410k LOC, 13.57 MiB) |
| --- | ---: | ---: | ---: |
| Cold `build --force --jobs 1` | 176.5 ms | 572.3 ms | 3,198.0 ms |
| Cold `build --force` (auto-parallel) | **62.0 ms** (2.85x) | **120.9 ms** (4.73x) | **693.5 ms** (4.61x) |
| Warm `build` (cache hit) | 36.2 ms | 109.0 ms | 503.1 ms |
| Incremental `build` (1 file edited) | — | 103.2 ms | 392.9 ms |
| `blast-radius --json` | **6.1 ms** | **28.3 ms** | **91.4 ms** |
| `blast-radius --paths-only` | **6.6 ms** | **28.7 ms** | **117.5 ms** |
| `match` repo-wide (`--jobs 1`) | — | 121.7 ms | 478.3 ms |
| `match` repo-wide (auto-parallel) | **17.5 ms** | **42.1 ms** (2.89x) | **172.5 ms** (2.77x) |
| `match --in-blast-radius` (33 files) | **16.8 ms** | **30.6 ms** (3.98x vs 1t) | **117.3 ms** (4.08x vs 1t) |
| `batch` (10 mixed queries, 1 proc) | **74.4 ms** | — | — |

Key takeaways:
- **~590k–680k LOC/sec cold indexing throughput** with zero external dependencies and full dataflow/sink extraction included.
- **Sub-100 ms graph queries** (`blast-radius`, `deps`, `rdeps`) even at 5,000 files (~410k LOC), because lean `.crew/graph.json` is kept separate from `.crew/graph-cache.json`.
- **Lazy function attribution in `match`:** skips hydrating `.crew/graph-cache.json` and computes enclosing function spans only on files that actually contain a match, cutting 5,000-file blast-radius `match` latency from ~236 ms down to **117 ms** (and 1,000-file latency down to **30.6 ms**).

## License

`AGPL-3.0-only` — see [LICENSE](LICENSE).
