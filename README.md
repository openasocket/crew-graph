# crew-graph

Pure-Rust, zero-dependency, 25-language code dependency graph indexer and compact JSON query CLI for The Crew ecosystem (`AGPL-3.0-only`).

## Highlights

- **Zero external crate dependencies** (`[dependencies]` is empty) — fast compiles, ~640 KB stripped binary, zero C/FFI supply-chain surface.
- **25 languages:** TypeScript, JavaScript, Rust, Python, Go, Java, Kotlin, Scala, C, C++, Objective-C, C#, Swift, PHP, Ruby, Elixir, Dart, Lua, Zig, Shell, Vue/Svelte/Astro SFCs, and more.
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
crew-graph blast-radius src/index.ts --depth 3 --direction both --json
crew-graph path src/index.ts src/db.ts --json
crew-graph outline src/index.ts --json
crew-graph cycles --json
crew-graph symbol MySymbol --strict --json
crew-graph symbols --prefix My --exported-only --json
crew-graph modules --level 2 --json
crew-graph orphans --exclude-tests --json
crew-graph dead-exports --json
crew-graph overlap src/a.ts --vs src/b.ts --json
crew-graph subgraph src/index.ts --depth 2 --json
crew-graph diff --against .crew/graph.baseline.json --json
crew-graph batch < queries.jsonl
crew-graph export --format mermaid src/index.ts --depth 2
crew-graph externals --package serde --json
crew-graph unresolved --json
crew-graph stores --sink disk-write --json
crew-graph dataflow execute_request --direction both --depth 3 --json
crew-graph stats --refresh --json
```

### Commands

| Command | Description |
| --- | --- |
| `build` | Scan source files and persist `.crew/graph.json` |
| `deps <file>...` | List direct outgoing dependencies of one or more files |
| `rdeps <file>...` | List direct incoming dependents of one or more files |
| `blast-radius <file>...` | Compute bounded N-hop upstream/downstream impact set |
| `path <from> <to>` | Find shortest dependency path(s) from `<from>` to `<to>` |
| `outline <file>` | Show cached exports, definitions, and imports for `<file>` |
| `cycles` | Detect circular dependencies (Tarjan SCC + self-loops) |
| `symbol <name>` | Locate definitions, exports, and references for `<name>` |
| `symbols` | List/search symbols by prefix, file, kind, or export status |
| `modules` | Aggregate directory/module coupling, edges, and module cycles |
| `orphans` | Partition zero-fan-in non-test files into entrypoints and orphans |
| `dead-exports` | Find exported symbols with zero confirmed or cross-file references |
| `stats` | Summarize nodes, edges, languages, cycles, and hotspots |
| `overlap <files> --vs <files>` | Detect direct/blast-radius collisions between two file sets |
| `subgraph <file>...` | Extract bounded neighborhood nodes and inbound/outbound boundary edges |
| `diff --against <path>` | Diff current graph against a baseline `graph.json` snapshot |
| `batch` | Execute up to 256 newline-delimited JSON queries from stdin |
| `export --format <fmt> [tgt]` | Export bounded Mermaid flowchart or Graphviz DOT diagram |
| `externals [file]` | List external/stdlib package dependencies and importing files |
| `unresolved [file]` | List unresolved local/relative import specifiers |
| `stores` | List detected storage/state/network/process sinks and transitive wrappers |
| `dataflow <symbol>` | Trace forward/backward cross-function dataflow around `<symbol>` |

### Key Flags

- `--refresh` — Incrementally refresh `.crew/graph.json` before running a query.
- `--direction <dir>` — Direction for `blast-radius` (`upstream`\|`downstream`\|`both`) or `dataflow` (`in`\|`out`\|`both`).
- `--tests-only` / `--exclude-tests` — Filter query results to only test files or exclude test files.
- `--strict` — Restrict `symbol` `referencedIn` results to edge-confirmed references.
- `--stdin` — Read newline-separated target file paths from stdin (`deps`, `rdeps`, `blast-radius`).
- `--json` — Emit compact `<= 8192`-byte UTF-8 JSON, including structured JSON error objects on failure.
- `--out <path>` — Write full untruncated JSON report to a relative path inside `--root`.
- `--top <n>` / `--offset <n>` — Paginate/cap array lengths.
- `--owner <id>` / `--respect-owner` — Coordinate `.crew/graph.json` write ownership.
- `--max-file-bytes <n>` / `--max-bytes <n>` / `--max-files <n>` — Override default walk budgets (`10 MiB` pure-code cap per file with automatic embedded-data stripping, `256 MiB` total bytes, `25,000` files).

## License

`AGPL-3.0-only` — see [LICENSE](LICENSE).
