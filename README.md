# crew-graph

Pure-Rust, zero-dependency, 25-language code dependency graph indexer and compact JSON query CLI for The Crew ecosystem (`AGPL-3.0-only`).

## Highlights

- **Zero external crate dependencies** (`[dependencies]` is empty) — fast compiles, ~640 KB stripped binary, zero C/FFI supply-chain surface.
- **25 languages:** TypeScript, JavaScript, Rust, Python, Go, Java, Kotlin, Scala, C, C++, Objective-C, C#, Swift, PHP, Ruby, Elixir, Dart, Lua, Zig, Shell, Vue/Svelte/Astro SFCs, and more.
- **Canonical store:** `.crew/graph.json` (`crew.code-graph.v1`), backward-compatible with legacy `propellerhead.code-graph.v1`.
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
crew-graph blast-radius src/index.ts --depth 3 --json
crew-graph cycles --json
crew-graph symbol MySymbol --json
crew-graph stats --json
```

## License

`AGPL-3.0-only` — see [LICENSE](LICENSE).
