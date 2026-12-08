# Crew-Graph v0.2 Phase 5: Monorepo Workspace Resolution & External/Unresolved Import Visibility

> Invariants for every task in this document: keep `[dependencies]` in `Cargo.toml` empty (pure Rust stdlib), preserve `.crew/graph.json` (`crew.code-graph.v1`) backward compatibility, preserve symlink-safe fail-closed I/O, preserve `--owner`/`--respect-owner`, and enforce the `<= 8192`-byte UTF-8 `--json` output cap.

<!-- MAESTRO:MODEL tier="high" effort="high" reason="Parsing tsconfig paths, Cargo workspaces, and package.json workspaces in pure Rust while preserving symlink safety and deterministic resolution requires careful edge-case handling." -->

- [x] Extend `LocalResolver` in `src/lang/resolve.rs` to resolve monorepo and workspace path aliases:
  - **TypeScript / JavaScript (`tsconfig.json` / `jsconfig.json`):** Safely read root (and workspace package) `tsconfig.json` / `jsconfig.json` via `read_regular_file_bounded`, strip `//` and `/* */` JSONC comments + trailing commas with a small pure-Rust helper, parse via `crate::json::parse_json`, and extract `compilerOptions.baseUrl` and `compilerOptions.paths` (`"@app/*": ["src/app/*"]` wildcard mappings). Resolve matching `ImportKind::JsModule` specifiers before falling back to the default `@/` alias.
  - **Node/JS workspaces (`package.json`):** Read root `package.json` `workspaces` (array or `{ packages: [...] }`) and each matched member's `package.json` (`name`, `main`, `module`, `exports`) to map workspace package imports (e.g. `@acme/ui`, `@acme/ui/button`) directly to local member entry files.
  - **Rust Cargo workspaces (`Cargo.toml`):** Parse `[workspace]` `members` globs and member `[package] name` + `[lib] path` (default `src/lib.rs`) using a minimal line-based pure-Rust parser (no external TOML crate) so cross-crate `use member_crate::...` statements in multi-crate Rust repos resolve to the local member crate's modules.
  - **Python `src/` layout:** Detect `pyproject.toml` / `src/<pkg>/__init__.py` layouts so absolute imports of local packages under `src/` resolve deterministically.
  - Keep all config file reads strictly bounded (`MAX_FILE_BYTES`) and symlink-safe via `read_regular_file_bounded`.
  - Ensure `cargo check --locked` succeeds with zero warnings.

<!-- MAESTRO:MODEL tier="medium" effort="medium" reason="Recording external vs unresolved imports during graph assembly and surfacing two new read-only queries is straightforward plumbing." -->

- [x] Track external and unresolved imports in `src/graph.rs` and expose `externals` and `unresolved` commands in `src/query.rs`:
  - Add a deterministic classifier `pub fn classify_unresolved_import(language: Language, spec: &ImportSpec) -> UnresolvedKind` (`External { package: String }` vs. `UnresolvedLocal`) in `src/lang/resolve.rs`:
    - Relative paths (`./`, `../`, Rust `crate::`/`super::`/`self::`/`mod`, Python relative `level > 0`, C/C++ quoted `#include "..."`, local `@/` alias) that fail to resolve are classified as `UnresolvedLocal`.
    - Bare third-party/stdlib specifiers (`react`, `node:fs`, `serde::Serialize`, `net/http`, `requests`, etc.) are normalized to their top-level package name (`@scope/pkg` for scoped npm packages, crate root for Rust, top-level module for Python, Go module prefix) and classified as `External`.
  - During `CodeGraph::assemble` in `src/graph.rs`, record per-file external packages and unresolved local imports (or compute deterministically from `file_cache` + `LocalResolver` and persist compactly under additive optional fields `externals` / `unresolved` in `.crew/graph.json`, defaulting to empty on older v1 graphs).
  - Add `Subcommand::Externals { file: Option<String>, package: Option<String> }` (`crew-graph externals [file] [--package <name>] --json`) returning packages with usage counts and importing files (so agents can ask "which files touch `sqlx`, `reqwest`, or `fs`?").
  - Add `Subcommand::Unresolved { file: Option<String> }` (`crew-graph unresolved [file] --json`) returning unresolved local import specs with `file`, `line`, `raw`, and `kind` so agents can spot missing aliases or broken imports.
  - Update `format_human_summary` and `help_text()` in `src/query.rs`.
  - Ensure `cargo check --locked` succeeds with zero warnings.

- [x] Add unit and integration tests for Phase 5 in `tests/graph_tests.rs`:
  - Test `tsconfig.json` JSONC comments, `baseUrl`, and wildcard `paths` alias resolution (`@core/*` -> `packages/core/src/*`).
  - Test `package.json` workspace cross-package resolution and `Cargo.toml` multi-crate workspace `use other_crate::...` resolution.
  - Test symlink refusal on malicious `tsconfig.json` / `Cargo.toml` / `package.json` symlinks pointing outside `--root`.
  - Test `crew-graph externals --json`, `crew-graph externals --package <pkg> --json`, and `crew-graph unresolved --json` verifying external packages vs. broken relative imports are cleanly separated.

<!-- MAESTRO:MODEL tier="low" effort="low" reason="Running cargo test is a mechanical verification step." -->

- [ ] Run `cargo test --locked` and verify all tests pass with zero warnings.
