# crew-graph — Agent Instructions (`AGENTS.md`)

`crew-graph` is the standalone, zero-dependency, pure-Rust 25-language code dependency graph CLI for The Crew (`AGPL-3.0-only`).

## Invariants

- Keep `[dependencies]` in `Cargo.toml` empty (pure Rust stdlib only, zero C/FFI deps).
- Keep the stripped release binary `<= 3 MB`.
- Keep `.crew/graph.json` (`crew.code-graph.v1`) as the canonical graph store and preserve symlink-safe fail-closed I/O.
- Preserve `--owner <id>` and `--respect-owner` semantics so solo personas can run independently and seamlessly yield graph ownership when `crew-flashmob` claims `$CREW_CONFIG_DIR/graph-owner.json`.
- Always run `cargo test --locked` and `cargo build --release --locked` before committing.
- Include a bulleted change + verification summary and plain-text `Crew:` trailer on commits; place the `Built with The Crew` badge ONLY in GitHub Releases.
