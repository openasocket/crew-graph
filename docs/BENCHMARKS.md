# Benchmarks & Performance Guide

This document records end-to-end CLI benchmark measurements for `crew-graph` and explains the architectural trade-offs behind its speed and footprint.

## Environment & Binary Profile

- **Hardware:** Apple M5 Max (18 logical CPUs), macOS (Darwin arm64)
- **Rust profile:** `cargo build --release --locked` (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`)
- **External crate dependencies:** `0` (`[dependencies]` in `Cargo.toml` is empty; pure Rust stdlib only)
- **Stripped binary size:** `1,102,848` bytes (**1.05 MiB**) — well under the `<= 3 MB` budget
- **Measurement method:** Wall-clock process execution via `subprocess.run` (`time.perf_counter()`), reporting medians over 5–9 runs after 1–2 warmups (3 runs for single-threaded 5,000-file cold builds). Every timing includes full OS process startup, file I/O, parsing/resolution, and output serialization.

---

## Workload 1: `crew-graph` Repository (Self-Benchmark)

- **Workspace:** 29 Rust source files (~1.2 MiB source), 94 resolved edges, 767 indexed symbols.

| Command | Median Latency | Notes |
| --- | ---: | --- |
| `build --force --jobs 1 --json` | 176.46 ms | Single-threaded cold scan + dataflow/sink analysis |
| `build --force --json` | **61.95 ms** | Auto-parallel (`std::thread::scope`), **2.85x** faster |
| `build --json` (warm) | 36.16 ms | 100% `fileCache` hit |
| `blast-radius src/walk.rs --json` | **6.07 ms** | Reads lean `.crew/graph.json` only |
| `blast-radius src/walk.rs --direction upstream --paths-only` | **6.62 ms** | Ready to pipe into `xargs sg` / `xargs rg` |
| `stores --json` | 48.08 ms | Hydrates `.crew/graph-cache.json` + transitive wrappers |
| `match 'read_regular_file_bounded($$$ARGS)' --json` | **17.53 ms** | 15 matches, lazy function attribution |
| `match ... --in-blast-radius src/walk.rs --direction upstream` | **16.84 ms** | 15 matches scoped to upstream blast radius |
| `batch --json` (10 heterogeneous queries) | **74.38 ms** | Amortizes graph load across 10 queries (~7.4 ms/query) |

---

## Workload 2: Synthetic TypeScript Monorepo (1,000 Files / ~82k LOC)

- **Workspace:** 1,000 TypeScript files, 81,996 LOC, 2.71 MiB source, 1,009 edges, 2,000 symbols across 20 modules (with 30 files importing `src/core/auth.ts`).
- **Persisted store sizes:** `.crew/graph.json` = `371.0 KiB`, `.crew/graph-cache.json` = `1,864.7 KiB`.

| Command | Median Latency | Speedup / Notes |
| --- | ---: | --- |
| `build --force --jobs 1 --json` | 572.32 ms | Baseline single-threaded cold build (~143k LOC/s) |
| `build --force --json` | **120.93 ms** | **4.73x** faster (~678k LOC/s) |
| `build --json` (0 files changed) | 108.98 ms | Cache reuse + staleness verification |
| `build --json` (1 file edited) | 103.17 ms | Incremental single-file rescan |
| `blast-radius src/core/auth.ts --direction upstream --json` | **28.25 ms** | Lean graph load + N-hop BFS |
| `blast-radius src/core/auth.ts --direction upstream --paths-only` | **28.66 ms** | Emits impacted file list for piping |
| `match 'verifyToken($TOK, $SCOPE)' --jobs 1 --json` | 121.72 ms | 1,000 candidate files, 31 matches |
| `match 'verifyToken($TOK, $SCOPE)' --json` | **42.13 ms** | **2.89x** faster (auto-parallel + raw prefilter) |
| `match ... --in-blast-radius src/core/auth.ts --direction upstream --depth 2` | **30.59 ms** | **3.98x** faster vs 1t repo-wide (33 candidates, 31 matches) |

---

## Workload 3: Synthetic TypeScript Monorepo (5,000 Files / ~410k LOC)

- **Workspace:** 5,000 TypeScript files, 409,996 LOC, 13.57 MiB source, 5,009 edges, 10,000 symbols across 20 modules.
- **Persisted store sizes:** `.crew/graph.json` = `1,847.6 KiB`, `.crew/graph-cache.json` = `9,310.1 KiB`.

| Command | Median Latency | Speedup / Notes |
| --- | ---: | --- |
| `build --force --jobs 1 --json` | 3,197.99 ms | Baseline single-threaded cold build (~128k LOC/s) |
| `build --force --json` | **693.54 ms** | **4.61x** faster (~591k LOC/s) |
| `build --json` (0 files changed) | 503.07 ms | Cache reuse + staleness verification |
| `build --json` (1 file edited) | 392.94 ms | Incremental single-file rescan |
| `blast-radius src/core/auth.ts --direction upstream --json` | **91.38 ms** | Lean graph load + N-hop BFS |
| `blast-radius src/core/auth.ts --direction upstream --paths-only` | **117.45 ms** | Emits impacted file list for piping |
| `match 'verifyToken($TOK, $SCOPE)' --jobs 1 --json` | 478.28 ms | 5,000 candidate files, 31 matches |
| `match 'verifyToken($TOK, $SCOPE)' --json` | **172.54 ms** | **2.77x** faster (auto-parallel + raw prefilter) |
| `match ... --in-blast-radius src/core/auth.ts --direction upstream --depth 2` | **117.28 ms** | **4.08x** faster vs 1t repo-wide (33 candidates, 31 matches) |

---

## Why These Numbers Look the Way They Do

1. **Deterministic work-stealing parallelism (`std::thread::scope` + `AtomicUsize`):**
   Cold `build` and multi-file `match` distribute work across CPU cores using a lock-free atomic cursor so large files never create straggler tails, then sort results back by original walk index so `.crew/graph.json`, `.crew/graph-cache.json`, and `match` outputs are **byte-for-byte identical** across `--jobs 1` and `--jobs N`.
2. **Split graph vs. cache persistence:**
   `.crew/graph.json` stays ~5x smaller than `.crew/graph-cache.json` (`1.8 MiB` vs `9.3 MiB` at 5,000 files). Topology queries (`deps`, `rdeps`, `blast-radius`, `cycles`, `modules`, `subgraph`, `match`) read only `.crew/graph.json`.
3. **Raw-source prefiltering + lazy function attribution in `match`:**
   `compile_pattern` extracts required concrete identifiers/multi-char operators (`verifyToken`, `Command`, `&&`, etc.) and checks `src.contains(needle)` before running comment stripping or tokenization. Enclosing function spans are extracted on demand *only* for files with at least one match — avoiding `.crew/graph-cache.json` deserialization and cutting 5,000-file scoped `match` time by >50% (from `236 ms` to `117 ms`).
4. **Companion architecture with `ast-grep` (`sg`):**
   Instead of embedding 25 Tree-sitter C grammar crates (which would add 15–50 MB of binary weight and C toolchain dependencies), `crew-graph` focuses on cross-file topology, dataflow, and bounded zero-dep token search, while `--paths-only` and `-0`/`--null` feed exact graph-scoped file lists directly into `ast-grep` when full Tree-sitter CST linting or safe AST rewrites are needed.
