# Changelog

All notable changes to **CI-VeriCore** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [v0.1.2] - 2026-12-15

### Added

- Select `LINT_RTL` or the default `LINT_RTL_ENHANCED` for static checks and run `LINT_FUNCTIONAL_RTL` separately for module-level formal analysis. Set category and rule overrides in `.vericore.toml`, export a template with `rule-list --format toml`, or use `--profile` and `--rule` for one run. [#23](https://github.com/HaroldZ32/CI-VeriCore/pull/23)
- RPC clients can set `analysis.rpc_wait_ms` or per-request `wait_ms` for indexing, full lint and constraint reloads. When the wait ends, the daemon returns a job ID and continues analysis. Synchronous waiting remains the default. [#23](https://github.com/HaroldZ32/CI-VeriCore/pull/23)

### Changed

- LSP accepts incremental UTF-16 edits, coalesces rapid changes and publishes versioned local diagnostics before complete results. Workspace queries reuse analysis and support paged diagnostics. [#22](https://github.com/HaroldZ32/CI-VeriCore/pull/22)
- The CLI and daemon discover project configuration automatically. Unknown fields, unrecognized rule IDs and invalid severity levels now produce configuration errors. [#23](https://github.com/HaroldZ32/CI-VeriCore/pull/23)

## [v0.1.1] - 2026-12-14

### Fixed

- Shared Verilog and SystemVerilog filelists can include binary, non-UTF-8 and standalone protected IP files. The CLI and daemon report `VC-L1-SOURCE-SKIPPED` for each skipped file and continue analyzing the other sources. Unresolved modules matching a skipped filename stem are treated as blackboxes. Use an explicit model or SGDC declaration when names differ. [#19](https://github.com/HaroldZ32/CI-VeriCore/pull/19)
- Opening, editing or saving a plaintext replacement for skipped IP now restores the module, refreshes its parents and clears stale diagnostics without a full workspace rebuild. [#19](https://github.com/HaroldZ32/CI-VeriCore/pull/19)
- Linux x86-64 release packages now target the baseline instruction set across Rust and native dependencies. The release workflow checks the packaged CLI under QEMU with newer CPU extensions disabled. [#18](https://github.com/HaroldZ32/CI-VeriCore/pull/18)

## [v0.1.0] - 2026-12-10

Initial public release of **CI-VeriCore**, a headless, multi-core, real-time incremental RTL Lint + native LSP 3.17 core engine for SystemVerilog, Verilog, and mixed-language VHDL designs (`vericore-cli` / `vericore-daemon`, Rust workspace + thin C++20 `libslang` v12.2 bridge, `GNU LGPL v2.1`).

### Highlights

- **Four-Tier Real-Time Incremental Engine & Multi-Core Elaboration (`vericore-db`, `vericore-slang-bridge`, `vericore-ir`)**
  - Module-stub sandbox elaboration with persisted `Lint-ILM` interface summaries and bottom-up `Module DAG` wave parallelization (`--jobs`).
  - Sub-millisecond Tier-1 body edits (100-module benchmark: P95 < 1 ms vs. 150 ms budget), minimal Tier-2 dirty-cone propagation on port/parameter/package edits, and 100% warm-restart cache hits.
- **68 Built-In L1 / L2 / L3 / L4 RTL Rules & Deterministic Graph-RCA (`vericore-rules`, `vericore-graph`, `vericore-rca`)**
  - Expression/width/sign safety, procedural/latch/`case` hygiene, driver & connectivity checks, synthesizability, bit-level cross-hierarchy combinational loop detection (zero false positives on disjoint vector slices), clock/reset structural hygiene (ICG vs. RTL gating, ripple clock, clock/reset-as-data, async reset glitches, polarity conflicts), X-propagation, and pre/post-sim consistency.
  - Industry reference tags (`ref_tags`), deterministic `RootCauseCluster` root-cause folding, local Cone-of-Influence queries, and `baseline-diff` Precision/Recall reporting against SARIF/CSV/table baselines.
- **Liberty `.lib` / `.libdb`, SGDC/SDC Constraints, Industrial Filelists & Object-Anchored Waivers (`vericore-libdb`, `vericore-sgdc`, `vericore-waiver`)**
  - Streaming pure-Rust Liberty `.lib` parser skipping heavy timing/power tables with precompiled `.libdb` binary caching.
  - Recursive `-f`/`-F`, `$ENV_VAR`/`${VAR}`, `+incdir+`, `+define+`, `-v`, `-y` + `+libext+`, and automatic Verilog/SV/VHDL routing.
  - SGDC/SDC clock, reset, `set_case_analysis` (DFT/scan-mux false-loop pruning), `quasi_static`, and `blackbox`/`stop` constraints.
  - Line-independent `.vcw.toml` waivers anchored by `HierPath` globs and `ast_fingerprint`, with Block-to-Top prefix promotion and `waiver-audit --fail-on-stale`.
- **Native LSP 3.17 & Unified JSON-RPC 2.0 Daemon (`vericore-lsp`, `vericore-rpc`, `vericore-cli`)**
  - Single-channel `stdio` / loopback `TCP` / `Unix Socket` server combining standard LSP 3.17 (fault-tolerant `<5 ms` completion, cross-module/cross-language go-to-definition, references, linked port rename, hover, inlay hints, optional external formatter) with `vericore/*` analysis RPCs.
- **Process-Isolated Tier-3 Auto-Formal Worker (`vericore-formal`)**
  - Sandboxed optional `yosys` (`yosys-slang` / `yosys -m ghdl`) + `rIC3`/`btormc`/`bitwuzla`/`yosys-smtbmc`/`z3` integration with strict wall-clock timeout, virtual-memory (`max_mem_mb`) circuit breakers, and process-tree termination.
  - Auto-synthesized Dynamic OOB, Div-by-Zero, Arithmetic Overflow, Case Full/Parallel, Tri-State Contention, Dead Branch, and FSM Unreachable/Deadlock checks with Surfer/GTKWave `.vcd` counterexample generation and bounded static L3 false-comb-loop refutation.
- **Hierarchical `.vcilm` Subsystem Abstraction & Mixed-Language VHDL-2008 Parity (`vericore-vhdl`, `vericore-graph`)**
  - `vericore-cli ilm-export` exports transitive bit-level feedthrough matrices, logic depth weights, clock/reset roles, constant outputs, and embedded Block-level waivers into self-verified `.vcilm` archives for zero-re-elaboration top-level integration and automatic Block-to-Top waiver promotion.
  - Built-in pure-Rust zero-GPL VHDL-2008 parser & full `ModuleIr` builder with bidirectional SV/VHDL L1–L4 lint and LSP parity, control/local-variable dependency preservation, plus optional subprocess-isolated incremental `ghdl` cache overlapped in parallel with Slang elaboration (zero external spawns on warm hits and live editor edits).
- **Relocatable Packaging & Strict Compliance (`scripts/package-release.sh`, `.github/workflows/release.yml`)**
  - `$ORIGIN/../lib` relocatable Linux tarball + SHA-256 checksum + automated minimal `ldd` closure audit + `cargo-deny` zero-GPL license gate + `AC-MATRIX.md` acceptance evidence.
