# CI-VeriCore Acceptance Criteria Matrix (v0.1.1)

This matrix covers the [local release candidate](README.md). Use the SHA-256 file attached to the GitHub release for the published binary.

| Gate / Milestone | Acceptance Criterion | Status | Evidence / Command |
| :--- | :--- | :---: | :--- |
| **G1 Static & Hygiene** | `cargo fmt`, `clang-format`, secret/hygiene guard, Conventional Commits | PASS | `scripts/gates.sh --job static-lint` |
| **G1 License & Security** | `cargo-deny` strict LGPL-2.1 compliance (0 GPL crates linked) | PASS | `scripts/gates.sh --job license-audit` |
| **G1 Clippy & C++20 Bridge** | `clippy -D warnings` + `clang-tidy --warnings-as-errors='*'` | PASS | `scripts/gates.sh --job clippy`, `--job cpp-bridge` |
| **G2 Minimal LDD Closure** | Whitelisted system libraries only, no hardcoded `/home/` or `/tmp/` RPATH | PASS | `scripts/check-ldd-closure.sh` |
| **G3 Incremental & LSP/RPC** | 100-module Tier-1 P95 <= 150ms, warm restart 100% hit, LSP 3.17 + `vericore/*` E2E | PASS | `scripts/gates.sh --job verify-incremental` |
| **M1/M2 Lint + RCA + Waiver** | 68 L1/L2/L3/L4 rules, `.libdb`, SGDC, Graph-RCA, object-anchored `.vcw.toml` | PASS | `scripts/gates.sh --job test-nextest` |
| **M3 Auto-Formal Worker** | Process-isolated Tier-3 formal, VCD counterexamples, FSM & loop refutation, graceful degrade | PASS | `vericore-formal` & `m3_formal_e2e` |
| **M4-T1 `.vcilm` Abstraction** | Hierarchical `ilm-export`, zero-re-elab top integration, Block-to-Top waiver promotion | PASS | `m4_vcilm_vhdl_e2e` & `rpc_e2e` |
| **M4-T2 Optional VHDL Worker** | Mixed-language filelist routing, built-in VHDL-2008 parser + isolated `ghdl`/JSON worker | PASS | `vericore-vhdl` & `m4_vcilm_vhdl_db` |
| **M4-T3 Relocatable Release** | Self-contained tarball + `$ORIGIN/../lib` layout + SHA-256 checksum | PASS | `ci-vericore-v0.1.1-linux-x86_64.tar.gz` (`52bfa0ccc1c504f33eca20a4514a9a2d6e37c114c2ee4266294bd5157de9fddf`) |

## Known Limitations & Optional External Tools

- External optional tools (`verible-verilog-format`, `slang-format`, `yosys`, `rIC3`/`bitwuzla`/`sby`, `ghdl`) are strictly subprocess-isolated and never bundled or statically linked; absence degrades cleanly without blocking core Lint/LSP execution.
- High-GLIBC Linux runtime provisioning on legacy EDA servers is delegated to the external Platform runtime (`$ORIGIN/../lib`).
