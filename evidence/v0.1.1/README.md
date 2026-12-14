# CI-VeriCore Release Evidence (v0.1.1)

- **Release Version**: `v0.1.1`
- **Commit SHA**: `9f3512f926eb9177d760a148c67ff6a2152cb52e` (`9f3512f`)
- **Generated (UTC)**: `2026-12-14T07:14:27Z`
- **Target Architecture**: `linux-x86_64`
- **Rust Toolchain**: `rustc 1.99.0 (b940084d7 2026-09-28)`
- **Pinned `libslang`**: `v12.2` (SHA-256: `29c8dee801e489e10f84ebc8a65b641bbcee18614fd183223b35e85c2461b6ab`)
- **Rule Catalog Size**: `68` rules (L1/L2/L3/L4)
- **Release Tarball**: `ci-vericore-v0.1.1-linux-x86_64.tar.gz`
- **Tarball SHA-256**: `52bfa0ccc1c504f33eca20a4514a9a2d6e37c114c2ee4266294bd5157de9fddf`
- **LDD Minimal Closure Audit**: `PASS`

## Candidate verification

The digest above identifies the local candidate at `9f3512f`. The [published release](https://github.com/HaroldZ32/CI-VeriCore/releases/tag/v0.1.1) is rebuilt from the tagged merge commit. Verify downloads with the checksum attached to that release.

- Full local gates on `89f84ab` passed with 150 tests and zero skips. The 100-module benchmark had 100 warm hits and a Tier 1 P95 of 0.664 ms across 25 edits.
- The subsequent documentation commit `9f3512f` passed static checks and packaging. All five bundled Markdown files matched the source files. All three Mermaid diagrams rendered successfully.
- The README example analyzed five modules and reported zero errors and three warnings. The documented rule table matched the 68 rules emitted by the CLI.

## Verification Commands

```bash
bash scripts/gates.sh --job all
bash scripts/package-release.sh --version v0.1.1 --out-dir dist
(cd dist && sha256sum -c ci-vericore-v0.1.1-linux-x86_64.tar.gz.sha256)
```
