# CI-VeriCore Release Evidence (v0.1.2)

- **Release Version**: `v0.1.2`
- **Commit SHA**: `e13db30bc54ec87aaf2aaeb954182f60b2a8d78b` (`e13db30`)
- **Generated (UTC)**: `2026-12-15T09:44:15Z`
- **Target Architecture**: `linux-x86_64`
- **Rust Toolchain**: `rustc 1.99.0 (b940084d7 2026-09-28)`
- **Pinned `libslang`**: `v12.2` (SHA-256: `29c8dee801e489e10f84ebc8a65b641bbcee18614fd183223b35e85c2461b6ab`)
- **Rule Catalog Size**: `68` rules (L1/L2/L3/L4)
- **Release Tarball**: `ci-vericore-v0.1.2-linux-x86_64.tar.gz`
- **Tarball SHA-256**: `ecb8180d60f7cb9ba6d8efbcebb47415ee6a80dc637b4c3073514c93e8a77fa2`
- **LDD Minimal Closure Audit**: `PASS`

## Candidate verification

This checksum identifies the candidate built from `e13db30`. The [published release](https://github.com/HaroldZ32/CI-VeriCore/releases/tag/v0.1.2) is rebuilt from the tagged merge commit. Use its attached SHA-256 file to verify the download.

- All local gates passed with 169 tests and zero skips. The 100-module benchmark recorded 100 warm hits and a Tier 1 P95 of 0.345 ms over 25 edits.
- The extracted CLI listed 68 unique rules. `LINT_RTL`, `LINT_RTL_ENHANCED` and `LINT_FUNCTIONAL_RTL` enabled 45, 60 and 8 respectively. The README example analyzed five modules with zero errors and three warnings.
- The bundled README, license and guides matched the source files. Both command entry points started successfully.
- With a synthetic Liberty input delayed by 65 seconds and `rpc_wait_ms = 100`, the daemon returned a job ID after about 100 ms, answered status requests throughout the delay and published the configured error when indexing completed. Full lint and a constraint reload then completed in the same session.

See [selected log output](verification.txt) and the [acceptance matrix](AC-MATRIX.md).

## Verification Commands

```bash
bash scripts/gates.sh --job all
bash scripts/package-release.sh --version v0.1.2 --out-dir dist
(cd dist && sha256sum -c ci-vericore-v0.1.2-linux-x86_64.tar.gz.sha256)
```
