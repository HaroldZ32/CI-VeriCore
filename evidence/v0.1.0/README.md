# CI-VeriCore Release Evidence (v0.1.0)

- **Release Version**: `v0.1.0`
- **Commit SHA**: `1f0b67a909e54701436c1e5e6ffa45038cf57d5c` (`1f0b67a`)
- **Generated (UTC)**: `2026-12-10T14:52:28Z`
- **Target Architecture**: `linux-x86_64`
- **Rust Toolchain**: `rustc 1.99.0 (b940084d7 2026-09-28)`
- **Pinned `libslang`**: `v12.2` (SHA-256: `29c8dee801e489e10f84ebc8a65b641bbcee18614fd183223b35e85c2461b6ab`)
- **Rule Catalog Size**: `68` rules (L1/L2/L3/L4)
- **Release Tarball**: `ci-vericore-v0.1.0-linux-x86_64.tar.gz`
- **Tarball SHA-256**: `4f9a61d6821f28044bf4ad1283d32eaca52e4e914aa66259e5559db52c55c757`
- **LDD Minimal Closure Audit**: `PASS`

## Verification Commands

```bash
bash scripts/gates.sh --job all
bash scripts/package-release.sh --version v0.1.0 --out-dir dist
sha256sum -c dist/ci-vericore-v0.1.0-linux-x86_64.tar.gz.sha256
```
