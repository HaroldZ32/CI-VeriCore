# AGENT.md

Operating instructions for any AI agent or contributor working in `CI-VeriCore`.

> **Repository boundary**: This repository builds **only** the `CI-VeriCore`
> headless incremental RTL Lint + native LSP 3.17 core engine (`vericore-cli` /
> `vericore-daemon`, Rust workspace + thin C++20 `libslang` bridge). External
> EDA platforms, editors, dashboards and waveform UIs live outside this
> repository and integrate strictly over LSP 3.17 + `vericore/*` JSON-RPC.

---

## 1. Read first

- At the start of every session, read this file, then inspect the repository's
  `Cargo.toml`, `.github/workflows/`, `scripts/` and tests.
- If local, gitignored planning documents exist under `.internal/`, read them as
  supplementary context, and **never** commit or publish anything from
  `.internal/`.
- Prefer this repository's own code, tests and build files over assumptions.
  When a document and the code disagree, report the conflict instead of silently
  picking one.
- Never guess unimplemented commands, paths or versions; if a script or crate
  is not yet landed, state that explicitly.

---

## 2. Plan before acting

- State the goal in one sentence, then list the steps you will take.
- Keep a todo list for any task with two or more steps, and update it as steps
  finish.
- Surface open questions, protocol changes and licensing impacts before making a
  large change.

---

## 3. Small diffs

- Make the smallest change that satisfies the request; no drive-by refactors and
  no reformatting of code you did not need to touch.
- Match the style, naming and structure already in the tree.
- Do not modify `LICENSE`, root `Cargo.toml`, `Cargo.lock`,
  `rust-toolchain.toml`, `deny.toml` or `scripts/versions.env` unless the task
  explicitly owns workspace dependencies or toolchain pinning.

---

## 4. Architecture invariants & commands

### 4.1 Hard architectural invariants

- **License boundary (`GNU LGPL v2.1`)**:
  - `CI-VeriCore` is licensed under `LICENSE` (LGPL v2.1) and serves external
    callers primarily across OS process boundaries (`vericore-daemon` IPC /
    `vericore-cli`), imposing zero copyleft burden on external platforms.
  - Core Rust crates and `vericore-slang-bridge` must link only permissive or
    LGPL-compatible components (enforced by `cargo-deny`). Optional GPL
    external tools (such as `ghdl`) must **never** be statically or dynamically
    linked into `CI-VeriCore`; they may only be invoked via isolated external
    subprocesses.
- **Minimal dynamic link closure & runtime decoupling**:
  - Higher-GLIBC Linux runtimes on legacy EDA server farms are supplied by the
    external host/platform environment.
  - Keep `CI-VeriCore`'s dynamic library closure minimal and relocatable
    (prefer pure-Rust crates over host C libraries; allow `$ORIGIN/../lib`
    RPATH; avoid accidental links to host OpenSSL/SQLite/etc.), verified by
    `scripts/check-ldd-closure.sh`.
- **All external tools & environment dependencies are optional interfaces**:
  - Formatting (`verible-verilog-format` / `slang-format`), formal workers
    (`yosys` / `rIC3` / `Bitwuzla`), optional VHDL workers (`rust_hdl` /
    `ghdl`), `.lib`/`.libdb` and constraint files are strictly optional
    pluggable interfaces.
  - Resolution order is strictly:
    **`RPC/CLI explicit` > `bundled` > `local checkout` > `PATH` > `env`**
    (`VERICORE_FORMATTER`, `VERICORE_YOSYS`, `VERICORE_FORMAL_SOLVER`,
    `VERICORE_GHDL`).
  - A missing optional tool or optional config file is normal, **not a defect**:
    report one concise status line in `vericore/workspace/toolchainStatus` and
    disable only that optional feature. Only a file that **exists but cannot be
    read or parsed** is reported as an error.
  - Upward config discovery must stop at `$HOME` (or filesystem root outside
    `$HOME`).
- **Subprocess & pipe resilience**:
  - Every external subprocess must enforce explicit timeout and memory limits
    and treat broken pipes (`EPIPE`) as a typed degraded state — **never panic
    or abort** the daemon.
  - If `CI-VeriCore` is ever embedded in a non-Rust host, the host must ignore
    `SIGPIPE` before invoking Rust entry points.
- **Coarse-grained FFI boundary**: `crates/vericore-slang-bridge` transfers
  module-level `ModuleIr` / `LintIlm` payloads over `cxx`; never expose
  per-AST-node callbacks across the Rust/C++ boundary.

### 4.2 Canonical build & gate commands (GitHub Actions + local parity)

> **Note**: Commands below define the standard workspace contract activated
> when the Phase 0 Cargo workspace and `.github/workflows/` are scaffolded.

- Pinned toolchain & C++ deps: `rust-toolchain.toml`, `scripts/versions.env`
  (SHA-256 pinned).
- Unified local gate runner: `bash scripts/gates.sh`
- Format check:
  - Rust: `cargo fmt --all -- --check`
  - C++20 (`crates/vericore-slang-bridge/cpp/`): `clang-format --dry-run --Werror`
- Static lint & license audit:
  - Rust: `cargo clippy --workspace --all-targets -- -D warnings`
  - C++20: `clang-tidy` against `compile_commands.json`
  - License & advisory gate: `cargo deny check licenses advisories bans`
- Build, link-closure & parallel test:
  - Build: `cargo build --workspace` / `cargo build --release --workspace`
  - Dynamic link audit: `bash scripts/check-ldd-closure.sh`
  - Parallel tests: `cargo nextest run --workspace` (fallback: `cargo test --workspace`)
  - Incremental Tier-1 latency & LSP/RPC E2E: `bash scripts/verify-incremental.sh`
- CI runs on **GitHub Actions** with parallel fan-out jobs, `Swatinem/rust-cache`,
  `sccache` for C++20 `libslang`, `cargo-nextest`, `mold`/`lld` linking, and
  `concurrency: cancel-in-progress`.

---

## 5. Verification

- Re-run every check and gate covering your change and quote the observed
  command and output.
- Never edit, weaken or skip a test, fixture, baseline or CI gate to make a
  change pass; fix the root cause or report the defect.
- Every rule addition or false-positive fix must include both positive (must
  fire) and negative (must not fire) synthetic RTL fixtures.

---

## 6. Git discipline

- Work lands through **cloud GitHub pull requests**; **never commit directly to
  `main` or `dev`**, and **never leave completed changes local-only**.
  - Every completed task or modification batch must be pushed on its working
    branch (`feat/<slug>`, `fix/<slug>`, `chore/<slug>`, `docs/<slug>` branched
    off `dev`) to `origin` and opened as a GitHub Pull Request (`gh pr create`)
    targeting `dev` (or the parent stacked PR branch when stacking) so every
    change has a permanent cloud archive, diff record and CI run on GitHub.
  - `dev` is the integration line; `main` is the release line (`main` moves only
    when a `release/<ver>` branch promotes `dev` via PR).
  - Published history is **never rewritten** (no `amend`, `rebase` or
    `force-push` on shared branches).
- Stage **only** your task's declared write scope using explicit paths; **never**
  run `git add -A` and **never** run `git commit -a`. If `.git/index.lock`
  contends, retry instead of deleting the lock.
- Use Conventional Commits: `<type>(<scope>): <summary>` (e.g.,
  `feat(slang-bridge): add module stub sandbox elaboration`,
  `fix(rules): avoid false CombLoop on distinct bit slices`), with explicit
  author/role identity when delegating (`-c user.name="..." -c user.email="..."`).

---

## 7. Delegation and evidence

- Split large work into bounded tasks with a written contract and an independent
  review.
- Keep requirement/contract, implementation and review as separate records.
- Record verification evidence (command, observed result, artifact path) on
  disk; a claim without evidence is incomplete.
- Public release acceptance records live in immutable per-batch directories
  under `evidence/<batch-id>/` (`README.md`, raw logs, `AC-MATRIX.md`). Local
  unreviewed scratch logs (`evidence/local-*/`) and private planning docs
  (`.internal/`) are gitignored. Never overwrite an older batch's evidence.

---

## 8. Security & clean-room hygiene

- Never commit or echo secrets, tokens, API keys, license server addresses or
  credentials.
- Never commit `.internal/` planning docs, proprietary customer RTL, vendor
  `.lib` files or commercial EDA binaries/logs into Git; regression tests in
  `tests/fixtures/` must use clean-room synthetic RTL only.
- Keep all generated logs and evidence directories free of secret or
  proprietary material.
