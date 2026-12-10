#!/usr/bin/env bash
set -euo pipefail

if [[ -d "${HOME}/.local/bin" ]]; then
    export PATH="${HOME}/.local/bin:${PATH}"
fi
if [[ -d "${HOME}/.cargo/bin" ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/vericore-verify-inc.XXXXXX")"
cleanup() {
    rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

run_pkg_test() {
    local pkg="$1"
    local target="$2"
    if command -v cargo-nextest >/dev/null 2>&1; then
        cargo nextest run -p "${pkg}" --test "${target}"
    else
        cargo test -p "${pkg}" --test "${target}"
    fi
}

echo "==> [verify-incremental] 1/4 vericore-lsp E2E (completion <5ms, navigation, optional formatter resilience)"
run_pkg_test vericore-lsp lsp_e2e

echo "==> [verify-incremental] 2/4 vericore-rpc E2E (TCP + Unix socket unified LSP/vericore/* daemon)"
run_pkg_test vericore-rpc rpc_e2e

echo "==> [verify-incremental] 3/4 vericore-cli E2E (SARIF, waivers, waiver-audit, stdio lsp, libdb/diff/soc-smoke)"
run_pkg_test vericore-cli check_diagnostics
run_pkg_test vericore-cli m1_cli_e2e
run_pkg_test vericore-cli m2_cli_diff_and_libdb
run_pkg_test vericore-cli m2_soc_e2e

echo "==> [verify-incremental] 4/4 100-module incremental Tier 1/Tier 2/package latency & cache-hit gate"
CLI_BIN="${REPO_ROOT}/target/release/vericore-cli"
if [[ ! -x "${CLI_BIN}" ]]; then
    cargo build --release -p vericore-cli
fi
"${CLI_BIN}" bench-m0 \
    --fixture "${REPO_ROOT}/tests/fixtures/bench-100mod" \
    --iterations 25 \
    --json-out "${TMP_DIR}/bench-m0-verify.json"

echo "==> verify-incremental PASSED"
