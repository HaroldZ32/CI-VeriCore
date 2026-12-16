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

JOB="all"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --job)
            if [[ $# -lt 2 ]]; then
                echo "error: --job requires an argument" >&2
                exit 2
            fi
            JOB="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [--job <all|static-lint|license-audit|clippy|cpp-bridge|test-nextest|verify-incremental|ldd-closure>]" >&2
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

require_cmd() {
    local cmd="$1"
    local hint="$2"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        echo "error: required tool '${cmd}' not found in PATH. ${hint}" >&2
        exit 1
    fi
}

run_static_lint() {
    echo "==> [gate: static-lint] cargo fmt check"
    cargo fmt --all -- --check

    echo "==> [gate: static-lint] hygiene & secret guard"
    local bad_paths
    bad_paths="$({ git ls-files; git diff --cached --name-only; } | sort -u | grep -E '(^|/)\.internal/|^evidence/local-|\.libdb$|\.lib$' || true)"
    if [[ -n "${bad_paths}" ]]; then
        echo "error: forbidden tracked/staged path(s) detected:" >&2
        echo "${bad_paths}" >&2
        exit 1
    fi

    # Build secret regexes dynamically so this script does not match itself.
    local pk_pat gh_pat aws_pat
    pk_pat="-----BEGIN ([A-Z0-9 ]+ )?PRIVATE"" KEY-----"
    gh_pat="ghp""_[A-Za-z0-9]{20,}"
    aws_pat="AKIA""[0-9A-Z]{16}"
    if git grep -n -I -E "${pk_pat}|${gh_pat}|${aws_pat}" -- ':!scripts/gates.sh' >/dev/null 2>&1; then
        echo "error: potential secret/private key material found in tracked files" >&2
        git grep -n -I -E "${pk_pat}|${gh_pat}|${aws_pat}" -- ':!scripts/gates.sh' >&2 || true
        exit 1
    fi

    echo "==> [gate: static-lint] conventional commits check"
    local base_ref=""
    if [[ -n "${GITHUB_BASE_REF:-}" ]] && git rev-parse --verify "origin/${GITHUB_BASE_REF}" >/dev/null 2>&1; then
        base_ref="origin/${GITHUB_BASE_REF}"
    elif git rev-parse --verify dev >/dev/null 2>&1; then
        local current_branch
        current_branch="$(git rev-parse --abbrev-ref HEAD)"
        if [[ "${current_branch}" != "dev" ]] && git merge-base dev HEAD >/dev/null 2>&1; then
            base_ref="dev"
        elif git rev-parse --verify main >/dev/null 2>&1 && git merge-base main HEAD >/dev/null 2>&1; then
            base_ref="main"
        fi
    elif git rev-parse --verify main >/dev/null 2>&1 && git merge-base main HEAD >/dev/null 2>&1; then
        base_ref="main"
    fi

    if [[ -n "${base_ref}" ]]; then
        local commit_subjects
        commit_subjects="$(git log --no-merges --format=%s "${base_ref}..HEAD")"
        if [[ -n "${commit_subjects}" ]]; then
            local cc_regex='^(feat|fix|perf|refactor|test|docs|build|ci|chore)(\([a-z0-9-]+\))?!?: .+'
            while IFS= read -r subj; do
                if [[ ! "${subj}" =~ ${cc_regex} ]]; then
                    echo "error: commit subject violates Conventional Commits: '${subj}'" >&2
                    exit 1
                fi
            done <<< "${commit_subjects}"
        fi
    fi

    local cpp_dir="${REPO_ROOT}/crates/vericore-slang-bridge/cpp"
    if [[ -d "${cpp_dir}" ]]; then
        mapfile -t cpp_files < <(find "${cpp_dir}" -type f \( -name '*.h' -o -name '*.hpp' -o -name '*.cpp' \) | sort)
        if [[ ${#cpp_files[@]} -gt 0 ]]; then
            echo "==> [gate: static-lint] clang-format check"
            require_cmd clang-format "Install clang-format (e.g., into ~/.local/bin)."
            clang-format --dry-run --Werror "${cpp_files[@]}"
        fi
    fi
}

run_license_audit() {
    echo "==> [gate: license-audit] cargo-deny check"
    require_cmd cargo-deny "Install via: cargo install --locked cargo-deny"
    if [[ "${CARGO_NET_OFFLINE:-false}" == "true" ]]; then
        cargo deny --offline check licenses advisories bans
    else
        cargo deny check licenses advisories bans
    fi
}

run_clippy() {
    echo "==> [gate: clippy] cargo metadata & clippy"
    cargo metadata --format-version 1 >/dev/null
    cargo clippy --workspace --all-targets -- -D warnings
}

run_cpp_bridge() {
    local cpp_dir="${REPO_ROOT}/crates/vericore-slang-bridge/cpp"
    mapfile -t cpp_sources < <(if [[ -d "${cpp_dir}" ]]; then find "${cpp_dir}" -type f -name '*.cpp' | sort; fi)

    if [[ ${#cpp_sources[@]} -eq 0 ]]; then
        echo "==> [gate: cpp-bridge] C++ bridge not yet populated; verifying pinned libslang manifest"
        bash "${SCRIPT_DIR}/fetch-slang.sh" --verify-only
        return 0
    fi

    echo "==> [gate: cpp-bridge] fetching/verifying libslang"
    local slang_prefix
    slang_prefix="$(bash "${SCRIPT_DIR}/fetch-slang.sh")"
    export VERICORE_SLANG_PREFIX="${slang_prefix}"

    echo "==> [gate: cpp-bridge] cargo check -p vericore-slang-bridge (generate cxxbridge headers)"
    # Use this build's generated headers. Directory mtimes can select an
    # unrelated target after a cxx schema change in an existing workspace.
    local cxx_include
    cxx_include="$(cargo check -p vericore-slang-bridge --message-format=json-render-diagnostics | python3 -c '
import json, pathlib, sys
for line in sys.stdin:
    event = json.loads(line)
    if event["reason"] == "build-script-executed" and "/vericore-slang-bridge#" in event["package_id"]:
        print(pathlib.Path(event["out_dir"]) / "cxxbridge" / "include")
')"
    if [[ -z "${cxx_include}" || ! -d "${cxx_include}" ]]; then
        echo "error: failed to locate generated cxxbridge/include for this build" >&2
        exit 1
    fi

    local tidy_build="${REPO_ROOT}/build/cpp-tidy"
    local generator="Unix Makefiles"
    if command -v ninja >/dev/null 2>&1; then
        generator="Ninja"
    fi
    echo "==> [gate: cpp-bridge] cmake configure for compile_commands.json (${generator})"
    cmake -S "${cpp_dir}" -B "${tidy_build}" -G "${generator}" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DCMAKE_CXX_STANDARD=20 \
        -DVERICORE_SLANG_PREFIX="${slang_prefix}" \
        -DVERICORE_CXXBRIDGE_INCLUDE="${cxx_include}"

    echo "==> [gate: cpp-bridge] clang-tidy"
    require_cmd clang-tidy "Install clang-tidy (e.g., into ~/.local/bin)."
    clang-tidy -p "${tidy_build}" --warnings-as-errors='*' "${cpp_sources[@]}"

    echo "==> [gate: cpp-bridge] cargo test -p vericore-slang-bridge"
    cargo test -p vericore-slang-bridge
}

run_test_nextest() {
    echo "==> [gate: test-nextest] debug & release workspace builds"
    cargo build --workspace
    cargo build --release --workspace

    if command -v cargo-nextest >/dev/null 2>&1; then
        echo "==> [gate: test-nextest] cargo nextest run --workspace"
        cargo nextest run --workspace
    else
        echo "notice: cargo-nextest not found; falling back to cargo test --workspace"
        cargo test --workspace
    fi
}

run_verify_incremental() {
    echo "==> [gate: verify-incremental] incremental LSP/RPC/CLI & 100-module latency gate"
    bash "${SCRIPT_DIR}/verify-incremental.sh"
}

run_ldd_closure() {
    local cli_bin="${REPO_ROOT}/target/release/vericore-cli"
    echo "==> [gate: ldd-closure] auditing ${cli_bin}"
    if [[ ! -x "${cli_bin}" ]]; then
        echo "error: ${cli_bin} not found; build release binary first (cargo build --release -p vericore-cli)" >&2
        exit 1
    fi
    bash "${SCRIPT_DIR}/check-ldd-closure.sh" "${cli_bin}"
}

case "${JOB}" in
    all)
        run_static_lint
        run_license_audit
        run_clippy
        run_cpp_bridge
        run_test_nextest
        run_verify_incremental
        run_ldd_closure
        ;;
    static-lint)
        run_static_lint
        ;;
    license-audit)
        run_license_audit
        ;;
    clippy)
        run_clippy
        ;;
    cpp-bridge)
        run_cpp_bridge
        ;;
    test-nextest)
        run_test_nextest
        ;;
    verify-incremental)
        run_verify_incremental
        ;;
    ldd-closure)
        run_ldd_closure
        ;;
    *)
        echo "error: invalid --job '${JOB}' (expected: all|static-lint|license-audit|clippy|cpp-bridge|test-nextest|verify-incremental|ldd-closure)" >&2
        exit 2
        ;;
esac

echo "==> gate '${JOB}' PASSED"
