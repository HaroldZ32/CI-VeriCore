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
VERSIONS_FILE="${SCRIPT_DIR}/versions.env"

if [[ ! -f "${VERSIONS_FILE}" ]]; then
    echo "error: missing ${VERSIONS_FILE}" >&2
    exit 1
fi

# shellcheck source=scripts/versions.env
source "${VERSIONS_FILE}"

VERIFY_ONLY=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --verify-only)
            VERIFY_ONLY=true
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--verify-only]" >&2
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "${SLANG_VERSION:-}" || -z "${SLANG_TARBALL_URL:-}" || -z "${SLANG_SHA256:-}" ]]; then
    echo "error: versions.env must define SLANG_VERSION, SLANG_TARBALL_URL, and SLANG_SHA256" >&2
    exit 1
fi

if [[ ! "${SLANG_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: invalid SLANG_SHA256 format: ${SLANG_SHA256}" >&2
    exit 1
fi

CACHE_BASE="${VERICORE_SLANG_CACHE_DIR:-${REPO_ROOT}/.cache/slang}"
CACHE_DIR="${CACHE_BASE}/${SLANG_VERSION}-${SLANG_SHA256:0:12}"
DOWNLOAD_DIR="${CACHE_DIR}/downloads"
SRC_DIR="${CACHE_DIR}/src"
BUILD_DIR="${CACHE_DIR}/build"
INSTALL_DIR="${CACHE_DIR}/install"
STAMP_FILE="${CACHE_DIR}/.build-stamp"

CXX_BIN="${CXX:-g++}"
CXX_ID="$("${CXX_BIN}" --version 2>/dev/null | head -n 1 || echo "unknown-cxx")"
EXPECTED_STAMP="${SLANG_SHA256}|${CXX_ID}"

resolve_tarball() {
    if [[ -n "${VERICORE_SLANG_TARBALL:-}" && -f "${VERICORE_SLANG_TARBALL}" ]]; then
        echo "${VERICORE_SLANG_TARBALL}"
        return 0
    fi
    if [[ -f "${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz" ]]; then
        echo "${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz"
        return 0
    fi
    if [[ -f "/tmp/slang-${SLANG_VERSION}.tar.gz" ]]; then
        echo "/tmp/slang-${SLANG_VERSION}.tar.gz"
        return 0
    fi
    return 1
}

verify_tarball() {
    local tarball="$1"
    echo "${SLANG_SHA256}  ${tarball}" | sha256sum -c - >&2
}

if [[ "${VERIFY_ONLY}" == "true" ]]; then
    if TARBALL="$(resolve_tarball)"; then
        verify_tarball "${TARBALL}"
        echo "fetch-slang: verified versions.env and tarball ${TARBALL}" >&2
        exit 0
    fi

    if [[ -f "${INSTALL_DIR}/lib/libsvlang.a" && -f "${INSTALL_DIR}/include/slang/analysis/AnalysisManager.h" && -f "${STAMP_FILE}" ]]; then
        if [[ "$(cat "${STAMP_FILE}")" == "${EXPECTED_STAMP}" ]]; then
            echo "fetch-slang: verified cached install at ${INSTALL_DIR}" >&2
            exit 0
        fi
    fi

    mkdir -p "${DOWNLOAD_DIR}"
    TMP_TARBALL="${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz.tmp"
    echo "fetch-slang: downloading ${SLANG_TARBALL_URL} for verification..." >&2
    curl -fsSL -L "${SLANG_TARBALL_URL}" -o "${TMP_TARBALL}"
    mv "${TMP_TARBALL}" "${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz"
    verify_tarball "${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz"
    echo "fetch-slang: verified versions.env and downloaded tarball" >&2
    exit 0
fi

# Fast path: pre-built install matches SHA-256 and compiler stamp.
if [[ -f "${INSTALL_DIR}/lib/libsvlang.a" && -f "${INSTALL_DIR}/include/slang/analysis/AnalysisManager.h" && -f "${STAMP_FILE}" ]]; then
    if [[ "$(cat "${STAMP_FILE}")" == "${EXPECTED_STAMP}" ]]; then
        echo "${INSTALL_DIR}"
        exit 0
    fi
fi

if ! TARBALL="$(resolve_tarball)"; then
    mkdir -p "${DOWNLOAD_DIR}"
    TARBALL="${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz"
    TMP_TARBALL="${TARBALL}.tmp"
    echo "fetch-slang: downloading ${SLANG_TARBALL_URL}..." >&2
    curl -fsSL -L "${SLANG_TARBALL_URL}" -o "${TMP_TARBALL}"
    mv "${TMP_TARBALL}" "${TARBALL}"
fi

verify_tarball "${TARBALL}"

if [[ ! -f "${SRC_DIR}/CMakeLists.txt" ]]; then
    rm -rf "${SRC_DIR}.tmp"
    mkdir -p "${SRC_DIR}.tmp"
    tar -xzf "${TARBALL}" -C "${SRC_DIR}.tmp" --strip-components=1
    rm -rf "${SRC_DIR}"
    mv "${SRC_DIR}.tmp" "${SRC_DIR}"
fi

mkdir -p "${BUILD_DIR}" "${INSTALL_DIR}"

GENERATOR="Unix Makefiles"
if command -v ninja >/dev/null 2>&1; then
    GENERATOR="Ninja"
fi

# If generator changed from an earlier configure, clear CMakeCache while preserving _deps/.
if [[ -f "${BUILD_DIR}/CMakeCache.txt" ]]; then
    CACHED_GEN="$(grep '^CMAKE_GENERATOR:INTERNAL=' "${BUILD_DIR}/CMakeCache.txt" | cut -d= -f2- || true)"
    if [[ -n "${CACHED_GEN}" && "${CACHED_GEN}" != "${GENERATOR}" ]]; then
        rm -rf "${BUILD_DIR}/CMakeCache.txt" "${BUILD_DIR}/CMakeFiles"
    fi
fi

CMAKE_ARGS=(
    -S "${SRC_DIR}"
    -B "${BUILD_DIR}"
    -G "${GENERATOR}"
    -DBUILD_SHARED_LIBS=OFF
    -DSLANG_INCLUDE_TESTS=OFF
    -DSLANG_INCLUDE_TOOLS=OFF
    -DSLANG_INCLUDE_DOCS=OFF
    -DSLANG_INCLUDE_INSTALL=ON
    -DSLANG_USE_MIMALLOC=OFF
    -DCMAKE_CXX_STANDARD=20
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON
    -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_INSTALL_PREFIX="${INSTALL_DIR}"
    -DCMAKE_INSTALL_LIBDIR=lib
)

if command -v sccache >/dev/null 2>&1; then
    CMAKE_ARGS+=(
        -DCMAKE_C_COMPILER_LAUNCHER=sccache
        -DCMAKE_CXX_COMPILER_LAUNCHER=sccache
    )
fi

if [[ -f "${BUILD_DIR}/.deps-ready" && -d "${BUILD_DIR}/_deps" ]]; then
    CMAKE_ARGS+=(-DFETCHCONTENT_FULLY_DISCONNECTED=ON)
fi

echo "fetch-slang: configuring libslang ${SLANG_VERSION} (${GENERATOR})..." >&2
cmake "${CMAKE_ARGS[@]}" >&2
touch "${BUILD_DIR}/.deps-ready"

JOBS="${CMAKE_BUILD_PARALLEL_LEVEL:-$(nproc)}"
echo "fetch-slang: building libslang ${SLANG_VERSION} with ${JOBS} jobs..." >&2
cmake --build "${BUILD_DIR}" --parallel "${JOBS}" >&2
cmake --install "${BUILD_DIR}" >&2

if [[ ! -f "${INSTALL_DIR}/lib/libsvlang.a" ]]; then
    echo "error: expected ${INSTALL_DIR}/lib/libsvlang.a after install" >&2
    exit 1
fi
if [[ ! -f "${INSTALL_DIR}/include/slang/analysis/AnalysisManager.h" ]]; then
    echo "error: expected ${INSTALL_DIR}/include/slang/analysis/AnalysisManager.h after install" >&2
    exit 1
fi

printf '%s\n' "${EXPECTED_STAMP}" > "${STAMP_FILE}"
echo "${INSTALL_DIR}"
