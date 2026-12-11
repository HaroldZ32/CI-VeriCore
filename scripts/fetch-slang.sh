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
NATIVE_BASELINE="${SCRIPT_DIR}/native-baseline.py"

if [[ ! -f "${VERSIONS_FILE}" ]]; then
    echo "error: missing ${VERSIONS_FILE}" >&2
    exit 1
fi

# shellcheck source=scripts/versions.env
source "${VERSIONS_FILE}"

VERIFY_ONLY=false
CARGO_INPUTS=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --verify-only) VERIFY_ONLY=true ;;
        --cargo-inputs) CARGO_INPUTS=true ;;
        -h|--help)
            echo "Usage: $0 [--verify-only]" >&2
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
    shift
done

if [[ -z "${SLANG_VERSION:-}" || -z "${SLANG_TARBALL_URL:-}" || ! "${SLANG_SHA256:-}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "error: versions.env must define SLANG_VERSION, SLANG_TARBALL_URL, and a valid SLANG_SHA256" >&2
    exit 1
fi

CACHE_BASE="${VERICORE_SLANG_CACHE_DIR:-${REPO_ROOT}/.cache/slang}"
CACHE_DIR="${CACHE_BASE}/${SLANG_VERSION}-${SLANG_SHA256:0:12}"
mkdir -p -- "${CACHE_DIR}"
CACHE_DIR="$(cd -- "${CACHE_DIR}" && pwd -P)"
DOWNLOAD_DIR="${CACHE_DIR}/downloads"
SRC_DIR="${CACHE_DIR}/src"
BUILD_DIR="${CACHE_DIR}/build"
DEPS_DIR="${CACHE_DIR}/dependencies"
HEADER="include/slang/analysis/AnalysisManager.h"
ARCHIVE="lib/libsvlang.a"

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

download_tarball() {
    mkdir -p -- "${DOWNLOAD_DIR}"
    TARBALL="${DOWNLOAD_DIR}/slang-${SLANG_VERSION}.tar.gz"
    echo "fetch-slang: downloading ${SLANG_TARBALL_URL}..." >&2
    curl -fsSL -L "${SLANG_TARBALL_URL}" -o "${TARBALL}.tmp"
    verify_tarball "${TARBALL}.tmp"
    mv -- "${TARBALL}.tmp" "${TARBALL}"
}

if [[ "${VERIFY_ONLY}" == true ]] && TARBALL="$(resolve_tarball)"; then
    verify_tarball "${TARBALL}"
    echo "fetch-slang: verified versions.env and tarball ${TARBALL}" >&2
    exit 0
fi

HOST_ARCH="$(uname -m)"
COMPILER_INPUTS="$(python3 "${NATIVE_BASELINE}" cmake "${HOST_ARCH}")"
COMPILER_ID="${COMPILER_INPUTS%%$'\n'*}"
GENERATOR="Unix Makefiles"
if command -v ninja >/dev/null 2>&1; then
    GENERATOR="Ninja"
fi
CMAKE_VERSION="$(cmake --version)"
RECIPE_HASH="$(sha256sum "${BASH_SOURCE[0]}" "${NATIVE_BASELINE}" | cut -d' ' -f1)"
TOOLCHAIN_HASH=""
if [[ -n "${CMAKE_TOOLCHAIN_FILE:-}" ]]; then
    TOOLCHAIN_HASH="$(sha256sum -- "${CMAKE_TOOLCHAIN_FILE}")"
fi

C_FLAGS="${CFLAGS:-}"
CXX_FLAGS="${CXXFLAGS:-}"
if [[ "${HOST_ARCH}" == x86_64 ]]; then
    C_FLAGS="${C_FLAGS:+${C_FLAGS} }-march=x86-64 -mtune=generic"
    CXX_FLAGS="${CXX_FLAGS:+${CXX_FLAGS} }-march=x86-64 -mtune=generic"
fi
EXPECTED_STAMP="$(
    printf '%s\0' "${SLANG_SHA256}" "${RECIPE_HASH}" "${HOST_ARCH}" "${COMPILER_ID}" \
        "${GENERATOR}" "${CMAKE_VERSION}" "${C_FLAGS}" "${CXX_FLAGS}" "${LDFLAGS:-}" \
        "${TOOLCHAIN_HASH}" "${CMAKE_PREFIX_PATH:-}" "${CMAKE_GENERATOR_PLATFORM:-}" \
        "${CMAKE_GENERATOR_TOOLSET:-}" "${CMAKE_GENERATOR_INSTANCE:-}" | sha256sum
)"
EXPECTED_STAMP="${EXPECTED_STAMP%% *}"
INSTALL_DIR="${CACHE_DIR}/installs/${EXPECTED_STAMP}"
STAMP_FILE="${INSTALL_DIR}/.build-stamp"

report_install() {
    printf '%s\n' "${INSTALL_DIR}"
    if [[ "${CARGO_INPUTS}" == true ]]; then
        printf '%s\n' "$(command -v cmake)"
        if [[ "${COMPILER_INPUTS}" == *$'\n'* ]]; then
            printf '%s\n' "${COMPILER_INPUTS#*$'\n'}"
        fi
    fi
}

cache_hit() {
    if [[ -f "${INSTALL_DIR}/${ARCHIVE}" && -f "${INSTALL_DIR}/${HEADER}" && -f "${STAMP_FILE}" ]] &&
        [[ "$(<"${STAMP_FILE}")" == "${EXPECTED_STAMP}" ]]; then
        if [[ "${VERIFY_ONLY}" == true ]]; then
            echo "fetch-slang: verified cached install at ${INSTALL_DIR}" >&2
        else
            report_install
        fi
        return 0
    fi
    return 1
}

if cache_hit; then
    exit 0
fi
exec {lock_fd}>"${CACHE_DIR}/.build-lock"
flock "${lock_fd}"
if cache_hit; then
    exit 0
fi

if [[ "${VERIFY_ONLY}" == true ]]; then
    download_tarball
    echo "fetch-slang: verified versions.env and downloaded tarball" >&2
    exit 0
fi

if TARBALL="$(resolve_tarball)"; then
    verify_tarball "${TARBALL}"
elif [[ ! -f "${SRC_DIR}/CMakeLists.txt" ]]; then
    download_tarball
fi
if [[ ! -f "${SRC_DIR}/CMakeLists.txt" ]]; then
    rm -rf -- "${SRC_DIR}.tmp"
    mkdir -p -- "${SRC_DIR}.tmp"
    tar -xzf "${TARBALL}" -C "${SRC_DIR}.tmp" --strip-components=1
    rm -rf -- "${SRC_DIR}"
    mv -- "${SRC_DIR}.tmp" "${SRC_DIR}"
fi

# Retain dependency sources from successful configurations. A cache miss always
# starts with an empty build tree so old compiler probes and objects cannot survive.
DEPS=(fmt boost_regex tomlplusplus)
save_dependencies() {
    local dep source
    mkdir -p -- "${DEPS_DIR}"
    for dep in "${DEPS[@]}"; do
        source="${BUILD_DIR}/_deps/${dep}-src"
        if [[ -d "${source}" && ! -d "${DEPS_DIR}/${dep}" ]]; then
            rm -rf -- "${DEPS_DIR}/${dep}.tmp"
            cp -a -- "${source}" "${DEPS_DIR}/${dep}.tmp"
            mv -- "${DEPS_DIR}/${dep}.tmp" "${DEPS_DIR}/${dep}"
        fi
    done
}
if [[ -f "${BUILD_DIR}/.deps-ready" ]]; then
    save_dependencies
fi
rm -rf -- "${BUILD_DIR}"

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

if [[ "${HOST_ARCH}" == x86_64 ]]; then
    CMAKE_ARGS+=(
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
        "-DCMAKE_C_FLAGS=${C_FLAGS}"
        "-DCMAKE_CXX_FLAGS=${CXX_FLAGS}"
    )
fi
if command -v sccache >/dev/null 2>&1; then
    CMAKE_ARGS+=(-DCMAKE_C_COMPILER_LAUNCHER=sccache -DCMAKE_CXX_COMPILER_LAUNCHER=sccache)
fi
for dep in "${DEPS[@]}"; do
    if [[ -d "${DEPS_DIR}/${dep}" ]]; then
        CMAKE_ARGS+=("-DFETCHCONTENT_SOURCE_DIR_${dep^^}=${DEPS_DIR}/${dep}")
    fi
done

printf 'fetch-slang: configuring libslang %s (%s)...\n' "${SLANG_VERSION}" "${GENERATOR}" >&2
# CMake may start a persistent compiler cache server. Keep the lock in this shell.
cmake "${CMAKE_ARGS[@]}" {lock_fd}>&- >&2
if [[ "${HOST_ARCH}" == x86_64 ]]; then
    python3 "${NATIVE_BASELINE}" cmake-commands "${BUILD_DIR}/compile_commands.json"
fi
touch "${BUILD_DIR}/.deps-ready"
save_dependencies

JOBS="${CMAKE_BUILD_PARALLEL_LEVEL:-$(nproc)}"
printf 'fetch-slang: building libslang %s with %s jobs...\n' "${SLANG_VERSION}" "${JOBS}" >&2
cmake --build "${BUILD_DIR}" --parallel "${JOBS}" {lock_fd}>&- >&2

mkdir -p -- "${CACHE_DIR}/installs"
STAGING_DIR="${INSTALL_DIR}.tmp"
rm -rf -- "${STAGING_DIR}"
cmake --install "${BUILD_DIR}" --prefix "${STAGING_DIR}" {lock_fd}>&- >&2
if [[ ! -f "${STAGING_DIR}/${ARCHIVE}" || ! -f "${STAGING_DIR}/${HEADER}" ]]; then
    echo "error: libslang install under ${STAGING_DIR} is incomplete" >&2
    exit 1
fi
printf '%s\n' "${EXPECTED_STAMP}" > "${STAGING_DIR}/.build-stamp"
rm -rf -- "${INSTALL_DIR}"
mv -- "${STAGING_DIR}" "${INSTALL_DIR}"
report_install
