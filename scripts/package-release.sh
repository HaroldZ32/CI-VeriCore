#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
# shellcheck source=scripts/versions.env
source "${SCRIPT_DIR}/versions.env"

VERSION=""
OUT_DIR="${REPO_ROOT}/dist"
SKIP_BUILD="false"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            VERSION="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD="true"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 --version <vX.Y.Z> [--out-dir <dir>] [--skip-build]" >&2
            echo '  --skip-build packages release/vericore-cli from CARGO_TARGET_DIR (default: target) with an unverified build ISA.' >&2
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "${VERSION}" ]]; then
    VERSION="v$(grep -m1 '^version' "${REPO_ROOT}/Cargo.toml" | sed -E 's/.*"([^"]+)".*/\1/')"
fi

ARCH="$(uname -m)"
PKG_NAME="ci-vericore-${VERSION}-linux-${ARCH}"
STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/vericore_release_XXXXXX")"
trap 'rm -rf "${STAGE_ROOT}"' EXIT
STAGE_DIR="${STAGE_ROOT}/${PKG_NAME}"

cd "${REPO_ROOT}"

set_release_rustflags() {
    # Match Cargo's flag precedence and retain argument boundaries when adding release flags.
    local separator=$'\x1f'
    local -a inherited=() flags=()
    if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
        IFS="${separator}" read -r -d '' -a inherited < <(printf '%s\0' "${CARGO_ENCODED_RUSTFLAGS}")
    else
        read -r -d '' -a inherited < <(printf '%s\0' "${RUSTFLAGS:-}")
    fi

    local i flag codegen
    for ((i = 0; i < ${#inherited[@]}; i++)); do
        flag="${inherited[i]}"
        if [[ "${ARCH}" == "x86_64" ]]; then
            case "${flag}" in
                -C|--codegen) codegen="${inherited[i+1]:-}" ;;
                -C*) codegen="${flag#-C}" ;;
                --codegen=*) codegen="${flag#--codegen=}" ;;
                *) codegen="" ;;
            esac
            codegen="${codegen#=}"
            codegen="${codegen%%=*}"
            case "${codegen//_/-}" in
                target-cpu|target-feature)
                    if [[ "${flag}" == "-C" || "${flag}" == "--codegen" ]]; then
                        i=$((i + 1))
                    fi
                    continue
                    ;;
            esac
        fi
        flags+=("${flag}")
    done
    flags+=("-Clink-arg=-Wl,-rpath,\$ORIGIN/../lib")
    if [[ "${ARCH}" == "x86_64" ]]; then
        flags+=('-Ctarget-cpu=x86-64')
    fi
    local IFS="${separator}"
    export CARGO_ENCODED_RUSTFLAGS="${flags[*]}"
}

ISA="generic"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
CLI_BIN="${TARGET_DIR}/release/vericore-cli"
if [[ "${SKIP_BUILD}" == "true" ]]; then
    ISA="unverified"
    echo "==> [release] packaging prebuilt binary (--skip-build); build ISA is unverified" >&2
else
    echo "==> [release] building relocatable release binary (${PKG_NAME})"
    cargo_args=(build --release --target-dir "${TARGET_DIR}" -p vericore-cli)
    if [[ "${ARCH}" == "x86_64" ]]; then
        host_target="$(rustc --print host-tuple)"
        if [[ "${host_target}" != x86_64-*-linux-* ]]; then
            echo "error: expected a Linux x86-64 Rust host, got ${host_target}" >&2
            exit 1
        fi
        cargo_args+=(--target "${host_target}")
        CLI_BIN="${TARGET_DIR}/${host_target}/release/vericore-cli"
        if [[ -n "${VERICORE_SLANG_PREFIX:-}" ]]; then
            echo "==> [release] using the managed libslang prefix instead of VERICORE_SLANG_PREFIX" >&2
        fi
        VERICORE_SLANG_PREFIX="$(bash "${SCRIPT_DIR}/fetch-slang.sh")"
        export VERICORE_SLANG_PREFIX
        ISA="x86-64-baseline"
    fi
    set_release_rustflags
    cargo "${cargo_args[@]}"
fi

if [[ ! -x "${CLI_BIN}" ]]; then
    echo "error: release binary not found at ${CLI_BIN}" >&2
    exit 1
fi

echo "==> [release] auditing minimal dynamic link closure"
bash "${SCRIPT_DIR}/check-ldd-closure.sh" "${CLI_BIN}"

echo "==> [release] staging relocatable bundle at ${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/bin" "${STAGE_DIR}/lib" "${STAGE_DIR}/docs"

install -m 0755 "${CLI_BIN}" "${STAGE_DIR}/bin/vericore-cli"
cat > "${STAGE_DIR}/bin/vericore-daemon" <<'EOF'
#!/usr/bin/env sh
set -eu
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "${SCRIPT_DIR}/vericore-cli" daemon "$@"
EOF
chmod 0755 "${STAGE_DIR}/bin/vericore-daemon"

cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
cp "${REPO_ROOT}/README.md" "${STAGE_DIR}/README.md"
if [[ -d "${REPO_ROOT}/docs" ]]; then
    cp -r "${REPO_ROOT}/docs/." "${STAGE_DIR}/docs/"
fi

COMMIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
cat > "${STAGE_DIR}/MANIFEST.txt" <<EOF
package=${PKG_NAME}
version=${VERSION}
commit=${COMMIT_SHA}
arch=linux-${ARCH}
isa=${ISA}
built_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
rustc=$(rustc --version 2>/dev/null || echo unknown)
libslang=${SLANG_VERSION}
libslang_sha256=${SLANG_SHA256}
license=LGPL-2.1-only
EOF

echo "==> [release] smoke-testing staged binaries"
"${STAGE_DIR}/bin/vericore-cli" --help >/dev/null
"${STAGE_DIR}/bin/vericore-daemon" --help >/dev/null
RULE_COUNT="$("${STAGE_DIR}/bin/vericore-cli" rule-list --format json | grep -c '"id":')"
echo "==> [release] staged binary OK (${RULE_COUNT} rules registered)"

mkdir -p "${OUT_DIR}"
TARBALL="${OUT_DIR}/${PKG_NAME}.tar.gz"
tar -C "${STAGE_ROOT}" -czf "${TARBALL}" "${PKG_NAME}"

(
    cd "${OUT_DIR}"
    sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
    sha256sum -c "${PKG_NAME}.tar.gz.sha256"
)

EVIDENCE_DIR="${OUT_DIR}/evidence/${VERSION}"
bash "${SCRIPT_DIR}/generate-ac-matrix.sh" \
    --version "${VERSION}" \
    --out-dir "${EVIDENCE_DIR}" \
    --tarball "${TARBALL}" \
    --cli-bin "${STAGE_DIR}/bin/vericore-cli"

echo "==> [release] packaged ${TARBALL}"
echo "==> [release] checksum ${TARBALL}.sha256"
echo "==> [release] evidence ${EVIDENCE_DIR}/AC-MATRIX.md"
