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

if [[ "${SKIP_BUILD}" != "true" ]]; then
    echo "==> [release] building relocatable release binary (${PKG_NAME})"
    EXTRA_RPATH='-C link-arg=-Wl,-rpath,$ORIGIN/../lib'
    if [[ -n "${RUSTFLAGS:-}" ]]; then
        export RUSTFLAGS="${RUSTFLAGS} ${EXTRA_RPATH}"
    else
        export RUSTFLAGS="${EXTRA_RPATH}"
    fi
    cargo build --release -p vericore-cli
fi

CLI_BIN="${REPO_ROOT}/target/release/vericore-cli"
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
