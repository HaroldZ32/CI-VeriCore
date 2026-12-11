#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

if [[ $# -eq 0 ]]; then
    BINARIES=("${REPO_ROOT}/target/release/vericore-cli")
else
    BINARIES=("$@")
fi

ALLOWED_LIBS=(
    "linux-vdso"
    "ld-linux-x86-64"
    "ld-linux-aarch64"
    "ld-linux"
    "libc"
    "libm"
    "libpthread"
    "libdl"
    "librt"
    "libstdc++"
    "libgcc_s"
)

is_allowed() {
    local lib="$1"
    local allowed
    for allowed in "${ALLOWED_LIBS[@]}"; do
        if [[ "${lib}" == "${allowed}" ]]; then
            return 0
        fi
    done
    return 1
}

audit_binary() {
    local bin="$1"
    if [[ ! -f "${bin}" ]]; then
        echo "error: binary not found: ${bin}" >&2
        return 1
    fi
    if [[ ! -x "${bin}" ]]; then
        echo "error: binary is not executable: ${bin}" >&2
        return 1
    fi

    local ldd_out
    if ! ldd_out="$(ldd "${bin}" 2>&1)"; then
        echo "error: ldd failed on ${bin} (not a dynamic ELF binary?):" >&2
        echo "${ldd_out}" >&2
        return 1
    fi

    local violations=0
    while IFS= read -r line; do
        # Trim leading/trailing whitespace.
        line="$(echo "${line}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [[ -z "${line}" ]] && continue

        local soname=""
        if [[ "${line}" == *"=>"* ]]; then
            local rhs="${line#*=> }"
            if [[ "${rhs}" == "not found"* ]]; then
                echo "error: unresolved shared library in ${bin}: ${line}" >&2
                violations=$((violations + 1))
                continue
            fi
            soname="${line%% =>*}"
            soname="$(echo "${soname}" | sed -e 's/[[:space:]]*$//')"
        else
            # Direct loader path (e.g. /lib64/ld-linux-x86-64.so.2 (0x...)) or linux-vdso.so.1 (0x...)
            local path_part="${line%% (0x*}"
            path_part="$(echo "${path_part}" | sed -e 's/[[:space:]]*$//')"
            soname="$(basename "${path_part}")"
        fi

        local stem="${soname%%.so*}"
        if ! is_allowed "${stem}"; then
            echo "error: disallowed shared library dependency in ${bin}: '${soname}' (stem '${stem}')" >&2
            violations=$((violations + 1))
        fi
    done <<< "${ldd_out}"

    if command -v readelf >/dev/null 2>&1; then
        local elf_info rpaths isa_needed
        if ! elf_info="$(LC_ALL=C readelf -d -n -- "${bin}")"; then
            echo "error: readelf failed to audit ${bin}" >&2
            return 1
        fi
        rpaths="$(grep -E '\((RPATH|RUNPATH)\).*\[.*(/home/|/tmp/)' <<< "${elf_info}" || true)"
        if [[ -n "${rpaths}" ]]; then
            echo "error: hardcoded /home/ or /tmp/ RPATH/RUNPATH in ${bin}:" >&2
            echo "${rpaths}" >&2
            violations=$((violations + 1))
        fi

        isa_needed="$(grep -iE 'x86 ISA needed:.*x86-64-v[234]' <<< "${elf_info}" || true)"
        if [[ -n "${isa_needed}" ]]; then
            echo "error: disallowed elevated x86-64 ISA requirement in ${bin} (must be baseline x86-64):" >&2
            echo "${isa_needed}" >&2
            violations=$((violations + 1))
        fi
    elif [[ "$(uname -m)" == "x86_64" ]]; then
        echo "error: readelf (binutils) is required to audit x86-64 ISA requirements in ${bin}" >&2
        return 1
    fi

    if [[ ${violations} -gt 0 ]]; then
        return 1
    fi

    echo "ldd-closure: ${bin} OK"
    return 0
}

for bin in "${BINARIES[@]}"; do
    audit_binary "${bin}"
done
