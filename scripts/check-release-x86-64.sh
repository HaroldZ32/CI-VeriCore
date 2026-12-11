#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <ci-vericore-...-linux-x86_64.tar.gz>" >&2
    exit 2
fi
if ! command -v qemu-x86_64 >/dev/null 2>&1; then
    echo "error: qemu-x86_64 (qemu-user) is required for release ISA smoke tests" >&2
    exit 1
fi

tarball="$1"
package_name="$(basename -- "${tarball}" .tar.gz)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/vericore_x86_64_XXXXXX")"
trap 'rm -rf -- "${scratch:?}"' EXIT
tar -xzf "${tarball}" -C "${scratch}"
cli="${scratch}/${package_name}/bin/vericore-cli"
if [[ ! -x "${cli}" ]]; then
    echo "error: packaged executable missing from ${tarball}: ${package_name}/bin/vericore-cli" >&2
    exit 1
fi

# qemu64 has no AVX or AVX2. Turn off the x86-64-v2 and AMD extensions as well.
cpu='qemu64,cx16=off,lahf-lm=off,popcnt=off,pni=off,ssse3=off,sse4.1=off,sse4.2=off,abm=off,sse4a=off'
runner=(timeout --kill-after=5s 60s qemu-x86_64 -cpu "${cpu}" "${cli}")

cd "${scratch}"
cat > smoke.sv <<'EOF'
module smoke(input logic a, output logic y);
    assign y = a;
endmodule
EOF
printf '%s\n' smoke.sv > smoke.f

echo "==> [release ISA] running packaged vericore-cli --help on ${cpu}"
"${runner[@]}" --help >/dev/null
echo "==> [release ISA] running packaged SystemVerilog check on ${cpu}"
summary="$("${runner[@]}" check --filelist smoke.f --cache-dir cache)"
printf '%s\n' "${summary}"
if ! grep -Eq '(^|[[:space:]])modules=1([[:space:]]|$)' <<< "${summary}" ||
   ! grep -Eq '(^|[[:space:]])errors=0([[:space:]]|$)' <<< "${summary}"; then
    echo "error: expected one checked SystemVerilog module with no errors" >&2
    exit 1
fi
