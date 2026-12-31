#!/usr/bin/env bash
# Generate the portable single-file runner from the canonical modular source.
set -euo pipefail
ROOT=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
TARGET="$ROOT/KISA2026_RockyLinux_Audit.sh"
if (($# > 1)) || { (($# == 1)) && [[ $1 != --check ]]; }; then
    printf 'Usage: bash scripts/build-standalone.sh [--check]\n' >&2
    exit 2
fi
TMP=$(mktemp "$ROOT/.standalone.XXXXXX")
trap 'rm -f -- "$TMP"' EXIT
{
    cat "$ROOT/lib/common.sh"
    printf '\n# Generated from lib/ and checks/. Edit modules, then run scripts/build-standalone.sh.\n'
    for ((i=1;i<=67;i++)); do
        printf -v name 'U-%02d.sh' "$i"
        path="$ROOT/checks/$name"
        [[ $(grep -xc '# BEGIN CHECK CODE' "$path") == 1 ]]
        printf '\n# %s\n' "$name"
        awk 'found {print} /^# BEGIN CHECK CODE$/ {found=1}' "$path"
    done
    printf '\n'
    cat "$ROOT/lib/runner.sh"
    printf '\n%s\n' 'if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi'
} > "$TMP"
bash -n "$TMP"
if [[ ${1:-} == --check ]]; then
    cmp -s "$TMP" "$TARGET" || { echo 'FAIL: standalone does not match modules. Rebuild it.' >&2; exit 1; }
    echo 'PASS: standalone matches modules byte-for-byte.'
else
    chmod 755 "$TMP"
    mv -- "$TMP" "$TARGET"
    echo "Generated: $TARGET"
fi
