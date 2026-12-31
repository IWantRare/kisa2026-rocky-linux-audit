#!/usr/bin/env bash
# Modular entry point: load shared code and 67 independent check files.
# Use bash Run-KisaAudit.sh --help for available options.
set +x
case "${BASH_SOURCE[0]}" in
    */*) _audit_dir=${BASH_SOURCE[0]%/*};;
    *) _audit_dir=.;;
esac
AUDIT_ROOT=$(cd -P -- "$_audit_dir" && pwd -P) || exit 2
unset _audit_dir
source "$AUDIT_ROOT/lib/common.sh" || exit 2
for ((_audit_idx=1;_audit_idx<=67;_audit_idx++)); do
    printf -v _audit_name 'U-%02d.sh' "$_audit_idx"
    if [[ ! -f "$AUDIT_ROOT/checks/$_audit_name" ]]; then
        printf 'Missing check: %s\n' "$_audit_name" >&2
        exit 2
    fi
    source "$AUDIT_ROOT/checks/$_audit_name" || exit 2
done
unset _audit_idx _audit_name
source "$AUDIT_ROOT/lib/runner.sh" || exit 2
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
