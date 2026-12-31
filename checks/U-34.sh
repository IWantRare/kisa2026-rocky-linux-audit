#!/usr/bin/env bash
# U-34 | Finger 서비스 비활성화 | 중요도 상 | KISA p.68
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-34 "$@"
fi
# BEGIN CHECK CODE
check_34() { service_check '^(finger|fingerd|in.fingerd)([.@-]|$)' '79' banned Finger yes; }
