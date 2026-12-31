#!/usr/bin/env bash
# U-36 | r 계열 서비스 비활성화 | 중요도 상 | KISA p.77
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-36 "$@"
fi
# BEGIN CHECK CODE
check_36() { service_check "$R_RE" '512|513|514|873' review 'r 계열/rsync' yes; }
