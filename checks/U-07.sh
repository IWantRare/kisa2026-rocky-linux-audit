#!/usr/bin/env bash
# U-07 | 불필요한 계정 제거 | 중요도 하 | KISA p.31
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-07 "$@"
fi
# BEGIN CHECK CODE
check_07() {
    emit Manual "$(awk -F: '{printf "%s uid=%s shell=%s\n",$1,$3,$7}' /etc/passwd)" '업무에 불필요한 계정은 담당자가 식별. 시스템·서비스 계정 존재 자체는 취약이 아님.'
}
