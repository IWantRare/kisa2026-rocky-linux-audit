#!/usr/bin/env bash
# U-29 | hosts.lpd 파일 소유자 및 권한 설정 | 중요도 하 | KISA p.61
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-29 "$@"
fi
# BEGIN CHECK CODE
check_29() {
    if ! exists /etc/hosts.lpd; then emit Good '/etc/hosts.lpd 없음.' '표준 LPD 신뢰 파일 미사용.'
    else audit_files 600 0 yes /etc/hosts.lpd; fi
}
