#!/usr/bin/env bash
# U-55 | FTP 계정 Shell 제한 | 중요도 중 | KISA p.134
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-55 "$@"
fi
# BEGIN CHECK CODE
check_55() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local candidates
    candidates=$(awk -F: '$1=="ftp" || $1=="anonymous" {print $1" shell="$7}' /etc/passwd)
    emit Manual "$SERVICE_EVIDENCE"$'\n'"${candidates:-기본 FTP 이름의 로컬 계정 없음}" '실제 FTP 허용 사용자(가상 계정 포함)를 식별하여 false/nologin 쉘인지 확인.'
}
