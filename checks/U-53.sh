#!/usr/bin/env bash
# U-53 | FTP 서비스 정보 노출 제한 | 중요도 하 | KISA p.127
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-53 "$@"
fi
# BEGIN CHECK CODE
check_53() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local e=$SERVICE_EVIDENCE v
    if ftp_conf; then
        v=$(kv ftpd_banner "$FTP_CONF")
        e+=$'\n'"vsftpd custom banner=$([[ -n $v ]] && echo present || echo not-observed)"
    fi
    emit Manual "$e" '실제 FTP 배너의 제품·버전 정보 노출 여부를 승인된 환경에서 확인. 배너 원문 및 네트워크 접속 시험 미수행.'
}
