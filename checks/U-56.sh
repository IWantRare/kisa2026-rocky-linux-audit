#!/usr/bin/env bash
# U-56 | FTP 서비스 접근 제어 설정 | 중요도 하 | KISA p.135
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-56 "$@"
fi
# BEGIN CHECK CODE
check_56() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local e=$SERVICE_EVIDENCE v
    if ftp_conf; then v=$(kv tcp_wrappers "$FTP_CONF"); e+=$'\n'"vsftpd tcp_wrappers=${v:-unset}"; fi
    emit Manual "$e" '허용 IP 기반 방화벽/서비스 접근제어와 실제 사용 가능한 접근 제한 기능 확인. hosts.allow만으로 양호 처리하지 않음.'
}
