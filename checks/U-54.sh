#!/usr/bin/env bash
# U-54 | 암호화되지 않는 FTP 서비스 비활성화 | 중요도 중 | KISA p.131
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-54 "$@"
fi
# BEGIN CHECK CODE
check_54() {
    # KISA p.131: plaintext FTP not active -> Good (not N/A).
    applicable "$FTP_RE" '21|990' FTP yes Good || return 0
    local e=$SERVICE_EVIDENCE v localp anonp anon
    if ftp_conf; then
        v=$(kv ssl_enable "$FTP_CONF"); localp=$(kv force_local_logins_ssl "$FTP_CONF")
        anonp=$(kv force_anon_logins_ssl "$FTP_CONF"); anon=$(kv anonymous_enable "$FTP_CONF")
        e+=$'\n'"vsftpd ssl_enable=${v:-unset}; force_local_logins_ssl=${localp:-unset}; anonymous_enable=${anon:-unset}; force_anon_logins_ssl=${anonp:-unset}"
        if [[ ${v^^} == NO || ${localp^^} == NO || (${anon^^} == YES && ${anonp^^} == NO) ]]; then emit Vulnerable "$e" '명시적 평문 FTP/TLS 미강제 설정 확인.'; return; fi
    fi
    emit Manual "$e" 'FTPS의 로그인 및 데이터 채널 암호화 강제, 비표준 FTP 구성 확인. SSH SFTP는 FTP 데몬과 별개.'
}
