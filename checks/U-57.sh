#!/usr/bin/env bash
# U-57 | Ftpusers 파일 설정 | 중요도 중 | KISA p.139
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-57 "$@"
fi
# BEGIN CHECK CODE
check_57() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local e=$SERVICE_EVIDENCE n=0 rootn=0 f v
    for f in /etc/ftpusers /etc/ftpd/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers /etc/vsftpd/user_list /etc/vsftpd.user_list; do
        [[ -r $f ]] || continue; ((n++))
        if grep -Eq '^[[:space:]]*root[[:space:]]*(#.*)?$' "$f"; then ((rootn++)); e+=$'\n'"$f root listed"; else e+=$'\n'"$f root not listed"; fi
    done
    if ftp_conf; then
        v=$(kv userlist_deny "$FTP_CONF"); e+=$'\n'"vsftpd userlist_deny=${v:-unset}"
    fi
    emit Manual "$e; list files=$n; root entries=$rootn" '실제 PAM ftpusers, userlist_enable/deny/허용목록과 root 차단 효력 확인. 단순 목록 존재는 충분하지 않음.'
}
