#!/usr/bin/env bash
# U-46 | 일반 사용자의 메일 서비스 실행 방지 | 중요도 상 | KISA p.111
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-46 "$@"
fi
# BEGIN CHECK CODE
check_46() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    local e=$SERVICE_EVIDENCE p v
    p=/usr/sbin/postsuper
    if exists "$p"; then
        v=$(meta_for_file "$p") || v=unknown; e+=$'\n'"postsuper uid/mode=$v"
        local u m; read -r u m <<<"$v"
        if [[ $m =~ ^[0-7]+$ ]] && (( (8#$m & 8#001)!=0 )); then emit Vulnerable "$e" 'Postfix 관리 명령의 other 실행 권한 확인(KISA 파일 권한 기준). 실제 권한 상승/명령 제한은 별도 검토.'; return; fi
    fi
    for p in /etc/mail/sendmail.cf /etc/mail/sendmail.mc; do
        [[ -r $p ]] || continue
        v=$(awk '!/^[[:space:]]*#/ && /PrivacyOptions|confPRIVACY_FLAGS/ && /restrictqrun/{n++} END{print n+0}' "$p")
        e+=$'\n'"$p restrictqrun matches=$v"
    done
    emit Manual "$e" '실제 Sendmail restrictqrun, Postfix postsuper 또는 Exim 관리 명령 사용 제한과 일반 사용자 권한 확인.'
}
