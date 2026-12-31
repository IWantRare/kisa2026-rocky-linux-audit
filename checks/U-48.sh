#!/usr/bin/env bash
# U-48 | expn, vrfy 명령어 제한 | 중요도 중 | KISA p.116
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-48 "$@"
fi
# BEGIN CHECK CODE
check_48() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    local e=$SERVICE_EVIDENCE v='' send=0 ex=0
    if has postconf; then
        v=$(timeout 8 postconf -h disable_vrfy_command 2>/dev/null) || v=''
        e+=$'\n'"Postfix disable_vrfy_command=${v:-unknown}"
        [[ $v == no ]] && { emit Vulnerable "$e" 'Postfix VRFY 비활성화 기준 미충족.'; return; }
    fi
    [[ -f /etc/mail/sendmail.cf ]] && send=1
    [[ -f /etc/exim/exim.conf || -f /etc/exim4/exim4.conf ]] && ex=1
    if [[ $v == yes && $send == 0 && $ex == 0 ]]; then emit Good "$e" 'Postfix VRFY 비활성화 명시값 확인. 다른 데몬/사용자 정의 SMTP 별도 검토.'
    else emit Manual "$e" '메일 소프트웨어별 VRFY/EXPN 제한의 실제 적용 확인.'; fi
}
