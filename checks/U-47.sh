#!/usr/bin/env bash
# U-47 | 스팸 메일 릴레이 제한 | 중요도 상 | KISA p.113
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-47 "$@"
fi
# BEGIN CHECK CODE
check_47() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    local e=$SERVICE_EVIDENCE v
    if has postconf; then
        # Read only parameter values; do not expose network lists.
        v=$(timeout 8 postconf -h smtpd_relay_restrictions 2>/dev/null) || v=''
        e+=$'\n'"Postfix relay restrictions present=$([[ -n $v ]] && echo yes || echo no); reject_unauth_destination=$([[ $v == *reject_unauth_destination* || $v == *defer_unauth_destination* ]] && echo present || echo not-observed)"
    fi
    emit Manual "$e" '메일 릴레이 승인 네트워크·인증 및 규칙 순서를 실제 유효 설정에서 확인. 원격 릴레이 시험은 수행하지 않음.'
}
