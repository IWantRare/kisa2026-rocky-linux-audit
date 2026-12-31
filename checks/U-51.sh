#!/usr/bin/env bash
# U-51 | DNS 서비스의 취약한 동적 업데이트 설정 금지 | 중요도 중 | KISA p.122
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-51 "$@"
fi
# BEGIN CHECK CODE
check_51() {
    applicable "$DNS_RE" '53' DNS || return 0
    local e=$SERVICE_EVIDENCE n
    if [[ -r /etc/named.conf ]]; then
        n=$(awk '!/^[[:space:]]*(#|\/\/)/ && /(allow-update|update-policy)/ {n++}END{print n+0}' /etc/named.conf)
        e+=$'\n'"named.conf update-related lines=$n"
    fi
    emit Manual "$e" '동적 업데이트 차단 또는 승인된 update-policy/TSIG 제한의 모든 zone·include 유효 설정 확인.'
}
