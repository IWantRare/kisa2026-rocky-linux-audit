#!/usr/bin/env bash
# U-50 | DNS Zone Transfer 설정 | 중요도 상 | KISA p.121
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-50 "$@"
fi
# BEGIN CHECK CODE
check_50() {
    applicable "$DNS_RE" '53' DNS || return 0
    local e=$SERVICE_EVIDENCE n
    if [[ -r /etc/named.conf ]]; then
        n=$(awk '!/^[[:space:]]*(#|\/\/)/ && /allow-transfer/ {n++}END{print n+0}' /etc/named.conf)
        e+=$'\n'"named.conf allow-transfer lines=$n"
    fi
    emit Manual "$e" '권한 DNS의 options/view/zone/include별 zone transfer ACL 및 TSIG 확인. 단순 문자열 존재로 양호 처리하지 않음.'
}
