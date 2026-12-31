#!/usr/bin/env bash
# U-61 | SNMP Access Control 설정 | 중요도 상 | KISA p.148
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-61 "$@"
fi
# BEGIN CHECK CODE
check_61() {
    applicable "$SNMP_RE" '161|162' SNMP || return 0
    snmp_stats
    if ((SNMP_WIDE>0)); then emit Vulnerable "$SNMP_E" '커뮤니티 설정 내 모든 출발지 허용 후보 확인. 외부 방화벽 등의 보완 통제 별도 검토.'
    else emit Manual "$SNMP_E" 'SNMP VACM/source 제한, IPv4/IPv6 및 방화벽의 기관 허용 IP 대조 필요.'; fi
}
