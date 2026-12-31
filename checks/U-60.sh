#!/usr/bin/env bash
# U-60 | SNMP Community String 복잡성 설정 | 중요도 중 | KISA p.145
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-60 "$@"
fi
# BEGIN CHECK CODE
check_60() {
    applicable "$SNMP_RE" '161|162' SNMP || return 0
    snmp_stats
    if ((SNMP_WEAK>0)); then emit Vulnerable "$SNMP_E" '기본값 또는 복잡도 기준 미충족 커뮤니티 검출(문자열 비공개).'
    else emit Manual "$SNMP_E" 'v1/v2c 미사용(v3 전용) 여부, 추가 구성과 커뮤니티 복잡도 유효성 확인. 원문 미저장.'; fi
}
