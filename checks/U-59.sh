#!/usr/bin/env bash
# U-59 | 안전한 SNMP 버전 사용 | 중요도 상 | KISA p.143
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-59 "$@"
fi
# BEGIN CHECK CODE
check_59() {
    applicable "$SNMP_RE" '161|162' SNMP || return 0
    snmp_stats
    if ((SNMP_V1V2>0)); then emit Vulnerable "$SNMP_E" 'v1/v2c 커뮤니티 기반 설정 확인. 실제 활성 버전 및 v3 authPriv 사용 검토.'
    else emit Manual "$SNMP_E" '실제 v3 제한, config include/명령행, trap 설정과 보안 수준 확인.'; fi
}
