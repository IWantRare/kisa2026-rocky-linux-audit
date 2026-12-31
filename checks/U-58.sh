#!/usr/bin/env bash
# U-58 | 불필요한 SNMP 서비스 구동 점검 | 중요도 중 | KISA p.141
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-58 "$@"
fi
# BEGIN CHECK CODE
check_58() { service_check "$SNMP_RE" '161|162' review SNMP; }
