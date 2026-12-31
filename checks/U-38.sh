#!/usr/bin/env bash
# U-38 | DoS 공격에 취약한 서비스 비활성화 | 중요도 상 | KISA p.83
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-38 "$@"
fi
# BEGIN CHECK CODE
check_38() { service_check '^(echo|discard|daytime|chargen)([.@-]|$)' '7|9|13|19' banned 'Echo/Discard/Daytime/Chargen' yes; }
