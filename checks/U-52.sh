#!/usr/bin/env bash
# U-52 | Telnet 서비스 비활성화 | 중요도 중 | KISA p.124
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-52 "$@"
fi
# BEGIN CHECK CODE
check_52() { service_check "$TELNET_RE" '23' banned Telnet yes; }
