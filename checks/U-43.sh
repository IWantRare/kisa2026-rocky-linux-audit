#!/usr/bin/env bash
# U-43 | NIS, NIS+ 점검 | 중요도 상 | KISA p.99
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-43 "$@"
fi
# BEGIN CHECK CODE
check_43() { service_check '^(ypserv|ypbind|yppasswdd|ypxfrd|rpc\.yppasswdd|nis)([.@-]|$)' '' banned 'NIS'; }
