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
check_43() {
    # nis-domainname.service (hostname package on EL) only initializes the NIS
    # domain name. It is not a NIS/NIS+ server or client daemon.
    # Preserve its observed state separately, not as a vulnerability trigger.
    service '^nis-domainname([.]service)?$' ''
    local helper=$SERVICE_STATE
    # Match actual NIS/NIS+ daemon names and conventional unit aliases.
    # In particular, do not treat any arbitrary "nis-*" unit as a daemon.
    service_check '^(ypserv|ypbind|yppasswdd|ypxfrd|ypupdated|rpc\.(yppasswdd|ypupdated|nisd)|nisd|nisplus|nis-(client|server))([.@-]|$)|^nis([.@]|$)' '' banned "NIS (도메인명 초기화 보조 서비스 nis-domainname=$helper, 판정 제외)"
}
