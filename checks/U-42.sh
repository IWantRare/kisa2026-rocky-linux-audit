#!/usr/bin/env bash
# U-42 | 불필요한 RPC 서비스 비활성화 | 중요도 상 | KISA p.96
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-42 "$@"
fi
# BEGIN CHECK CODE
check_42() { service_check '^(rpcbind|rpc\.statd|rpc\.mountd|rpc\.rquotad|rpc\.nfsd|rpc\.gssd|rpc\.idmapd|rpc-statd|rpc-gssd|rpc-svcgssd|nfs-idmapd|rquotad)([.@-]|$)' '111' review 'RPC'; }
