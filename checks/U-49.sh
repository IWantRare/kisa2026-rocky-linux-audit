#!/usr/bin/env bash
# U-49 | DNS 보안 버전 패치 | 중요도 상 | KISA p.118
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-49 "$@"
fi
# BEGIN CHECK CODE
check_49() {
    applicable "$DNS_RE" '53' DNS || return 0
    emit Manual "$SERVICE_EVIDENCE"$'\n'"$(package_versions bind bind-utils unbound dnsmasq pdns)" 'DNS 데몬/버전과 벤더 보안 수정 및 정기 패치 정책 비교. 설치 버전 숫자만으로 최신 판단하지 않음.'
}
