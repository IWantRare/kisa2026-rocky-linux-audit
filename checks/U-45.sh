#!/usr/bin/env bash
# U-45 | 메일 서비스 버전 점검 | 중요도 상 | KISA p.105
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-45 "$@"
fi
# BEGIN CHECK CODE
check_45() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    emit Manual "$SERVICE_EVIDENCE"$'\n'"$(package_versions postfix sendmail exim)" '설치된 실제 메일 서비스와 Rocky/RHEL 보안 권고 및 백포트 수정 이력 비교. 인터넷 조회 없이 최신 여부를 단정하지 않음.'
}
