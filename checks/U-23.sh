#!/usr/bin/env bash
# U-23 | SUID, SGID, Sticky bit 설정 파일 점검 | 중요도 상 | KISA p.50
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-23 "$@"
fi
# BEGIN CHECK CODE
check_23() {
    local_scan 'SUID/SGID 실행 파일 후보' -type f -perm /6000 || :
    if ((SCAN_COUNT>0)); then emit Manual "$SCAN_EVIDENCE" '필수 su/passwd 등 정상 파일과 불필요한 특수 권한 구분. Sticky bit 정상 활용(/tmp 등) 및 승인 기준 확인.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사 범위에서 SUID/SGID 파일 없음.'
    else emit Manual "$SCAN_EVIDENCE" '미완료 범위 재점검.'; fi
}
