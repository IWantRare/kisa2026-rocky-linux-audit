#!/usr/bin/env bash
# U-25 | world writable 파일 점검 | 중요도 상 | KISA p.52
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-25 "$@"
fi
# BEGIN CHECK CODE
check_25() {
    local_scan 'world-writable 일반 파일' -type f -perm -0002 || :
    if ((SCAN_COUNT>0)); then emit Manual "$SCAN_EVIDENCE" '파일 쓰기 권한의 업무상 필요성 및 승인 여부 확인. 미승인 파일은 취약.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사 범위에서 other writable 일반 파일 없음.'
    else emit Manual "$SCAN_EVIDENCE" '점검 미완료 범위 재확인.'; fi
}
