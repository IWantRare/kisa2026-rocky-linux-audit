#!/usr/bin/env bash
# U-15 | 파일 및 디렉터리 소유자 설정 | 중요도 상 | KISA p.40
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-15 "$@"
fi
# BEGIN CHECK CODE
check_15() {
    local_scan '소유 UID/GID 미등록' -nouser -o -nogroup || :
    if ((SCAN_COUNT>0)); then emit Vulnerable "$SCAN_EVIDENCE" '등록되지 않은 소유자/그룹 발견. 외부 NSS에 등록된 계정도 확인.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사한 로컬 마운트에서 소유자/그룹 미등록 항목 없음.'
    else emit Manual "$SCAN_EVIDENCE" '미완료 범위 재점검 필요.'; fi
}
