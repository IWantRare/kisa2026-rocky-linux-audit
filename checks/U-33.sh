#!/usr/bin/env bash
# U-33 | 숨겨진 파일 및 디렉토리 검색 및 제거 | 중요도 하 | KISA p.67
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-33 "$@"
fi
# BEGIN CHECK CODE
check_33() {
    local_scan '숨김 파일/디렉터리 후보' \( -type f -o -type d \) -name '.*' || :
    # Most dotfiles are legitimate; always require review when present.
    if ((SCAN_COUNT>0)); then emit Manual "$SCAN_EVIDENCE" '정상 dotfile, 패키지/사용자 설정과 의심 파일 구분. 목록은 마운트별 첫 80개만 표시.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사 범위의 숨김 파일·디렉터리 미관찰.'
    else emit Manual "$SCAN_EVIDENCE" '미완료 범위 재확인.'; fi
}
