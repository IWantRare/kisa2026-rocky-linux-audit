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
    local SCAN_PATHS_FILE f detail='' n=0 matches=0 mismatches=0 unknown=0 start=$SECONDS left
    SCAN_PATHS_FILE=$(mktemp "$REPORT_DIR/.u23-paths.XXXXXX") || { emit Error '파일 증적 준비 실패.' '결과 디렉터리 확인.'; return 0; }
    local_scan 'SUID/SGID/Sticky bit 일반 파일 후보' -type f -perm /7000 || :
    start=$SECONDS
    while IFS= read -r -d '' f; do
        ((n++))
        left=$((60 - (SECONDS-start)))
        if ((n>100 || left<=0)); then detail+="RPM 확인 한도 초과: 나머지 파일 별도 확인"$'\n'; break; fi
        ((left>5)) && left=5
        rpm_special_baseline "$f" "$left"
        case $RPM_SPECIAL_RESULT in
            match) ((matches++));;
            mismatch) ((mismatches++));;
            *) ((unknown++));;
        esac
        printf -v detail '%s%s: RPM=%s %s\n' "$detail" "$(printf '%q' "$f")" "$RPM_SPECIAL_RESULT" "$RPM_SPECIAL_EVIDENCE"
    done < "$SCAN_PATHS_FILE"
    rm -f -- "$SCAN_PATHS_FILE"
    local e="$SCAN_EVIDENCE"$'\n'"RPM 기본 모드/소유자 비교: 일치=$matches, 불일치=$mismatches, 확인 불가=$unknown, 미확인/한도=$((SCAN_COUNT-matches-mismatches-unknown))"$'\n'"$detail"
    if ((SCAN_COUNT>0)); then emit Manual "$e" '일치해도 파일 내용 무결성 및 특수 권한의 업무상 필요성, 승인 여부 별도 확인. 필요 시 rpm -Vf --noscripts <파일> 사용. Sticky 디렉터리(/tmp 등) 정상 사용과 구분.'
    elif ((SCAN_COMPLETE)); then emit Good "$e" '검사 범위에서 SUID/SGID/Sticky 일반 파일 없음.'
    else emit Manual "$e" '미완료 범위 재점검.'; fi
}
