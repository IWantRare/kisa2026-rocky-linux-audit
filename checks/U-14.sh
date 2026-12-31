#!/usr/bin/env bash
# U-14 | root 홈, 패스 디렉터리 권한 및 패스 설정 | 중요도 상 | KISA p.39
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-14 "$@"
fi
# BEGIN CHECK CODE
check_14() {
    local entry e='' bad=0 unknown=0 info u m f
    # Audit invoking PATH without loading or executing untrusted shell startup files.
    IFS=: read -r -a parts <<<"$ORIGINAL_PATH"
    [[ $ORIGINAL_PATH == :* || $ORIGINAL_PATH == *: || $ORIGINAL_PATH == *::* ]] && ((bad++))
    for entry in "${parts[@]}"; do
        if [[ $entry != /* ]]; then ((bad++)); e+="relative/empty PATH member: $entry"$'\n'; continue; fi
        [[ -d $entry ]] || { ((unknown++)); e+="missing PATH directory: $entry"$'\n'; continue; }
        info=$(meta_for_file "$entry") || { ((unknown++)); continue; }
        read -r u m <<<"$info"
        e+="$entry uid=$u mode=$m"$'\n'
        if [[ $u != 0 ]] || ! mode_allowed "$m" 755; then ((bad++)); fi
    done
    for f in /etc/profile /etc/bashrc /etc/profile.d/*.sh /root/.bash_profile /root/.bashrc /root/.profile; do
        [[ -f $f && -r $f ]] || continue
        # Count references but do not source. Dynamic PATH exports may need review.
        if grep -Eq '^[[:space:]]*([^#].*)?(PATH[[:space:]]*=|path[[:space:]]*=)' "$f"; then e+="$f contains PATH assignment"$'\n'; fi
    done
    if ((bad)); then emit Vulnerable "$e" '실행 중 PATH에 상대경로/쓰기 가능한 경로 또는 비-root 소유 경로 확인.'
    else emit Manual "$e" '현재 PATH만 정적 점검. root의 실제 로그인 PATH와 초기화 파일 및 상위 디렉터리 권한 확인.'; fi
}
