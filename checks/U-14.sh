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
    local entry e='' bad=0 unknown=0 info u m f root_home parent ancestor
    local -a parts
    root_home=$(awk -F: '$1=="root" {print $6;exit}' /etc/passwd)
    if [[ $root_home == /* && -d $root_home ]] && info=$(meta_for_file "$root_home"); then
        read -r u m <<<"$info"
        e+="root 홈 $root_home uid=$u mode=$m"$'\n'
        if [[ $u != 0 ]] || [[ ! $m =~ ^[0-7]{1,4}$ ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); fi
    else ((unknown++)); e+="root 홈 확인 불가: ${root_home:-unset}"$'\n'; fi
    # Audit invoking PATH without executing shell startup files.
    e+="호출 PATH=$ORIGINAL_PATH"$'\n'
    IFS=: read -r -a parts <<<"$ORIGINAL_PATH"
    [[ -z $ORIGINAL_PATH || $ORIGINAL_PATH == :* || $ORIGINAL_PATH == *: || $ORIGINAL_PATH == *::* ]] && { ((bad++)); e+='빈 PATH 요소 발견 (현재 디렉터리 참조)'$'\n'; }
    for entry in "${parts[@]}"; do
        if [[ $entry != /* ]]; then ((bad++)); e+="relative/empty PATH member: $entry"$'\n'; continue; fi
        if [[ ! -d $entry ]]; then
            ((unknown++)); e+="missing/non-directory PATH: $entry"$'\n'
            parent=${entry%/*}; parent=${parent:-/}
            if [[ -d $parent ]] && info=$(meta_for_file "$parent"); then
                read -r u m <<<"$info"; e+="  parent=$parent uid=$u mode=$m"$'\n'
                if [[ $u != 0 ]] || [[ ! $m =~ ^[0-7]{1,4}$ ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); fi
            fi
            continue
        fi
        info=$(meta_for_file "$entry") || { ((unknown++)); continue; }
        read -r u m <<<"$info"
        e+="$entry uid=$u mode=$m"$'\n'
        if [[ $u != 0 ]] || [[ ! $m =~ ^[0-7]{1,4}$ ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); fi
        if has namei; then ancestor=$(timeout 3 namei -l -- "$entry" 2>/dev/null) && e+="$ancestor"$'\n' || :; fi
    done
    local -a profiles=(/etc/profile /etc/bashrc /etc/profile.d/*.sh)
    [[ $root_home == /* ]] && profiles+=("$root_home/.bash_profile" "$root_home/.bashrc" "$root_home/.profile")
    for f in "${profiles[@]}"; do
        [[ -f $f && -r $f ]] || continue
        if grep -Eq '^[[:space:]]*([^#].*)?(PATH[[:space:]]*=|path[[:space:]]*=)' "$f"; then e+="$f contains PATH assignment"$'\n'; fi
    done
    if ((bad)); then emit Vulnerable "$e" '현재 PATH/root 홈의 상대·빈 경로 또는 비인가 쓰기/비-root 소유 확인. KISA보다 엄격하게 마지막 현재 디렉터리도 금지하는 추가 보호 기준.'
    else emit Manual "$e" '현재 PATH/root 홈 소유권·쓰기 권한 증거 확인. 누락된 경로의 상위 디렉터리, 로그인 환경/초기화 파일 및 ACL 별도 검토.'; fi
}
