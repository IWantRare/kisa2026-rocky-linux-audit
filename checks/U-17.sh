#!/usr/bin/env bash
# U-17 | 시스템 시작 스크립트 권한 설정 | 중요도 상 | KISA p.42
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-17 "$@"
fi
# BEGIN CHECK CODE
check_17() {
    local d f info u m n=0 bad=0 error=0 e=''
    local -a dirs=(/etc/rc.d/init.d /etc/systemd/system /usr/lib/systemd/system /etc/rc.d/rc0.d /etc/rc.d/rc1.d /etc/rc.d/rc2.d /etc/rc.d/rc3.d /etc/rc.d/rc4.d /etc/rc.d/rc5.d /etc/rc.d/rc6.d)
    for d in "${dirs[@]}"; do
        [[ -d $d ]] || continue
        # Resolve each start script, unit, and drop-in; masked targets (/dev/null) are expected.
        local list
        list=$(timeout 20 find "$d" -xdev \( -type f -o -type l -o -type d \) -print 2>/dev/null) || { ((error++)); continue; }
        while IFS= read -r f; do
            [[ -n $f ]] || continue
            info=$(meta_for_file "$f") || { ((error++)); continue; }
            [[ $(readlink -f -- "$f" 2>/dev/null) == /dev/null ]] && continue
            read -r u m <<<"$info"; ((n++))
            if [[ $u != 0 ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); ((bad<=80)) && e+="$f uid=$u mode=$m"$'\n'; fi
        done <<<"$list"
    done
    f=/etc/rc.d/rc.local
    if exists "$f"; then
        info=$(meta_for_file "$f") || { ((error++)); info=''; }
        if [[ -n $info ]]; then read -r u m <<<"$info"; ((n++)); if [[ $u != 0 ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); e+="$f uid=$u mode=$m"$'\n'; fi; fi
    fi
    e="점검 대상=$n; 기준 미충족=$bad; 읽기 실패=$error"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" '일반 사용자 쓰기 권한 또는 root 이외 소유 시작 스크립트/유닛 확인.'
    elif ((error || n==0)); then emit Manual "$e" '시작 경로를 완전히 확인하지 못함.'
    else emit Good "$e" '표준 시작 스크립트/유닛 및 drop-in 파일·디렉터리 권한 충족. ExecStart 외부 대상은 별도 검토.'; fi
}
