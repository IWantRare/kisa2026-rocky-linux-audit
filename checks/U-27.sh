#!/usr/bin/env bash
# U-27 | $HOME/.rhosts, hosts.equiv 사용 금지 | 중요도 상 | KISA p.54
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-27 "$@"
fi
# BEGIN CHECK CODE
check_27() {
    service "$R_RE" '512|513|514'
    local state=$SERVICE_STATE e=$SERVICE_EVIDENCE f u uid gid home shell info ow m n=0 bad=0 err=0
    local -a paths=(/etc/hosts.equiv)
    declare -A expected=([/etc/hosts.equiv]=0)
    while IFS=: read -r u uid gid home shell; do
        [[ $home == /* && $home != / ]] && { paths+=("$home/.rhosts"); expected["$home/.rhosts"]=$uid; }
    done < <(login_users)
    for f in "${paths[@]}"; do
        exists "$f" || continue; ((n++))
        info=$(meta_for_file "$f") || { ((err++)); continue; }
        read -r ow m <<<"$info"; e+=$'\n'"$f uid=$ow mode=$m"
        if [[ $ow != 0 && $ow != "${expected[$f]}" ]] || ! mode_allowed "$m" 600; then ((bad++)); fi
        if awk '!/^[[:space:]]*#/ && ($1=="+"||$2=="+"){found=1}END{exit !found}' "$f"; then ((bad++)); e+=" unrestricted trust"; fi
    done
    if [[ $state == absent ]] && ! legacy_ambiguous && ((n==0)); then emit Good "$e; trust files absent" '표준 r 서비스 및 신뢰 파일 사용 미관찰.'
    elif [[ $state == present ]] && ((bad)); then emit Vulnerable "$e" 'r 계열 서비스 관련 신뢰 파일 정책/권한 미충족.'
    else emit Manual "$e" '서비스의 실제 사용 여부와 신뢰 관계를 확인. rsync만 사용하거나 파일이 남은 환경은 구분.'; fi
}
