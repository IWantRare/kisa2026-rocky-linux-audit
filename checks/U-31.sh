#!/usr/bin/env bash
# U-31 | 홈 디렉토리 소유자 및 권한 설정 | 중요도 중 | KISA p.65
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-31 "$@"
fi
# BEGIN CHECK CODE
check_31() {
    local u uid gid home shell info ow mode n=0 bad=0 err=0 e=''
    while IFS=: read -r u uid gid home shell; do
        [[ -d $home && $home == /* && $home != / ]] || { ((err++)); continue; }
        ((n++)); info=$(meta_for_file "$home") || { ((err++)); continue; }
        read -r ow mode <<<"$info"
        if [[ $ow != "$uid" ]] || (( (8#$mode & 8#022) != 0 )); then ((bad++)); e+="$u home=$home uid=$ow expected=$uid mode=$mode"$'\n'; fi
    done < <(login_users)
    e="로그인 홈 확인=$n; 위반=$bad; 누락=$err"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" '홈 소유 UID 또는 group/other 쓰기 권한 기준 미충족.'
    elif ((err || n==0)); then emit Manual "$e" '누락 홈(U-32), 외부/서비스 계정 별도 확인.'
    else emit Good "$e" '로컬 로그인 계정의 홈 소유 및 쓰기 권한 기준 충족.'; fi
}
