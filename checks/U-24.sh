#!/usr/bin/env bash
# U-24 | 사용자, 시스템 환경변수 파일 소유자 및 권한 설정 | 중요도 상 | KISA p.51
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-24 "$@"
fi
# BEGIN CHECK CODE
check_24() {
    local u uid gid home shell f info owner mode n=0 bad=0 err=0 e=''
    local -a names=(.profile .kshrc .cshrc .bashrc .bash_profile .bash_login .login .exrc .netrc .zshrc .zprofile)
    while IFS=: read -r u uid gid home shell; do
        [[ $home == /* && $home != / ]] || continue
        for f in "${names[@]}"; do
            f="$home/$f"; exists "$f" || continue
            ((n++)); info=$(meta_for_file "$f") || { ((err++)); continue; }
            read -r owner mode <<<"$info"
            if [[ $owner != 0 && $owner != "$uid" ]] || (( (8#$mode & 8#022)!=0 )); then ((bad++)); e+="$f uid=$owner mode=$mode"$'\n'; fi
        done
    done < <(login_users)
    e="로그인 계정 환경 파일=$n; 기준 미충족=$bad; 읽기 실패=$err"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" 'root/해당 사용자 외 소유 또는 group/other 쓰기 권한 확인.'
    elif ((err)); then emit Manual "$e" '수집 누락 확인.'
    else emit Good "$e" '표준 로컬 로그인 계정의 확인된 환경 파일 권한 충족. 기타 서비스 계정·외부 계정 별도 확인.'; fi
}
