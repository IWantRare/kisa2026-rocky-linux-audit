#!/usr/bin/env bash
# U-32 | 홈 디렉토리로 지정한 디렉토리의 존재 관리 | 중요도 중 | KISA p.66
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-32 "$@"
fi
# BEGIN CHECK CODE
check_32() {
    local u uid gid home shell n=0 bad=0 e=''
    while IFS=: read -r u uid gid home shell; do
        ((n++))
        if [[ $home != /* || $home == / || ! -d $home ]]; then ((bad++)); e+="$u home=$home"$'\n'; fi
    done < <(login_users)
    if ((bad)); then emit Vulnerable "로그인 계정=$n; 부적합 홈=$bad"$'\n'"$e" '로그인 계정 홈 실제 존재 및 경로 확인.'
    elif ((n==0)); then emit Error '대상 로그인 계정 없음.' 'passwd 확인.'
    else emit Good "로그인 계정=$n; 지정 홈 존재" '비로그인 서비스 계정의 의도적 홈 미설정은 별도 검토.'; fi
}
