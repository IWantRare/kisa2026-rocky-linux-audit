#!/usr/bin/env bash
# U-12 | 세션 종료 시간 설정 | 중요도 하 | KISA p.36
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-12 "$@"
fi
# BEGIN CHECK CODE
check_12() {
    local f d u uid gid home shell e='' n=0
    local -a paths=(/etc/profile /etc/bashrc /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login)
    while IFS=: read -r u uid gid home shell; do
        [[ $home == /* && $home != / ]] || continue
        paths+=("$home/.bash_profile" "$home/.bashrc" "$home/.profile" "$home/.cshrc" "$home/.login")
    done < <(login_users)
    for f in "${paths[@]}"; do
        [[ -r "$f" && -f "$f" ]] || continue
        d=$(awk '!/^[[:space:]]*#/ && /(^|[[:space:];])(TMOUT[[:space:]]*=|autologout[[:space:]]*=|readonly[[:space:]]+TMOUT|export[[:space:]]+TMOUT)/ {n++} END{print n+0}' "$f")
        if ((d>0)); then
            ((n+=d)); e+="$f timeout-related lines=$d"$'\n'
            local values
            values=$(awk '!/^[[:space:]]*#/ {
                s=$0;sub(/#.*/,"",s)
                if(match(s,/(^|[[:space:];])TMOUT[[:space:]]*=[[:space:]]*[0-9]+/)){v=substr(s,RSTART,RLENGTH);sub(/^.*=[[:space:]]*/,"",v);print "TMOUT="v}
                if(match(s,/(^|[[:space:];])autologout[[:space:]]*=[[:space:]]*[0-9]+/)){v=substr(s,RSTART,RLENGTH);sub(/^.*=[[:space:]]*/,"",v);print "autologout="v}
            }' "$f" | paste -sd, -)
            [[ -n $values ]] && e+="  literal values=$values"$'\n'
        fi
    done
    if ((n==0)); then emit Vulnerable '표준 시스템/로그인 계정 초기화 파일에서 TMOUT/autologout 설정 미관찰.' '600초 이하 설정 및 실제 쉘 적용 확인.'
    else emit Manual "$e" '쉘 초기화 파일은 실행하지 않음. 실제 로그인 환경에서 TMOUT 1~600초(또는 csh 1~10분), readonly/export 및 우선순위 검토.'; fi
}
