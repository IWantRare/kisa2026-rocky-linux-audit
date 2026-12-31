#!/usr/bin/env bash
# U-30 | UMASK 설정 관리 | 중요도 중 | KISA p.62
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-30 "$@"
fi
# BEGIN CHECK CODE
check_30() {
    local v f mask login_mask weak=0
    login_mask=$(kv UMASK /etc/login.defs)
    local e="호출 당시 umask=$ORIGINAL_UMASK; login.defs UMASK=${login_mask:-unset}"$'\n'
    if [[ $login_mask =~ ^[0-7]{1,4}$ ]] && ! safe_umask "$login_mask"; then
        e+="login.defs: baseline weaker than 022"$'\n'; ((weak++))
    fi
    local n=0 u uid gid home shell
    local -a paths=(/etc/profile /etc/bashrc /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login)
    while IFS=: read -r u uid gid home shell; do [[ $home == /* && $home != / ]] && paths+=("$home/.bash_profile" "$home/.bashrc" "$home/.profile"); done < <(login_users)
    for f in "${paths[@]}"; do
        [[ -r $f && -f $f ]] || continue
        v=$(awk '!/^[[:space:]]*#/ && /^[[:space:]]*umask[[:space:]]+[0-7]+[[:space:]]*(#.*)?$/ {print $2}' "$f" | paste -sd, -)
        if [[ -n $v ]]; then
            ((n++)); e+="$f explicit umask=$v"$'\n'
            local -a masks
            IFS=, read -r -a masks <<<"$v"
            for mask in "${masks[@]}"; do
                if ! safe_umask "$mask"; then ((weak++)); e+="  weaker-than-022 candidate: $mask (conditional precedence needs review)"$'\n'; fi
            done
        fi
    done
    e+="weak mask candidates=$weak"$'\n'
    if [[ $ORIGINAL_UMASK =~ ^[0-7]{1,4}$ ]] && ! safe_umask "$ORIGINAL_UMASK"; then emit Vulnerable "$e" '현재 호출 환경이 group/other 쓰기 차단 022를 충족하지 않음. 프로필의 실제 적용 별도 확인.'
    else emit Manual "$e" '현재 umask와 실제 로그인/서비스별 초기화 우선순위 확인. 개인 그룹 조건의 002 등 약한 후보는 사용자 생성 후 재점검. 현재 실행 환경만으로 전체 사용자 설정을 양호 처리하지 않음.'; fi
}
