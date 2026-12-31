#!/usr/bin/env bash
# U-03 | 계정 잠금 임계값 설정 | 중요도 상 | KISA p.21
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-03 "$@"
fi
# BEGIN CHECK CODE
check_03() {
    local f line v base n=0 bad=0 unknown=0 e='' hasfail haspre
    base=$(kv deny /etc/security/faillock.conf)
    for f in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        [[ -r "$f" ]] || { ((unknown++)); continue; }
        line=$(pamlines "$f" pam_faillock.so auth)
        if [[ -z $line ]]; then
            # Legacy modules no longer standard on these versions; do not assume missing if custom PAM.
            if grep -Eq '^[[:space:]]*auth[[:space:]].*pam_tally2?\.so' "$f"; then ((unknown++)); e+="$f: legacy tally"$'\n'
            else ((bad++)); e+="$f: no active pam_faillock auth module"$'\n'; fi
            continue
        fi
        haspre=$(grep -Ec '(^|[[:space:]])preauth([[:space:]]|$)' <<<"$line")
        hasfail=$(grep -Ec '(^|[[:space:]])authfail([[:space:]]|$)' <<<"$line")
        e+="$f preauth=$haspre authfail=$hasfail"$'\n'
        if ((haspre==0 || hasfail==0)); then ((unknown++)); fi
        # Evaluate each active call; neither deny=0 nor >10 meets KISA.
        while IFS= read -r args; do
            v=$(awk '{for(i=1;i<=NF;i++)if($i~/^deny=/){sub(/^deny=/,"",$i);print $i}}' <<<"$args" | tail -n1)
            v=${v:-$base}
            e+="  deny=${v:-default/unknown}"$'\n'
            ((n++))
            if integer "$v"; then (( $(dec "$v") >=1 && $(dec "$v") <=10 )) || ((bad++)); else ((unknown++)); fi
            [[ $args == *'conf='* ]] && ((unknown++))
        done <<<"$line"
    done
    if ((bad)); then emit Vulnerable "$e" '표준 PAM에서 잠금 모듈 또는 1~10회 설정 기준 미충족.'
    elif ((unknown || n==0)); then emit Manual "$e" 'authselect/PAM 제어 흐름, 기본값, 예외 계정과 실제 잠금 정책 확인.'
    else emit Good "$e" '명시적으로 구성된 표준 PAM의 1~10회 임계값 확인.'; fi
}
