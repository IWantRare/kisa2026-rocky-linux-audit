#!/usr/bin/env bash
# U-02 | 비밀번호 관리정책 설정 | 중요도 상 | KISA p.15
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-02 "$@"
fi
# BEGIN CHECK CODE
check_02() {
    local f opt v cfg pw hist rootq rooth failures=0 unknown=0 e='' max min age
    local -a pq=(/etc/security/pwquality.conf.d/*.conf /etc/security/pwquality.conf)
    local -a ph=(/etc/security/pwhistory.conf)
    max=$(kv PASS_MAX_DAYS /etc/login.defs); min=$(kv PASS_MIN_DAYS /etc/login.defs)
    e+="login.defs: PASS_MIN_DAYS=${min:-unset}, PASS_MAX_DAYS=${max:-unset}"$'\n'
    if integer "$min" && integer "$max"; then
        if (( $(dec "$min") < 1 || $(dec "$max") < 1 || $(dec "$max") > 90 || $(dec "$min") > $(dec "$max") )); then ((failures++)); fi
    else ((unknown++)); fi
    for f in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        if [[ ! -r "$f" ]]; then ((unknown++)); continue; fi
        pw=$(pamlines "$f" pam_pwquality.so password); hist=$(pamlines "$f" pam_pwhistory.so password)
        e+="$f: pwquality=$([[ -n $pw ]] && echo present || echo missing), pwhistory=$([[ -n $hist ]] && echo present || echo missing)"$'\n'
        if [[ -z $pw ]]; then ((unknown++)); else
            for opt in minlen dcredit ucredit lcredit ocredit enforcing; do
                cfg=$(kv "$opt" "${pq[@]}"); v=$(pamopt "$f" pam_pwquality.so "$opt"); v=${v:-$cfg}
                e+="  $opt=${v:-unset}"$'\n'
                if ! integer "$v"; then
                    # libpwquality defaults for credit: 0 does not require that character class.
                    if [[ -z $v && $opt == *credit ]]; then ((failures++))
                    elif [[ -z $v && $opt == enforcing ]]; then :
                    else ((unknown++)); fi
                elif [[ $opt == minlen ]] && (( $(dec "$v") < 8 )); then ((failures++))
                elif [[ $opt == *credit ]] && (( $(dec "$v") > -1 )); then ((failures++))
                elif [[ $opt == enforcing ]] && (( $(dec "$v") != 1 )); then ((failures++)); fi
            done
            rootq=$(pamopt "$f" pam_pwquality.so enforce_for_root); rootq=${rootq:-$(kv enforce_for_root "${pq[@]}")}
            e+="  pwquality enforce_for_root=${rootq:-unset}"$'\n'
            [[ $rootq == '<flag>' || $rootq == '1' ]] || ((unknown++))
            # Explicit custom conf or optional/complex control requires separate review.
            [[ -z $(pamopt "$f" pam_pwquality.so conf) ]] || ((unknown++))
            if [[ $(grep -Ec '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_pwquality\.so([[:space:]]|$)' "$f") != 1 ]]; then ((unknown++)); fi
        fi
        v=$(pamopt "$f" pam_pwhistory.so remember)
        if [[ -n $hist ]]; then
            v=${v:-$(kv remember "${ph[@]}")}
            rooth=$(pamopt "$f" pam_pwhistory.so enforce_for_root); rooth=${rooth:-$(kv enforce_for_root "${ph[@]}")}
            [[ $rooth == '<flag>' || $rooth == '1' ]] || ((unknown++))
            [[ -z $(pamopt "$f" pam_pwhistory.so conf) ]] || ((unknown++))
            if [[ $(grep -Ec '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_pwhistory\.so([[:space:]]|$)' "$f") != 1 ]]; then ((unknown++)); fi
        else v=$(pamopt "$f" pam_unix.so remember); ((unknown++)); fi
        e+="  remember=${v:-unset}"$'\n'
        if integer "$v"; then (( $(dec "$v") >= 4 )) || ((failures++)); else ((unknown++)); fi
    done
    # Read only age columns for password-enabled local login accounts. Never output hashes.
    if [[ -r /etc/shadow ]]; then
        age=$(awk -F: 'NR==FNR {if($1=="root" || ($7!="" && $7 !~ /(^|\/)(nologin|false|sync|shutdown|halt)$/)) u[$1]=1; next}
          ($1 in u) && $2!~/^[!*]/ && $2!="" {n++; if($4!~/^[0-9]+$/ || $5!~/^[0-9]+$/ || $4<1 || $5<1 || $5>90 || $4>$5) bad++}
          END{printf "password-enabled login accounts=%d; age noncompliant=%d",n,bad}' /etc/passwd /etc/shadow)
        e+="$age"; [[ $age == *'noncompliant=0' ]] || ((failures++))
    else ((unknown++)); fi
    if ((failures)); then emit Vulnerable "$e" '복잡도/비밀번호 사용 기간/기억 설정에서 명시적인 KISA 기준 미충족 확인.'
    elif ((unknown)); then emit Manual "$e" 'PAM 실제 제어 흐름, root 적용, 미정의 기본값 및 모든 계정 정책 확인. 비밀번호 자체는 검사하지 않음.'
    else emit Good "$e" '로컬 PAM/계정에서 확인 가능한 명시값 기준 충족. 외부 인증과 사용자별 우회는 별도 확인.'; fi
}
