#!/usr/bin/env bash
# U-13 | 안전한 비밀번호 암호화 알고리즘 사용 | 중요도 중 | KISA p.37
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-13 "$@"
fi
# BEGIN CHECK CODE
check_13() {
    local f p meth e='' counts
    [[ -r /etc/shadow ]] || { emit Error 'shadow read failed' '권한 확인.'; return; }
    counts=$(awk -F: '{
       h=$2;sub(/^!+/,"",h);if(h==""||h~/^\*/)next;
       if(h~/^\$(5|6|y)\$/) good++;
       else if(h~/^\$(1|2|2a|2b|2y)\$/){if(h~/^\$1\$/)weak++;else other++}
       else if(h !~ /^\$/) weak++; else other++
       }END{printf "SHA-2/yescrypt=%d; legacy weak=%d; other/unknown=%d",good,weak,other}' /etc/shadow)
    meth=$(kv ENCRYPT_METHOD /etc/login.defs)
    e="$counts; login.defs ENCRYPT_METHOD=${meth:-unset}"$'\n'
    local modern=0 weak=0 unk=0
    for f in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        if [[ ! -r $f ]]; then ((unk++)); continue; fi
        p=$(pamlines "$f" pam_unix.so password)
        if grep -Eq '(^|[[:space:]])(md5|bigcrypt|des|blowfish)([[:space:]]|$)' <<<"$p"; then ((weak++)); e+="$f legacy algorithm"$'\n'
        elif grep -Eq '(^|[[:space:]])(sha256|sha512|yescrypt)([[:space:]]|$)' <<<"$p"; then ((modern++)); e+="$f SHA-2/yescrypt"$'\n'
        else ((unk++)); e+="$f algorithm default/unknown"$'\n'; fi
    done
    if ((weak)) || [[ $counts != *'legacy weak=0;'* ]] || [[ ${meth^^} =~ ^(MD5|DES)$ ]]; then emit Vulnerable "$e" 'KISA SHA-2/yescrypt 기준에서 명시적 레거시 해시 또는 구성 발견.'
    elif ((modern==2 && unk==0)) && [[ $counts == *'other/unknown=0' ]] && [[ ${meth^^} =~ ^(SHA256|SHA512|YESCRYPT)$ ]]; then emit Good "$e" '명시적 PAM/신규 계정 알고리즘 및 저장 해시 유형 충족.'
    else emit Manual "$e" 'OS별 libcrypt 기본값 및 PAM 우선순위 확인. 비밀번호 해시 자체는 저장하지 않음.'; fi
}
