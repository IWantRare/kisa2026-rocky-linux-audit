#!/usr/bin/env bash
# U-04 | 비밀번호 파일 보호 | 중요도 상 | KISA p.25
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-04 "$@"
fi
# BEGIN CHECK CODE
check_04() {
    [[ -r /etc/passwd && -r /etc/shadow ]] || { emit Error 'passwd/shadow read failed' 'root 권한 및 파일 존재 확인.'; return; }
    local e
    e=$(awk -F: 'NR==FNR {sh[$1]=1;next}
      {if($2=="x"){if(!($1 in sh))missing++} else if($2=="" || $2!~/^[!*]/) bad++}
      END{printf "shadow entry missing=%d; non-shadow/empty passwd fields=%d",missing,bad}' /etc/shadow /etc/passwd)
    if [[ $e == 'shadow entry missing=0; non-shadow/empty passwd fields=0' ]]; then emit Good "$e" '패스워드 필드 분리 확인.'
    else emit Vulnerable "$e" 'shadow 분리 또는 빈/비정상 패스워드 필드 확인 필요. 실제 값은 미저장.'; fi
}
