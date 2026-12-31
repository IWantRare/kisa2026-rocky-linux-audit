#!/usr/bin/env bash
# U-10 | 동일한 UID 금지 | 중요도 중 | KISA p.34
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-10 "$@"
fi
# BEGIN CHECK CODE
check_10() {
    local e
    e=$(awk -F: '{n[$3]++;u[$3]=u[$3]" "$1} END{for(i in n)if(n[i]>1)print "UID="i":"u[i]}' /etc/passwd)
    if [[ -n $e ]]; then emit Vulnerable "$e" '중복 UID가 있는 로컬 계정 확인.'; else emit Good '로컬 UID 중복 없음.' '외부 디렉터리 계정 제외.'; fi
}
