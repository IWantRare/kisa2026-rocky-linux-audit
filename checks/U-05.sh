#!/usr/bin/env bash
# U-05 | root 이외의 UID가 ‘0’ 금지 | 중요도 상 | KISA p.27
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-05 "$@"
fi
# BEGIN CHECK CODE
check_05() {
    local e
    e=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
    if [[ -n $e ]]; then emit Vulnerable "root 이외 UID 0: $e" '비인가 UID 0 계정 확인.'
    elif ! awk -F: '$1=="root" && $3==0{ok=1} END{exit !ok}' /etc/passwd; then emit Error 'root UID 0 not found' 'passwd 파일 확인.'
    else emit Good 'root 이외 UID 0 없음.' '로컬 계정 기준.'; fi
}
