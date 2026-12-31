#!/usr/bin/env bash
# U-11 | 사용자 Shell 점검 | 중요도 하 | KISA p.35
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-11 "$@"
fi
# BEGIN CHECK CODE
check_11() {
    local e bad
    e=$(account_inventory) || { emit Error '계정 정보 수집 실패.' '권한 확인.'; return 0; }
    bad=$(awk -F: '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|mail|lp|ftp|sshd|apache|chrony|postfix|rpc|rpcuser|named|tss|polkitd)$/ && $7 !~ /(^|\/)(nologin|false)$/ {print $1 " shell=" $7}' /etc/passwd)
    if [[ -n $bad ]]; then emit Vulnerable "$bad"$'\n'"$e" '대표 비로그인 계정의 부적절한 Shell 발견. 승인된 역할 예외 별도 확인.'
    else emit Manual "$e" '대표 비로그인 계정에 부적절한 Shell 미관찰. sync/shutdown/halt 등 기본 기능 계정과 기타 서비스 계정의 로그인 필요성 및 예외 확인.'; fi
}
