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
    local e
    e=$(awk -F: '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|mail|lp|ftp|sshd|apache|chrony|postfix|rpc|rpcuser|named|tss|polkitd)$/ && $7 !~ /(^|\/)(nologin|false)$/ {print $1 " shell=" $7}' /etc/passwd)
    if [[ -n $e ]]; then emit Vulnerable "$e" '일반적으로 대화형 로그인이 필요 없는 계정의 쉘 확인. 승인된 역할 예외 별도 검토.'
    else emit Manual '대표 비로그인 시스템 계정에서 부적절한 쉘 미관찰.' '기타 서비스 계정의 실제 로그온 필요성 검토.'; fi
}
