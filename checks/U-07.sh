#!/usr/bin/env bash
# U-07 | 불필요한 계정 제거 | 중요도 하 | KISA p.31
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-07 "$@"
fi
# BEGIN CHECK CODE
check_07() {
    local e
    if ! e=$(account_inventory); then emit Error '로컬 계정 목록을 읽지 못함.' '권한 및 계정 DB 확인.'; return 0; fi
    emit Manual "$e" '로컬 계정과 비밀번호 상태(PS=설정, LK=잠금, NP=미설정)를 확인. 잠금이 모든 인증수단 차단을 보장하지 않으며, 계정의 업무 필요성은 담당자 확인. 비밀번호 해시 미기록.'
}
