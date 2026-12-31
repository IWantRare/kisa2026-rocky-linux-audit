#!/usr/bin/env bash
# U-26 | /dev에 존재하지 않는 device 파일 점검 | 중요도 상 | KISA p.53
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-26 "$@"
fi
# BEGIN CHECK CODE
check_26() {
    local e rc
    e=$(timeout "$TIME_LIMIT" find /dev -xdev \( -path /dev/shm -o -path /dev/mqueue \) -prune -o -type f -ls 2>/dev/null | awk 'NR<=80{print} END{print "MATCH_COUNT=" NR}')
    rc=$?
    if ((rc)); then emit Manual "$e" '/dev 탐색 실패 또는 시간 제한.'
    elif [[ $e == 'MATCH_COUNT=0' ]]; then emit Good "$e" '/dev의 일반 파일 미관찰(/dev/shm, /dev/mqueue 제외).'
    else emit Manual "$e" '정상 생성 파일과 불필요한 비장치 파일 구분.'; fi
}
