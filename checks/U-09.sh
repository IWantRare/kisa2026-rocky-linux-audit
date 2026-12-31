#!/usr/bin/env bash
# U-09 | 계정이 존재하지 않는 GID 금지 | 중요도 하 | KISA p.33
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-09 "$@"
fi
# BEGIN CHECK CODE
check_09() {
    local e
    e=$(awk -F: 'NR==FNR{primary[$4]=1;next}{g[$3]=1;if(!($3 in primary)&&$4=="")print "no local member: " $1 " gid=" $3}
       END{for(i in primary)if(!(i in g))print "missing local primary GID: "i}' /etc/passwd /etc/group)
    emit Manual "${e:-로컬 비어 있는 그룹/미등록 기본 GID 미관찰}" '비어 있는 시스템 그룹은 정상일 수 있으므로 설치 패키지와 운영 필요성 확인.'
}
