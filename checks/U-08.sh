#!/usr/bin/env bash
# U-08 | 관리자 그룹에 최소한의 계정 포함 | 중요도 중 | KISA p.32
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-08 "$@"
fi
# BEGIN CHECK CODE
check_08() {
    local e
    e=$(awk -F: 'NR==FNR{if($1=="root"||$1=="wheel"||$1=="sudo"){g[$3]=$1;print $1 " gid=" $3 " supplementary=" $4}next} $4 in g {print "primary member " $1 " -> " g[$4]}' /etc/group /etc/passwd)
    emit Manual "${e:-관리 그룹 정보 없음}" 'root/wheel/sudo 및 sudo 정책의 모든 관리자 권한 부여 대상의 업무 필요성 확인.'
}
