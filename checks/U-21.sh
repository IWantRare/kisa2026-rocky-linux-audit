#!/usr/bin/env bash
# U-21 | /etc/(r)syslog.conf 파일 소유자 및 권한 설정 | 중요도 상 | KISA p.48
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-21 "$@"
fi
# BEGIN CHECK CODE
check_21() {
    local owners='0' id user
    for user in bin sys; do id=$(awk -F: -v u="$user" '$1==u {print $3;exit}' /etc/passwd); [[ -n $id ]] && owners+=",$id"; done
    audit_files 640 "$owners" no /etc/syslog.conf /etc/rsyslog.conf /etc/rsyslog.d/*.conf
}
