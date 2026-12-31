#!/usr/bin/env bash
# U-44 | tftp, talk 서비스 비활성화 | 중요도 상 | KISA p.102
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-44 "$@"
fi
# BEGIN CHECK CODE
check_44() { service_check '^(tftp|tftpd|in.tftpd|talk|talkd|ntalk|ntalkd|in.talkd|in.ntalkd)([.@-]|$)' '69|517|518' banned 'TFTP/Talk/NTalk' yes; }
