#!/usr/bin/env bash
# U-20 | /etc/(x)inetd.conf 파일 소유자 및 권한 설정 | 중요도 상 | KISA p.46
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-20 "$@"
fi
# BEGIN CHECK CODE
check_20() {
    # File-based control is applicable if the actual config files exist.
    local f n=0 e
    for f in /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; do exists "$f" && ((n++)); done
    if ((n==0)); then
        service '^(inetd|xinetd)([.@-]|$)' ''
        e="$SERVICE_EVIDENCE"$'\n'"$(service_package_evidence inetd)"
        if [[ $SERVICE_STATE == absent ]]; then emit 'N/A' "$e"$'\n''표준 대상 설정 파일 없음.' '대상 설정 및 표준 서비스 미사용. 비표준 설정은 별도 확인.'
        else emit Manual "$e"$'\n''표준 설정 파일 없음.' '서비스 확인 불가 또는 사용 증거 존재. 실제 설정 경로 확인.'; fi
    else audit_files 600 0 no /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; fi
}
