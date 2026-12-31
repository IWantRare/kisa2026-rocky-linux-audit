#!/usr/bin/env bash
# U-55 | FTP 계정 Shell 제한 | 중요도 중 | KISA p.134
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-55 "$@"
fi
# BEGIN CHECK CODE
check_55() {
    # KISA p.134: the local FTP default account is relevant even without a daemon.
    local candidates name shell bad=0 e state
    if ! candidates=$(ftp_default_accounts); then emit Error '로컬 FTP 계정 정보 수집 실패.' 'passwd 파일 확인.'; return 0; fi
    service "$FTP_RE" '21|990'
    state=$SERVICE_STATE; e="$SERVICE_EVIDENCE"$'\n'"$(service_package_evidence FTP)"
    if [[ -n $candidates ]]; then
        while IFS=: read -r name shell; do
            e+=$'\n'"$name shell=${shell:-unset}"
            case "$shell" in /sbin/nologin|/usr/sbin/nologin|/bin/false|/usr/bin/false) ;; *) ((bad++));; esac
        done <<<"$candidates"
        if ((bad)); then emit Vulnerable "$e" 'FTP 기본 로컬 계정에 비로그인 Shell 미설정.'; return 0; fi
        if [[ $state == absent ]] && ! legacy_ambiguous; then
            emit Good "$e" 'FTP 기본 로컬 계정의 false/nologin 확인. 표준 FTP 서버 미사용.'; return 0
        fi
        emit Manual "$e" 'FTP 기본 로컬 계정의 false/nologin 확인. 실제 FTP 사용자/가상 계정 또는 비표준 활성 경로 확인.'; return 0
    fi
    if [[ $state == absent ]] && ! legacy_ambiguous; then emit 'N/A' "$e" '기본 FTP 로컬 계정 없음 및 표준 FTP 서비스 미사용.'
    else emit Manual "$e" '기본 FTP 로컬 계정 없음. 실제 FTP 기본/가상 계정 및 활성 상태 확인.'; fi
}
