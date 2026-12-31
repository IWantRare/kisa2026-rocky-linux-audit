#!/usr/bin/env bash
# U-62 | 로그인 시 경고 메시지 설정 | 중요도 하 | KISA p.150
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-62 "$@"
fi
# BEGIN CHECK CODE
check_62() {
    local f e='' n=0
    for f in /etc/issue /etc/issue.net /etc/motd; do
        if [[ -s $f ]]; then ((n++)); e+="$f nonempty=yes"$'\n'; else e+="$f empty/missing"$'\n'; fi
    done
    service "$SSH_RE" '22'
    local state=$SERVICE_STATE v
    if [[ $state == present ]] && ssh_config; then
        v=$(sshval banner); e+="SSH Banner=${v:-unknown}; complex=$SSH_COMPLEX"$'\n'
        if [[ $v == none && $SSH_COMPLEX == 0 ]]; then emit Vulnerable "$e" '표준 SSH 경고 배너 비설정 확인. 로그인 전 경고 필요.'; return; fi
    fi
    if ((n==0)) && [[ $state == absent ]]; then emit Vulnerable "$e" '표준 로그인 경고 메시지 파일 미설정.'
    else emit Manual "$e" '실제 비인가 접근 금지/법적 고지 문구, SSH 및 활성 Telnet/FTP/SMTP/DNS 배너의 적용과 취약 정보 미노출 확인.'; fi
}
