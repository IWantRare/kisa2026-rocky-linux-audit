#!/usr/bin/env bash
# U-01 | root 계정 원격 접속 제한 | 중요도 상 | KISA p.12
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-01 "$@"
fi
# BEGIN CHECK CODE
check_01() {
    service "$TELNET_RE" '23'; local tel=$SERVICE_STATE te=$SERVICE_EVIDENCE
    service "$R_RE" '512|513|514'; local rs=$SERVICE_STATE re=$SERVICE_EVIDENCE
    service "$SSH_RE" '22'; local sh=$SERVICE_STATE se=$SERVICE_EVIDENCE
    if [[ $tel != absent || $rs != absent ]] || legacy_ambiguous; then
        emit Manual "SSH: $se"$'\n'"Telnet: $te"$'\n'"r-services: $re" '레거시 원격 서비스의 root 직접 접속 정책 포함 검토.'; return
    fi
    if [[ $sh == absent ]]; then emit Good "$se; Telnet/r 계열 비활성 관찰" '표준 원격터미널 서비스 미사용 기준. 비표준 포트 별도 확인.'; return; fi
    if ! ssh_config; then emit Manual "$se; sshd -T 실패" '실제 sshd 구성과 root 접속 제한을 확인.'; return; fi
    local v deny allow e
    v=$(sshval permitrootlogin); deny=$(sshval denyusers); allow=$(sshval allowusers)
    e="PermitRootLogin=${v:-unknown}; Match/비표준 Include/실행 인자 가능=$SSH_COMPLEX; AllowUsers 설정 여부=$([[ -n $allow ]] && echo yes || echo no); DenyUsers 설정 여부=$([[ -n $deny ]] && echo yes || echo no)"
    if ((SSH_COMPLEX)) || [[ $sh != present ]]; then emit Manual "$e" 'sshd Match/실행 인자/접근 조건과 유효 root 정책 확인.'
    elif [[ $v == no ]]; then emit Good "$e" '기본 sshd root 직접 접속 차단.'
    elif [[ $v =~ ^(yes|prohibit-password|without-password|forced-commands-only)$ && -z $deny$allow ]]; then emit Vulnerable "$e" 'root 직접 접속 허용 가능. 키 전용도 KISA 원칙과 구분. 업무 승인 예외는 수동 검토(설정 변경 없음).'
    else emit Manual "$e" 'root 접근 조건의 실제 효력 확인.'; fi
}
