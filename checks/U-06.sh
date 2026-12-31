#!/usr/bin/env bash
# U-06 | 사용자 계정 su 기능 제한 | 중요도 상 | KISA p.29
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-06 "$@"
fi
# BEGIN CHECK CODE
check_06() {
    if ! has su; then emit 'N/A' 'su 명령 없음.' '비표준 su 별도 확인.'; return; fi
    local p info u g m wheel e
    p=$(command -v su); info=$(stat -Lc '%u %g %a' "$p") || { emit Error 'su stat 실패' '파일 확인.'; return; }
    read -r u g m <<<"$info"
    wheel=$(awk -F: '$1=="wheel"{print $3}' /etc/group)
    e="su uid=$u gid=$g mode=$m; wheel GID=${wheel:-없음}"
    if [[ -n $wheel && $u == 0 && $g == "$wheel" ]] && mode_allowed "$m" 4750 && (( (8#$m & 8#0010) != 0 && (8#$m & 8#4000) != 0 )); then emit Good "$e" '파일 권한에 의한 wheel 제한 확인.'
    elif [[ -r /etc/pam.d/su ]] && grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_wheel\.so([[:space:]]|$)' /etc/pam.d/su; then emit Manual "$e; required/requisite pam_wheel detected" 'PAM 예외, group/deny/trust 옵션과 제어 흐름, wheel 구성 확인.'
    elif [[ -r /etc/pam.d/su ]]; then emit Vulnerable "$e; 명시적 wheel PAM 통제 미관찰" 'su 실행 권한 및 PAM 제한 확인.'
    else emit Manual "$e" 'PAM 구성 확인.'; fi
}
