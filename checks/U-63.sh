#!/usr/bin/env bash
# U-63 | sudo 명령어 접근 관리 | 중요도 중 | KISA p.159
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-63 "$@"
fi
# BEGIN CHECK CODE
check_63() {
    if ! has sudo && ! exists /etc/sudoers; then emit 'N/A' 'sudo/sudoers 미관찰.' '비표준 권한 상승 정책 확인.'; return; fi
    local f info u m n=0 bad=0 err=0 syntax='not checked' e=''
    for f in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f $f ]] || continue
        # sudo ignores dot and backup names in includedir, but permission evidence still useful.
        ((n++)); info=$(meta_for_file "$f") || { ((err++)); continue; }
        read -r u m <<<"$info"; e+="$f uid=$u mode=$m"$'\n'
        if [[ $u != 0 ]] || ! mode_allowed "$m" 640; then ((bad++)); fi
    done
    if has visudo; then
        if timeout 10 visudo -c -q >/dev/null 2>&1; then syntax=pass; else syntax=fail; fi
    fi
    if ((bad)); then emit Vulnerable "$e syntax=$syntax" 'KISA root 소유·640 이하 기준 미충족. 0440 기본값은 허용 비트 내에 있음.'
    elif ((err || n==0)) || [[ $syntax != pass ]]; then emit Manual "$e syntax=$syntax" 'sudoers 구문과 include 경로, 권한 속성 확인.'
    else emit Good "$e syntax=$syntax" '표준 sudoers 파일 소유/권한과 구문 확인. 개별 sudo 권한의 업무 필요성은 U-08 등에서 별도 검토.'; fi
}
