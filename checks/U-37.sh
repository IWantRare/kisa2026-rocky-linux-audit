#!/usr/bin/env bash
# U-37 | crontab 설정파일 권한 설정 미흡 | 중요도 상 | KISA p.80
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-37 "$@"
fi
# BEGIN CHECK CODE
check_37() {
    service '^(crond|cron|atd)([.@-]|$)' ''
    local state=$SERVICE_STATE e=$SERVICE_EVIDENCE x info uid m n=0 bad=0 err=0
    local -a files=(/etc/crontab /etc/anacrontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/at/* /var/spool/cron/atjobs/*)
    for x in "${files[@]}"; do
        [[ -f $x ]] || continue; ((n++))
        info=$(meta_for_file "$x") || { ((err++)); continue; }; read -r uid m <<<"$info"
        # KISA: cron/at config files mode 640 or less; executable scheduled scripts
        # use owner execute as required, preserving distinction.
        local allowed=640
        case "$x" in /etc/cron.hourly/*|/etc/cron.daily/*|/etc/cron.weekly/*|/etc/cron.monthly/*) allowed=750;; esac
        if [[ $uid != 0 ]] || ! mode_allowed "$m" "$allowed"; then ((bad++)); e+=$'\n'"$x uid=$uid mode=$m max=$allowed"; fi
    done
    for x in crontab at; do
        if has "$x"; then
            local b; b=$(command -v "$x"); info=$(meta_for_file "$b") || { ((err++)); continue; }
            read -r uid m <<<"$info"; e+=$'\n'"$b uid=$uid mode=$m"
            if [[ $uid != 0 ]] || ! mode_allowed "$m" 750; then ((bad++)); fi
        fi
    done
    e+=$'\n'"파일 수=$n; 위반=$bad; 오류=$err"
    if ((bad)); then emit Vulnerable "$e" 'KISA 일반 사용자 실행 제한 및 cron/at 설정 파일 권한 기준 미충족. allow/deny와 운영 예외 확인.'
    elif [[ $state == absent ]] && ((n==0)); then emit 'N/A' "$e" '대상 cron/at 서비스 및 설정 미관찰.'
    else emit Manual "$e" '개별 사용자 crontab/spool, allow/deny의 유효 정책 및 스케줄러 필요성 확인.'; fi
}
