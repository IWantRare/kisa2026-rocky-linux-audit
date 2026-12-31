#!/usr/bin/env bash
# U-66 | 정책에 따른 시스템 로깅 설정 | 중요도 중 | KISA p.166
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-66 "$@"
fi
# BEGIN CHECK CODE
check_66() {
    local e='' v f
    service '^(rsyslogd|rsyslog|syslog-ng|syslog|systemd-journald)([.@-]|$)' ''
    local state=$SERVICE_STATE; e=$SERVICE_EVIDENCE
    for f in /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
        [[ -r $f && -f $f ]] || continue
        v=$(awk '!/^[[:space:]]*(#|$)/{n++}END{print n+0}' "$f"); e+=$'\n'"$f active lines=$v"
    done
    for f in /var/log/messages /var/log/secure /var/log/audit/audit.log /var/log/journal; do
        if exists "$f"; then
            v=$(stat -Lc '%F; %s bytes; modified=%y' -- "$f" 2>/dev/null) || v='metadata unavailable'
            e+=$'\n'"$f: $v"
        else e+=$'\n'"$f: absent"; fi
    done
    emit Manual "$e" '기관 정책에 필요한 인증/시스템/보안 로그 종류, 저장 기간, 영속성, 중앙 전송·감사 및 실제 기록 여부 확인. 로그 내용 자체는 저장하지 않음.'
}
