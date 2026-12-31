#!/usr/bin/env bash
# U-65 | NTP 및 시각 동기화 설정 | 중요도 중 | KISA p.164
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-65 "$@"
fi
# BEGIN CHECK CODE
check_65() {
    local e='' sync='' tracking='' zone='' sources=''; service '^(chronyd|ntpd|systemd-timesyncd)([.@-]|$)' '123'
    local state=$SERVICE_STATE; e="$SERVICE_EVIDENCE"
    if has timedatectl; then
        sync=$(timeout 8 timedatectl show -p NTPSynchronized --value 2>/dev/null) || sync=''
        zone=$(timeout 8 timedatectl show -p Timezone --value 2>/dev/null) || zone=''
        e+=$'\n'"NTPSynchronized=${sync:-unknown}; timezone=${zone:-unknown}"
    fi
    if has chronyc; then
        tracking=$(timeout 5 chronyc -n tracking 2>/dev/null | awk -F: '/^Leap status/{v=$2;gsub(/^[[:space:]]+|[[:space:]]+$/,"",v);print v}') || tracking=''
        e+=$'\n'"chrony leap status=${tracking:-unknown}"
        if sources=$(timeout 5 chronyc -n sources 2>/dev/null); then
            e+=$'\n'"chrony sources (selected=*):"$'\n'"$sources"
        else e+=$'\n'"chrony sources unavailable"; fi
    fi
    if [[ $state == absent && $sync == no ]]; then emit Vulnerable "$e" '표준 시각 동기화 서비스를 사용하지 않고 동기화되지 않은 상태. 가상화 환경의 별도 승인 통제 확인.'
    elif [[ $sync == yes || $tracking == Normal ]]; then emit Manual "$e" '현재 동기화 증거 존재. 승인 NTP 서버·정책 및 폐쇄망/가상화 시간 동기화 방식 확인.'
    else emit Manual "$e" '시간 동기화 상태/서비스 및 기관 시간원 설정 확인.'; fi
}
