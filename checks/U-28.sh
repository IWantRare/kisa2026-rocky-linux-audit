#!/usr/bin/env bash
# U-28 | 접속 IP 및 포트 제한 | 중요도 상 | KISA p.56
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-28 "$@"
fi
# BEGIN CHECK CODE
check_28() {
    local e='' v
    if has firewall-cmd && has systemctl && systemctl is-active --quiet firewalld.service; then
        v=$(timeout 10 firewall-cmd --state 2>/dev/null) && e+="firewalld=$v"$'\n' || e+='firewalld 상태 확인 불가/미실행'$'\n'
        if [[ $v == running ]]; then
            v=$(timeout 10 firewall-cmd --get-active-zones 2>/dev/null) && e+="active zones: $v"$'\n'
        fi
    fi
    # Limit to rule summary. Never flush/load rules.
    if has nft; then v=$(timeout 10 nft list tables 2>/dev/null) && e+="nftables tables: ${v:-none}"$'\n'; fi
    if has iptables && [[ -s /proc/net/ip_tables_names ]]; then v=$(timeout 10 iptables -S 2>/dev/null | awk '/^-P /{print}') && e+="IPv4 chain policies: ${v:-none}"$'\n'; fi
    for v in /etc/hosts.allow /etc/hosts.deny; do [[ -r $v ]] && e+="$v active lines=$(awk '!/^[[:space:]]*(#|$)/ {n++}END{print n+0}' "$v")"$'\n'; done
    emit Manual "${e:-방화벽 데이터 미수집}" 'firewalld zone/rich rule, nftables/IPv6, 실제 listening 포트, SSH/서비스별 허용 IP와 네트워크 방화벽을 기관 승인 목록과 대조. TCP Wrappers 파일 존재만으로 양호 처리하지 않음.'
}
