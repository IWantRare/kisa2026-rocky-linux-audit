#!/usr/bin/env bash
# U-35 | 공유 서비스에 대한 익명 접근 제한 설정 | 중요도 상 | KISA p.70
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-35 "$@"
fi
# BEGIN CHECK CODE
check_35() {
    local e='' relevant=0 unknown=0 bad=0 v
    service "$FTP_RE" '21|990'
    e+="FTP: $SERVICE_EVIDENCE"$'\n'"$(service_package_evidence FTP)"$'\n'
    if [[ $SERVICE_STATE == present ]]; then
        ((relevant++))
        if ftp_conf; then
            v=$(kv anonymous_enable "$FTP_CONF")
            e+="vsftpd anonymous_enable=${v:-unset}"$'\n'
            [[ ${v^^} == YES ]] && ((bad++))
            [[ ${v^^} == NO ]] || ((unknown++))
        else ((unknown++)); fi
    elif [[ $SERVICE_STATE != absent ]]; then ((unknown++)); fi
    service '^(smb|smbd|nmb|nmbd|samba|winbind)([.@-]|$)' '139|445'
    e+="SMB: $SERVICE_EVIDENCE"$'\n'"$(service_package_evidence SMB)"$'\n'
    if [[ $SERVICE_STATE == present ]]; then
        ((relevant++)); ((unknown++))
        # testparm may read config includes; only extract nonsecret guest setting counts.
        if has testparm; then
            v=$(timeout 8 testparm -s -v 2>/dev/null | awk 'tolower($0)~/^[[:space:]]*guest ok[[:space:]]*=[[:space:]]*yes/{n++}END{print n+0}') || v=unknown
            e+="Samba guest-ok=yes count=$v"$'\n'
            [[ $v =~ ^[0-9]+$ ]] && ((v>0)) && ((bad++))
        fi
    elif [[ $SERVICE_STATE != absent ]]; then ((unknown++)); fi
    service "$NFS_RE" '2049'
    e+="NFS: $SERVICE_EVIDENCE"$'\n'"$(service_package_evidence NFS)"$'\n'
    if [[ $SERVICE_STATE == present ]]; then ((relevant++)); ((unknown++)); elif [[ $SERVICE_STATE != absent ]]; then ((unknown++)); fi
    if legacy_ambiguous; then ((unknown++)); fi
    if ((bad)); then emit Vulnerable "$e" '명시적 익명 FTP/SMB 게스트 허용 확인. NFS 매핑/exports 및 다른 공유 프로토콜도 검토.'
    elif ((unknown)); then emit Manual "$e" '익명 공유 유효 설정, NFS root/all_squash 및 실제 승인된 호스트, SMB 공유별 게스트 설정 확인.'
    elif ((relevant==0)); then emit 'N/A' "$e" '표준 공유 서비스 미사용 관찰.'
    else emit Good "$e" '확인된 표준 FTP 익명 접속 설정 차단. 비표준 데몬 별도 확인.'; fi
}
