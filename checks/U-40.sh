#!/usr/bin/env bash
# U-40 | NFS 접근 통제 | 중요도 상 | KISA p.89
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-40 "$@"
fi
# BEGIN CHECK CODE
check_40() {
    applicable "$NFS_RE" '2049' NFS || return 0
    local e=$SERVICE_EVIDENCE f info ow m n=0 bad=0 wide=0
    for f in /etc/exports /etc/exports.d/*.exports; do
        [[ -f $f ]] || continue; ((n++))
        info=$(meta_for_file "$f") || { e+=$'\n'"$f stat error"; continue; }
        read -r ow m <<<"$info"
        e+=$'\n'"$f uid=$ow mode=$m"
        if [[ $ow != 0 ]] || ! mode_allowed "$m" 644; then ((bad++)); fi
        # Count bare/all clients, including wildcard/0.0.0.0/0; do not expose client addresses.
        local c
        c=$(awk '!/^[[:space:]]*#/ {sub(/#.*/,"");for(i=2;i<=NF;i++) if($i~/^(\*|0\.0\.0\.0\/0|::\/0)(\(|$)/ || $i~/^\(/) n++}END{print n+0}' "$f")
        ((wide+=c))
    done
    e+=$'\n'"export config files=$n; unrestricted candidate entries=$wide"
    if ((bad || wide)); then emit Vulnerable "$e" 'NFS 설정 파일 권한 또는 모든 호스트 허용 후보 확인. 실제 export 및 기관 허용 목록 대조.'
    else emit Manual "$e" 'exportfs -v와 실제 클라이언트 범위, root_squash 및 접근 권한, include/네트워크 예외를 검토.'; fi
}
