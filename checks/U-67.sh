#!/usr/bin/env bash
# U-67 | 로그 디렉터리 소유자 및 권한 설정 | 중요도 중 | KISA p.171
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-67 "$@"
fi
# BEGIN CHECK CODE
check_67() {
    local d e='' n=0 bad=0 err=0 raw rc
    for d in /var/log /var/adm /var/adm/syslog; do
        [[ -d $d ]] || continue
        # Files only; ACL/special journal or application log roles need separate review.
        raw=$(timeout "$TIME_LIMIT" find "$d" -xdev -type f -printf '%U %m %p\n' 2>/dev/null |
            awk '{
              n++; o=$1;m=$2;
              # Mode bits allowed by 0644: owner 0/2/4/6; group/other 0/4 only.
              if(o!=0 || (m!~/^[0-7]+$/ || length(m)>3) || sprintf("%03d",m)!~/^[0246][04][04]$/){
                b++;if(b<=80)print
              }
            }END{printf "COUNTS=%d %d\n",n,b}')
        rc=$?
        local a b; read -r a b <<<"$(awk -F= '/^COUNTS=/{print $2}' <<<"$raw" | tail -n1)"
        n=$((n+${a:-0})); bad=$((bad+${b:-0})); ((rc)) && ((err++))
        e+="$d rc=$rc"$'\n'"$raw"$'\n'
    done
    e="로그 파일=$n; 기준 미충족=$bad; 완료 실패=$err"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" 'KISA root 소유 및 644 이하 기준에서 벗어난 로그 파일. journal/서비스 전용 계정 등 승인 예외 검토.'
    elif ((err || n==0)); then emit Manual "$e" '파일 수집 범위 및 실제 로그 저장 방식 확인.'
    else emit Good "$e" '표준 로컬 로그 파일의 소유/권한 기준 충족.'; fi
}
