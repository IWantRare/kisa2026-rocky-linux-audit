#!/usr/bin/env bash
# U-64 | 주기적 보안 패치 및 벤더 권고사항 적용 | 중요도 상 | KISA p.160
# Run this file directly, or source it via Run-KisaAudit.sh.
# Direct execution uses common platform/root checks and local result persistence.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${BASH_SOURCE[0]}" in
        */*) check_dir=${BASH_SOURCE[0]%/*};;
        *) check_dir=.;;
    esac
    check_dir=$(cd -P -- "$check_dir" && pwd -P) || exit 2
    exec /bin/bash "$check_dir/../Run-KisaAudit.sh" --item U-64 "$@"
fi
# BEGIN CHECK CODE
check_64() {
    local e="실행 OS=$OS_NAME ($OS_VERSION); kernel=$(uname -r)"$'\n'"$(package_versions rocky-release kernel kernel-core openssh-server openssl glibc bash)"
    local v=''
    if has rpm; then v=$(timeout 15 rpm -qa --last 2>/dev/null | awk 'NR<=10 {print}') || v='rpm inventory failed'; e+=$'\n'"최근 RPM 설치 기록(최대 10개):"$'\n'"$v"; fi
    emit Manual "$e" 'Rocky 공식 현재 minor 릴리스 및 보안 공지/RPM backport와 비교. 이전 minor는 신규 minor 출시 후 일반 보안 업데이트가 종료될 수 있음. 오프라인 기준으로 정책/패치 이력을 확인하고 버전 업그레이드는 수행하지 않음.'
}
