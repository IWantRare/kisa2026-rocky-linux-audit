# Shared report and command-line runner.
usage() {
    cat <<'HELP'
KISA 2026 Rocky Linux audit (diagnostic only)
사용:
  sudo bash KISA2026_RockyLinux_Audit.sh
  sudo bash KISA2026_RockyLinux_Audit.sh --item U-01
  sudo bash KISA2026_RockyLinux_Audit.sh --item U-01,U-02,U-03 --output-dir /root/kisa-results
  sudo bash KISA2026_RockyLinux_Audit.sh --scan-timeout 300
  bash KISA2026_RockyLinux_Audit.sh --list
  bash KISA2026_RockyLinux_Audit.sh --self-test
  sudo bash Run-KisaAudit.sh                  # modular runner
  sudo bash checks/U-01.sh                    # individual item (keep folder structure)
지원: 부팅된 Rocky Linux 8/9/10 (로컬 호스트). Linux/UNIX KISA 2026 확장 적용.
기본 결과: ./results/KISA2026_<HOST>_<VERSION>_<TIME>_<RANDOM>/
  KISA2026_result.txt / KISA2026_summary.tsv / items/U-01.txt ... U-67.txt
Good=양호, Vulnerable=취약, Manual=수동 확인, N/A=해당 없음, Error=수집 오류.
Manual/N/A/Error는 양호에 포함하지 않음. 운영 정책 예외는 별도 승인.
주의: root 계정 로그인, PAM, 서비스, 방화벽, 패키지 및 OS 버전을 변경하지 않음.
      기존 마이너 버전에서의 보안 패치 지원 및 실제 최신성은 U-64 수동 검증.
      파일 스캔은 로컬 디스크에서 시간이 걸릴 수 있음.
      진단 결과에는 내부 서버·계정·경로 정보가 포함될 수 있으므로 사내 보안 규정에 따라 관리.
HELP
}
structure_test() {
    local i id fn
    for ((i=1;i<=67;i++)); do
        printf -v id 'U-%02d' "$i"; printf -v fn 'check_%02d' "$i"
        [[ -n ${TITLE[$id]:-} && -n ${SEVERITY[$id]:-} && -n ${PAGE[$id]:-} ]] || return 1
        declare -F "$fn" >/dev/null || return 1
    done
    [[ ${#TITLE[@]} == 67 && ${#PAGE[@]} == 67 && ${#SEVERITY[@]} == 67 ]]
}
self_test() (
    set -e
    structure_test
    mode_allowed 644 644
    mode_allowed 440 640
    mode_allowed 0 400
    ! mode_allowed 644 640
    ! mode_allowed 4755 755
    ! mode_allowed 600 400
    [[ $(dec 08) == 8 && $(dec -1) == -1 && $(dec 090) == 90 ]]
    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    printf '%s\n' '# deny = 99' 'deny = 5' 'deny = 10' > "$tmp/conf"
    [[ $(kv deny "$tmp/conf") == 10 ]]
    printf '%s\n' '# password requisite pam_pwquality.so minlen=3' 'password requisite pam_pwquality.so minlen=12 enforce_for_root' > "$tmp/pam"
    [[ $(pamopt "$tmp/pam" pam_pwquality.so minlen) == 12 ]]
    [[ $(pamopt "$tmp/pam" pam_pwquality.so enforce_for_root) == '<flag>' ]]
    [[ $(pamlines "$tmp/pam" pam_pwquality.so password | wc -l) == 1 ]]
    UNIT_OK=1; SOCK_OK=1; PS_OK=1
    UNITS='sshd.service loaded active running SSH'; UNIT_FILES='sshd.service enabled enabled'
    PROCS='sshd'; SOCKETS='tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'
    service "$SSH_RE" 22; [[ $SERVICE_STATE == present ]]
    service "$TELNET_RE" 23; [[ $SERVICE_STATE == absent ]]
    SOCKETS='tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:*'; service "$TELNET_RE" 23; [[ $SERVICE_STATE == candidate ]]
    SOCK_OK=0; UNIT_OK=0; PS_OK=0; service "$TELNET_RE" 23; [[ $SERVICE_STATE == unknown ]]
    # Synthetic probe + result persistence, no real system probe.
    REPORT_DIR="$tmp/report"; mkdir -p "$REPORT_DIR/items"
    HOST=fixture; OS_NAME=Rocky; OS_VERSION=9.4
    : > "$REPORT_DIR/KISA2026_result.txt"; : > "$REPORT_DIR/KISA2026_summary.tsv"
    check_01() { emit Manual "synthetic evidence" "synthetic review"; }
    run_one U-01 >/dev/null
    grep -q '^STATUS=Manual$' "$REPORT_DIR/items/U-01.txt"
    grep -q 'synthetic evidence' "$REPORT_DIR/KISA2026_result.txt"
    grep -q $'^U-01\tManual\t' "$REPORT_DIR/KISA2026_summary.tsv"
    # Regression: an applicability gate can emit a final N/A or Manual result
    # while returning false to skip service-specific probes. Verify the saved
    # result, not only the helper function. No live service/config probe.
    local id state expected port
    service_package_evidence() { printf '%s\n' 'synthetic package inventory'; }
    ftp_default_accounts() { :; }
    local -a gated=(U-40 U-45 U-46 U-47 U-48 U-49 U-50 U-51 U-53 U-54 U-55 U-56 U-57 U-59 U-60 U-61)
    for state in absent unknown candidate legacy; do
        for id in "${gated[@]}"; do
            UNIT_OK=1; SOCK_OK=1; PS_OK=1
            UNITS=''; UNIT_FILES=''; PROCS=''; SOCKETS=''
            expected=Manual
            case $state in
                absent) expected=N/A; [[ $id != U-54 ]] || expected=Good;;
                unknown) UNIT_OK=0; SOCK_OK=0; PS_OK=0;;
                candidate)
                    case $id in
                        U-40) port=2049;;
                        U-45|U-46|U-47|U-48) port=25;;
                        U-49|U-50|U-51) port=53;;
                        U-53|U-54|U-55|U-56|U-57) port=21;;
                        U-59|U-60|U-61) port=161;;
                    esac
                    SOCKETS="tcp LISTEN 0 128 0.0.0.0:$port 0.0.0.0:*";;
                legacy)
                    # Legacy activation ambiguity matters for FTP checks only.
                    case $id in U-53|U-54|U-55|U-56|U-57) ;; *) continue;; esac
                    UNITS='xinetd.service loaded active running Xinetd';;
            esac
            : > "$REPORT_DIR/KISA2026_result.txt"
            : > "$REPORT_DIR/KISA2026_summary.tsv"
            if ! run_one "$id" >/dev/null || ! grep -Fxq "STATUS=$expected" "$REPORT_DIR/items/$id.txt" ||
               ! grep -Fq "$id"$'\t'"$expected"$'\t' "$REPORT_DIR/KISA2026_summary.tsv" ||
               ! grep -Fq "STATUS=$expected" "$REPORT_DIR/KISA2026_result.txt"; then
                printf 'FAIL: %s state=%s must persist %s (got %s)\n' "$id" "$state" "$expected" "$(grep '^STATUS=' "$REPORT_DIR/items/$id.txt" || :)" >&2
                return 1
            fi
        done
    done
    # Rocky 8.8 regression: hostname's NIS domain initializer is not an NIS daemon.
    # Exercise actual U-43 and the persisted report, with synthetic inventories.
    local nis_case
    for nis_case in helper_only active_ypserv enabled_ypbind process_ypbind rpc_update nisplus no_daemons partial_inventory; do
        UNIT_OK=1; SOCK_OK=1; PS_OK=1
        UNITS='nis-domainname.service loaded active exited Set NIS domain'
        UNIT_FILES='nis-domainname.service enabled enabled'
        PROCS=''; SOCKETS=''
        expected=Vulnerable
        case $nis_case in
            helper_only) expected=Good;;
            active_ypserv) UNITS+=$'\nypserv.service loaded active running NIS server';;
            enabled_ypbind) UNIT_FILES+=$'\nypbind.service enabled enabled';;
            process_ypbind) PROCS='ypbind';;
            rpc_update) PROCS='rpc.ypupdated';;
            nisplus) PROCS='rpc.nisd';;
            no_daemons) UNITS=''; UNIT_FILES=''; expected=Good;;
            partial_inventory) PS_OK=0; expected=Manual;;
        esac
        : > "$REPORT_DIR/KISA2026_result.txt"
        : > "$REPORT_DIR/KISA2026_summary.tsv"
        if ! run_one U-43 >/dev/null || ! grep -Fxq "STATUS=$expected" "$REPORT_DIR/items/U-43.txt" ||
           ! grep -Fq "U-43"$'\t'"$expected"$'\t' "$REPORT_DIR/KISA2026_summary.tsv"; then
            printf 'FAIL: U-43 %s must persist %s (got %s)\n' "$nis_case" "$expected" "$(grep '^STATUS=' "$REPORT_DIR/items/U-43.txt" || :)" >&2
            return 1
        fi
    done
    printf '%s\n' 'PASS: U-43 helper-only, actual daemons, enabled units, NIS+, absent and partial inventory (8 cases).'
    # DNS helper is not a resolver daemon.
    UNIT_OK=1; SOCK_OK=1; PS_OK=1
    UNITS='unbound-anchor.service loaded active exited trust anchor'
    UNIT_FILES='unbound-anchor.service enabled enabled'
    PROCS='unbound-anchor'; SOCKETS=''
    service "$DNS_RE" 53; [[ $SERVICE_STATE == absent ]]
    if ! run_one U-49 >/dev/null || ! grep -Fxq 'STATUS=N/A' "$REPORT_DIR/items/U-49.txt"; then return 1; fi
    PROCS='unbound'; service "$DNS_RE" 53; [[ $SERVICE_STATE == present ]]
    # FTP local-account shell control is independent of daemon applicability.
    local ftp_case ftp_fixture
    for ftp_case in absent safe unsafe empty safe_candidate safe_legacy unknown; do
        UNIT_OK=1; SOCK_OK=1; PS_OK=1
        UNITS=''; UNIT_FILES=''; PROCS=''; SOCKETS=''; ftp_fixture=''
        case $ftp_case in
            absent) expected=N/A;;
            safe) ftp_fixture='ftp:/sbin/nologin'; expected=Good;;
            unsafe) ftp_fixture='ftp:/bin/bash'; expected=Vulnerable;;
            empty) ftp_fixture='ftp:'; expected=Vulnerable;;
            safe_candidate) ftp_fixture='ftp:/usr/bin/false'; SOCKETS='tcp LISTEN 0 128 0.0.0.0:21 0.0.0.0:*'; expected=Manual;;
            safe_legacy) ftp_fixture='ftp:/sbin/nologin'; UNITS='xinetd.service loaded active running Xinetd'; expected=Manual;;
            unknown) PS_OK=0; ftp_fixture='ftp:/sbin/nologin'; expected=Manual;;
        esac
        ftp_default_accounts() { printf '%s' "$ftp_fixture"; }
        if ! run_one U-55 >/dev/null || ! grep -Fxq "STATUS=$expected" "$REPORT_DIR/items/U-55.txt"; then
            printf 'FAIL: U-55 fixture %s expected %s\n' "$ftp_case" "$expected" >&2; return 1
        fi
    done
    # Account evidence redacts all password fields.
    printf '%s\n' 'alpha:x:1000:1000::/home/alpha:/bin/bash' 'beta:x:1001:1001::/home/beta:/sbin/nologin' 'gamma:x:1002:1002::/home/gamma:/bin/false' > "$tmp/passwd"
    printf '%s\n' 'alpha:fixture_secret_hash:::::::' 'beta:!fixture_secret_hash:::::::' 'gamma::::::::' > "$tmp/shadow"
    local inventory
    inventory=$(account_inventory "$tmp/passwd" "$tmp/shadow")
    [[ "$inventory" != *fixture_secret_hash* ]]
    grep -Eq '^alpha .*password=PS$' <<<"$inventory"
    grep -Eq '^beta .*password=LK$' <<<"$inventory"
    grep -Eq '^gamma .*password=NP$' <<<"$inventory"
    safe_umask 022; safe_umask 027; safe_umask 077; ! safe_umask 002; ! safe_umask 020
    # Mount and RPM fixture probes are isolated from live system state.
    if ! (
        findmnt() { printf '%s\n' '/ xfs' '/boot xfs' '/sys/fs/fuse/connections fusectl' '/proc proc' '/run tmpfs'; }
        timeout() { shift; [[ $1 == find && ( $2 == / || $2 == /boot ) ]]; }
        if ! local_scan fixture -nouser -o -nogroup; then exit 1; fi
        [[ $SCAN_COMPLETE == 1 && $SCAN_COUNT == 0 ]] || exit 1
        [[ $SCAN_EVIDENCE == *'excluded virtual mount: /sys/fs/fuse/connections (fusectl)'* ]] || exit 1
        findmnt() { printf '%s\n' '/ xfs' '/data mysteryfs'; }
        if local_scan fixture -nouser; then exit 1; fi
        [[ $SCAN_COMPLETE == 0 && $SCAN_EVIDENCE == *'unscanned unsupported filesystem: /data'* ]] || exit 1
        findmnt() { printf '%s\n' '/ xfs'; }
        timeout() { return 124; }
        if local_scan fixture -nouser; then exit 1; fi
        [[ $SCAN_COMPLETE == 0 && $SCAN_EVIDENCE == *'rc=124'* ]] || exit 1
        findmnt() { printf '%s\n' '/boot xfs'; }
        timeout() { return 0; }
        if local_scan fixture -nouser; then exit 1; fi
        [[ $SCAN_EVIDENCE == *'root filesystem absent'* ]] || exit 1
        # Exercise actual find output path handling on a temporary fixture.
        mkdir -p "$tmp/scan"
        printf 'fixture' > "$tmp/scan/a file"
        findmnt() { printf '%s\n' '/ xfs'; }
        timeout() { shift; [[ $1 == find ]] || return 2; shift 2; command find "$tmp/scan" "$@"; }
        local SCAN_PATHS_FILE="$tmp/paths" got
        : > "$SCAN_PATHS_FILE"
        if ! local_scan fixture -type f; then exit 1; fi
        [[ $SCAN_COUNT == 1 && $SCAN_COMPLETE == 1 ]] || exit 1
        IFS= read -r -d '' got < "$SCAN_PATHS_FILE" || exit 1
        [[ $got == "$tmp/scan/a file" ]] || exit 1
        rpm() { :; }
        stat() { printf '%s\n' '4755 root:root'; }
        timeout() { printf '%s\t%s\t%s\n' '/fixture/a file' '0104755' 'root:root'; }
        rpm_special_baseline '/fixture/a file'
        [[ $RPM_SPECIAL_RESULT == match ]] || exit 1
        stat() { printf '%s\n' '4750 root:root'; }
        rpm_special_baseline '/fixture/a file'
        [[ $RPM_SPECIAL_RESULT == mismatch ]] || exit 1
        timeout() { return 1; }
        rpm_special_baseline '/fixture/a file'
        [[ $RPM_SPECIAL_RESULT == unknown ]] || exit 1
    ); then printf '%s\n' 'FAIL: mount/RPM fixture' >&2; return 1; fi
    printf '%s\n' 'PASS: DNS helper, 7 FTP account cases, account redaction, umask, mount coverage/timeouts/path capture and RPM metadata fixtures.'
    # A genuine unexpected nonzero exit must remain Error.
    check_01() { emit Good "synthetic evidence" "synthetic review"; return 7; }
    run_one U-01 >/dev/null || return 1
    grep -Fxq 'STATUS=Error' "$REPORT_DIR/items/U-01.txt"
    grep -Fq 'Probe failed (exit=7)' "$REPORT_DIR/items/U-01.txt"
    printf '%s\n' 'PASS: 53 applicability-gate cases (16 absent, 16 unknown, 16 candidate, 5 legacy) and genuine probe failure.'
    printf '%s\n' 'PASS: 67 check functions, 67 unique metadata entries, mode/decimal/PAM/config parsing, service-state synthetic cases and report output.'
    printf '%s\n' 'NOTE: syntax/fixture checks only; Rocky 8/9/10 native VM runtime verification is separate.'
)
os_value() {
    awk -F= -v k="$1" '$1==k {s=substr($0,index($0,"=")+1);gsub(/^["\047]|["\047]$/,"",s);print s;exit}' /etc/os-release
}
run_one() {
    local id=$1 fn="check_${1#U-}" raw file status rc
    raw="$REPORT_DIR/.probe-${id}.tmp"
    file="$REPORT_DIR/items/${id}.txt"
    # Run each item in its own shell; no cross-item shell state mutation.
    ( "$fn" ) >"$raw" 2>/dev/null
    rc=$?
    status=$(awk -F= '/^STATUS=/{print $2}' "$raw")
    if ((rc != 0)) || [[ ! $status =~ ^(Good|Vulnerable|Manual|N/A|Error)$ ]]; then
        status=Error
        printf 'STATUS=Error\nEVIDENCE:\nProbe failed (exit=%s); output omitted.\nREVIEW:\n권한, 명령 및 OS 구성 확인 후 재점검.\n' "$rc" >"$raw"
    fi
    {
        printf 'KISA 2026 UNIX | Rocky Linux diagnosis v%s\n' "$VERSION"
        printf 'HOST=%s\nOS=%s %s\nTIME=%s\n' "$HOST" "$OS_NAME" "$OS_VERSION" "$(date -Is)"
        printf 'ID=%s\nITEM=%s\nSEVERITY=%s\nKISA_PAGE=%s\n' "$id" "${TITLE[$id]}" "${SEVERITY[$id]}" "${PAGE[$id]}"
        cat -- "$raw"
    } >"$file" || return 1
    rm -f -- "$raw"
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$status" "${SEVERITY[$id]}" "${PAGE[$id]}" "${TITLE[$id]}" >> "$REPORT_DIR/KISA2026_summary.tsv"
    {
        printf '\n========== %s | %s | %s | p.%s ==========\n' "$id" "$status" "${TITLE[$id]}" "${PAGE[$id]}"
        # Include just decision/evidence/review from item record.
        sed -n '/^STATUS=/,$p' "$file"
    } >> "$REPORT_DIR/KISA2026_result.txt"
    printf '[%s] %-10s %s\n' "$id" "$status" "${TITLE[$id]}"
    return 0
}
main() {
    local arg id i osid major base stamp
    local -A want=()
    while (($#)); do
        case "$1" in
            --help|-h) usage; return 0;;
            --list) for ((i=1;i<=67;i++)); do printf -v id 'U-%02d' "$i"; printf '%s  p.%-3s [%s] %s\n' "$id" "${PAGE[$id]}" "${SEVERITY[$id]}" "${TITLE[$id]}"; done; return 0;;
            --self-test) self_test; return $?;;
            --item|-i)
                (($#>=2)) || { printf '%s\n' '--item requires U-01 ... U-67' >&2; return 2; }
                IFS=, read -r -a args <<<"$2"
                for arg in "${args[@]}"; do
                    arg=${arg^^}
                    [[ $arg =~ ^U-[0-9]{2}$ && -n ${TITLE[$arg]:-} ]] || { printf 'Unknown item: %s\n' "$arg" >&2; return 2; }
                    want[$arg]=1
                done
                [[ -n $2 ]] || return 2
                shift 2;;
            --output-dir|-o) (($#>=2)) && [[ -n $2 ]] || return 2; OUTPUT_BASE=$2; shift 2;;
            --scan-timeout) (($#>=2)) && [[ $2 =~ ^[0-9]{1,4}$ ]] && ((10#$2>=10 && 10#$2<=3600)) || { echo '--scan-timeout: 10..3600 seconds' >&2; return 2; }; TIME_LIMIT=$((10#$2)); shift 2;;
            *) printf 'Unknown option: %s\n' "$1" >&2; usage >&2; return 2;;
        esac
    done
    structure_test || { echo 'Internal structure error.' >&2; return 2; }
    ((EUID==0)) || { echo 'root 권한으로 실행: sudo bash KISA2026_RockyLinux_Audit.sh' >&2; return 2; }
    [[ -r /etc/os-release && -r /etc/passwd && -r /etc/group ]] || { echo 'OS/account metadata unavailable.' >&2; return 2; }
    osid=$(os_value ID); OS_VERSION=$(os_value VERSION_ID); OS_NAME=$(os_value NAME)
    major=${OS_VERSION%%.*}
    [[ $osid == rocky && $OS_VERSION =~ ^(8|9|10)(\.[0-9]+)*$ && $major =~ ^(8|9|10)$ ]] || { printf '지원하지 않는 OS: %s %s. Rocky Linux 8/9/10 전용.\n' "$osid" "$OS_VERSION" >&2; return 2; }
    local pid1
    pid1=$(ps -p 1 -o comm= 2>/dev/null | tr -d '[:space:]')
    [[ $pid1 == systemd ]] || { echo '실제 부팅된 Rocky VM/서버에서 실행하십시오. offline qcow2, chroot, 비-systemd 컨테이너 미지원.' >&2; return 2; }
    if has systemd-detect-virt && systemd-detect-virt --container --quiet; then
        echo '컨테이너에서는 호스트 보안 진단을 수행하지 않습니다.' >&2; return 2
    fi
    has timeout && has stat && has awk && has find && has mktemp || { echo '필수 시스템 명령 없음.' >&2; return 2; }
    mkdir -p -- "$OUTPUT_BASE" || return 2
    base=$(cd -P -- "$OUTPUT_BASE" && pwd -P) || return 2
    local info bowner bmode
    info=$(meta_for_file "$base") || return 2; read -r bowner bmode <<<"$info"
    if [[ $bowner != 0 ]] || (( (8#$bmode & 8#022) != 0 )); then
        echo '결과 디렉터리는 root 소유 및 group/other 쓰기 차단이 필요합니다. --output-dir /root/kisa-results 사용 가능.' >&2; return 2
    fi
    HOST=$(hostname 2>/dev/null | tr -c '[:alnum:]_.-' '_' | sed 's/_$//')
    HOST=${HOST:-unknown}
    stamp=$(date +%Y%m%d_%H%M%S)
    REPORT_DIR=$(mktemp -d -- "$base/KISA2026_${HOST}_${OS_VERSION}_${stamp}_XXXXXX") || return 2
    mkdir -- "$REPORT_DIR/items" || return 2
    {
        printf 'KISA 2026 Rocky Linux diagnosis v%s\n' "$VERSION"
        printf 'HOST=%s\nOS=%s %s\nKERNEL=%s\nSTART=%s\n' "$HOST" "$OS_NAME" "$OS_VERSION" "$(uname -r)" "$(date -Is)"
        printf 'GUIDE=KISA 2026 Chapter 01, pp.12-171, U-01~U-67 (게시 2025-12-24)\n'
        printf 'SOURCE=https://www.kisa.or.kr/2060204/form?postSeq=22\n'
        printf 'BASIS=KISA UNIX/LINUX guide adapted to Rocky 8/9/10; not formal certification\n'
        printf 'SCOPE=booted host, local accounts, known standard services, supported local filesystems; no active network scans\n'
        printf 'READ_ONLY=configuration unchanged; local reports only; scan timeout per filesystem scan=%ss\n' "$TIME_LIMIT"
        printf 'LANGUAGE=Korean UTF-8\nGood=양호, Vulnerable=취약, Manual=수동확인, N/A=해당없음, Error=수집오류\n'
    } >"$REPORT_DIR/KISA2026_result.txt" || return 2
    printf 'ID\tSTATUS\tSEVERITY\tKISA_PAGE\tITEM\n' > "$REPORT_DIR/KISA2026_summary.tsv" || return 2
    snapshot
    local expected=0
    for ((i=1;i<=67;i++)); do
        printf -v id 'U-%02d' "$i"
        if ((${#want[@]})) && [[ -z ${want[$id]:-} ]]; then continue; fi
        ((expected++))
        run_one "$id" || { echo "보고서 저장 실패: $id" >&2; return 2; }
    done
    local count summary
    count=$(awk 'END{print NR-1}' "$REPORT_DIR/KISA2026_summary.tsv")
    [[ $count == "$expected" ]] || { echo "결과 항목 수 불일치" >&2; return 2; }
    summary=$(awk -F'\t' 'NR>1{n[$2]++}END{printf "Good=%d | Vulnerable=%d | Manual=%d | N/A=%d | Error=%d",n["Good"],n["Vulnerable"],n["Manual"],n["N/A"],n["Error"]}' "$REPORT_DIR/KISA2026_summary.tsv")
    printf '\nEND=%s\nTOTAL=%s\n%s\n' "$(date -Is)" "$count" "$summary" >>"$REPORT_DIR/KISA2026_result.txt"
    printf '\n%s\nTOTAL=%s\n결과: %s\n' "$summary" "$count" "$REPORT_DIR"
    # Completed audit is not a compliance pass. Error status requires follow-up.
    return 0
}
