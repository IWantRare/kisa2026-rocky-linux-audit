#!/usr/bin/env bash
# KISA2026 Rocky Linux read-only assessment v1.2.0
# Independent implementation from KISA 2026 guide, Chapter 01, pp.12-171.
# https://www.kisa.or.kr/2060204/form?postSeq=22
# No remediation, package installation, network scanning or configuration changes.
set +x
set -o pipefail
export LC_ALL=C
ORIGINAL_UMASK=$(umask)
ORIGINAL_PATH=$PATH
# Use known system search paths for audit commands; report original PATH separately.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
VERSION=1.2.0
TIME_LIMIT=180
OUTPUT_BASE="$PWD/results"
SELECTED=()
# Shared runtime and KISA metadata; the standalone script is generated from modules.
declare -A TITLE PAGE SEVERITY
TITLE[U-01]='root 계정 원격 접속 제한'; SEVERITY[U-01]='상'; PAGE[U-01]=12
TITLE[U-02]='비밀번호 관리정책 설정'; SEVERITY[U-02]='상'; PAGE[U-02]=15
TITLE[U-03]='계정 잠금 임계값 설정'; SEVERITY[U-03]='상'; PAGE[U-03]=21
TITLE[U-04]='비밀번호 파일 보호'; SEVERITY[U-04]='상'; PAGE[U-04]=25
TITLE[U-05]='root 이외의 UID가 ‘0’ 금지'; SEVERITY[U-05]='상'; PAGE[U-05]=27
TITLE[U-06]='사용자 계정 su 기능 제한'; SEVERITY[U-06]='상'; PAGE[U-06]=29
TITLE[U-07]='불필요한 계정 제거'; SEVERITY[U-07]='하'; PAGE[U-07]=31
TITLE[U-08]='관리자 그룹에 최소한의 계정 포함'; SEVERITY[U-08]='중'; PAGE[U-08]=32
TITLE[U-09]='계정이 존재하지 않는 GID 금지'; SEVERITY[U-09]='하'; PAGE[U-09]=33
TITLE[U-10]='동일한 UID 금지'; SEVERITY[U-10]='중'; PAGE[U-10]=34
TITLE[U-11]='사용자 Shell 점검'; SEVERITY[U-11]='하'; PAGE[U-11]=35
TITLE[U-12]='세션 종료 시간 설정'; SEVERITY[U-12]='하'; PAGE[U-12]=36
TITLE[U-13]='안전한 비밀번호 암호화 알고리즘 사용'; SEVERITY[U-13]='중'; PAGE[U-13]=37
TITLE[U-14]='root 홈, 패스 디렉터리 권한 및 패스 설정'; SEVERITY[U-14]='상'; PAGE[U-14]=39
TITLE[U-15]='파일 및 디렉터리 소유자 설정'; SEVERITY[U-15]='상'; PAGE[U-15]=40
TITLE[U-16]='/etc/passwd 파일 소유자 및 권한 설정'; SEVERITY[U-16]='상'; PAGE[U-16]=41
TITLE[U-17]='시스템 시작 스크립트 권한 설정'; SEVERITY[U-17]='상'; PAGE[U-17]=42
TITLE[U-18]='/etc/shadow 파일 소유자 및 권한 설정'; SEVERITY[U-18]='상'; PAGE[U-18]=44
TITLE[U-19]='/etc/hosts 파일 소유자 및 권한 설정'; SEVERITY[U-19]='상'; PAGE[U-19]=45
TITLE[U-20]='/etc/(x)inetd.conf 파일 소유자 및 권한 설정'; SEVERITY[U-20]='상'; PAGE[U-20]=46
TITLE[U-21]='/etc/(r)syslog.conf 파일 소유자 및 권한 설정'; SEVERITY[U-21]='상'; PAGE[U-21]=48
TITLE[U-22]='/etc/services 파일 소유자 및 권한 설정'; SEVERITY[U-22]='상'; PAGE[U-22]=49
TITLE[U-23]='SUID, SGID, Sticky bit 설정 파일 점검'; SEVERITY[U-23]='상'; PAGE[U-23]=50
TITLE[U-24]='사용자, 시스템 환경변수 파일 소유자 및 권한 설정'; SEVERITY[U-24]='상'; PAGE[U-24]=51
TITLE[U-25]='world writable 파일 점검'; SEVERITY[U-25]='상'; PAGE[U-25]=52
TITLE[U-26]='/dev에 존재하지 않는 device 파일 점검'; SEVERITY[U-26]='상'; PAGE[U-26]=53
TITLE[U-27]='$HOME/.rhosts, hosts.equiv 사용 금지'; SEVERITY[U-27]='상'; PAGE[U-27]=54
TITLE[U-28]='접속 IP 및 포트 제한'; SEVERITY[U-28]='상'; PAGE[U-28]=56
TITLE[U-29]='hosts.lpd 파일 소유자 및 권한 설정'; SEVERITY[U-29]='하'; PAGE[U-29]=61
TITLE[U-30]='UMASK 설정 관리'; SEVERITY[U-30]='중'; PAGE[U-30]=62
TITLE[U-31]='홈 디렉토리 소유자 및 권한 설정'; SEVERITY[U-31]='중'; PAGE[U-31]=65
TITLE[U-32]='홈 디렉토리로 지정한 디렉토리의 존재 관리'; SEVERITY[U-32]='중'; PAGE[U-32]=66
TITLE[U-33]='숨겨진 파일 및 디렉토리 검색 및 제거'; SEVERITY[U-33]='하'; PAGE[U-33]=67
TITLE[U-34]='Finger 서비스 비활성화'; SEVERITY[U-34]='상'; PAGE[U-34]=68
TITLE[U-35]='공유 서비스에 대한 익명 접근 제한 설정'; SEVERITY[U-35]='상'; PAGE[U-35]=70
TITLE[U-36]='r 계열 서비스 비활성화'; SEVERITY[U-36]='상'; PAGE[U-36]=77
TITLE[U-37]='crontab 설정파일 권한 설정 미흡'; SEVERITY[U-37]='상'; PAGE[U-37]=80
TITLE[U-38]='DoS 공격에 취약한 서비스 비활성화'; SEVERITY[U-38]='상'; PAGE[U-38]=83
TITLE[U-39]='불필요한 NFS 서비스 비활성화'; SEVERITY[U-39]='상'; PAGE[U-39]=86
TITLE[U-40]='NFS 접근 통제'; SEVERITY[U-40]='상'; PAGE[U-40]=89
TITLE[U-41]='불필요한 automountd 제거'; SEVERITY[U-41]='상'; PAGE[U-41]=93
TITLE[U-42]='불필요한 RPC 서비스 비활성화'; SEVERITY[U-42]='상'; PAGE[U-42]=96
TITLE[U-43]='NIS, NIS+ 점검'; SEVERITY[U-43]='상'; PAGE[U-43]=99
TITLE[U-44]='tftp, talk 서비스 비활성화'; SEVERITY[U-44]='상'; PAGE[U-44]=102
TITLE[U-45]='메일 서비스 버전 점검'; SEVERITY[U-45]='상'; PAGE[U-45]=105
TITLE[U-46]='일반 사용자의 메일 서비스 실행 방지'; SEVERITY[U-46]='상'; PAGE[U-46]=111
TITLE[U-47]='스팸 메일 릴레이 제한'; SEVERITY[U-47]='상'; PAGE[U-47]=113
TITLE[U-48]='expn, vrfy 명령어 제한'; SEVERITY[U-48]='중'; PAGE[U-48]=116
TITLE[U-49]='DNS 보안 버전 패치'; SEVERITY[U-49]='상'; PAGE[U-49]=118
TITLE[U-50]='DNS Zone Transfer 설정'; SEVERITY[U-50]='상'; PAGE[U-50]=121
TITLE[U-51]='DNS 서비스의 취약한 동적 업데이트 설정 금지'; SEVERITY[U-51]='중'; PAGE[U-51]=122
TITLE[U-52]='Telnet 서비스 비활성화'; SEVERITY[U-52]='중'; PAGE[U-52]=124
TITLE[U-53]='FTP 서비스 정보 노출 제한'; SEVERITY[U-53]='하'; PAGE[U-53]=127
TITLE[U-54]='암호화되지 않는 FTP 서비스 비활성화'; SEVERITY[U-54]='중'; PAGE[U-54]=131
TITLE[U-55]='FTP 계정 Shell 제한'; SEVERITY[U-55]='중'; PAGE[U-55]=134
TITLE[U-56]='FTP 서비스 접근 제어 설정'; SEVERITY[U-56]='하'; PAGE[U-56]=135
TITLE[U-57]='Ftpusers 파일 설정'; SEVERITY[U-57]='중'; PAGE[U-57]=139
TITLE[U-58]='불필요한 SNMP 서비스 구동 점검'; SEVERITY[U-58]='중'; PAGE[U-58]=141
TITLE[U-59]='안전한 SNMP 버전 사용'; SEVERITY[U-59]='상'; PAGE[U-59]=143
TITLE[U-60]='SNMP Community String 복잡성 설정'; SEVERITY[U-60]='중'; PAGE[U-60]=145
TITLE[U-61]='SNMP Access Control 설정'; SEVERITY[U-61]='상'; PAGE[U-61]=148
TITLE[U-62]='로그인 시 경고 메시지 설정'; SEVERITY[U-62]='하'; PAGE[U-62]=150
TITLE[U-63]='sudo 명령어 접근 관리'; SEVERITY[U-63]='중'; PAGE[U-63]=159
TITLE[U-64]='주기적 보안 패치 및 벤더 권고사항 적용'; SEVERITY[U-64]='상'; PAGE[U-64]=160
TITLE[U-65]='NTP 및 시각 동기화 설정'; SEVERITY[U-65]='중'; PAGE[U-65]=164
TITLE[U-66]='정책에 따른 시스템 로깅 설정'; SEVERITY[U-66]='중'; PAGE[U-66]=166
TITLE[U-67]='로그 디렉터리 소유자 및 권한 설정'; SEVERITY[U-67]='중'; PAGE[U-67]=171

# Status: Good, Vulnerable, Manual, N/A, Error. Manual is never counted as Good.
emit() {
    printf 'STATUS=%s\nEVIDENCE:\n%s\nREVIEW:\n%s\n' "$1" "$2" "$3"
}
has() { command -v "$1" >/dev/null 2>&1; }
exists() { [[ -e "$1" || -L "$1" ]]; }
integer() { [[ "$1" =~ ^-?[0-9]{1,9}$ ]]; }
# Convert decimal strings without octal interpretation.
dec() { local v=$1; if [[ $v == -* ]]; then printf '%s' "$((-10#${v#-}))"; else printf '%s' "$((10#$v))"; fi; }
# Configuration parser (not sourced/executed). Last matching active key.
kv() {
    local key=$1; shift
    local f; for f in "$@"; do [[ -f "$f" && -r "$f" ]] || continue; awk -v k="$key" '
        {sub(/#.*/,""); gsub(/^[ \t]+|[ \t]+$/,"")}
        {x=$0; sub(/[ \t=].*$/,"",x)}
        tolower(x)==tolower(k) {sub(/^[^ \t=]+[ \t]*=?[ \t]*/,""); print ($0==""?"<flag>":$0)}
    ' "$f"; done | tail -n 1
}
# Extract only named PAM module options; do not echo raw PAM config.
pamopt() {
    local file=$1 mod=$2 key=$3
    awk -v mod="$mod" -v k="$key" '
        /^[ \t]*#/ {next} {sub(/#.*/,"")}
        {for(i=1;i<=NF;i++) if($i==mod || $i ~ ("/" mod "$")) {
           for(j=i+1;j<=NF;j++) if($j==k) print "<flag>"; else if(index($j,k "=")==1) print substr($j,length(k)+2)
        }}
    ' "$file" | tail -n 1
}
pamlines() {
    local f=$1 mod=$2 type=$3
    awk -v m="$mod" -v t="$type" '
      /^[ \t]*#/ {next} {sub(/#.*/,"")}
      $1==t && ($2=="required" || $2=="requisite" || $2=="sufficient" || $2~/^\[/) {
        for(i=2;i<=NF;i++) if($i==m || $i ~ ("/" m "$")) {print;break}
      }' "$f"
}
# Numeric bounds: allowed mode bits, not numerical-only comparison.
mode_allowed() { [[ "$1" =~ ^[0-7]{1,4}$ ]] && (( (8#$1 & ~8#$2) == 0 )); }
meta_for_file() { stat -Lc '%u %a' -- "$1" 2>/dev/null; }
audit_files() {
    local allowed=$1 owners=$2 required=$3; shift 3
    local f info uid mode n=0 bad=0 err=0 evidence=''
    for f in "$@"; do
        exists "$f" || continue
        ((n++))
        info=$(meta_for_file "$f") || { ((err++)); evidence+="$f: stat 실패"$'\n'; continue; }
        read -r uid mode <<<"$info"
        evidence+="$f uid=$uid mode=$mode"$'\n'
        if [[ ! -f "$f" ]] || ! [[ ",$owners," == *",$uid,"* ]] || ! mode_allowed "$mode" "$allowed"; then ((bad++)); fi
    done
    if ((bad)); then emit Vulnerable "$evidence" "허용 소유자 UID=$owners, 최대 권한 비트=$allowed. 파일 및 심볼릭 링크의 실제 대상을 확인."
    elif ((err)); then emit Error "$evidence" '파일 속성을 완전히 읽지 못함.'
    elif ((n==0)); then
        if [[ $required == yes ]]; then emit Error '필수 파일이 발견되지 않음.' '파일 경로 및 운영체제 확인.'
        else emit 'N/A' '대상 설정 파일 없음.' '서비스별 비표준 경로는 별도 확인.'; fi
    else emit Good "$evidence" "수집된 대상의 소유자/권한 기준 충족(최대 $allowed)."; fi
}
# Snapshot runtime once; no remote probes. Unit names, states and socket ports only.
snapshot() {
    UNIT_OK=0; SOCK_OK=0; PS_OK=0
    if has systemctl; then
        if UNITS=$(timeout 12 systemctl list-units --all --type=service,socket --plain --no-legend --no-pager 2>/dev/null) &&
           UNIT_FILES=$(timeout 12 systemctl list-unit-files --type=service,socket --no-legend --no-pager 2>/dev/null); then UNIT_OK=1; fi
    fi
    if has ss && SOCKETS=$(timeout 10 ss -H -lntu 2>/dev/null); then SOCK_OK=1; fi
    if PROCS=$(ps -eo comm= 2>/dev/null); then PS_OK=1; fi
}
# Detect known service/activation paths. A bare port is only a candidate.
# SERVICE_STATE: present = known running/enabled; candidate = ambiguous; absent = no observed standard service; unknown = snapshot failed.
service() {
    local pattern=$1 ports=$2
    local units='' enabled='' procs='' listeners=''
    SERVICE_STATE=unknown
    if ((UNIT_OK)); then
        units=$(awk '$3=="active" || $3=="activating" {print $1}' <<<"$UNITS" | grep -Ei "$pattern" || :)
        enabled=$(awk '$2=="enabled" || $2=="enabled-runtime" {print $1}' <<<"$UNIT_FILES" | grep -Ei "$pattern" || :)
    fi
    if ((PS_OK)); then procs=$(grep -Ei "$pattern" <<<"$PROCS" || :); fi
    if ((SOCK_OK)) && [[ -n $ports ]]; then
        listeners=$(awk -v p="$ports" '{s=$5; sub(/^.*:/,"",s); if(s ~ ("^("p")$")) print $1,$5}' <<<"$SOCKETS")
    fi
    if [[ -n $units$enabled$procs ]]; then SERVICE_STATE=present
    elif [[ -n $listeners ]]; then SERVICE_STATE=candidate
    elif ((UNIT_OK && SOCK_OK && PS_OK)); then SERVICE_STATE=absent; fi
    SERVICE_EVIDENCE="상태=$SERVICE_STATE; 활성 단위=${units:-없음}; 부팅 활성=${enabled:-없음}; 프로세스=${procs:-없음}; 표준 포트=${listeners:-없음}"
}
SSH_RE='^(sshd|ssh)([.@-]|$)'
FTP_RE='^(vsftpd|proftpd|pure-ftpd|ftpd|ftp)([.@-]|$)'
MAIL_RE='^(postfix|sendmail|exim|smtpd)([.@-]|$)'
DNS_RE='^(named|bind9|dnsmasq|coredns|pdns)([.@-]|$)|^unbound([.@]|$)' # exclude unbound-anchor and other helpers
NFS_RE='^(nfs-server|nfs-kernel-server|nfsd|rpc.mountd)([.@-]|$)'
SNMP_RE='^(snmpd|snmptrapd)([.@-]|$)'
R_RE='^(rsh|rlogin|rexec|in.rshd|in.rlogind|in.rexecd|rsyncd|rsync)([.@-]|$)'
TELNET_RE='^(telnet|telnetd|in.telnetd)([.@-]|$)'
legacy_ambiguous() {
    # A generic super-server can activate a named service without a visible daemon.
    service '^(inetd|xinetd)([.@-]|$)' ''
    [[ $SERVICE_STATE != absent ]]
}
service_check() {
    local pattern=$1 ports=$2 kind=$3 label=$4 legacy=${5:-no}
    service "$pattern" "$ports"
    local state=$SERVICE_STATE e=$SERVICE_EVIDENCE
    if [[ $state == absent && $legacy == yes ]] && legacy_ambiguous; then
        emit Manual "$label: $e; inetd/xinetd 활성 또는 확인 불가" '슈퍼서버 구성과 비표준 포트 확인.'; return
    fi
    case $state in
      absent) emit Good "$label: $e" '표준 서비스가 활성/부팅 활성 상태로 관찰되지 않음. 비표준 서비스 별도 확인.';;
      present) if [[ $kind == banned ]]; then emit Vulnerable "$label: $e" '가이드의 비활성화 기준 미충족. 실제 사용 목적과 예외 통제 확인.'; else emit Manual "$label: $e" '업무상 필요 여부, 접근통제 및 승인된 예외 확인.'; fi;;
      *) emit Manual "$label: $e" '서비스 식별 또는 활성 상태를 확정할 수 없음.';;
    esac
}
# Standard package inventory is supplemental evidence, not proof of runtime use.
service_package_evidence() {
    local label=$1
    local -a pkgs
    case $label in
        NFS) pkgs=(nfs-utils rpcbind);;
        메일) pkgs=(postfix sendmail exim);;
        DNS) pkgs=(bind unbound dnsmasq coredns pdns);;
        FTP) pkgs=(vsftpd proftpd pure-ftpd);;
        SMB) pkgs=(samba samba-common);;
        SNMP) pkgs=(net-snmp);;
        inetd) pkgs=(xinetd inetd);;
        *) return 0;;
    esac
    if ! has rpm; then printf 'RPM inventory unavailable\n'; return 0; fi
    # rpm exits nonzero for missing packages; preserve the actual messages.
    local out rc
    rc=0; out=$(timeout 8 rpm -q "${pkgs[@]}" 2>&1) || rc=$?
    printf '표준 패키지 조회 (rc=%s; 설치 여부 증거, 미사용과 별개):\n%s\n' "$rc" "${out:-조회 결과 없음}"
}
# Return success when a service-dependent check should continue.
# False means a result has already been emitted; callers use || return 0.
applicable() {
    local pattern=$1 ports=$2 label=$3 legacy=${4:-no} absent_result=${5:-N/A}
    service "$pattern" "$ports"
    local state=$SERVICE_STATE e="$SERVICE_EVIDENCE"$'\n'"$(service_package_evidence "$label")"
    if [[ $state == absent && $legacy == yes ]] && legacy_ambiguous; then
        emit Manual "$label: $e; inetd/xinetd 활성 또는 확인 불가" '실제 서비스 구성 추가 확인.'; return 1
    fi
    case $state in
      absent)
        if [[ $absent_result == Good ]]; then
            emit Good "$label: $e" '표준 대상 서비스 비활성화/미사용 증거 확인. 비표준 구성은 별도 확인.'
        else
            emit 'N/A' "$label: $e" '표준 대상 서비스 활성/부팅 활성 증거 없음. 설치 여부 및 운영 정책과 함께 해석.'
        fi
        return 1;;
      unknown|candidate) emit Manual "$label: $e" '서비스/포트 식별 또는 수집 상태 확인.'; return 1;;
      *) SERVICE_EVIDENCE=$e; SERVICE_STATE=$state; return 0;;
    esac
}
# Read only effective default SSH config. No connections and no daemon startup.
ssh_config() {
    SSH_OUT=''; SSH_COMPLEX=0
    has sshd || return 1
    SSH_OUT=$(timeout 8 sshd -T 2>/dev/null) || return 1
    local f
    # Include outside the standard drop-in directory or Match needs explicit review.
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [[ -f "$f" ]] || continue
        if awk 'BEGIN{IGNORECASE=1} /^[ \t]*#/ {next}
            tolower($1)=="match" {bad=1}
            tolower($1)=="include" {for(i=2;i<=NF;i++) if($i!="/etc/ssh/sshd_config.d/*.conf") bad=1}
            END{exit !bad}' "$f"; then SSH_COMPLEX=1; fi
    done
    # If sshd gets nonstandard start arguments, default config is not sufficient.
    if has systemctl && ((UNIT_OK)); then
        local start
        start=$(systemctl show sshd.service -p ExecStart --value 2>/dev/null) || SSH_COMPLEX=1
        if [[ "$start" =~ [[:space:]]-(f|o) ]]; then SSH_COMPLEX=1; fi
        if [[ -r /etc/sysconfig/sshd ]] && awk '!/^[[:space:]]*#/ && /(^|[[:space:]])OPTIONS[[:space:]]*=/ && /-(f|o)/ {found=1} END{exit !found}' /etc/sysconfig/sshd; then SSH_COMPLEX=1; fi
    fi
    return 0
}
sshval() { awk -v k="$1" '$1==k {$1="";sub(/^ /,"");print;exit}' <<<"$SSH_OUT"; }
# Only local, conventional interactive accounts. Service identities require review.
login_users() {
    awk -F: '($1=="root" || ($7!="" && $7 !~ /(^|\/)(nologin|false|sync|shutdown|halt)$/)) {print $1 ":" $3 ":" $4 ":" $6 ":" $7}' /etc/passwd
}
# Report only coarse password state, never any shadow hash or key material.
account_inventory() {
    local passwd_file=${1:-/etc/passwd} shadow_file=${2:-/etc/shadow}
    [[ -r $passwd_file ]] || return 1
    if [[ ! -r $shadow_file || ! -s $shadow_file ]]; then
        awk -F: '{print $1 " uid=" $3 " gid=" $4 " shell=" $7 " password=unknown"}' "$passwd_file"
        return
    fi
    awk -F: 'NR==FNR {s[$1]=($2==""?"NP":($2~/^[!*]/?"LK":"PS")); next}
        {print $1 " uid=" $3 " gid=" $4 " shell=" $7 " password=" (($1 in s)?s[$1]:"unknown")}' "$shadow_file" "$passwd_file"
}
ftp_default_accounts() {
    [[ -r /etc/passwd ]] || return 1
    awk -F: '$1=="ftp" || $1=="anonymous" {print $1 ":" $7}' /etc/passwd
}
# Evaluate actual octal mask bits, not arithmetic comparison.
safe_umask() { [[ "$1" =~ ^[0-7]{1,4}$ ]] && (( (8#$1 & 8#022) == 8#022 )); }
# Find only supported mounted local filesystems. Limit each entire scan using timeout.
# No traversal of proc/sys/dev, remote fs, or the created output directory.
local_scan() {
    local desc=$1; shift
    local mount_data target fs output rc total=0 err=0 n=0 skipped=0 start=$SECONDS left count
    local -a detail=()
    local path_part root_seen=0
    SCAN_COUNT=0; SCAN_COMPLETE=0; SCAN_EVIDENCE=''
    has findmnt && has timeout && has find || { SCAN_EVIDENCE='findmnt/find/timeout unavailable'; return 1; }
    mount_data=$(findmnt -rn -o TARGET,FSTYPE 2>/dev/null) || { SCAN_EVIDENCE='mount inventory failed'; return 1; }
    while read -r target fs; do
        [[ -n $target ]] || continue
        [[ $target == / ]] && root_seen=1
        # Exclude known pseudo-filesystem trees FIRST (e.g. fusectl under /sys).
        # Their varying filesystem types must not make a local-disk scan incomplete.
        case "$target" in /proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*)
            ((skipped++)); SCAN_EVIDENCE+="excluded virtual mount: $target ($fs)"$'\n'; continue;; esac
        case "$fs" in
            xfs|ext2|ext3|ext4|btrfs|f2fs|vfat|exfat|ntfs|ntfs3|jfs|reiserfs|zfs) ;;
            nfs|nfs4|cifs|smb3|fuse.*|proc|sysfs|devtmpfs|tmpfs|devpts|cgroup|cgroup2|securityfs|pstore|debugfs|tracefs|configfs|hugetlbfs|mqueue|autofs|rpc_pipefs|binfmt_misc|efivarfs|selinuxfs|bpf|fusectl|ramfs)
                if [[ $target == / ]]; then ((err++)); SCAN_EVIDENCE+="unscanned root: $target ($fs)"$'\n';
                else ((skipped++)); SCAN_EVIDENCE+="excluded remote/virtual mount: $target ($fs)"$'\n'; fi
                continue;;
            *) ((err++)); SCAN_EVIDENCE+="unscanned unsupported filesystem: $target ($fs)"$'\n'; continue;;
        esac
        # findmnt escapes whitespace; refuse rather than traversing the wrong path.
        if [[ $target == *\\* || $target != /* ]]; then
            ((err++)); SCAN_EVIDENCE+="unscanned ambiguous mount path: $target ($fs)"$'\n'; continue
        fi
        left=$((TIME_LIMIT - (SECONDS-start)))
        if ((left<=0)); then ((err++)); SCAN_EVIDENCE+="unscanned timeout: $target ($fs)"$'\n'; break; fi
        ((n++))
        detail=(); path_part=''
        if [[ -n ${SCAN_PATHS_FILE:-} ]]; then
            path_part=$(mktemp "$REPORT_DIR/.scan-paths.XXXXXX") || { ((err++)); SCAN_EVIDENCE+="path evidence creation failed: $target"$'\n'; continue; }
            detail=(-fprint0 "$path_part")
        fi
        # GNU find -ls quotes unusual paths. Keep 80 examples but count every match;
        # optional NUL-separated file list allows exact, safe RPM metadata checking.
        output=$(timeout "$left" find "$target" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run -o -path "$REPORT_DIR" \) -prune -o \( "$@" \) -ls "${detail[@]}" 2>/dev/null |
            awk 'NR<=80 {print} END{printf "MATCH_COUNT=%d\n",NR}')
        rc=$?
        if [[ -n $path_part ]]; then
            cat -- "$path_part" >> "$SCAN_PATHS_FILE" || ((err++))
            rm -f -- "$path_part"
        fi
        count=$(awk -F= '/^MATCH_COUNT=[0-9]+$/ {c=$2} END{print c+0}' <<<"$output")
        total=$((total+count))
        SCAN_EVIDENCE+="filesystem=$target ($fs) rc=$rc"$'\n'"$output"$'\n'
        if ((rc!=0)); then ((err++)); SCAN_EVIDENCE+="incomplete traversal (rc=$rc): $target"$'\n'; fi
    done <<<"$mount_data"
    if ((root_seen==0)); then ((err++)); SCAN_EVIDENCE+="root filesystem absent from inventory"$'\n'; fi
    SCAN_COUNT=$total
    SCAN_EVIDENCE="검사=$desc; 지원 로컬 마운트=$n; 발견=$total; incomplete=$err; 제외=$skipped (네트워크/가상 FS 제외)"$'\n'"$SCAN_EVIDENCE"
    if ((n>0 && err==0)); then SCAN_COMPLETE=1; return 0; fi
    return 1
}
# Compare a path against installed RPM header metadata only (no scripts or changes).
rpm_special_baseline() {
    local f=$1 limit=${2:-5} actual expected mode owner mode_num raw
    RPM_SPECIAL_RESULT=unknown
    RPM_SPECIAL_EVIDENCE=''
    if [[ $f == *$'\n'* || $f == *$'\t'* ]] || ! has rpm; then return 0; fi
    actual=$(stat -Lc '%a %U:%G' -- "$f" 2>/dev/null) || return 0
    raw=$(timeout "$limit" rpm -qf --qf '[%{FILENAMES}\t%{FILEMODES:octal}\t%{FILEUSERNAME}:%{FILEGROUPNAME}\n]' "$f" 2>/dev/null) || return 0
    expected=$(awk -F '\t' -v p="$f" '$1==p {print $2 " " $3}' <<<"$raw")
    [[ $expected != *$'\n'* ]] || return 0
    read -r mode owner <<<"$expected"
    [[ $mode =~ ^[0-7]{1,10}$ && -n $owner ]] || return 0
    printf -v mode_num '%o' "$((8#$mode & 8#7777))"
    RPM_SPECIAL_EVIDENCE="actual=$actual; RPM mode/owner=$mode_num $owner"
    if [[ $actual == "$mode_num $owner" ]]; then RPM_SPECIAL_RESULT=match; else RPM_SPECIAL_RESULT=mismatch; fi
}
# Shared FTP, RPM and SNMP probes.
ftp_conf() {
    FTP_CONF=''
    local f
    for f in /etc/vsftpd/vsftpd.conf /etc/vsftpd.conf; do
        [[ -r $f && -f $f ]] && { FTP_CONF=$f; break; }
    done
    [[ -n $FTP_CONF ]]
}

package_versions() {
    local pkg
    if ! has rpm; then printf '%s\n' 'rpm unavailable'; return; fi
    for pkg in "$@"; do rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' "$pkg" 2>/dev/null || :; done
}

snmp_stats() {
    local -a conf=(/etc/snmp/snmpd.conf /etc/snmp/snmpd.local.conf /etc/snmp/snmptrapd.conf)
    local f; SNMP_FILES=0; SNMP_V1V2=0; SNMP_WEAK=0; SNMP_COMPLEX=0; SNMP_V3=0; SNMP_REVIEW=0; SNMP_WIDE=0
    for f in "${conf[@]}"; do
        [[ -f $f && -r $f ]] || continue; ((SNMP_FILES++))
        local stats
        stats=$(awk '
            /^[[:space:]]*#/ {next}
            {k=tolower($1); val="";src=""}
            k~/^(includefile|includedir|includesearch|access|group|view|authcommunity|authuser|trapsess|trapsink|trap2sink|informsink)$/ {review++}
            k~/^(rouser|rwuser|createuser)$/ {v3++;next}
            k~/^(rocommunity|rwcommunity|rocommunity6|rwcommunity6)$/ {v2++;val=$2;src=$3}
            k~/^(com2sec|com2sec6)$/ {v2++;i=2;if($i=="-Cn")i+=2;src=$(i+1);val=$(i+2)}
            val!="" {
              if(val~/["\047]/){complex++;next}
              if(tolower(val)=="public"||tolower(val)=="private"||val!~/[a-zA-Z]/||val!~/[0-9]/||
                 ((val~/[^a-zA-Z0-9]/)?length(val)<8:length(val)<10))weak++;
              if(src==""||tolower(src)=="default"||src=="*"||src=="0.0.0.0/0"||src=="::/0")wide++;
            }
            k~/^(rocommunity|rwcommunity|rocommunity6|rwcommunity6|com2sec|com2sec6)$/ && val=="" {complex++}
            END{printf "%d %d %d %d %d %d",v2,weak,complex,v3,review,wide}' "$f")
        local a b c d e w
        read -r a b c d e w <<<"$stats"
        SNMP_V1V2=$((SNMP_V1V2+a)); SNMP_WEAK=$((SNMP_WEAK+b)); SNMP_COMPLEX=$((SNMP_COMPLEX+c)); SNMP_V3=$((SNMP_V3+d)); SNMP_REVIEW=$((SNMP_REVIEW+e)); SNMP_WIDE=$((SNMP_WIDE+w))
    done
    SNMP_E="config files=$SNMP_FILES; v1/v2 community directives=$SNMP_V1V2; v3 user directives=$SNMP_V3; weak community count=$SNMP_WEAK; unparsed/complex=$SNMP_COMPLEX; other/include/ACL directives=$SNMP_REVIEW; unrestricted source candidates=$SNMP_WIDE"
}

# Generated from lib/ and checks/. Edit modules, then run scripts/build-standalone.sh.

# U-01.sh
check_01() {
    service "$TELNET_RE" '23'; local tel=$SERVICE_STATE te=$SERVICE_EVIDENCE
    service "$R_RE" '512|513|514'; local rs=$SERVICE_STATE re=$SERVICE_EVIDENCE
    service "$SSH_RE" '22'; local sh=$SERVICE_STATE se=$SERVICE_EVIDENCE
    if [[ $tel != absent || $rs != absent ]] || legacy_ambiguous; then
        emit Manual "SSH: $se"$'\n'"Telnet: $te"$'\n'"r-services: $re" '레거시 원격 서비스의 root 직접 접속 정책 포함 검토.'; return
    fi
    if [[ $sh == absent ]]; then emit Good "$se; Telnet/r 계열 비활성 관찰" '표준 원격터미널 서비스 미사용 기준. 비표준 포트 별도 확인.'; return; fi
    if ! ssh_config; then emit Manual "$se; sshd -T 실패" '실제 sshd 구성과 root 접속 제한을 확인.'; return; fi
    local v deny allow e
    v=$(sshval permitrootlogin); deny=$(sshval denyusers); allow=$(sshval allowusers)
    e="PermitRootLogin=${v:-unknown}; Match/비표준 Include/실행 인자 가능=$SSH_COMPLEX; AllowUsers 설정 여부=$([[ -n $allow ]] && echo yes || echo no); DenyUsers 설정 여부=$([[ -n $deny ]] && echo yes || echo no)"
    if ((SSH_COMPLEX)) || [[ $sh != present ]]; then emit Manual "$e" 'sshd Match/실행 인자/접근 조건과 유효 root 정책 확인.'
    elif [[ $v == no ]]; then emit Good "$e" '기본 sshd root 직접 접속 차단.'
    elif [[ $v =~ ^(yes|prohibit-password|without-password|forced-commands-only)$ && -z $deny$allow ]]; then emit Vulnerable "$e" 'root 직접 접속 허용 가능. 키 전용도 KISA 원칙과 구분. 업무 승인 예외는 수동 검토(설정 변경 없음).'
    else emit Manual "$e" 'root 접근 조건의 실제 효력 확인.'; fi
}

# U-02.sh
check_02() {
    local f opt v cfg pw hist rootq rooth failures=0 unknown=0 e='' max min age
    local -a pq=(/etc/security/pwquality.conf.d/*.conf /etc/security/pwquality.conf)
    local -a ph=(/etc/security/pwhistory.conf)
    max=$(kv PASS_MAX_DAYS /etc/login.defs); min=$(kv PASS_MIN_DAYS /etc/login.defs)
    e+="login.defs: PASS_MIN_DAYS=${min:-unset}, PASS_MAX_DAYS=${max:-unset}"$'\n'
    if integer "$min" && integer "$max"; then
        if (( $(dec "$min") < 1 || $(dec "$max") < 1 || $(dec "$max") > 90 || $(dec "$min") > $(dec "$max") )); then ((failures++)); fi
    else ((unknown++)); fi
    for f in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        if [[ ! -r "$f" ]]; then ((unknown++)); continue; fi
        pw=$(pamlines "$f" pam_pwquality.so password); hist=$(pamlines "$f" pam_pwhistory.so password)
        e+="$f: pwquality=$([[ -n $pw ]] && echo present || echo missing), pwhistory=$([[ -n $hist ]] && echo present || echo missing)"$'\n'
        if [[ -z $pw ]]; then ((unknown++)); else
            for opt in minlen dcredit ucredit lcredit ocredit enforcing; do
                cfg=$(kv "$opt" "${pq[@]}"); v=$(pamopt "$f" pam_pwquality.so "$opt"); v=${v:-$cfg}
                e+="  $opt=${v:-unset}"$'\n'
                if ! integer "$v"; then
                    # libpwquality defaults for credit: 0 does not require that character class.
                    if [[ -z $v && $opt == *credit ]]; then ((failures++))
                    elif [[ -z $v && $opt == enforcing ]]; then :
                    else ((unknown++)); fi
                elif [[ $opt == minlen ]] && (( $(dec "$v") < 8 )); then ((failures++))
                elif [[ $opt == *credit ]] && (( $(dec "$v") > -1 )); then ((failures++))
                elif [[ $opt == enforcing ]] && (( $(dec "$v") != 1 )); then ((failures++)); fi
            done
            rootq=$(pamopt "$f" pam_pwquality.so enforce_for_root); rootq=${rootq:-$(kv enforce_for_root "${pq[@]}")}
            e+="  pwquality enforce_for_root=${rootq:-unset}"$'\n'
            [[ $rootq == '<flag>' || $rootq == '1' ]] || ((unknown++))
            # Explicit custom conf or optional/complex control requires separate review.
            [[ -z $(pamopt "$f" pam_pwquality.so conf) ]] || ((unknown++))
            if [[ $(grep -Ec '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_pwquality\.so([[:space:]]|$)' "$f") != 1 ]]; then ((unknown++)); fi
        fi
        v=$(pamopt "$f" pam_pwhistory.so remember)
        if [[ -n $hist ]]; then
            v=${v:-$(kv remember "${ph[@]}")}
            rooth=$(pamopt "$f" pam_pwhistory.so enforce_for_root); rooth=${rooth:-$(kv enforce_for_root "${ph[@]}")}
            [[ $rooth == '<flag>' || $rooth == '1' ]] || ((unknown++))
            [[ -z $(pamopt "$f" pam_pwhistory.so conf) ]] || ((unknown++))
            if [[ $(grep -Ec '^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_pwhistory\.so([[:space:]]|$)' "$f") != 1 ]]; then ((unknown++)); fi
        else v=$(pamopt "$f" pam_unix.so remember); ((unknown++)); fi
        e+="  remember=${v:-unset}"$'\n'
        if integer "$v"; then (( $(dec "$v") >= 4 )) || ((failures++)); else ((unknown++)); fi
    done
    # Read only age columns for password-enabled local login accounts. Never output hashes.
    if [[ -r /etc/shadow ]]; then
        age=$(awk -F: 'NR==FNR {if($1=="root" || ($7!="" && $7 !~ /(^|\/)(nologin|false|sync|shutdown|halt)$/)) u[$1]=1; next}
          ($1 in u) && $2!~/^[!*]/ && $2!="" {n++; if($4!~/^[0-9]+$/ || $5!~/^[0-9]+$/ || $4<1 || $5<1 || $5>90 || $4>$5) bad++}
          END{printf "password-enabled login accounts=%d; age noncompliant=%d",n,bad}' /etc/passwd /etc/shadow)
        e+="$age"; [[ $age == *'noncompliant=0' ]] || ((failures++))
    else ((unknown++)); fi
    if ((failures)); then emit Vulnerable "$e" '복잡도/비밀번호 사용 기간/기억 설정에서 명시적인 KISA 기준 미충족 확인.'
    elif ((unknown)); then emit Manual "$e" 'PAM 실제 제어 흐름, root 적용, 미정의 기본값 및 모든 계정 정책 확인. 비밀번호 자체는 검사하지 않음.'
    else emit Good "$e" '로컬 PAM/계정에서 확인 가능한 명시값 기준 충족. 외부 인증과 사용자별 우회는 별도 확인.'; fi
}

# U-03.sh
check_03() {
    local f line v base n=0 bad=0 unknown=0 e='' hasfail haspre
    base=$(kv deny /etc/security/faillock.conf)
    for f in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        [[ -r "$f" ]] || { ((unknown++)); continue; }
        line=$(pamlines "$f" pam_faillock.so auth)
        if [[ -z $line ]]; then
            # Legacy modules no longer standard on these versions; do not assume missing if custom PAM.
            if grep -Eq '^[[:space:]]*auth[[:space:]].*pam_tally2?\.so' "$f"; then ((unknown++)); e+="$f: legacy tally"$'\n'
            else ((bad++)); e+="$f: no active pam_faillock auth module"$'\n'; fi
            continue
        fi
        haspre=$(grep -Ec '(^|[[:space:]])preauth([[:space:]]|$)' <<<"$line")
        hasfail=$(grep -Ec '(^|[[:space:]])authfail([[:space:]]|$)' <<<"$line")
        e+="$f preauth=$haspre authfail=$hasfail"$'\n'
        if ((haspre==0 || hasfail==0)); then ((unknown++)); fi
        # Evaluate each active call; neither deny=0 nor >10 meets KISA.
        while IFS= read -r args; do
            v=$(awk '{for(i=1;i<=NF;i++)if($i~/^deny=/){sub(/^deny=/,"",$i);print $i}}' <<<"$args" | tail -n1)
            v=${v:-$base}
            e+="  deny=${v:-default/unknown}"$'\n'
            ((n++))
            if integer "$v"; then (( $(dec "$v") >=1 && $(dec "$v") <=10 )) || ((bad++)); else ((unknown++)); fi
            [[ $args == *'conf='* ]] && ((unknown++))
        done <<<"$line"
    done
    if ((bad)); then emit Vulnerable "$e" '표준 PAM에서 잠금 모듈 또는 1~10회 설정 기준 미충족.'
    elif ((unknown || n==0)); then emit Manual "$e" 'authselect/PAM 제어 흐름, 기본값, 예외 계정과 실제 잠금 정책 확인.'
    else emit Good "$e" '명시적으로 구성된 표준 PAM의 1~10회 임계값 확인.'; fi
}

# U-04.sh
check_04() {
    [[ -r /etc/passwd && -r /etc/shadow ]] || { emit Error 'passwd/shadow read failed' 'root 권한 및 파일 존재 확인.'; return; }
    local e
    e=$(awk -F: 'NR==FNR {sh[$1]=1;next}
      {if($2=="x"){if(!($1 in sh))missing++} else if($2=="" || $2!~/^[!*]/) bad++}
      END{printf "shadow entry missing=%d; non-shadow/empty passwd fields=%d",missing,bad}' /etc/shadow /etc/passwd)
    if [[ $e == 'shadow entry missing=0; non-shadow/empty passwd fields=0' ]]; then emit Good "$e" '패스워드 필드 분리 확인.'
    else emit Vulnerable "$e" 'shadow 분리 또는 빈/비정상 패스워드 필드 확인 필요. 실제 값은 미저장.'; fi
}

# U-05.sh
check_05() {
    local e
    e=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
    if [[ -n $e ]]; then emit Vulnerable "root 이외 UID 0: $e" '비인가 UID 0 계정 확인.'
    elif ! awk -F: '$1=="root" && $3==0{ok=1} END{exit !ok}' /etc/passwd; then emit Error 'root UID 0 not found' 'passwd 파일 확인.'
    else emit Good 'root 이외 UID 0 없음.' '로컬 계정 기준.'; fi
}

# U-06.sh
check_06() {
    if ! has su; then emit 'N/A' 'su 명령 없음.' '비표준 su 별도 확인.'; return; fi
    local p info u g m wheel e
    p=$(command -v su); info=$(stat -Lc '%u %g %a' "$p") || { emit Error 'su stat 실패' '파일 확인.'; return; }
    read -r u g m <<<"$info"
    wheel=$(awk -F: '$1=="wheel"{print $3}' /etc/group)
    e="su uid=$u gid=$g mode=$m; wheel GID=${wheel:-없음}"
    if [[ -n $wheel && $u == 0 && $g == "$wheel" ]] && mode_allowed "$m" 4750 && (( (8#$m & 8#0010) != 0 && (8#$m & 8#4000) != 0 )); then emit Good "$e" '파일 권한에 의한 wheel 제한 확인.'
    elif [[ -r /etc/pam.d/su ]] && grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_wheel\.so([[:space:]]|$)' /etc/pam.d/su; then emit Manual "$e; required/requisite pam_wheel detected" 'PAM 예외, group/deny/trust 옵션과 제어 흐름, wheel 구성 확인.'
    elif [[ -r /etc/pam.d/su ]]; then emit Vulnerable "$e; 명시적 wheel PAM 통제 미관찰" 'su 실행 권한 및 PAM 제한 확인.'
    else emit Manual "$e" 'PAM 구성 확인.'; fi
}

# U-07.sh
check_07() {
    local e
    if ! e=$(account_inventory); then emit Error '로컬 계정 목록을 읽지 못함.' '권한 및 계정 DB 확인.'; return 0; fi
    emit Manual "$e" '로컬 계정과 비밀번호 상태(PS=설정, LK=잠금, NP=미설정)를 확인. 잠금이 모든 인증수단 차단을 보장하지 않으며, 계정의 업무 필요성은 담당자 확인. 비밀번호 해시 미기록.'
}

# U-08.sh
check_08() {
    local e
    e=$(awk -F: 'NR==FNR{if($1=="root"||$1=="wheel"||$1=="sudo"){g[$3]=$1;print $1 " gid=" $3 " supplementary=" $4}next} $4 in g {print "primary member " $1 " -> " g[$4]}' /etc/group /etc/passwd)
    emit Manual "${e:-관리 그룹 정보 없음}" 'root/wheel/sudo 및 sudo 정책의 모든 관리자 권한 부여 대상의 업무 필요성 확인.'
}

# U-09.sh
check_09() {
    local e
    e=$(awk -F: 'NR==FNR{primary[$4]=1;next}{g[$3]=1;if(!($3 in primary)&&$4=="")print "no local member: " $1 " gid=" $3}
       END{for(i in primary)if(!(i in g))print "missing local primary GID: "i}' /etc/passwd /etc/group)
    emit Manual "${e:-로컬 비어 있는 그룹/미등록 기본 GID 미관찰}" '비어 있는 시스템 그룹은 정상일 수 있으므로 설치 패키지와 운영 필요성 확인.'
}

# U-10.sh
check_10() {
    local e
    e=$(awk -F: '{n[$3]++;u[$3]=u[$3]" "$1} END{for(i in n)if(n[i]>1)print "UID="i":"u[i]}' /etc/passwd)
    if [[ -n $e ]]; then emit Vulnerable "$e" '중복 UID가 있는 로컬 계정 확인.'; else emit Good '로컬 UID 중복 없음.' '외부 디렉터리 계정 제외.'; fi
}

# U-11.sh
check_11() {
    local e bad
    e=$(account_inventory) || { emit Error '계정 정보 수집 실패.' '권한 확인.'; return 0; }
    bad=$(awk -F: '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|mail|lp|ftp|sshd|apache|chrony|postfix|rpc|rpcuser|named|tss|polkitd)$/ && $7 !~ /(^|\/)(nologin|false)$/ {print $1 " shell=" $7}' /etc/passwd)
    if [[ -n $bad ]]; then emit Vulnerable "$bad"$'\n'"$e" '대표 비로그인 계정의 부적절한 Shell 발견. 승인된 역할 예외 별도 확인.'
    else emit Manual "$e" '대표 비로그인 계정에 부적절한 Shell 미관찰. sync/shutdown/halt 등 기본 기능 계정과 기타 서비스 계정의 로그인 필요성 및 예외 확인.'; fi
}

# U-12.sh
check_12() {
    local f d u uid gid home shell e='' n=0
    local -a paths=(/etc/profile /etc/bashrc /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login)
    while IFS=: read -r u uid gid home shell; do
        [[ $home == /* && $home != / ]] || continue
        paths+=("$home/.bash_profile" "$home/.bashrc" "$home/.profile" "$home/.cshrc" "$home/.login")
    done < <(login_users)
    for f in "${paths[@]}"; do
        [[ -r "$f" && -f "$f" ]] || continue
        d=$(awk '!/^[[:space:]]*#/ && /(^|[[:space:];])(TMOUT[[:space:]]*=|autologout[[:space:]]*=|readonly[[:space:]]+TMOUT|export[[:space:]]+TMOUT)/ {n++} END{print n+0}' "$f")
        if ((d>0)); then
            ((n+=d)); e+="$f timeout-related lines=$d"$'\n'
            local values
            values=$(awk '!/^[[:space:]]*#/ {
                s=$0;sub(/#.*/,"",s)
                if(match(s,/(^|[[:space:];])TMOUT[[:space:]]*=[[:space:]]*[0-9]+/)){v=substr(s,RSTART,RLENGTH);sub(/^.*=[[:space:]]*/,"",v);print "TMOUT="v}
                if(match(s,/(^|[[:space:];])autologout[[:space:]]*=[[:space:]]*[0-9]+/)){v=substr(s,RSTART,RLENGTH);sub(/^.*=[[:space:]]*/,"",v);print "autologout="v}
            }' "$f" | paste -sd, -)
            [[ -n $values ]] && e+="  literal values=$values"$'\n'
        fi
    done
    if ((n==0)); then emit Vulnerable '표준 시스템/로그인 계정 초기화 파일에서 TMOUT/autologout 설정 미관찰.' '600초 이하 설정 및 실제 쉘 적용 확인.'
    else emit Manual "$e" '쉘 초기화 파일은 실행하지 않음. 실제 로그인 환경에서 TMOUT 1~600초(또는 csh 1~10분), readonly/export 및 우선순위 검토.'; fi
}

# U-13.sh
check_13() {
    local f p meth e='' counts
    [[ -r /etc/shadow ]] || { emit Error 'shadow read failed' '권한 확인.'; return; }
    counts=$(awk -F: '{
       h=$2;sub(/^!+/,"",h);if(h==""||h~/^\*/)next;
       if(h~/^\$(5|6|y)\$/) good++;
       else if(h~/^\$(1|2|2a|2b|2y)\$/){if(h~/^\$1\$/)weak++;else other++}
       else if(h !~ /^\$/) weak++; else other++
       }END{printf "SHA-2/yescrypt=%d; legacy weak=%d; other/unknown=%d",good,weak,other}' /etc/shadow)
    meth=$(kv ENCRYPT_METHOD /etc/login.defs)
    e="$counts; login.defs ENCRYPT_METHOD=${meth:-unset}"$'\n'
    local modern=0 weak=0 unk=0
    for f in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        if [[ ! -r $f ]]; then ((unk++)); continue; fi
        p=$(pamlines "$f" pam_unix.so password)
        if grep -Eq '(^|[[:space:]])(md5|bigcrypt|des|blowfish)([[:space:]]|$)' <<<"$p"; then ((weak++)); e+="$f legacy algorithm"$'\n'
        elif grep -Eq '(^|[[:space:]])(sha256|sha512|yescrypt)([[:space:]]|$)' <<<"$p"; then ((modern++)); e+="$f SHA-2/yescrypt"$'\n'
        else ((unk++)); e+="$f algorithm default/unknown"$'\n'; fi
    done
    if ((weak)) || [[ $counts != *'legacy weak=0;'* ]] || [[ ${meth^^} =~ ^(MD5|DES)$ ]]; then emit Vulnerable "$e" 'KISA SHA-2/yescrypt 기준에서 명시적 레거시 해시 또는 구성 발견.'
    elif ((modern==2 && unk==0)) && [[ $counts == *'other/unknown=0' ]] && [[ ${meth^^} =~ ^(SHA256|SHA512|YESCRYPT)$ ]]; then emit Good "$e" '명시적 PAM/신규 계정 알고리즘 및 저장 해시 유형 충족.'
    else emit Manual "$e" 'OS별 libcrypt 기본값 및 PAM 우선순위 확인. 비밀번호 해시 자체는 저장하지 않음.'; fi
}

# U-14.sh
check_14() {
    local entry e='' bad=0 unknown=0 info u m f root_home parent ancestor
    local -a parts
    root_home=$(awk -F: '$1=="root" {print $6;exit}' /etc/passwd)
    if [[ $root_home == /* && -d $root_home ]] && info=$(meta_for_file "$root_home"); then
        read -r u m <<<"$info"
        e+="root 홈 $root_home uid=$u mode=$m"$'\n'
        if [[ $u != 0 ]] || [[ ! $m =~ ^[0-7]{1,4}$ ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); fi
    else ((unknown++)); e+="root 홈 확인 불가: ${root_home:-unset}"$'\n'; fi
    # Audit invoking PATH without executing shell startup files.
    e+="호출 PATH=$ORIGINAL_PATH"$'\n'
    IFS=: read -r -a parts <<<"$ORIGINAL_PATH"
    [[ -z $ORIGINAL_PATH || $ORIGINAL_PATH == :* || $ORIGINAL_PATH == *: || $ORIGINAL_PATH == *::* ]] && { ((bad++)); e+='빈 PATH 요소 발견 (현재 디렉터리 참조)'$'\n'; }
    for entry in "${parts[@]}"; do
        if [[ $entry != /* ]]; then ((bad++)); e+="relative/empty PATH member: $entry"$'\n'; continue; fi
        if [[ ! -d $entry ]]; then
            ((unknown++)); e+="missing/non-directory PATH: $entry"$'\n'
            parent=${entry%/*}; parent=${parent:-/}
            if [[ -d $parent ]] && info=$(meta_for_file "$parent"); then
                read -r u m <<<"$info"; e+="  parent=$parent uid=$u mode=$m"$'\n'
                if [[ $u != 0 ]] || [[ ! $m =~ ^[0-7]{1,4}$ ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); fi
            fi
            continue
        fi
        info=$(meta_for_file "$entry") || { ((unknown++)); continue; }
        read -r u m <<<"$info"
        e+="$entry uid=$u mode=$m"$'\n'
        if [[ $u != 0 ]] || [[ ! $m =~ ^[0-7]{1,4}$ ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); fi
        if has namei; then ancestor=$(timeout 3 namei -l -- "$entry" 2>/dev/null) && e+="$ancestor"$'\n' || :; fi
    done
    local -a profiles=(/etc/profile /etc/bashrc /etc/profile.d/*.sh)
    [[ $root_home == /* ]] && profiles+=("$root_home/.bash_profile" "$root_home/.bashrc" "$root_home/.profile")
    for f in "${profiles[@]}"; do
        [[ -f $f && -r $f ]] || continue
        if grep -Eq '^[[:space:]]*([^#].*)?(PATH[[:space:]]*=|path[[:space:]]*=)' "$f"; then e+="$f contains PATH assignment"$'\n'; fi
    done
    if ((bad)); then emit Vulnerable "$e" '현재 PATH/root 홈의 상대·빈 경로 또는 비인가 쓰기/비-root 소유 확인. KISA보다 엄격하게 마지막 현재 디렉터리도 금지하는 추가 보호 기준.'
    else emit Manual "$e" '현재 PATH/root 홈 소유권·쓰기 권한 증거 확인. 누락된 경로의 상위 디렉터리, 로그인 환경/초기화 파일 및 ACL 별도 검토.'; fi
}

# U-15.sh
check_15() {
    local_scan '소유 UID/GID 미등록' -nouser -o -nogroup || :
    if ((SCAN_COUNT>0)); then emit Vulnerable "$SCAN_EVIDENCE" '등록되지 않은 소유자/그룹 발견. 외부 NSS에 등록된 계정도 확인.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사한 로컬 마운트에서 소유자/그룹 미등록 항목 없음.'
    else emit Manual "$SCAN_EVIDENCE" '미완료 범위 재점검 필요.'; fi
}

# U-16.sh
check_16() { audit_files 644 0 yes /etc/passwd; }

# U-17.sh
check_17() {
    local d f info u m n=0 bad=0 error=0 e=''
    local -a dirs=(/etc/rc.d/init.d /etc/systemd/system /usr/lib/systemd/system /etc/rc.d/rc0.d /etc/rc.d/rc1.d /etc/rc.d/rc2.d /etc/rc.d/rc3.d /etc/rc.d/rc4.d /etc/rc.d/rc5.d /etc/rc.d/rc6.d)
    for d in "${dirs[@]}"; do
        [[ -d $d ]] || continue
        # Resolve each start script, unit, and drop-in; masked targets (/dev/null) are expected.
        local list
        list=$(timeout 20 find "$d" -xdev \( -type f -o -type l -o -type d \) -print 2>/dev/null) || { ((error++)); continue; }
        while IFS= read -r f; do
            [[ -n $f ]] || continue
            info=$(meta_for_file "$f") || { ((error++)); continue; }
            [[ $(readlink -f -- "$f" 2>/dev/null) == /dev/null ]] && continue
            read -r u m <<<"$info"; ((n++))
            if [[ $u != 0 ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); ((bad<=80)) && e+="$f uid=$u mode=$m"$'\n'; fi
        done <<<"$list"
    done
    f=/etc/rc.d/rc.local
    if exists "$f"; then
        info=$(meta_for_file "$f") || { ((error++)); info=''; }
        if [[ -n $info ]]; then read -r u m <<<"$info"; ((n++)); if [[ $u != 0 ]] || (( (8#$m & 8#022) != 0 )); then ((bad++)); e+="$f uid=$u mode=$m"$'\n'; fi; fi
    fi
    e="점검 대상=$n; 기준 미충족=$bad; 읽기 실패=$error"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" '일반 사용자 쓰기 권한 또는 root 이외 소유 시작 스크립트/유닛 확인.'
    elif ((error || n==0)); then emit Manual "$e" '시작 경로를 완전히 확인하지 못함.'
    else emit Good "$e" '표준 시작 스크립트/유닛 및 drop-in 파일·디렉터리 권한 충족. ExecStart 외부 대상은 별도 검토.'; fi
}

# U-18.sh
check_18() { audit_files 400 0 yes /etc/shadow; }

# U-19.sh
check_19() { audit_files 644 0 yes /etc/hosts; }

# U-20.sh
check_20() {
    # File-based control is applicable if the actual config files exist.
    local f n=0 e
    for f in /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; do exists "$f" && ((n++)); done
    if ((n==0)); then
        service '^(inetd|xinetd)([.@-]|$)' ''
        e="$SERVICE_EVIDENCE"$'\n'"$(service_package_evidence inetd)"
        if [[ $SERVICE_STATE == absent ]]; then emit 'N/A' "$e"$'\n''표준 대상 설정 파일 없음.' '대상 설정 및 표준 서비스 미사용. 비표준 설정은 별도 확인.'
        else emit Manual "$e"$'\n''표준 설정 파일 없음.' '서비스 확인 불가 또는 사용 증거 존재. 실제 설정 경로 확인.'; fi
    else audit_files 600 0 no /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; fi
}

# U-21.sh
check_21() {
    local owners='0' id user
    for user in bin sys; do id=$(awk -F: -v u="$user" '$1==u {print $3;exit}' /etc/passwd); [[ -n $id ]] && owners+=",$id"; done
    audit_files 640 "$owners" no /etc/syslog.conf /etc/rsyslog.conf /etc/rsyslog.d/*.conf
}

# U-22.sh
check_22() {
    local owners='0' id user
    for user in bin sys; do id=$(awk -F: -v u="$user" '$1==u {print $3;exit}' /etc/passwd); [[ -n $id ]] && owners+=",$id"; done
    audit_files 644 "$owners" yes /etc/services
}

# U-23.sh
check_23() {
    local SCAN_PATHS_FILE f detail='' n=0 matches=0 mismatches=0 unknown=0 start=$SECONDS left
    SCAN_PATHS_FILE=$(mktemp "$REPORT_DIR/.u23-paths.XXXXXX") || { emit Error '파일 증적 준비 실패.' '결과 디렉터리 확인.'; return 0; }
    local_scan 'SUID/SGID/Sticky bit 일반 파일 후보' -type f -perm /7000 || :
    start=$SECONDS
    while IFS= read -r -d '' f; do
        ((n++))
        left=$((60 - (SECONDS-start)))
        if ((n>100 || left<=0)); then detail+="RPM 확인 한도 초과: 나머지 파일 별도 확인"$'\n'; break; fi
        ((left>5)) && left=5
        rpm_special_baseline "$f" "$left"
        case $RPM_SPECIAL_RESULT in
            match) ((matches++));;
            mismatch) ((mismatches++));;
            *) ((unknown++));;
        esac
        printf -v detail '%s%s: RPM=%s %s\n' "$detail" "$(printf '%q' "$f")" "$RPM_SPECIAL_RESULT" "$RPM_SPECIAL_EVIDENCE"
    done < "$SCAN_PATHS_FILE"
    rm -f -- "$SCAN_PATHS_FILE"
    local e="$SCAN_EVIDENCE"$'\n'"RPM 기본 모드/소유자 비교: 일치=$matches, 불일치=$mismatches, 확인 불가=$unknown, 미확인/한도=$((SCAN_COUNT-matches-mismatches-unknown))"$'\n'"$detail"
    if ((SCAN_COUNT>0)); then emit Manual "$e" '일치해도 파일 내용 무결성 및 특수 권한의 업무상 필요성, 승인 여부 별도 확인. 필요 시 rpm -Vf --noscripts <파일> 사용. Sticky 디렉터리(/tmp 등) 정상 사용과 구분.'
    elif ((SCAN_COMPLETE)); then emit Good "$e" '검사 범위에서 SUID/SGID/Sticky 일반 파일 없음.'
    else emit Manual "$e" '미완료 범위 재점검.'; fi
}

# U-24.sh
check_24() {
    local u uid gid home shell f info owner mode n=0 bad=0 err=0 e=''
    local -a names=(.profile .kshrc .cshrc .bashrc .bash_profile .bash_login .login .exrc .netrc .zshrc .zprofile)
    while IFS=: read -r u uid gid home shell; do
        [[ $home == /* && $home != / ]] || continue
        for f in "${names[@]}"; do
            f="$home/$f"; exists "$f" || continue
            ((n++)); info=$(meta_for_file "$f") || { ((err++)); continue; }
            read -r owner mode <<<"$info"
            if [[ $owner != 0 && $owner != "$uid" ]] || (( (8#$mode & 8#022)!=0 )); then ((bad++)); e+="$f uid=$owner mode=$mode"$'\n'; fi
        done
    done < <(login_users)
    e="로그인 계정 환경 파일=$n; 기준 미충족=$bad; 읽기 실패=$err"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" 'root/해당 사용자 외 소유 또는 group/other 쓰기 권한 확인.'
    elif ((err)); then emit Manual "$e" '수집 누락 확인.'
    else emit Good "$e" '표준 로컬 로그인 계정의 확인된 환경 파일 권한 충족. 기타 서비스 계정·외부 계정 별도 확인.'; fi
}

# U-25.sh
check_25() {
    local_scan 'world-writable 일반 파일' -type f -perm -0002 || :
    if ((SCAN_COUNT>0)); then emit Manual "$SCAN_EVIDENCE" '파일 쓰기 권한의 업무상 필요성 및 승인 여부 확인. 미승인 파일은 취약.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사 범위에서 other writable 일반 파일 없음.'
    else emit Manual "$SCAN_EVIDENCE" '점검 미완료 범위 재확인.'; fi
}

# U-26.sh
check_26() {
    local e rc
    e=$(timeout "$TIME_LIMIT" find /dev -xdev \( -path /dev/shm -o -path /dev/mqueue \) -prune -o -type f -ls 2>/dev/null | awk 'NR<=80{print} END{print "MATCH_COUNT=" NR}')
    rc=$?
    if ((rc)); then emit Manual "$e" '/dev 탐색 실패 또는 시간 제한.'
    elif [[ $e == 'MATCH_COUNT=0' ]]; then emit Good "$e" '/dev의 일반 파일 미관찰(/dev/shm, /dev/mqueue 제외).'
    else emit Manual "$e" '정상 생성 파일과 불필요한 비장치 파일 구분.'; fi
}

# U-27.sh
check_27() {
    service "$R_RE" '512|513|514'
    local state=$SERVICE_STATE e=$SERVICE_EVIDENCE f u uid gid home shell info ow m n=0 bad=0 err=0
    local -a paths=(/etc/hosts.equiv)
    declare -A expected=([/etc/hosts.equiv]=0)
    while IFS=: read -r u uid gid home shell; do
        [[ $home == /* && $home != / ]] && { paths+=("$home/.rhosts"); expected["$home/.rhosts"]=$uid; }
    done < <(login_users)
    for f in "${paths[@]}"; do
        exists "$f" || continue; ((n++))
        info=$(meta_for_file "$f") || { ((err++)); continue; }
        read -r ow m <<<"$info"; e+=$'\n'"$f uid=$ow mode=$m"
        if [[ $ow != 0 && $ow != "${expected[$f]}" ]] || ! mode_allowed "$m" 600; then ((bad++)); fi
        if awk '!/^[[:space:]]*#/ && ($1=="+"||$2=="+"){found=1}END{exit !found}' "$f"; then ((bad++)); e+=" unrestricted trust"; fi
    done
    if [[ $state == absent ]] && ! legacy_ambiguous && ((n==0)); then emit Good "$e; trust files absent" '표준 r 서비스 및 신뢰 파일 사용 미관찰.'
    elif [[ $state == present ]] && ((bad)); then emit Vulnerable "$e" 'r 계열 서비스 관련 신뢰 파일 정책/권한 미충족.'
    else emit Manual "$e" '서비스의 실제 사용 여부와 신뢰 관계를 확인. rsync만 사용하거나 파일이 남은 환경은 구분.'; fi
}

# U-28.sh
check_28() {
    local e='' v zones zone
    if has systemctl; then
        v=$(timeout 5 systemctl is-enabled firewalld.service 2>/dev/null) || :
        e+="firewalld boot state=${v:-unknown}"$'\n'
    fi
    if has firewall-cmd && has systemctl && systemctl is-active --quiet firewalld.service; then
        v=$(timeout 10 firewall-cmd --state 2>/dev/null) && e+="firewalld=$v"$'\n' || e+='firewalld 상태 확인 불가/미실행'$'\n'
        if [[ $v == running ]]; then
            if zones=$(timeout 10 firewall-cmd --get-active-zones 2>/dev/null); then
                e+="active zones: $zones"$'\n'
                while IFS= read -r zone; do
                    [[ -n $zone ]] || continue
                    if v=$(timeout 10 firewall-cmd --zone="$zone" --list-all 2>/dev/null); then e+="runtime zone $zone:"$'\n'"$v"$'\n'; else e+="runtime zone $zone: unavailable"$'\n'; fi
                    if v=$(timeout 10 firewall-cmd --permanent --zone="$zone" --list-all 2>/dev/null); then e+="permanent zone $zone:"$'\n'"$v"$'\n'; else e+="permanent zone $zone: unavailable"$'\n'; fi
                done < <(awk '/^[^[:space:]]/{print $1}' <<<"$zones")
            fi
        fi
    fi
    if ((SOCK_OK)); then e+="listening ports:"$'\n'"${SOCKETS:-none}"$'\n'; else e+="listening port inventory unavailable"$'\n'; fi
    # Limit to rule summary. Never flush/load rules.
    if has nft; then v=$(timeout 10 nft list tables 2>/dev/null) && e+="nftables tables: ${v:-none}"$'\n'; fi
    if has iptables && [[ -s /proc/net/ip_tables_names ]]; then v=$(timeout 10 iptables -S 2>/dev/null | awk '/^-P /{print}') && e+="IPv4 chain policies: ${v:-none}"$'\n'; fi
    for v in /etc/hosts.allow /etc/hosts.deny; do [[ -r $v ]] && e+="$v active lines=$(awk '!/^[[:space:]]*(#|$)/ {n++}END{print n+0}' "$v")"$'\n'; done
    emit Manual "${e:-방화벽 데이터 미수집}" 'firewalld zone/rich rule, nftables/IPv6, 실제 listening 포트, SSH/서비스별 허용 IP와 네트워크 방화벽을 기관 승인 목록과 대조. TCP Wrappers 파일 존재만으로 양호 처리하지 않음.'
}

# U-29.sh
check_29() {
    if ! exists /etc/hosts.lpd; then emit Good '/etc/hosts.lpd 없음.' '표준 LPD 신뢰 파일 미사용.'
    else audit_files 600 0 yes /etc/hosts.lpd; fi
}

# U-30.sh
check_30() {
    local v f mask login_mask weak=0
    login_mask=$(kv UMASK /etc/login.defs)
    local e="호출 당시 umask=$ORIGINAL_UMASK; login.defs UMASK=${login_mask:-unset}"$'\n'
    if [[ $login_mask =~ ^[0-7]{1,4}$ ]] && ! safe_umask "$login_mask"; then
        e+="login.defs: baseline weaker than 022"$'\n'; ((weak++))
    fi
    local n=0 u uid gid home shell
    local -a paths=(/etc/profile /etc/bashrc /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login)
    while IFS=: read -r u uid gid home shell; do [[ $home == /* && $home != / ]] && paths+=("$home/.bash_profile" "$home/.bashrc" "$home/.profile"); done < <(login_users)
    for f in "${paths[@]}"; do
        [[ -r $f && -f $f ]] || continue
        v=$(awk '!/^[[:space:]]*#/ && /^[[:space:]]*umask[[:space:]]+[0-7]+[[:space:]]*(#.*)?$/ {print $2}' "$f" | paste -sd, -)
        if [[ -n $v ]]; then
            ((n++)); e+="$f explicit umask=$v"$'\n'
            local -a masks
            IFS=, read -r -a masks <<<"$v"
            for mask in "${masks[@]}"; do
                if ! safe_umask "$mask"; then ((weak++)); e+="  weaker-than-022 candidate: $mask (conditional precedence needs review)"$'\n'; fi
            done
        fi
    done
    e+="weak mask candidates=$weak"$'\n'
    if [[ $ORIGINAL_UMASK =~ ^[0-7]{1,4}$ ]] && ! safe_umask "$ORIGINAL_UMASK"; then emit Vulnerable "$e" '현재 호출 환경이 group/other 쓰기 차단 022를 충족하지 않음. 프로필의 실제 적용 별도 확인.'
    else emit Manual "$e" '현재 umask와 실제 로그인/서비스별 초기화 우선순위 확인. 개인 그룹 조건의 002 등 약한 후보는 사용자 생성 후 재점검. 현재 실행 환경만으로 전체 사용자 설정을 양호 처리하지 않음.'; fi
}

# U-31.sh
check_31() {
    local u uid gid home shell info ow mode n=0 bad=0 err=0 e=''
    while IFS=: read -r u uid gid home shell; do
        [[ -d $home && $home == /* && $home != / ]] || { ((err++)); continue; }
        ((n++)); info=$(meta_for_file "$home") || { ((err++)); continue; }
        read -r ow mode <<<"$info"
        if [[ $ow != "$uid" ]] || (( (8#$mode & 8#022) != 0 )); then ((bad++)); e+="$u home=$home uid=$ow expected=$uid mode=$mode"$'\n'; fi
    done < <(login_users)
    e="로그인 홈 확인=$n; 위반=$bad; 누락=$err"$'\n'"$e"
    if ((bad)); then emit Vulnerable "$e" '홈 소유 UID 또는 group/other 쓰기 권한 기준 미충족.'
    elif ((err || n==0)); then emit Manual "$e" '누락 홈(U-32), 외부/서비스 계정 별도 확인.'
    else emit Good "$e" '로컬 로그인 계정의 홈 소유 및 쓰기 권한 기준 충족.'; fi
}

# U-32.sh
check_32() {
    local u uid gid home shell n=0 bad=0 e=''
    while IFS=: read -r u uid gid home shell; do
        ((n++))
        if [[ $home != /* || $home == / || ! -d $home ]]; then ((bad++)); e+="$u home=$home"$'\n'; fi
    done < <(login_users)
    if ((bad)); then emit Vulnerable "로그인 계정=$n; 부적합 홈=$bad"$'\n'"$e" '로그인 계정 홈 실제 존재 및 경로 확인.'
    elif ((n==0)); then emit Error '대상 로그인 계정 없음.' 'passwd 확인.'
    else emit Good "로그인 계정=$n; 지정 홈 존재" '비로그인 서비스 계정의 의도적 홈 미설정은 별도 검토.'; fi
}

# U-33.sh
check_33() {
    local_scan '숨김 파일/디렉터리 후보' \( -type f -o -type d \) -name '.*' || :
    # Most dotfiles are legitimate; always require review when present.
    if ((SCAN_COUNT>0)); then emit Manual "$SCAN_EVIDENCE" '정상 dotfile, 패키지/사용자 설정과 의심 파일 구분. 목록은 마운트별 첫 80개만 표시.'
    elif ((SCAN_COMPLETE)); then emit Good "$SCAN_EVIDENCE" '검사 범위의 숨김 파일·디렉터리 미관찰.'
    else emit Manual "$SCAN_EVIDENCE" '미완료 범위 재확인.'; fi
}

# U-34.sh
check_34() { service_check '^(finger|fingerd|in.fingerd)([.@-]|$)' '79' banned Finger yes; }

# U-35.sh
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

# U-36.sh
check_36() { service_check "$R_RE" '512|513|514|873' review 'r 계열/rsync' yes; }

# U-37.sh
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

# U-38.sh
check_38() { service_check '^(echo|discard|daytime|chargen)([.@-]|$)' '7|9|13|19' banned 'Echo/Discard/Daytime/Chargen' yes; }

# U-39.sh
check_39() { service_check "$NFS_RE" '2049' review NFS; }

# U-40.sh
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

# U-41.sh
check_41() { service_check '^(autofs|automount|automountd)([.@-]|$)' '' review 'automount/autofs'; }

# U-42.sh
check_42() { service_check '^(rpcbind|rpc\.statd|rpc\.mountd|rpc\.rquotad|rpc\.nfsd|rpc\.gssd|rpc\.idmapd|rpc-statd|rpc-gssd|rpc-svcgssd|nfs-idmapd|rquotad)([.@-]|$)' '111' review 'RPC'; }

# U-43.sh
check_43() {
    # nis-domainname.service (hostname package on EL) only initializes the NIS
    # domain name. It is not a NIS/NIS+ server or client daemon.
    # Preserve its observed state separately, not as a vulnerability trigger.
    service '^nis-domainname([.]service)?$' ''
    local helper=$SERVICE_STATE
    # Match actual NIS/NIS+ daemon names and conventional unit aliases.
    # In particular, do not treat any arbitrary "nis-*" unit as a daemon.
    service_check '^(ypserv|ypbind|yppasswdd|ypxfrd|ypupdated|rpc\.(yppasswdd|ypupdated|nisd)|nisd|nisplus|nis-(client|server))([.@-]|$)|^nis([.@]|$)' '' banned "NIS (도메인명 초기화 보조 서비스 nis-domainname=$helper, 판정 제외)"
}

# U-44.sh
check_44() { service_check '^(tftp|tftpd|in.tftpd|talk|talkd|ntalk|ntalkd|in.talkd|in.ntalkd)([.@-]|$)' '69|517|518' banned 'TFTP/Talk/NTalk' yes; }

# U-45.sh
check_45() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    emit Manual "$SERVICE_EVIDENCE"$'\n'"$(package_versions postfix sendmail exim)" '설치된 실제 메일 서비스와 Rocky/RHEL 보안 권고 및 백포트 수정 이력 비교. 인터넷 조회 없이 최신 여부를 단정하지 않음.'
}

# U-46.sh
check_46() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    local e=$SERVICE_EVIDENCE p v
    p=/usr/sbin/postsuper
    if exists "$p"; then
        v=$(meta_for_file "$p") || v=unknown; e+=$'\n'"postsuper uid/mode=$v"
        local u m; read -r u m <<<"$v"
        if [[ $m =~ ^[0-7]+$ ]] && (( (8#$m & 8#001)!=0 )); then emit Vulnerable "$e" 'Postfix 관리 명령의 other 실행 권한 확인(KISA 파일 권한 기준). 실제 권한 상승/명령 제한은 별도 검토.'; return; fi
    fi
    for p in /etc/mail/sendmail.cf /etc/mail/sendmail.mc; do
        [[ -r $p ]] || continue
        v=$(awk '!/^[[:space:]]*#/ && /PrivacyOptions|confPRIVACY_FLAGS/ && /restrictqrun/{n++} END{print n+0}' "$p")
        e+=$'\n'"$p restrictqrun matches=$v"
    done
    emit Manual "$e" '실제 Sendmail restrictqrun, Postfix postsuper 또는 Exim 관리 명령 사용 제한과 일반 사용자 권한 확인.'
}

# U-47.sh
check_47() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    local e=$SERVICE_EVIDENCE v
    if has postconf; then
        # Read only parameter values; do not expose network lists.
        v=$(timeout 8 postconf -h smtpd_relay_restrictions 2>/dev/null) || v=''
        e+=$'\n'"Postfix relay restrictions present=$([[ -n $v ]] && echo yes || echo no); reject_unauth_destination=$([[ $v == *reject_unauth_destination* || $v == *defer_unauth_destination* ]] && echo present || echo not-observed)"
    fi
    emit Manual "$e" '메일 릴레이 승인 네트워크·인증 및 규칙 순서를 실제 유효 설정에서 확인. 원격 릴레이 시험은 수행하지 않음.'
}

# U-48.sh
check_48() {
    applicable "$MAIL_RE" '25|465|587' '메일' || return 0
    local e=$SERVICE_EVIDENCE v='' send=0 ex=0
    if has postconf; then
        v=$(timeout 8 postconf -h disable_vrfy_command 2>/dev/null) || v=''
        e+=$'\n'"Postfix disable_vrfy_command=${v:-unknown}"
        [[ $v == no ]] && { emit Vulnerable "$e" 'Postfix VRFY 비활성화 기준 미충족.'; return; }
    fi
    [[ -f /etc/mail/sendmail.cf ]] && send=1
    [[ -f /etc/exim/exim.conf || -f /etc/exim4/exim4.conf ]] && ex=1
    if [[ $v == yes && $send == 0 && $ex == 0 ]]; then emit Good "$e" 'Postfix VRFY 비활성화 명시값 확인. 다른 데몬/사용자 정의 SMTP 별도 검토.'
    else emit Manual "$e" '메일 소프트웨어별 VRFY/EXPN 제한의 실제 적용 확인.'; fi
}

# U-49.sh
check_49() {
    applicable "$DNS_RE" '53' DNS || return 0
    emit Manual "$SERVICE_EVIDENCE"$'\n'"$(package_versions bind bind-utils unbound dnsmasq pdns)" 'DNS 데몬/버전과 벤더 보안 수정 및 정기 패치 정책 비교. 설치 버전 숫자만으로 최신 판단하지 않음.'
}

# U-50.sh
check_50() {
    applicable "$DNS_RE" '53' DNS || return 0
    local e=$SERVICE_EVIDENCE n
    if [[ -r /etc/named.conf ]]; then
        n=$(awk '!/^[[:space:]]*(#|\/\/)/ && /allow-transfer/ {n++}END{print n+0}' /etc/named.conf)
        e+=$'\n'"named.conf allow-transfer lines=$n"
    fi
    emit Manual "$e" '권한 DNS의 options/view/zone/include별 zone transfer ACL 및 TSIG 확인. 단순 문자열 존재로 양호 처리하지 않음.'
}

# U-51.sh
check_51() {
    applicable "$DNS_RE" '53' DNS || return 0
    local e=$SERVICE_EVIDENCE n
    if [[ -r /etc/named.conf ]]; then
        n=$(awk '!/^[[:space:]]*(#|\/\/)/ && /(allow-update|update-policy)/ {n++}END{print n+0}' /etc/named.conf)
        e+=$'\n'"named.conf update-related lines=$n"
    fi
    emit Manual "$e" '동적 업데이트 차단 또는 승인된 update-policy/TSIG 제한의 모든 zone·include 유효 설정 확인.'
}

# U-52.sh
check_52() { service_check "$TELNET_RE" '23' banned Telnet yes; }

# U-53.sh
check_53() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local e=$SERVICE_EVIDENCE v
    if ftp_conf; then
        v=$(kv ftpd_banner "$FTP_CONF")
        e+=$'\n'"vsftpd custom banner=$([[ -n $v ]] && echo present || echo not-observed)"
    fi
    emit Manual "$e" '실제 FTP 배너의 제품·버전 정보 노출 여부를 승인된 환경에서 확인. 배너 원문 및 네트워크 접속 시험 미수행.'
}

# U-54.sh
check_54() {
    # KISA p.131: plaintext FTP not active -> Good (not N/A).
    applicable "$FTP_RE" '21|990' FTP yes Good || return 0
    local e=$SERVICE_EVIDENCE v localp anonp anon
    if ftp_conf; then
        v=$(kv ssl_enable "$FTP_CONF"); localp=$(kv force_local_logins_ssl "$FTP_CONF")
        anonp=$(kv force_anon_logins_ssl "$FTP_CONF"); anon=$(kv anonymous_enable "$FTP_CONF")
        e+=$'\n'"vsftpd ssl_enable=${v:-unset}; force_local_logins_ssl=${localp:-unset}; anonymous_enable=${anon:-unset}; force_anon_logins_ssl=${anonp:-unset}"
        if [[ ${v^^} == NO || ${localp^^} == NO || (${anon^^} == YES && ${anonp^^} == NO) ]]; then emit Vulnerable "$e" '명시적 평문 FTP/TLS 미강제 설정 확인.'; return; fi
    fi
    emit Manual "$e" 'FTPS의 로그인 및 데이터 채널 암호화 강제, 비표준 FTP 구성 확인. SSH SFTP는 FTP 데몬과 별개.'
}

# U-55.sh
check_55() {
    # KISA p.134: the local FTP default account is relevant even without a daemon.
    local candidates name shell bad=0 e state
    if ! candidates=$(ftp_default_accounts); then emit Error '로컬 FTP 계정 정보 수집 실패.' 'passwd 파일 확인.'; return 0; fi
    service "$FTP_RE" '21|990'
    state=$SERVICE_STATE; e="$SERVICE_EVIDENCE"$'\n'"$(service_package_evidence FTP)"
    if [[ -n $candidates ]]; then
        while IFS=: read -r name shell; do
            e+=$'\n'"$name shell=${shell:-unset}"
            case "$shell" in /sbin/nologin|/usr/sbin/nologin|/bin/false|/usr/bin/false) ;; *) ((bad++));; esac
        done <<<"$candidates"
        if ((bad)); then emit Vulnerable "$e" 'FTP 기본 로컬 계정에 비로그인 Shell 미설정.'; return 0; fi
        if [[ $state == absent ]] && ! legacy_ambiguous; then
            emit Good "$e" 'FTP 기본 로컬 계정의 false/nologin 확인. 표준 FTP 서버 미사용.'; return 0
        fi
        emit Manual "$e" 'FTP 기본 로컬 계정의 false/nologin 확인. 실제 FTP 사용자/가상 계정 또는 비표준 활성 경로 확인.'; return 0
    fi
    if [[ $state == absent ]] && ! legacy_ambiguous; then emit 'N/A' "$e" '기본 FTP 로컬 계정 없음 및 표준 FTP 서비스 미사용.'
    else emit Manual "$e" '기본 FTP 로컬 계정 없음. 실제 FTP 기본/가상 계정 및 활성 상태 확인.'; fi
}

# U-56.sh
check_56() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local e=$SERVICE_EVIDENCE v
    if ftp_conf; then v=$(kv tcp_wrappers "$FTP_CONF"); e+=$'\n'"vsftpd tcp_wrappers=${v:-unset}"; fi
    emit Manual "$e" '허용 IP 기반 방화벽/서비스 접근제어와 실제 사용 가능한 접근 제한 기능 확인. hosts.allow만으로 양호 처리하지 않음.'
}

# U-57.sh
check_57() {
    applicable "$FTP_RE" '21|990' FTP yes || return 0
    local e=$SERVICE_EVIDENCE n=0 rootn=0 f v
    for f in /etc/ftpusers /etc/ftpd/ftpusers /etc/vsftpd/ftpusers /etc/vsftpd.ftpusers /etc/vsftpd/user_list /etc/vsftpd.user_list; do
        [[ -r $f ]] || continue; ((n++))
        if grep -Eq '^[[:space:]]*root[[:space:]]*(#.*)?$' "$f"; then ((rootn++)); e+=$'\n'"$f root listed"; else e+=$'\n'"$f root not listed"; fi
    done
    if ftp_conf; then
        v=$(kv userlist_deny "$FTP_CONF"); e+=$'\n'"vsftpd userlist_deny=${v:-unset}"
    fi
    emit Manual "$e; list files=$n; root entries=$rootn" '실제 PAM ftpusers, userlist_enable/deny/허용목록과 root 차단 효력 확인. 단순 목록 존재는 충분하지 않음.'
}

# U-58.sh
check_58() { service_check "$SNMP_RE" '161|162' review SNMP; }

# U-59.sh
check_59() {
    applicable "$SNMP_RE" '161|162' SNMP || return 0
    snmp_stats
    if ((SNMP_V1V2>0)); then emit Vulnerable "$SNMP_E" 'v1/v2c 커뮤니티 기반 설정 확인. 실제 활성 버전 및 v3 authPriv 사용 검토.'
    else emit Manual "$SNMP_E" '실제 v3 제한, config include/명령행, trap 설정과 보안 수준 확인.'; fi
}

# U-60.sh
check_60() {
    applicable "$SNMP_RE" '161|162' SNMP || return 0
    snmp_stats
    if ((SNMP_WEAK>0)); then emit Vulnerable "$SNMP_E" '기본값 또는 복잡도 기준 미충족 커뮤니티 검출(문자열 비공개).'
    else emit Manual "$SNMP_E" 'v1/v2c 미사용(v3 전용) 여부, 추가 구성과 커뮤니티 복잡도 유효성 확인. 원문 미저장.'; fi
}

# U-61.sh
check_61() {
    applicable "$SNMP_RE" '161|162' SNMP || return 0
    snmp_stats
    if ((SNMP_WIDE>0)); then emit Vulnerable "$SNMP_E" '커뮤니티 설정 내 모든 출발지 허용 후보 확인. 외부 방화벽 등의 보완 통제 별도 검토.'
    else emit Manual "$SNMP_E" 'SNMP VACM/source 제한, IPv4/IPv6 및 방화벽의 기관 허용 IP 대조 필요.'; fi
}

# U-62.sh
check_62() {
    local f e='' n=0
    for f in /etc/issue /etc/issue.net /etc/motd; do
        if [[ -s $f ]]; then ((n++)); e+="$f nonempty=yes"$'\n'; else e+="$f empty/missing"$'\n'; fi
    done
    service "$SSH_RE" '22'
    local state=$SERVICE_STATE v
    if [[ $state == present ]] && ssh_config; then
        v=$(sshval banner); e+="SSH Banner=${v:-unknown}; complex=$SSH_COMPLEX"$'\n'
        if [[ $v == none && $SSH_COMPLEX == 0 ]]; then emit Vulnerable "$e" '표준 SSH 경고 배너 비설정 확인. 로그인 전 경고 필요.'; return; fi
    fi
    if ((n==0)) && [[ $state == absent ]]; then emit Vulnerable "$e" '표준 로그인 경고 메시지 파일 미설정.'
    else emit Manual "$e" '실제 비인가 접근 금지/법적 고지 문구, SSH 및 활성 Telnet/FTP/SMTP/DNS 배너의 적용과 취약 정보 미노출 확인.'; fi
}

# U-63.sh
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

# U-64.sh
check_64() {
    local e="실행 OS=$OS_NAME ($OS_VERSION); kernel=$(uname -r)"$'\n'"$(package_versions rocky-release kernel kernel-core openssh-server openssl glibc bash)"
    local v=''
    if has rpm; then v=$(timeout 15 rpm -qa --last 2>/dev/null | awk 'NR<=10 {print}') || v='rpm inventory failed'; e+=$'\n'"최근 RPM 설치 기록(최대 10개):"$'\n'"$v"; fi
    emit Manual "$e" 'Rocky 공식 현재 minor 릴리스 및 보안 공지/RPM backport와 비교. 이전 minor는 신규 minor 출시 후 일반 보안 업데이트가 종료될 수 있음. 오프라인 기준으로 정책/패치 이력을 확인하고 버전 업그레이드는 수행하지 않음.'
}

# U-65.sh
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

# U-66.sh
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

# U-67.sh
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

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
