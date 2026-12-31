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
