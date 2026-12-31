# KISA 2026 Rocky Linux 취약점 진단

v1.1.2 | Rocky Linux 8, 9, 10 | 진단 전용 (읽기 전용)

KISA의 [2026 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드](https://www.kisa.or.kr/2060204/form?postSeq=22) (2025-12-24 게시), Chapter 01 UNIX 서버를 바탕으로 독립 작성한 Bash 진단 스크립트이다. KISA 공식 배포 도구나 인증 결과는 아니다.

## 지원 범위

- U-01~U-67, 총 67개 항목 (원문 p.12~171)
- OS 버전 자동 인식: Rocky Linux 8.x, 9.x, 10.x
- 실제 부팅된 systemd 기반 VM/서버의 로컬 점검 (컨테이너 및 오프라인 qcow2 미지원)
- 항목별 실제 점검 코드 67개 파일 분리 (checks/U-01.sh~U-67.sh)
- 모듈 전체 실행기 및 단일 통합 실행 파일로 전체·개별·복수 항목 점검 가능
- 결과와 항목별 증적을 TXT 및 TSV 형식으로 로컬 저장
- 설정 변경, 서비스 재시작, 패키지 설치·업그레이드, 네트워크 스캔 및 자동 조치 없음

| 영역 | 점검 코드 | 개수 |
|---|---|---:|
| 계정 관리 | U-01~U-13 | 13 |
| 파일 및 디렉터리 | U-14~U-33 | 20 |
| 서비스 관리 | U-34~U-63 | 30 |
| 패치 관리 | U-64 | 1 |
| 로그 관리 | U-65~U-67 | 3 |
| 합계 | | 67 |

## 저장소 구조

```text
kisa2026-rocky-linux-audit/
  Run-KisaAudit.sh                  # 모듈 실행기
  checks/
    U-01.sh                         # U-01의 실제 진단 함수
    U-02.sh
    ...
    U-67.sh
  lib/
    common.sh                       # 메타데이터 및 공통 점검 함수
    runner.sh                       # 공통 보고서, 인자 및 실행 처리
  scripts/
    build-standalone.sh             # 통합 파일 생성
  tests/
    Test-Structure.sh               # 문법/구조/두 실행 방식의 일치 검사
  KISA2026_RockyLinux_Audit.sh       # 단일 파일로 복사 가능한 생성본
  README.md
  .gitignore
  .gitattributes
```

v1.1.0에서는 기존 67개 진단 함수의 로직을 변경하지 않고 실제 점검 코드를 각 파일로 분리했다. 단일 통합 파일은 모듈에서 생성되므로 두 방식의 진단 로직은 동일하다.

v1.1.1에서는 Rocky Linux 8.8 실제 실행에서 발견된 서비스 적용 여부 반환 코드 오류를 수정했다. U-40, U-45~U-51, U-53~U-57, U-59~U-61에서 서비스 미사용 또는 확인 불가 시 N/A 또는 Manual이 Error로 덮이는 문제를 해결했다. 53개 재현 테스트(미사용, 수집 불가, 포트 후보, inetd/xinetd 후보)와 실제 오류 반환 테스트를 추가했다. 판정 기준이나 서버 설정은 변경하지 않았다.

v1.1.2에서는 Rocky Linux 8.8에서 U-43이 도메인명 초기화 보조 단위(`nis-domainname.service`)를 실제 NIS 데몬으로 인식한 오탐을 수정했다. 보조 단위는 별도 증적에 표시하고 실제 NIS/NIS+ 데몬과 활성화 단위만 판정에 사용한다. 8개 재현 테스트를 추가했다. 참고: [Red Hat NIS 지원 상태](https://access.redhat.com/kb/5991271), [Red Hat hostname 패키지 소스](https://gitlab.com/redhat/centos-stream/rpms/hostname/-/tree/c10s).

## 실행 방법

GitHub의 Code → Download ZIP으로 다운로드하고 압축 해제한다. 대상 Rocky Linux VM에 전체 폴더를 복사한다. 모듈 방식에서는 checks/와 lib/ 폴더 구조를 유지한다. 파일 하나만 복사하려면 KISA2026_RockyLinux_Audit.sh를 사용한다. root 권한이 필요하나, 문법과 자체 테스트는 일반 계정에서도 실행할 수 있다.

```bash
# 문법 검사 및 보조 함수/결과 저장 테스트
bash -n KISA2026_RockyLinux_Audit.sh
bash KISA2026_RockyLinux_Audit.sh --self-test

# 전체 점검 (root 계정) — 두 방식 중 하나 선택
bash Run-KisaAudit.sh
bash KISA2026_RockyLinux_Audit.sh

# 개별 점검 — 두 방식 중 하나 선택
bash checks/U-01.sh
bash KISA2026_RockyLinux_Audit.sh --item U-01

# 여러 항목 및 저장 디렉터리 지정
bash KISA2026_RockyLinux_Audit.sh --item U-01,U-02,U-03 --output-dir /root/kisa-results

# 로컬 파일 검색 제한 시간 변경(초)
bash KISA2026_RockyLinux_Audit.sh --scan-timeout 300

# 점검 목록 및 도움말
bash KISA2026_RockyLinux_Audit.sh --list
bash KISA2026_RockyLinux_Audit.sh --help
```

일반 계정에서는 허가된 sudo 권한으로 진단을 실행한다. 운영 장비 전에 시험 VM에서 검증한다.

## 개발 및 구조 검증

점검 로직을 변경할 경우 checks/U-XX.sh 또는 lib/를 수정하고 통합 파일을 다시 생성한다.

```bash
bash scripts/build-standalone.sh
bash tests/Test-Structure.sh
```

통합 생성본을 직접 수정하지 않는다. 구조 테스트는 67개 점검 파일, Bash 문법, 전체/개별 실행기 연결, 점검 목록, 자체 테스트 및 생성본과 모듈의 일치를 확인한다.

## 결과 파일

```text
results/
  KISA2026_<HOST>_<VERSION>_<TIME>_<RANDOM>/
    KISA2026_result.txt
    KISA2026_summary.tsv
    items/
      U-01.txt
      U-02.txt
      ...
      U-67.txt
```

| 판정 | 의미 |
|---|---|
| Good | 수집된 증적 기준 양호 |
| Vulnerable | 확인된 기준 미충족 |
| Manual | 운영 정책·실효 설정 등 담당자 수동 확인 필요 |
| N/A | 확인된 범위에서 적용 대상 없음 |
| Error | 진단 중 증적 수집 또는 실행 오류 |

Manual, N/A, Error는 Good에 합산하지 않는다. 실제 결과는 호스트명, 계정명, 서비스 및 내부 경로 등을 포함할 수 있으므로 Git에 업로드하지 않는다. 비밀번호 해시 및 SNMP 커뮤니티 문자열 원문은 보고서에 기록하지 않는다.

## 제한 및 검증

- 원문 항목 번호와 시작 페이지 대조, Bash 문법, 67개 분리 항목, 모듈/통합 생성본 일치, 보조 함수/결과 저장 자체 테스트 완료.
- Rocky Linux 8.8 VM에서 v1.1.0의 67개 항목 실행이 보고되었으며, 발견된 16개 항목의 반환 코드 오류를 v1.1.1에서 재현·수정했다. v1.1.1은 Rocky 8.8에서 전체 67개 항목을 실행해 Error 0건을 확인했다. U-43의 보조 단위 오탐을 v1.1.2에서 재현·수정했다. v1.1.2의 실제 Rocky 8.8 재실행 및 다른 Rocky 8/9/10 버전 검증은 아직 필요하다.
- 로컬 파일 시스템 및 표준 설정·서비스를 점검한다. 운영 환경의 별도 설정, 네트워크 정책, 외부 계정, 비표준 서비스, 실제 패치 최신성 등은 수동 검토가 필요하다.
- 일부 이전 마이너 릴리스는 후속 릴리스로 대체되어 보안 업데이트 지원이 종료될 수 있다. U-64는 [Rocky Linux 공식 릴리스 정책](https://docs.rockylinux.org/latest/releases/) 및 벤더 보안 권고와 대조해야 한다.
- root SSH 접속 허용 등 업무상 필요한 예외가 취약 또는 수동 확인으로 나올 수 있으나, 스크립트는 설정을 변경하지 않는다. 최종 판정은 기관의 승인된 보안 정책과 증적을 바탕으로 결정한다.
