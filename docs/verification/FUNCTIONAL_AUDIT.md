# 기능 실증 감사 (Deep Functional Audit) — HackNyang KSC 1.4.0 → 1.4.1

- 감사일: 2026-12-09 · 대상: 저장소 HEAD `7282478` (1.4.0) 및 수정본 1.4.1
- 범위: 이 저장소의 제품 **Scout = HackNyang KSC** 전체. 요구서 07장(Aegis 방화벽)은 이 저장소에 없는 제품이므로 **N/A**.
  AI Agent Boarding·MCP·외부 AI는 요청에 따라 제외.
- 원칙: 실제로 실행한 것만 PASS. 코드 분석이나 테스트 통과만으로는 PASS로 기록하지 않음. 실행하지 못한 항목은 NOT TESTED/BLOCKED.
- 수정 내역과 전후 비교는 [REMEDIATION_REPORT.md](REMEDIATION_REPORT.md)에, 회귀 결과는 [REGRESSION_REPORT.md](REGRESSION_REPORT.md)에 있습니다.

## 1. 환경과 실행 중인 제품

| 항목 | 확인 값 |
|---|---|
| OS / 커널 | Kali 2026.4, Linux 7.2.15 (VMware VM), Python 3.14.10, 일반 사용자 `kali`(uid 1000) |
| 사용자 인스턴스 | PID 55589, `127.0.0.1:8000`, 데이터 `~/.local/share/ksc`. `/static/app.css` 첫 줄 "design system (1.4)" 및 로그인 화면 `v1.4.0` → **저장소 HEAD(1.4.0)와 같은 코드**. 이 인스턴스와 데이터는 감사 중 건드리지 않음 |
| 감사용 인스턴스 | 새 `KSC_DATA`(임시 디렉터리)로 `127.0.0.1:8010` 등 별도 실행. 최초 1회 비밀번호는 파일(0600)로만 전달하고 출력·기록하지 않음 |
| 실습 대상 (모두 127.0.0.1) | `python3 -m http.server 8099`(평문 HTTP, 디렉터리 리스팅) · 자체 서명 HTTPS 실습 앱 `:8443`(HttpOnly·Secure·SameSite 없는 쿠키, `X-Powered-By`, 버전 노출 `Server`; `FIXED` 파일이 있으면 HttpOnly 적용) |
| 설치된 도구 (실측) | nmap 7.991(`cap_net_raw`), curl 8.23.0, sslscan, whatweb, nikto, nuclei, tshark/dumpcap(`cap_net_raw,cap_net_admin`), exiftool, file, openssl, **lynis 3.1.7, trivy, checkov** (문서에는 미설치로 적혀 있었으나 현재 설치됨). suricata 미설치 |
| 외부 접속 | 진단 대상은 127.0.0.1뿐. 예외: `trivy config`가 자체 점검 규칙 번들을 내려받음(도구 자체 갱신, 공격 아님) · `install.sh` 검증 중 PyPI에서 의존성 설치 |
| 변경하지 않은 것 | 호스트 방화벽, 라우팅, 관리 접속, 사용자 인스턴스·DB, 전역 git 설정, 원격 저장소(push 없음) |

## 2. 검증 방법

- **6단계**: ① 화면 표시 → ② API 호출 → ③ 실제 엔진 실행 → ④ 실제 결과 → ⑤ GUI/로그/통계/보고서 반영 → ⑥ 실패·예외·복구.
  표의 `단계` 열은 순서대로 `P`(통과) · `F→X`(실패 후 수정·재검증) · `N`(해당 없음) · `-`(미실행).
- **API 구동기**: 감사용 HTTP 클라이언트(httpx)로 실제 로그인·CSRF 토큰을 쓰고 화면과 같은 엔드포인트를 호출. 작업은 `/api/jobs/{id}`로 완료까지 폴링.
- **원본 대조**: 작업 디렉터리의 원본 파일(`nmap.xml`, `headers.txt`, `sslscan.xml`, `nikto.json`, `nuclei.jsonl`, `whatweb.json`, `lynis-report.dat`)과
  DB(services, findings, finding_events, jobs.summary)를 스크립트로 직접 비교.
- **브라우저**: `scripts/ui_check.py`(Playwright + 시스템 Chromium). 실제 실행 흐름, 49개 화면 × 한/영 × 다크/라이트, 768/420/390px, UX 상호작용을 확인.
  HTTP 전수 점검: 339개 경로 × 한/영 = 678회 요청에서 상태 코드와 템플릿 오류를 확인.

## 3. 기능 인벤토리와 판정

상태 값: PASS / FAIL / FIXED / PARTIAL / BLOCKED / N/A / NOT TESTED. FIXED 항목의 결함 번호(AUD-xx)는 REMEDIATION_REPORT에 설명되어 있습니다.

| ID | 메뉴 | 기능 | API | 실제 엔진 | 검증 방법 | 단계 ①~⑥ | 상태 |
|---|---|---|---|---|---|---|---|
| FUNC-001 | 로그인 | 로그인/실패/로그아웃 | `POST /login`, `/logout` | scrypt, sessions 테이블 | 잘못된 비밀번호 → `?e=bad`, 정상 → 303 `/`, 로그아웃 후 303 `/login` | P P N P P P | PASS |
| FUNC-002 | 로그인 | 실패 횟수 제한 | `POST /login` | 메모리 rate limit(60초 5회) | 5회 실패 후 올바른 비밀번호도 `?e=rate` | N P N P P P | PASS |
| FUNC-003 | 계정 | 최초 비밀번호 강제 변경 | `/account/password` | users.must_change | GET은 변경 화면으로 이동. **변경 전에도 POST(프로젝트 생성)가 성공** → 수정 후 폼 303·API 403, 프로젝트 생성 안 됨 | P P N P P F→X | FIXED (AUD-09) |
| FUNC-004 | 계정 | 비밀번호 변경 검증 | `POST /account/password` | scrypt | 현재 비밀번호 틀림·불일치·약함(10자 미만)·성공 4가지 | P P N P P P | PASS |
| FUNC-005 | 계정 | 변경 시 다른 세션 종료 | 〃 | sessions | **수정 전에는 다른 세션이 계속 200**. 수정 후 다른 세션은 303 `/login`, 변경한 세션은 유지 | N P N P P F→X | FIXED (AUD-08) |
| FUNC-006 | 공통 | CSRF·동일 출처·보안 헤더·CSP | 미들웨어 | — | 토큰 없음 403, 다른 Origin 403, CSP/XFO/nosniff/Referrer-Policy 응답 확인 | N P N P N P | PASS |
| FUNC-007 | 공통 | 비로그인 접근 | 전체 | — | 화면 303 `/login`, API 401 | N P N P N P | PASS |
| FUNC-008 | 프로젝트 | 생성·편집·빈 이름 | `POST /projects`, `/edit` | projects | 생성 303, 공백 이름 거부, 편집 반영 | P P N P P P | PASS |
| FUNC-009 | 프로젝트 | 삭제(이름 확인) | `POST /projects/{id}/delete` | DB + 파일 | 이름 불일치 → `?e=confirm`. **수정 전: 작업 행·증거 행·원본 출력·PCAP 파일이 남음**(화면 문구는 "자산·결과가 함께 삭제"). 수정 후 0건·0파일, 데이터 디렉터리 유지 | P P N P P F→X | FIXED (AUD-06) |
| FUNC-010 | 프로젝트 | 프로젝트 격리 | 쿠키 `project` | scope/findings | 범위 없는 프로젝트 B에서 127.0.0.1 → `empty_scope`, B 보고서의 발견 사항 0건 | N P N P P N | PASS |
| FUNC-011 | 범위 | 등록(IP/CIDR/호스트/URL/제외) | `POST /projects/{id}/scope` | scope.add_entry | 중복·공인 IP(8.8.8.8, 10.0.0.0/7) 확인 요구·잘못된 값·해석 실패·제외 등록 | P P N P P P | PASS |
| FUNC-012 | 범위 | 대상 검증(기본 거부) | `POST /api/scope/check` | scope.check | 범위 안/밖/제외/명령 주입(`;id`, `-iL`)/너무 큰 대역/`file://` 거부 | N P N P N P | PASS |
| FUNC-013 | 범위 | **URL 범위 = scheme·host·port** | 〃 | 〃 | **수정 전: URL `http://127.0.0.1:8099`만 등록해도 `:22`, `https://…:8443`, Nmap `-p-` 전체 포트가 허용됨**. 수정 후 같은 출처만 허용, 호스트 스캔 거부 | N P P P N F→X | FIXED (AUD-01) |
| FUNC-014 | 범위 | 실행 직전 재검증(DNS) | runner `pre()` | scope.check | 자동 테스트(기존)로 확인. 실제 DNS 변경 공격은 재현하지 않음 | N N P N N P | PARTIAL |
| FUNC-015 | 네트워크 발견 | Nmap 실행(-sT/-sS/-sn, 포트 프로필) | `/api/nmap/preview`·`run` | nmap 7.991 | 127.0.0.1 실제 실행 성공. 미리보기 문자열 == 작업 화면 실행 명령 | P P P P P P | PASS |
| FUNC-016 | 네트워크 발견 | XML → 자산·서비스 | runner 파서 | nmap.parse_job | 원본 XML의 열린 포트 == DB 서비스(8000 Uvicorn, 8443) | N N P P P N | PASS |
| FUNC-017 | 네트워크 발견 | 재스캔 시 닫힌 포트 반영 | 〃 | 〃 | 20개 포트 스캔은 정상. **100개 스캔에서 `<extraports state=closed>`로 요약된 포트가 DB에서 계속 open** → 수정 후 closed, 다시 열면 open | N N P P F→X N | FIXED (AUD-07) |
| FUNC-018 | 네트워크 발견 | 스캔 비교 | `/jobs/{id}?compare=` | nmap.diff | 화면 200, 오류 없음(전수 점검) | P N N P P N | PASS |
| FUNC-019 | 네트워크 발견 | 옵션 허용 목록 | preview | nmap.normalize | `-sU` 같은 목록 밖 옵션 → `opt.scan` | N P N P N P | PASS |
| FUNC-020 | 웹 보안 | curl 헤더·쿠키 점검 | `/api/webcheck/*` | curl 8.23 | HTTP 8099, HTTPS 8443 실제 실행. 원본 `headers.txt`와 규칙 결과 일치, 쿠키 값 DB 미저장(마스킹) | P P P P P P | PASS |
| FUNC-021 | 웹 보안 | curl 7.81 호환(알려진 버그) | 파서 | curl `-w %{json}` | 수정 후 7.81 형식(JSON 첫 키가 `certs`가 아님) 파싱을 자동 테스트로 확인. **실제 curl 7.81 바이너리로는 실행하지 못함** | N N - P N P | FIXED (AUD-11, 실제 7.81 미검증) |
| FUNC-022 | 웹 보안 | 리다이렉트 미추적 | preview | curl argv | 실행 명령에 `-L` 없음 | N P N P N N | PASS |
| FUNC-023 | 웹 보안 | sslscan TLS 점검 | `/api/sslscan/*` | sslscan | 원본 XML 활성 프로토콜 TLS1.0~1.3 == 요약, 오래된 프로토콜·자체 서명·약한 암호 Finding | P P P P P N | PASS |
| FUNC-024 | 웹 보안 | WhatWeb 기술 식별 | `/api/whatweb/*` | whatweb | 원본 플러그인 6개 == 요약 6개 | P P P P P N | PASS |
| FUNC-025 | 취약점 진단 | Nikto | `/api/nikto/*` | nikto | **원본 13건 → Finding 12건**(같은 ID·URL의 헤더 누락 2건이 하나로 합쳐지고 제목과 근거가 서로 다른 항목을 가리킴) → 수정 후 13 == 13 | P P P P F→X N | FIXED (AUD-05) |
| FUNC-026 | 취약점 진단 | Nuclei(quick) | `/api/nuclei/*` | nuclei | 4분 49초, 원본 JSONL 12건 == Finding 12건(info) | P P P P P N | PASS |
| FUNC-027 | 작업 | 실시간 출력·경과 시간 | `GET /api/jobs/{id}?offset=` | runner.tail | 폴링으로 출력 누적·완료 상태 확인 | P P P P P N | PASS |
| FUNC-028 | 작업 | 취소(프로세스 그룹) | `POST /api/jobs/{id}/cancel` | os.killpg | 실행 중 취소 → `cancelled`, exit -15, nmap 프로세스 없음. 재취소·없는 작업 → `ok:false`, 없는 작업 조회 404 | P P P P P P | PASS |
| FUNC-029 | 작업 | 타임아웃 | runner | 〃 | 제한 1분 → `failed/timeout`, 1분 0초, 프로세스 없음, 작업 화면 표시 | P P P P P P | PASS |
| FUNC-030 | 작업 | 동시 실행 제한 설정 | `POST /settings` | runner | **수정 전: 1로 저장(“저장됨”)해도 두 작업이 동시에 running**(재시작 전까지 적용 안 됨) → 수정 후 running/queued, 대기 작업 취소 가능 | P P P P F→X N | FIXED (AUD-03) |
| FUNC-031 | 작업 | 서버 종료 시 실행 중 작업 | 프로세스 종료 | runner | **수정 전: 서버 종료 후에도 nmap이 계속 스캔(고아 프로세스, 타임아웃·취소 불가), DB는 interrupted** → 수정 후 SIGTERM 시 nmap 종료, interrupted 기록 | N N P P P F→X | FIXED (AUD-02) |
| FUNC-032 | 작업 | 재시작 후 중단 작업 표시 | `recover()` | DB | 재시작 시 queued/running → interrupted | N N N P P P | PASS |
| FUNC-033 | 작업 | 같은 데이터 디렉터리 이중 실행 | `python -m ksc` | — | **수정 전: 두 번째 서버가 첫 서버의 실행 중 작업을 interrupted로 바꿈**(run.sh는 PID 파일로 막지만 직접 실행은 못 막음) → 수정 후 잠금 파일로 두 번째 실행 거부(exit 1) | N N N P P F→X | FIXED (AUD-10) |
| FUNC-034 | 작업 | 도구 미설치 | `/api/*/run` | tools.detect | PATH에서 sslscan·nikto·nuclei·lynis를 뺀 인스턴스: 미리보기 가능, 실행 `tool_missing`, 화면에 미설치·설치 명령 표시 | P P N P P P | PASS |
| FUNC-035 | 작업 | 출력 크기 상한 | runner | 〃 | 기존 자동 테스트로만 확인(실제 대용량 출력 미재현) | N N P N N P | PARTIAL |
| FUNC-036 | 작업 | 작업 목록·감사 로그 | `/jobs`, `/jobs?all=1` | jobs/audit | 화면 200, 감사 로그에 로그인·작업·내보내기·무결성 기록 | P P N P P N | PASS |
| FUNC-037 | Findings | 상태 변경·이력 | `POST /findings/{id}/status` | findings.set_status | resolved 기록·이벤트 생성. 목록에 없는 상태 값은 조용히 무시(화면에서는 선택지로만 입력 가능) | P P N P P P | PASS |
| FUNC-038 | Findings | 조치 → 재진단 → 자동 재검증/재발 | webcheck 재실행 | findings.reconcile | 실습 앱에 HttpOnly 적용 → `reverified`, 되돌리면 `needs_review`(재발) | P P P P P P | PASS |
| FUNC-039 | Findings | 도구 간 병합(dedup) | upsert | dedup_key | curl·nikto의 같은 헤더 문제가 하나로 병합. 같은 도구의 다른 항목이 합쳐지는 결함은 AUD-05에서 수정 | N N P P P N | PASS |
| FUNC-040 | Findings | 오탐 처리 | 상태 false_positive | — | 대시보드 집계에서 제외, 보고서 JSON에는 상태와 함께 포함 | P P N P P N | PASS |
| FUNC-041 | 대시보드 | 수치 == DB | `/` | stats() | 자산 2·열린 서비스 2·발견 100(오탐 제외)·작업 40이 화면과 일치 | P P N P P N | PASS |
| FUNC-042 | 대시보드 | 시스템 모니터 | `GET /api/system` | /proc | MemTotal·호스트명이 /proc·hostname과 일치 | P P P P P N | PASS |
| FUNC-043 | 보고서 | HTML/MD/JSON/CSV | `/reports/{id}/report.*` | reports | 4형식 200, 없는 프로젝트 404, 없는 형식 400, 쿠키 비밀 값 미포함 | P P N P P P | PASS |
| FUNC-044 | 증거 | 업로드·해시·읽기 전용 | `POST /api/evidence` | sha256/file | 파일 모드 0444, 해시 기록 | P P P P P P | PASS |
| FUNC-045 | 증거 | 무결성 확인·변조 감지 | `POST /evidence/{id}/verify` | sha256 | 정상 "일치", 변조 후 감사 로그 `MISMATCH`. **트래픽 화면에서 누르면 포렌식 화면으로 이동** → 수정 후 원래 화면으로 복귀 | P P P P F→X P | FIXED (AUD-12) |
| FUNC-046 | 트래픽 | PCAP 분석 | evidence(kind=pcap) | tshark | lab.pcapng 27패킷, 평문 HTTP Finding 1, 분석 후 무결성 유지 | P P P P P P | PASS |
| FUNC-047 | 트래픽 | 실시간 캡처 → 자동 분석 | `/api/dumpcap/*` | dumpcap → tshark | lo 10초, `host 127.0.0.1` 필터, 2,636패킷, HTTP Host 127.0.0.1:8099 집계. 잘못된 인터페이스·시간 거부 | P P P P P P | PASS |
| FUNC-048 | 포렌식 | 메타데이터 | evidence(kind=forensics) | exiftool | cert.pem 실제 분석 성공, 무결성 유지 | P P P P P N | PASS |
| FUNC-049 | 시스템 | Lynis 로컬 감사 | `POST /api/local/lynis` | lynis 3.1.7 | 일반 사용자 실행 2분 7초, 하드닝 지수 58. **원본 54건 → Finding 48건**(같은 테스트 ID 제안 병합) → 수정 후 54 == 54 | P P P P F→X P | FIXED (AUD-05) |
| FUNC-050 | 컨테이너 | Trivy 가져오기 | evidence(kind=trivy) | 실제 `trivy config` 출력 | 로컬 Dockerfile 실제 점검 결과 가져오기 성공 | P P P P P P | PASS |
| FUNC-051 | 컨테이너 | Checkov 가져오기 | evidence(kind=checkov) | 실제 `checkov -d` 출력 | 성공 | P P P P P P | PASS |
| FUNC-052 | 취약점 진단 | OpenVAS 가져오기 | evidence(kind=openvas) | 파서 | 공개 형식 fixture 성공, DTD 포함 XML 거부. 실제 Greenbone 출력 없음 | P P N P P P | PARTIAL |
| FUNC-053 | 위협 탐지 | Suricata eve.json | evidence(kind=suricata) | 파서 | fixture 성공, 빈 파일은 경보 0건 성공. suricata 미설치로 실제 출력 없음 | P P N P P P | PARTIAL |
| FUNC-054 | AD | PingCastle 가져오기 | evidence(kind=pingcastle) | 파서 | fixture 성공(Windows 도구, 실제 출력 없음) | P P N P P P | PARTIAL |
| FUNC-055 | 무선 | airodump CSV | evidence(kind=airodump) | 파서 | fixture 성공, 바이너리 거부(`not_airodump`). 무선 어댑터 없음 | P P N P P P | PARTIAL |
| FUNC-056 | 가져오기 공통 | 잘못된 파일 처리 | `POST /api/evidence` | imports.run | 깨진 JSON·DTD·비PCAP·알 수 없는 종류는 정상 거부. **구조가 다른 JSON(`[]`, `"x"`, `42`) → HTTP 500 + 작업이 영구 running** → 수정 후 `failed(parse_error)` | P P N P F→X F→X | FIXED (AUD-04) |
| FUNC-057 | 인증·암호 실습 | 해시·Salt | `POST /api/crypto/hash` | hashlib + sha256sum | hashlib == 실제 sha256sum, Salt마다 다른 scrypt | P P P P P N | PASS |
| FUNC-058 | 인증·암호 실습 | 파일 해시·매직 | `POST /api/crypto/file` | file | PDF 매직, SHA-256 일치 | P P P P P N | PASS |
| FUNC-059 | 인증·암호 실습 | 인증서 해석 | `POST /api/crypto/cert` | openssl x509 | 지문이 openssl 직접 실행과 일치, PEM 아님 거부 | P P P P P P | PASS |
| FUNC-060 | Easy Center | 시나리오 진행·저장 | `/easy/{sid}/go`·`reset` | easy_progress | 범위 밖 대역 거부(`e=out_of_scope`), 잘못된 키 거부, 진행 저장, 작업 연결, 다른 작업 ID 무시, 처음부터 | P P P P P P | PASS |
| FUNC-061 | Easy Center | 11개 시나리오 48단계 화면 | `/easy/{sid}?step=` | — | 전 단계 한/영 200 | P N N P N N | PASS |
| FUNC-062 | 학습 | 카드 80·검색·필터 | `/learn`, `/learn/{id}` | content | 전 카드 한/영 200, 프로젝트 발견 위치 연결 | P N N P P N | PASS |
| FUNC-063 | 지식 | KB(CVE/CWE/CVSS) | `/kb` | content | 200, 도구 보고 CVE/CWE만 표시 | P N N P P N | PASS |
| FUNC-064 | 도구센터 | 88개 도구·비교 10·다시 감지 | `/tools`, `/tools/{id}`, `POST /tools/redetect` | shutil.which | 전 상세·비교 화면 200, 미설치 감지(FUNC-034) | P P P P P P | PASS |
| FUNC-065 | 설정 | 저장·불러오기·범위 제한 | `POST /settings` | settings 테이블 | 999/0/-5 → 8/1/1로 제한. 숫자가 아닌 값은 FastAPI 422 JSON(화면 입력은 숫자 필드라 일반 사용으로는 발생하지 않음) | P P N P P P | PASS |
| FUNC-066 | 정보·버전 | About, `/api/version` | — | VERSION | 200 | P P N P N N | PASS |
| FUNC-067 | 미구현 메뉴 | 준비 중 표시 | `/{area}` | — | 현재 모든 메뉴가 구현되어 준비 중 화면 없음, 없는 경로 404 | N P N P N P | PASS |
| FUNC-068 | 설치·실행 | install.sh / run.sh | 셸 | venv | 깨끗한 사본에서 install.sh exit 0. run.sh 시작·중복 시작 안내·재시작(같은 포트)·중지·비밀번호 재설정 | N N P P N P | PASS |
| FUNC-069 | 화면 전체 | 한/영·다크/라이트·반응형 | 전체 GET | — | 678회 HTTP 전수 점검 오류 0. 브라우저 결과는 REGRESSION_REPORT 참조 | P N N P N N | PASS |
| FUNC-070 | 07장 Aegis | 방화벽 제품 기능 | — | — | 이 저장소에 없는 제품 | N N N N N N | N/A |

### UI 전용·임시·샘플 기능
- **교육 모드 샘플**(`content/samples.json`, 문서용 주소 192.0.2.10): 프로젝트가 없을 때만 표시되며 DB·대시보드·보고서에 섞이지 않음(화면 확인).
  가져오기 fixture는 `tests/fixtures`의 공개 형식 테스트 데이터이고, 감사 프로젝트에서만 사용했음.
- **UI 전용(엔진 없음)**: 시각화 14종(단계 재생), 퀴즈, 표 정렬·필터·페이지(클라이언트 측). 기능이 아니라 교육·표시 요소.
- **미구현으로 표시된 것**: BloodHound·Kismet·MobSF 가져오기는 메뉴에 실행 기능이 없고 도구센터에 '외부 프로그램 활용'으로만 안내됨(정직한 표시).

## 4. 08장 장애 사례 결과

| 사례 | 결과 |
|---|---|
| 프로그램 없음 | FUNC-034 PASS (`tool_missing`, 설치 명령 안내). 탐지 후 삭제된 경우 `tool_not_installed`(자동 테스트) |
| 서비스 중지 | 실습 앱 중지 → Nmap이 closed로 보고, AUD-07 수정 후 DB 반영 |
| 잘못된 입력 | 범위·옵션·URL·파일 형식 모두 거부. 구조가 다른 JSON은 AUD-04에서 수정 |
| 없는 인터페이스 | `opt.iface` 거부 |
| 잘못된 IP/포트 | `scope.invalid`/`out_of_scope`, 범위 밖 포트는 AUD-01에서 수정 |
| 빈 데이터·오래된 데이터 | 빈 eve.json → 경보 0건. 오래된 open 서비스는 AUD-07 |
| 비정상 출력 | curl exit 56(TLS close_notify 없음)이어도 응답이 있으면 성공(기존 처리 확인). nikto 잘린 JSON → `json_incomplete`(코드·기존 테스트) |
| 권한 부족 | 웹 프로세스는 root가 아님. SYN·캡처는 기존 capability 사용(실측) |
| 명령 실패 / 타임아웃 / 취소 | FUNC-028·029 PASS |
| 중복 실행 | 같은 대상 동시 실행 허용(설계). 같은 데이터 디렉터리 이중 서버는 AUD-10 |
| 네트워크 장애 | 브라우저 네트워크 차단 시 알림 표시(ui_check UX 검사) |
| 설정 저장 실패 | 범위를 벗어난 값은 제한. 숫자가 아닌 값은 422 JSON(Low, 미수정) |
| 서비스 재시작 / 중단 작업 재실행 | interrupted 표시(FUNC-032). 재실행은 같은 화면에서 새 작업으로 실행되고 자동 재개는 없음(설계) |

## 5. 한계와 미검증 항목

- **NOT TESTED**: 실제 curl 7.81(Ubuntu 22.04) 바이너리, 실제 Greenbone·PingCastle·Suricata·airodump 출력, 원격 실습 VM(Metasploitable/DVWA) 대상 진단,
  실제 DNS 재바인딩 공격 재현, 출력 상한(50MB) 실측, 스크린 리더·Firefox/Safari·실제 휴대폰.
- **BLOCKED**: 무선 모니터 모드(어댑터 없음), Suricata 실시간 센서(미설치, 설치에는 sudo 필요).
- **설계상 한계(결함 아님)**: 단일 관리자 계정이라 프로젝트 간 권한 분리는 없음(쿠키로 선택한 프로젝트 기준).
  SIGKILL이나 전원 차단으로 서버가 죽으면 실행 중 도구를 정리할 수 없음(다음 시작 시 interrupted로 표시).
- 감사에 쓴 비밀번호·세션 토큰은 이 문서와 git에 넣지 않았음. 실습 앱 쿠키 값(`sid=abc123secret`)은 일부러 만든 가짜 값이며 DB·보고서에 저장되지 않음을 확인했음.
