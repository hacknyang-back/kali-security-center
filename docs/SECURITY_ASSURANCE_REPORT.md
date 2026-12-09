# Security Assurance Report — HackNyang KSC Scout 1.4.2 (내부)

- 검증일: 2026-12-09 ~ 2026-12-10 (KST) · 기준 커밋 `a8357b0`(1.4.1) → 검증 빌드 1.4.2
- 검증 빌드 지문(SHA-256, `ksc.trust.fingerprint()`): `04504c2942fce95a78224402ad6c94a8bb5ffcb14a006e8321f63b454962b806`
- 환경: Kali Linux VM 1대(메모리 1.9 GB, 4 vCPU), Python 3.14.10, FastAPI 0.166.0, 실습 대상은 모두 127.0.0.1
- 공개 기록: `ksc/content/trust.json` → 앱 **관리 → 보안 검증**(`/trust`), `docs/SECURITY_AND_TRUST.md`(같은 JSON에서 생성)
- 원본 증거: 저장소 밖 `~/ksc-security-evidence/2026-12-09/{baseline,final}/` (커밋하지 않음, 아래 해시로 식별)
- 이 보고서에는 비밀번호·세션 토큰·키·호스트 외부 IP를 넣지 않았습니다.

## 1. 공격 표면과 주요 위험

| 표면 | 위험 | 기존 방어 | 우선순위 |
| --- | --- | --- | --- |
| 도구 실행(`/api/<tool>/run`, Easy Center) | 명령 주입, 무단 스캔(범위 밖 대상) | argv 배열·셸 없음, 옵션 허용 목록, 범위 기본 거부 + 실행 직전 DNS 재확인 | MUST |
| 웹 UI/API(약 60개 경로) | 인증 우회, CSRF, XSS, 열린 리다이렉트, 클릭재킹 | 세션 쿠키 HttpOnly·SameSite=Strict, 세션별 CSRF 토큰 + 출처 확인, Jinja 자동 이스케이프, CSP | MUST |
| 파일 업로드·가져오기(pcap, XML/JSON 결과) | 경로 조작, XML 엔티티 공격, 파서 오류 | 파일 이름 정리, DTD 거부, 형식별 파서 | MUST |
| 결과·증거 데이터(SQLite, `evidence/`) | 다른 프로젝트 데이터 삭제·노출, 무결성 | SHA-256 기록, 0444 보관, 데이터 디렉터리 한정 | MUST |
| 프로세스 권한 | root 실행, 권한 상승 | 웹 프로세스 일반 사용자, sudo 없음, nmap은 Kali의 cap_net_raw만 | MUST |
| 외부 통신 | 원격 측정·업데이트 확인·CDN | 오프라인 설계, 글꼴 로컬 번들 | SHOULD |
| 의존성·배포 파일 | 알려진 취약 패키지, 악성 파일, 비밀정보 커밋 | 버전 고정 | SHOULD |
| LAN 공개(`KSC_BIND`) | 평문 전송, 비밀번호 대입 | 기본 127.0.0.1, 시작 시 경고 | MAY(수용 위험으로 기록) |

## 2. 적용한 검사와 결과

명령의 `$T`는 `~/ksc-security-evidence/tools`(저장소 밖에 설치한 검사 도구), `$O`는 증거 폴더. 자동 검사는 `scripts/security_scan.sh`로 다시 실행할 수 있습니다.

| ID | 분야 | 도구·버전 | 명령(요약) | 종료 코드 | 결과 | 상태 |
| --- | --- | --- | --- | --- | --- | --- |
| 01 | SAST | Bandit 1.9.4 | `bandit -r ksc scripts -f json` | 1(경고 있음) | 수정 전 경고 61건 → 수정 후 59건, 실제 취약점 0 (§3) | PASS |
| 02 | SCA | pip-audit 2.10.1 | `pip-audit -r requirements.txt` / `--path .venv/...` | 0 / 0 | 24개·28개 패키지, 취약점 0 | PASS |
| 03 | Secret | Gitleaks 8.30.1 | `gitleaks git .` / `gitleaks dir .` | 0 / 0 | 16개 커밋(1.53 MB)·작업 트리, 0건 | PASS |
| 04 | DAST | OWASP ZAP 2.17.0 | API 구동(`tools/dast.py`): 스파이더 + 패시브 + 액티브 | 0 | 높음 0, 실제 문제 2건 수정(SEC-03, SEC-04) (§3) | PASS |
| 05 | Malware | ClamAV 1.4.7 | `clamscan -r --scan-archive=yes release.tar .` | 0(분할 실행 전부) | 290개 파일, 감염 0 | PASS |
| 06 | Network | TShark 4.6.10 + strace 7.3 | `tshark -i eth0 -a duration:200` + strace `connect` | 0 | KSC 연결은 전부 127.0.0.1 | PASS |
| 07 | Behavior | strace 7.3 | `strace -f -e trace=execve,connect,openat` | 0 | 셸 실행 없음, 쓰기는 데이터 디렉터리만 | PASS |
| 08 | Integrity | sha256sum (coreutils 9.12) | `scripts/make_checksums.sh` 후 `sha256sum -c SHA256SUMS` | 0 | 284개 파일(검사 시점) · 커밋 시 287개, 불일치 0 | PASS |
| 09 | Input | pytest 9.2.0 | `pytest tests/test_security.py tests/test_audit.py ...` | 0 | 수정 전 4건 실패 재현 → 수정 후 통과 | PASS |
| 10 | Access | pytest 9.2.0, curl 8.23.0 | 등록 경로 전수 자동 열거 테스트 + curl 헤더 재확인 | 0 | 비로그인 접근·CSRF·교차 출처 전부 거부 | PASS |

제품 특화: 범위 강제 PASS, 셸 없는 실행 PASS, root 없이 실행 PASS, 결과·증거 데이터 PASS, 로그인 시도 제한 ACCEPTED RISK,
LAN 전송 암호화 ACCEPTED RISK, 원격 실습 VM 대상 진단 NOT TESTED. 합계 17개 중 실행 16, PASS 14, ACCEPTED RISK 2, NOT TESTED 1, FAIL 0.

### 실행 세부

- **DAST** — 대상: 임시 인스턴스(`KSC_DATA` 분리, 합성 데이터, `PATH`에 보안 도구 없음 → 스캐너 요청으로 실제 도구가 실행되지 않음).
  제외: `/logout`, `/account/password`, `/projects/<id>/delete`, `/static/`. 인증은 ZAP Replacer로 세션 쿠키·CSRF 헤더 주입.
  - 수정 전 로그인 전: URL 7, 액티브 요청 951(396초) — Medium 6, Low 2
  - 수정 전 로그인 후: URL 552, 요청 19,752(15분 제한) — Medium 931, Low 56, 높음 0
  - 수정 후 로그인 후: URL 1,980, 요청 20,737(8분 제한) — Medium 1,558, Low 981, 높음 0. SEC-04 경고와 `/trust` 500(데이터 파일 생성 전) 사라짐
  - 수정 후 로그인 전 재스캔: **BLOCKED** — ZAP 기동 중 메모리 감시가 중단(가용 메모리 150 MB 미만, 스왑 소진). 대신 원래 경고 4종을 curl로 재확인(`final/headers-retest.txt`):
    `/login`, 리다이렉트, 401, 정적 파일 모두 CSP·X-Frame-Options·nosniff 포함, 교차 출처 로그인 POST 403
  - DOM XSS 규칙(40026)은 요청마다 브라우저를 띄워 1.9 GB VM에서 메모리를 소진(최초 VM 정지의 원인으로 추정)하므로 마지막 재시도부터 제외
- **Malware** — 시그니처 전체를 한 번에 올리면 메모리 감시가 중단(exit 143). 같은 시그니처를 나눠 적용:
  main.cvd 3,287,027 · bytecode.cvd 80 · daily.cvd를 `sigtool --unpack` 후 형식별 6묶음 + 논리 시그니처(.ldb/.ldu) 4분할 = 350,836.
  합계 3,637,943(전체 로드 시 3,628,211보다 많은 것은 오탐 허용 목록 .fp/.ign을 넣지 않았기 때문, 즉 더 엄격). 전부 감염 0.
  기준 커밋 검사(1.4.1, 전체 로드): 3,979개 파일, 감염 0, 91.9초.
- **Behavior/Network** — 1.4.1과 1.4.2에서 각각 실행. 1.4.2: 새 데이터 디렉터리의 인스턴스를 strace 아래 띄우고 실제 세션(nmap·webcheck·sslscan·whatweb 실행, pcap 가져오기, 암호 실습, 12개 화면, `/trust`) 수행.
  execve: dpkg-query, getcap, ip, id, file, nmap, curl, sslscan, whatweb/ruby, tshark, dumpcap, sha256sum. `sh`는 Kali의 `/usr/bin/nmap` 래퍼 1건(인자 그대로).
  connect(AF_INET): 127.0.0.1만 257건, AF_INET6 0건. 쓰기 파일: 데이터 디렉터리(DB, `jobs/<n>/output.txt`, `evidence/` 임시 업로드, 잠금 파일)와 /dev, /proc뿐.
  eth0 캡처(8,682 패킷)의 외부 80/443 연결은 같은 VM의 다른 프로그램 것(KSC의 connect 기록에 없음). 외부 IP는 기록하지 않음.

## 3. 발견 사항과 판정

### 실제 취약점(수정함)

| ID | 위험도 | 발견 경로 | 내용 | 수정(1.4.2) | 재검사 |
| --- | --- | --- | --- | --- | --- |
| SEC-01 | Medium | 입력 검증 수동 분석 + 테스트 | 업로드 이름 `.`이면 저장 경로가 `evidence/<id>` 자체(파일)가 되고, 프로젝트 삭제가 `Path(path).parent`(= `evidence/`)를 지워 **모든 프로젝트의 증거 삭제**. `..`은 500 + 경로 없는 행 | `evidence.store`가 앞쪽 점을 제거(빈 이름은 `evidence`), 삭제 대상을 `evidence/<id>`로 직접 계산, `jobs/`·`evidence/` 바로 아래 항목 폴더만 삭제 허용(옛 행 방어) | 수정 전 실패하던 테스트 3개 + 경로 조작 이름 8종 통과 |
| SEC-02 | Low | 수동 분석 | `back()`이 Referer 경로 `//evil.example/x`를 그대로 Location에 사용(프로토콜 상대 → 외부 이동). 출처 확인 때문에 실악용 어려움 | `/`로 시작하지 않거나 `//`, `/\`로 시작하면 기본 경로 | 테스트 통과 |
| SEC-03 | Low | ZAP(로그인 전) | 공개 경로(`/login`)와 guard의 조기 응답(303/401)에 보안 헤더 없음 → 로그인 화면 프레임 삽입 가능 | 헤더를 별도 최외곽 미들웨어(`harden`)로 분리해 모든 응답에 적용 | 테스트 5경로 + curl 6경로 통과 |
| SEC-04 | Low | ZAP(로그인 후) | CSP에 `form-action`, `base-uri` 없음(기본값으로 대체되지 않는 지시자) | `form-action 'self'; base-uri 'none'` 추가. 템플릿에 `<base>`·외부 action·formaction 없음 확인 | ZAP 재스캔에서 경고 소멸 |

### 오탐·설계상 허용

- B603/B607/B404(외부 도구 실행): 설계(argv, 셸 없음, 허용 목록). B101(assert): 테스트·자체 점검용.
- B608 ×6(`app.py` SQL 문자열): ORDER BY는 사전 허용 목록 값, 나머지는 `?` 개수만 조립하고 값은 매개변수 바인딩 — 6곳 모두 코드 확인.
- B314/B405 ×7(ElementTree): Expat 2.10.0에서 billion-laughs 입력이 "amplification limit"으로 거부되고 외부 엔티티(`SYSTEM`)는 해석되지 않음을 실측. 가져오기는 DTD 거부.
- B104 ×2: `KSC_BIND=0.0.0.0`을 사용자가 명시할 때만, 경고 출력.
- B605(`scripts/ui_check.py`): 개발자가 지정한 환경변수 명령만 실행하는 테스트 도구, 제품에서 실행되지 않음. N/A.
- B324 ×2(MD5/SHA-1, 암호 실습 표시용): 오탐이나 `usedforsecurity=False`로 명시해 해소.
- ZAP "Absence of Anti-CSRF Tokens"(772건): 전부 `<form method="dialog">`(서버 전송 없음). 로그인 폼은 토큰 대신 출처 확인(교차 출처 POST 403 실측) → MITIGATED.
- ZAP "Cookie No HttpOnly"(468건): 전부 `project` 쿠키(프로젝트 번호, 비밀 아님). 화면 스크립트가 바꿔야 하므로(`app.js` 프로젝트 전환) HttpOnly 불가 — 설계.
- ZAP "Private IP Disclosure": 학습 콘텐츠·입력 예시의 사설 IP(`192.168.56.0/24` 등). "Timestamp Disclosure": 보고서 JSON 시각.

### 수용 위험

- SEC-05 CSP `style-src 'unsafe-inline'`(템플릿 인라인 style 다수). 스크립트는 `'self'`만 허용.
- 로그인 시도 제한의 잔여 위험: IP당 1분 5회 실패 제한은 있으나 메모리 기반(재시작 시 초기화), 계정 잠금·알림 없음, 프록시 뒤에서는 IP 공유(scrypt n=2^14, 무작위 초기 비밀번호, 최소 10자, 기본 127.0.0.1을 고려해 수용).
- LAN 공개 시 HTTP 평문(TLS 리버스 프록시 권장, 시작 시 경고).
- AUD-13 조작 요청에 FastAPI 기본 422 JSON(내부 정보 없음).

## 4. 기능 회귀

- pytest: **275 passed**(기존 151 + 보안 101 + Trust 23; `final/pytest.log`). 새 테스트: `tests/test_security.py`(등록 경로 전수 인증·CSRF·출처, 업로드 이름, 삭제 범위, 리다이렉트, 헤더), `tests/test_trust.py`.
- 테스트 자체 결함 2건 수정: `test_shutdown_during_pre_exec_check_still_kills_tool`이 `pre()` 종료 전에 정지 플래그를 되돌려 `sleep 61`이 남던 문제(제품 코드는 플래그를 되돌리지 않으므로 제품 결함 아님), 공유 클라이언트의 같은 이름 쿠키 충돌.
- 실제 세션(strace 아래): nmap·webcheck·sslscan·whatweb 성공, 화면 12개 + `/trust` 200.
- 브라우저: 전체 `scripts/ui_check.py`(`/trust` 추가)는 **BLOCKED** — 첫 시도 Chromium 첫 페이지 30초 초과, 재시도는 메모리 감시가 Chromium 중단.
  경량 검사(`tools/ui_lite.py`)로 `/trust`·대시보드·nmap 실행 화면·암호 실습·정보 화면을 ko/dark·ko/light에서 확인(세부 펼침, 빌드 배너, 가로 넘침) 후 같은 이유로 중단 — en·390px·콘솔 오류 집계는 미완. 1.4.1의 전체 브라우저 회귀는 통과 상태.

## 5. 미검증 항목과 잔여 위험

- 수정 후 로그인 전 ZAP 전체 재스캔, 전체 브라우저 회귀, DOM XSS 규칙: 메모리(1.9 GB, 스왑 소진)로 BLOCKED. 더 큰 메모리 환경에서 재실행 필요.
- 원격 실습 VM 대상 진단, 실제 DNS 재바인딩 공격, 퍼징, 제3자 침투 테스트, 코드 서명: 미실시.
- SHA256SUMS 무서명: 손상은 찾지만 같은 저장소를 고칠 수 있는 공격자의 변조는 못 막음.
- 서버 강제 종료(SIGKILL·전원 차단) 시 실행 중 도구 정리 불가.
- DB·증거 파일 비암호화(홈 디렉터리 권한 의존).
- 정식 배포 판단: 중대한 인증 우회·임의 명령 실행·비밀정보 유출·데이터 파괴 가능성은 확인되지 않음(SEC-01 데이터 파괴는 수정·재검사). 검증 범위(로컬 단일 사용자)에서 배포 가능.

## 6. 증거 파일(SHA-256 앞 16자리)

| 파일 | 해시 |
| --- | --- |
| baseline/bandit.json | f55fa9f5979d150c |
| baseline/pip-audit-req.json | 295a7fe32af47343 |
| baseline/gitleaks-git.json | 37517e5f3dc66819 |
| baseline/clamscan.log | daad18c2e2dd0fe9 |
| baseline/strace.log (9,174줄) | 98ef8aba497d8d88 |
| baseline/eth0.pcapng (4,202 패킷) | c36c98fdba466ba7 |
| baseline/zap-anon.json | c353b3ab16897934 |
| baseline/zap-auth.json | 60b0111b29c956b4 |
| final/bandit.json | 9002e4fec34c3628 |
| final/pip-audit-req.json | 295a7fe32af47343 |
| final/pip-audit-venv.json | 5421ed2c79f732d7 |
| final/gitleaks-git.json, gitleaks-dir.json | 37517e5f3dc66819 |
| final/clamscan-main.cvd.log | a4434d6a94581c6f |
| final/strace.log (9,460줄) | 3386e0cca73565b4 |
| final/eth0.pcapng (8,682 패킷) | b7bbcbe74f2b0e1f |
| final/zap-auth.json | cdc5a163bc19061d |
| final/headers-retest.txt | 1b760ca09a8bd95c |
| final/session.json | 042a0c4dfbc9d4c5 |
| final/runs.tsv (실행 시각·종료 코드 기록) | af2dd46c8d71a666 |

## 7. 중단 복구 기록(2026-12-09 23:0x)

DAST 첫 시도 중 ZAP(기본 힙)과 액티브 스캔이 메모리를 소진해 VM이 정지·재부팅됐습니다. 재부팅 후:
- 기존 증거(bandit, pip-audit, gitleaks, clamscan, sha256, strace, pcap) 파일을 열어 완전성 확인(JSON 파싱, 로그 끝줄, 패킷 수) → 재사용
- 중단된 DAST만 다시 수행(`-Xmx384m`, 단일 스레드, 메모리 감시 스크립트가 가용 150 MB 미만이면 ZAP·clamscan·Chromium 중단)
- 작업 트리의 SEC-01/02 수정과 `tests/test_security.py`는 손실 없이 보존됨
- 사용자 인스턴스(8000번 포트)와 그 데이터는 건드리지 않음

## 8. STEP 06 공개 전 정정(2026-12-10)

- **기록 오류 정정**: 1.4.2 기록은 "로그인 시도 제한 없음"이라고 적었으나, 코드(`ksc/auth.py` `rate_limited`)는 1.4.2 이전부터 IP당 1분 5회 실패 후 1분간 로그인(올바른 비밀번호 포함)을 거부합니다. STEP 04 기능 감사(FUNC-002)도 PASS로 기록했습니다.
  회귀 테스트 `test_login_attempts_are_limited_per_ip` 추가(통과). 상태는 잔여 위험(메모리 기반·IP 단위·계정 잠금 없음) 때문에 ACCEPTED RISK 유지, 설명만 정정. 제품 코드는 바꾸지 않아 검증 빌드 지문은 그대로입니다.
- 공개 보고서 제한 사항에 메모리로 실행하지 못한 하위 검사, CSP 인라인 스타일, SHA256SUMS 무서명, 강제 종료 시 남는 프로세스, DB 비암호화, 원격 VM 미검증을 명시했습니다.
- 공개 적합성 검토: 이 보고서에는 비밀번호·토큰·키·실제 진단 대상·외부 IP·사용자 데이터가 없고, 상세히 적은 취약점(SEC-01~04)은 모두 수정됐습니다. 원본 증거(`~/ksc-security-evidence/`)는 저장소에 넣지 않습니다.
