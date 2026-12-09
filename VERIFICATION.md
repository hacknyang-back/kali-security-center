# VERIFICATION

실제로 실행해 확인한 결과만 기록한다. 환경: Kali 2026.4, kernel 7.2.15, Python 3.14.10, nmap 7.991, VMware VM (eth0 192.168.111.200/24).

## 2026-12-05 — M0/M1
| 항목 | 방법 | 결과 |
|---|---|---|
| 자동 테스트 57개 (범위 음성 테스트 30+, 명령어=argv, 파서, CSRF, 권한, 타임아웃/취소/미설치) | `.venv/bin/python -m pytest -q` | ✅ 57 passed |
| 일반 사용자 실행 / root 거부 | `python -m ksc` as uid 1000; `geteuid()==0`이면 종료 | ✅ |
| 127.0.0.1 바인딩, 포트 충돌 시 다음 포트 | 8000 → 실행 주소 출력 | ✅ |
| 최초 비밀번호 1회 출력 → 강제 변경 | Playwright `scripts/ui_check.py` | ✅ |
| 범위 밖 대상 거부 (UI) | 10.9.9.9 입력 → 오류 표시, 실행 버튼 비활성, 서버 400 | ✅ |
| 공인 IP 승인 확인 없이 등록 거부 (UI) | 8.8.8.8 등록 시도 | ✅ |
| Nmap 실제 실행 | 127.0.0.1, `-sT -T3 -p <20 common> -sV --reason` | ✅ exit 0, 22/tcp OpenSSH 10.6p2 Debian 1 식별 |
| 표시 명령어 == 실제 실행 명령어 | 미리보기 텍스트와 작업 화면 명령어 문자열 비교 | ✅ 일치 |
| XML 파싱 → 자산·서비스 저장 → 대시보드 수치 일치 | 자산 1, 열린 서비스 1 = 작업 요약 | ✅ |
| 한/영 × Light/Dark 17개 페이지 | 스크린숏, 콘솔·HTTP 오류 0 | ✅ |
| 반응형 768/390px | 가로 스크롤 없음 | ✅ |

### 발견·수정한 문제
- CSRF 미들웨어가 `req.form()`으로 본문을 소비 → 일반 HTML 폼 POST 422. 원시 본문 파싱으로 수정, 회귀 테스트 추가.
- opentelemetry-api 1.46과 fastapi 0.165 텔레메트리 비호환 → 모든 요청 TypeError. `<1.46` 고정.

### 검증하지 못한 것
- SYN/OS 스캔은 cap_net_raw 존재 확인만, 원격 실습 VM 없음 (Metasploitable 등 미준비)
- 외부 실습 대상이 없어 다중 호스트 토폴로지는 단일 호스트로만 확인

## 2026-12-05 — M2
실습 대상(로컬): `python3 -m http.server 8099`(디렉터리 리스팅, 평문 HTTP), 자체 서명 HTTPS 앱 :8443(Secure/HttpOnly/SameSite 없는 세션 쿠키, `X-Powered-By`, 버전 노출 `Server`). 두 대상 모두 127.0.0.1 범위 내.

| 항목 | 방법 | 결과 |
|---|---|---|
| 자동 테스트 68개 (M2: 5개 도구 명령어=argv·설명 키 존재·리다이렉트 옵션 없음, 옵션 허용 목록, https 전용, 실제 출력 fixture 파서, 도구 간 병합, 재검증/재발 이벤트 순서, 버전 배너=의심/추정·CVE 없음, 보고서) | pytest | ✅ 68 passed |
| curl 헤더·쿠키 점검 실행 | http :8099, https :8443 | ✅ HSTS/CSP/XFO/nosniff 부재, 쿠키 플래그 3종, 인증서 검증 실패(18), X-Powered-By, 디렉터리 리스팅, 평문 HTTP 탐지. 쿠키 값은 근거에서 마스킹 |
| sslscan 실행 | https :8443 | ✅ TLS 1.0/1.1 허용, 자체 서명, 약한 암호 탐지 |
| WhatWeb 실행 | http :8099 | ✅ HTTPServer, Python 3.14.10 식별 |
| Nikto 실행 | http :8099 | ✅ 13개 항목, 헤더 항목은 curl 결과와 하나로 병합, "outdated" → 의심/추정 |
| Nuclei 실행 | http :8099, quick 프로필 | ✅ 12건(info), 8분 3초, 5,992 요청 |
| 조치 → 재진단 → 자동 재검증 | HttpOnly 항목 '조치 완료' → 실습 앱에 쿠키 플래그 적용 → curl 재진단 | ✅ '재검증 완료', 이력에 reverified 기록. 원래 응답으로 되돌리면 '확인 필요'(재발) |
| 미리보기 == 실행 명령어 (5개 도구) | Playwright 비교 | ✅ |
| 보고서 MD/JSON/CSV/HTML | 다운로드·스크린숏 | ✅ DB 데이터만, 사실/분석 구분 |
| 신규 4개 페이지 한/영 × 다크, 콘솔·HTTP 오류 | ui_check.py | ✅ 0건 |

### 발견·수정한 문제
- curl이 close_notify 없이 TLS 종료하는 서버에서 exit 56 → 응답은 정상인데 '실패'로 표시. 응답 코드가 있으면 성공 처리.
- 웹 도구 옵션 설명이 `ex.ex.curl.*` 원시 키로 표시(접두어 이중) → 수정, 모든 토큰 설명 키 존재 테스트 추가.
- 작업 완료 시 페이지 자동 새로고침과 테스트 reload 경합 → 테스트 수정.

### 검증하지 못한 것
- 원격 실습 VM 대상 웹 점검(DVWA 등) — 로컬 대상만 사용
- Finding '분석' 섹션: vuln-* 학습 카드가 M3에서 작성되기 전이라 비어 있음

## 2026-12-05 — M3
| 항목 | 방법 | 결과 |
|---|---|---|
| 자동 테스트 70개 (학습 콘텐츠 참조 무결성: 규칙 kb_id·도구 learn·related 링크 전부 존재, 취약점 카드 10+·6단계, 암호 실습: hashlib == 실제 sha256sum, 다른 Salt → 다른 scrypt, PDF 매직 넘버, PEM 아닌 입력 거부, openssl 해석) | pytest | ✅ 70 passed |
| 카드 수 | 취약점 13, 포트 25, 개념 11, 도구 22, 영문 누락 0 | ✅ |
| 시각화 5종 단계 재생 | TLS 핸드셰이크 재생 후 스크린숏 | ✅ |
| Finding → 학습 카드 9.2 분석 연결 | /findings/14 (쿠키 HttpOnly) | ✅ 6단계 + 조치 명령 + 재검증 이력 |
| 보고서 '분석' 섹션 | report.html | ✅ 31개 발견 사항에 분석 포함 |
| 인증·암호 실습 브라우저 실행 | 해시/파일/인증서 3종 실행 | ✅ 콘솔·HTTP 오류 0 |
| 22개 페이지 한/영 × 다크/라이트, 768/390px | ui_check.py | ✅ |

### 발견·수정한 문제
- 참고 URL이 길어 카드 페이지 가로 넘침 → 줄바꿈 허용
- CWE 칩이 줄 중간에서 끊김 → 칩 nowrap
- type 속성 없는 입력·파일 입력에 스타일 미적용 → CSS 선택자 추가
- 이벤트 상세가 영어 고정 문자열로 표시 → 상태 변경 외에는 배지만 표시

### 검증하지 못한 것
- OWASP Top 10 최신 판과의 매핑(2021판 기준으로 표기, 공식 사이트 안내)
- KISA 항목 번호(원칙상 미표기 — 대상 범주만 연결)

## 2026-12-05 — M4
- pytest 89 passed (tests/test_m4.py 19: 증거 0444·변조 감지, 실제 tshark로 lab.pcapng 분석→평문 HTTP Finding, 실제 exiftool,
  캡처 argv=`host <검증 IP>`·인터페이스 허용 목록, 7종 가져오기(OpenVAS 배너 결과=의심/tentative, Trivy 비밀 값 미저장), DTD/비PCAP 거부, 7개 영역 화면)
- 브라우저(KSC_M4=1 scripts/ui_check.py): dumpcap `lo` 10초 실제 캡처(범위 IP 127.0.0.1, curl 트래픽 82패킷) → 증거 보관 → tshark 자동 분석 성공,
  미리보기 명령 == 실행 명령; PCAP·포렌식·OpenVAS·Suricata·PingCastle·Trivy·Checkov·Lynis·airodump 업로드 전부 성공; 무결성 재확인 "일치";
  콘솔/HTTP 오류 없음
- 가져오기 fixture(tests/fixtures/import)는 각 도구 공개 출력 형식에 맞춘 테스트 데이터이며 프로젝트 데이터로 표시되지 않음
- 미검증: Lynis 로컬 실행(미설치), 실제 Greenbone/PingCastle/Trivy 출력 파일(도구 없음)

## 2026-12-05 — 1.1 (UI/UX·교육 접근성)
- pytest 106 passed (tests/test_monitor_edu.py: /proc 실데이터 스냅샷, /api/system 로그인 필요, 프로젝트 없는 13개 화면 ko/en 렌더링,
  데모 미리보기 5종이 192.0.2.10만 사용·실행 거부·작업 0건, 샘플은 문서용 주소만·DB 미저장)
- 브라우저: 프로젝트 있는 인스턴스 ui_check 통과(29개 화면 × ko/en × dark/light, 미리보기==실행), 빈 인스턴스 116개 화면 콘솔/HTTP 오류 0,
  스파크라인 누적·일시정지 유지 확인, 390px 폭 15개 화면 가로 스크롤 없음

## 2026-12-05 — 1.2 (Easy Center)
- 자동: `pytest` 117 passed (Easy Center 11건: 시나리오→카드·도구·시각화 참조, 전 단계 ko/en 렌더, 범위 밖 선택 거부, 진행 저장·작업 연결·초기화,
  next 리다이렉트 제한, 사설 대역만 제안, -sn 옵션 제거, 서비스 힌트, 노드 대역 필터, Lynis 경로)
- 브라우저(Chromium, 실제 도구, 192.168.111.0/24 VMware 실습망): 프로젝트 원클릭 생성 → 대역 범위 추가 → nmap -sn(4대, arp-response)
  → 노드 선택 → -sT -sV(8088 SimpleHTTPServer) → 서비스 카드 → 웹: curl 헤더(발견 5) · WhatWeb → 암호 실습 → 포렌식 업로드·무결성 확인
  → 패킷: dumpcap 30초 + tshark(HTTP 24·평문 HTTP 발견) → 시스템: Lynis(255 점검) — 콘솔·HTTP 오류 0
- ui_check: 40개 화면 × ko/en × dark/light 통과, 카드 넘침·세로 글자 0, 390/768px 가로 스크롤 0 (첫 실행에서 /forensics 1건 발견→수정)
- 미실행: Easy Center 안의 sslscan(HTTPS 노드 없음)·Nuclei 단계, 업로드형 시나리오(AD·무선·위협·컨테이너)는 픽스처 기반 테스트만

## 2026-12-05 — 1.3 (Tool Discovery·1차 마무리)
- 자동: `pytest` 127 passed (tests/test_discovery.py 10건: 레지스트리 무결성(분야·학습 카드·URL·활용 방식, C는 실행 불가, run은 실제 실행 도구만),
  apt 명령은 Kali 패키지에만, 설치 상태 실측 규칙, 비교 10쌍·6기준, 로캘 키, 88개 상세·10개 비교 ko/en 렌더, 필터 5종 건수, 11개 영역 관련 도구, Easy 다른 도구)
- 브라우저: ui_check 52개 화면 × ko/en × dark/light 통과(관련 도구 패널을 펼친 상태로 측정), 390/768px 가로 스크롤 0, 콘솔·HTTP 오류 0
- 실제 실행(픽스처 아님): Trivy 0.76.2 `fs`(구버전 requests/urllib3 requirements.txt) → JSON → KSC 가져오기 파서 18건(high 8, medium 10, CVSS는 도구 값),
  sslscan 2.1.5 → 로컬 openssl s_server(자체 서명) XML → 파서(프로토콜 6, 암호 100, self-signed 감지)
- 링크: 참고 URL 250개 중 237개 200, 404 2건 교체(fping 매뉴얼, MS Learn NetBIOS → RFC 1001/1002), MySQL 문서 403(자동 접근 차단으로 추정, 브라우저 확인 안 함 — 유지),
  나머지 10개는 교육 예시 주소(lab.local 등)
- 미실행: Easy Center 안의 sslscan 단계(실습망 HTTPS 노드 없음), Suricata·PingCastle·Checkov·airodump·OpenVAS 실제 출력(픽스처만)
- 최종 배치 수정(도구 탐험을 메뉴 상단으로): pytest 127 passed(배치 테스트 — 11개 메뉴 모두 제목과 패널 사이에 다른 섹션·폼 없음, 카드 수 = 분야 도구 수,
  대표 도구가 활용 방식 순서, 4개 초과 시 펼치기). ui_check 통과(펼친 상태 측정). Playwright 첫 화면 측정 11개 메뉴 × 1440×900 dark / 390×844 light:
  패널이 제목 바로 아래(1440px 상단 187–210px), 대표 카드 4개 모두 첫 화면에 보임(390px는 2개 + 가로 넘김), 가로 스크롤 0,
  '실습 바로 가기' 클릭 시 실습 영역이 헤더 바로 아래(72px)로 이동, '모두 보기' 펼침 동작 확인

## 2026-12-09 — 1.4 (엔터프라이즈 UI/UX 고도화)
- 자동: `pytest` 131 passed(기존 127 그대로 + tests/test_ui.py 4)
- 브라우저: ui_check(KSC_M4=1) 통과 — 실제 Nmap·dumpcap·tshark 실행, 가져오기 9종 success, 미리보기 = 실행 명령, 49개 화면 × ko/en × dark/light 레이아웃 오류 0,
  768/420/390px 가로 스크롤 0, 콘솔·HTTP 오류 0, 새 UX 검사 6종(확인 대화상자·표 필터/정렬·복사 알림·네트워크 오류·레일·모바일 메뉴) 통과
- 전후 캡처·시각 검토 3회·발견/수정 문제·미확인 항목: docs/ui/README.md
- 미확인: 실제 화면 낭독기, Firefox/Safari, 실제 휴대폰 기기, 고대비·200% 확대

## 2026-12-09 — 1.4.1 기능 실증 감사
- 상세: `docs/verification/FUNCTIONAL_AUDIT.md`(70개 기능 6단계), `REMEDIATION_REPORT.md`(결함 13건: 수정 12, 기록 1), `REGRESSION_REPORT.md`
- 실제 실행: nmap(-sT/-sS/-sn, 20/100/전체 포트), curl, sslscan, whatweb, nikto, nuclei(4분 49초), lynis 3.1.7(일반 사용자), dumpcap→tshark, exiftool,
  trivy config·checkov 실제 출력 가져오기 — 대상은 모두 127.0.0.1 실습 서버
- 원본 대조: nmap.xml·headers.txt·sslscan.xml·whatweb.json·nuclei.jsonl·nikto.json·lynis-report.dat ↔ DB/화면 (Nikto 13≠12, Lynis 54≠48, extraports 결함 발견 후 수정 → 일치)
- 장애 사례: 취소·타임아웃·미설치·서버 종료 중 작업·이중 실행·잘못된 파일·범위 밖 포트·변조 증거
