# PROJECT_STATUS

Version: see `VERSION` · Updated: 2026-12-10

## 개발 진행도 (Roadmap)

| STEP | Development Stage | Status |
|---|---|---|
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed (1.4.0) |
| 04 | Deep Functional Audit & Remediation | Completed (1.4.1) |
| 05 | Security Assurance & Trust Center | Completed (1.4.2) |
| 06 | Stable Baseline Release | Completed (v1.4.2, 2026-12-10 GitHub 공개) |
| 07 | AI Agent Boarding (Claude Code·Codex) | Planned |
| 08 | Red Team / Blue Team Integration Validation (FAC Aegis 연동) | Planned |
| 09 | Final Security & Regression | Planned |
| 10 | AI-Integrated Product Release | Planned |

AI 진단·통합 실증(STEP 07~10)은 허가된 격리 실습 환경과 등록된 진단 범위에서만 수행한다. 1.4.2에는 AI 기능이 없다.

| Milestone | State |
|---|---|
| 1.4.2 보안 검증·Security & Trust | ✅ 완료 (10개 분야 실측, SEC-01~04 수정·재검사, /trust 화면 — docs/SECURITY_ASSURANCE_REPORT.md) |
| M0 기반 | ✅ 완료·검증 (VERIFICATION.md) |
| M1 핵심 진단 흐름 | ✅ 완료·검증 (Nmap 실행→XML 파싱→자산·서비스→대시보드) |
| M2 취약점·웹·보고 | ✅ 완료·검증 (curl/sslscan/WhatWeb/Nikto/Nuclei 실행→정규화→조치→재검증→보고서) |
| M3 교육 | ✅ 완료·검증 (카드 71: 취약점 13·포트 25·개념 11·도구 22, 시각화 5, KB, 인증·암호 실습) |
| 1.1 UI/UX·교육 접근성 | ✅ 완료·검증 (Kali 시스템 대시보드, 프로젝트 없는 교육 모드·샘플, 디자인 개선) |
| M4 확장 영역 | ✅ 완료·검증 (7개 영역 실제 실행/가져오기 + 증거 보관소 + 교육 카드 8) |
| 1.2 Easy Center·교육 경험 | ✅ 완료·검증 (가이드 실습 11종, 학습/Pro 통합, 시각화 14종, 콘텐츠 검증 기록) |
| 1.3 Tool Discovery·1차 마무리 | ✅ 완료·검증 (도구 88·비교 10, 11개 메뉴 관련 도구, 활용 방식 4종, 링크·출력 형식 검증) |
| 1.4.1 기능 실증 감사·결함 수정 | ✅ 완료·검증 (70개 기능 6단계 실측, 결함 12건 수정·재검증, 회귀 테스트 19 — docs/verification/) |
| 1.4 엔터프라이즈 UI/UX 고도화 | ✅ 완료·검증 (디자인 토큰 통합·로컬 글꼴, 메뉴 재분류·아이콘 레일, 대시보드 위계, 표 정렬/필터/페이지, 알림·모달·로딩, 420px — docs/ui/) |

## 구현됨 (실제 동작)
- 로그인(scrypt, 최초 1회 비밀번호 출력·강제 변경, 실패 rate limit), 세션 쿠키 HttpOnly+SameSite=Strict, CSRF, 보안 헤더/CSP
- 한/영, Light/Dark, (1.2: 학습/Pro 전환 제거 — 교육 정보는 항상 표시), 반응형(사이드바 오프캔버스), About(VERSION 연동)
- 작업 엔진: argv 실행, 프로세스 그룹 취소, 타임아웃, 출력 상한, 동시 실행 제한, 재시작 시 interrupted 처리
- 프로젝트·범위(IP/CIDR/호스트/URL, 제외, 공인 IP 확인, 호스트 IP 고정), 감사 로그
- Network Discovery(Nmap 허용 옵션 목록, 실시간 명령어 미리보기=실행 argv, 옵션 설명, 실시간 출력, 스캔 비교)
- Assets(목록·검색·정렬·상세), Dashboard(실데이터 집계, 스캐너 관점 토폴로지, 포트→학습 카드)
- Tool Center(88개 도구, 활용 방식 4종, 설치 여부·버전 감지, 설치 명령 복사, 다시 감지)
- Learning Center(카드 검색, 퀴즈, 프로젝트 내 발견 위치 연동)
- Findings 엔진: 7단계 상태, 도구 간 병합(dedup_key), 재진단 시 자동 재검증/재발 감지, 이벤트 이력
- Web Security(/web): HTTP 헤더·쿠키(curl), TLS(sslscan), 기술 식별(WhatWeb), 리다이렉트 미추적, 호스트→검증 IP 고정
- Vulnerability Assessment(/vulns): Nuclei(침투적·DoS·퍼징·무차별 대입 태그 제외, interactsh 끔), Nikto(Tuning 123be)
- Remediation(/remediation): 상태 보드, 유형별 체크리스트, 재진단 전후 비교 · Finding 상세(근거/9.2 분석/이력/상태 변경)
- Reports(/reports): DB 데이터만으로 HTML(인쇄→PDF)/Markdown/JSON/CSV, 사실·분석 구분
- 취약점 카드 13종(9.2 구조 6단계, CWE·OWASP 2021·KISA 대상 범주, 변경 영향) → Finding·보고서 '분석' 자동 연결, 카드에 '이 프로젝트에서 발견된 위치'
- 도구 카드 22종(A등급 전부 + B/C 대표, C등급 미실행 사유), 시각화 5종(TCP, HTTP, DNS, TLS 핸드셰이크, 해시 vs 암호화)
- Knowledge Base(/kb): CVE·CWE·CVSS·OWASP·KISA 설명(출처·판·갱신일), 도구 보고 CVE/CWE만 표시, KISA 항목 번호 미표기
- M4 증거 보관소: 업로드 즉시 SHA-256·file 매직 기록, 읽기 전용(0444) 보관, 분석 후 해시 재확인, 무결성 확인 버튼(감사 로그)
- Traffic(/traffic): PCAP→tshark 필드 추출·집계(프로토콜·흐름·DNS/HTTP Host/SNI), 평문 프로토콜→Finding; dumpcap 실시간 캡처(범위 검증 IP `host` 필터, 10/30/60초, 50MB, root 불필요) → 증거 보관 → 자동 분석
- Forensics(/forensics): file + exiftool 메타데이터(그룹별, 개인정보성 태그 표시)
- 결과 가져오기(공용 업로드 경로 → job → findings → 재검증): OpenVAS XML(/vulns, QoD≤80 의심), Suricata eve.json(경보=사건, Finding 미생성), PingCastle XML, Trivy JSON(비밀 값 미저장), Checkov JSON(심각도 없음→info), Lynis report, airodump-ng CSV. XML DTD 거부
- System(/system): Lynis 로컬 감사(--pentest, 일반 사용자) — Lynis 설치 시 실행, 미설치 시 가져오기
- M4 교육 카드 8종: 하드닝, AD 구조, 패킷 구조, IDS/IPS·오탐/미탐, 컨테이너·클라우드, 포렌식 증거 보존, Wi-Fi·모바일 권한, 약한 무선 암호화
- Auth & Crypto(/crypto): 해시·Salt(scrypt), 파일 SHA-256 + file 매직 넘버, openssl x509 인증서 해석 — 로컬 계산, 저장 안 함

## 1.1 추가 (2026-12-05)
- 대시보드: Kali 시스템 실시간 모니터(CPU·코어별·부하, RAM/Swap, 디스크(/·KSC 데이터), 네트워크 송수신·인터페이스, 호스트명·IP·OS·커널·가동 시간·프로세스),
  2초 갱신(탭 숨김 시 중지, 일시정지 버튼), 최근 2분 스파크라인, 보안 도구 현황, 전체 프로젝트의 실행 중 작업. 진단 현황은 아래 섹션으로 통합
- 교육 모드(프로젝트 없음): 모든 진단·분석 화면이 인터페이스·옵션 설명·명령어 미리보기(문서용 192.0.2.10, 실행 불가)·학습 패널·교육용 샘플 결과+해석을 표시.
  샘플은 content/samples.json(문서용 주소만)에서 렌더링, DB·대시보드·보고서에 섞이지 않음. 조치·보고서는 생애 주기·보고서 구성 안내
- 디자인: 지표 카드·스파크라인·미터, 위험도 도넛, 진행 단계 스테퍼, 시작 카드, 샘플 카드(점선·SAMPLE 배지), 교육센터 유형별 섹션,
  학습 패널 sticky, 표 헤더 줄바꿈 방지, 페이지 진입 애니메이션(감소된 동작 설정 존중), 모바일 가로 스크롤 제거

## 1.2 추가 (2026-12-05)
- Easy Center(/easy): `content/easy.json`의 11개 시나리오(48단계)를 기존 엔진 위에서 진행. 단계 종류:
  network(범위 대역 선택·이 Kali의 사설 대역 원클릭 범위 추가) · run(기존 /api/{tool}/preview·run, 같은 argv) · pick/pickurl(이전 단계 실제 자산·HTTP 서비스 재사용)
  · services(포트 카드 + 다음 시나리오 추천) · local(Lynis) · upload(기존 가져오기) · lab(인증·암호 실습 재사용) · verify(증거 무결성) · learn · summary
- 진행 상태 `easy_progress`(프로젝트별) — 다른 화면에 다녀와도 유지, 작업은 `?job=`으로 단계에 연결(같은 프로젝트 작업만), 처음부터 버튼
- 정보 점진 공개: L1 실행 버튼·핵심 결과 → L2 실제 명령어 → L3 옵션 의미(펼침) → L4 그림(펼침) → L5 원본 실행 기록·공식 레퍼런스
- Nmap `-sn` 호스트 탐색 옵션 추가(포트·버전·스크립트·OS 옵션 자동 제외). 캡처 단계는 이어지는 tshark 분석 결과를 바로 표시
- 시각화 9종 추가(장비 발견, 캡슐화, 평문 vs TLS, 무결성, IDS/IPS, 취약점 생애주기, AD 권한 경로, 무선, 컨테이너 격리) + 재생/일시정지/이전/다음/다시 보기/단계 표시
- 도구 발견: 시나리오별 준비물(설치 여부·버전·설치 명령/공식 사이트·다시 감지), 도구 상세에 'Easy Center에서 체험하기', 도구센터 Easy 배지, Aircrack-ng 등록
- 학습/Pro 전환 제거, 안내 문구를 '무엇을 체험하는지' 중심으로 재작성
- 레이아웃 수정: 옵션 설명 세로 글자, PingCastle 점수(막대형으로 교체), 명령어 토큰 중간 줄바꿈, KB 표 전체 폭, 카드 제목·배지 줄바꿈, 문장형 배지 모바일 넘침
- 버그 수정: `/api/lynis/run`이 범용 `/api/{tid}/run`에 가려져 Lynis 실행이 안 되던 문제 → `/api/local/lynis`
- 콘텐츠: OWASP Top 10 2025 매핑, concept-ip 카드, 공개키 설명 오류 수정, 참고 자료 보강 → docs/CONTENT_VERIFICATION.md
- ui_check: Easy Center 화면 추가, 카드 밖 넘침·세로 글자 검사, 390/768px 전 화면 가로 스크롤 검사

## 1.3 추가 (2026-12-05) — 1차 개발 마무리
- 단일 데이터: `content/tools.json`(도구) + `content/compare.json`(비교) → `tools.catalog()`가 감지 결과·활용 방식(mode)·설치 상태(status)·설치 명령을 붙여
  도구센터·도구 상세·비교·영역 화면의 관련 도구·Easy Center 준비물/다른 도구·대시보드·학습 카드가 모두 같은 값을 사용
- 도구 88개(활용 방식: 직접 실습 13 · 결과 가져오기 8 · 외부 프로그램 44 · 학습 23), 분야 다중 지정(areas), 환경(env: kali/windows/service/source/hardware/dataset)
- 설치 상태는 `shutil.which`/파일 존재로 실측(설치됨·미설치), 실측할 수 없는 것은 환경으로 표시(Windows 필요·별도 환경 필요·확인 필요)
- 새 패키지명은 pkg.kali.org와 Debian 파일 목록으로 확인한 것만 기록. Kali 패키지가 없는 도구(kube-bench·Prowler·Falco·Volatility 3·NetworkMiner·Wazuh·MobSF·PingCastle)는 공식 문서 링크만 제공
- 비교 10쌍, 기준 6개(목적·환경·데이터·출력·활용·학습 포인트)
- 배치(최종): 11개 기술 메뉴 모두 제목·소개 바로 아래에 '이 분야의 도구 탐험' — 대표 4개 카드 기본 표시(직접 실습→가져오기→외부→학습, 설치됨 우선),
  '나머지 N개 도구 모두 보기' 펼치기, 비교 칩, 도구센터·'실습 바로 가기(#work)' 버튼. 기존 실행·명령어·학습 패널·시각화·결과 화면은 그대로 아래에 유지
- 대시보드 도구 현황·학습 카드의 도구 상자도 활용 방식으로 표시(A/B/C 등급은 내부 안전 구분으로만 유지: C는 실행 불가)

## 1.4 추가 (2026-12-09) — UI/UX만, 기능·API 변경 없음
- 디자인 토큰 1계층(다크/라이트), HackNyang 네이비 레일, 심각도·상태 색 체계 통일, Pretendard·JetBrains Mono 로컬 번들(OFL)
- 메뉴 7개 그룹(개요·운영·진단·분석·탐지·대응·보고·학습·지식·관리), 활성 표시, 아이콘 레일 접기, 빵부스러기 자동 계산
- 대시보드: 보안 상태 요약 계기판을 맨 위로, Kali 모니터는 아래로. 토폴로지 범례·툴팁
- 표(`data-grid`): 정렬·빠른 찾기·페이지 이동, 420px 행 카드. 알림(토스트)·`<dialog>` 확인·버튼 로딩·네트워크 오류 표시
- 기록: docs/ui/README.md(개선 내역·전후 캡처·검증·미해결)

## 준비 중 (이유)
- Lynis/Trivy/Checkov/Suricata 직접 실행: 미설치(USER_ACTIONS) — 결과 가져오기는 동작
- BloodHound·Kismet·MobSF 가져오기: 미구현(PingCastle·airodump로 대표), Netdiscover: ARP raw 권한 필요 → nmap ARP 탐색으로 대체

## 다음 작업
STEP 07 AI Agent Boarding은 별도 작업. v1.4.2 기준선 이후 후보:
1. 콘텐츠: KISA 상세가이드 최신 판을 공식 사이트에서 확인, 학습 카드 본문과 원문 내용 대조(링크 접속은 1.3에서 확인)
2. 실제 출력 확인이 남은 가져오기: Suricata eve.json·PingCastle XML·Checkov·airodump-ng·OpenVAS(실 센서·도메인·장비 필요)
3. Easy Center: HTTPS 실습 노드에서 sslscan 단계, Nuclei 재검증 단계, Trivy 직접 실행 시나리오
4. 후보: BloodHound/Kismet/MobSF 가져오기, 보고서에 Easy Center 실습 요약
5. curl 7.81(Ubuntu 22.04) 실물에서 웹 점검 확인(1.4.1에서 파서 수정, 형식은 자동 테스트로만 확인)
6. README 스크린샷 중 nmap 실행·자산 화면은 실제 Kali에서 추가 촬영 필요
7. README 스크린샷(docs/screenshots/)을 1.4 화면으로 다시 촬영(현재 새 화면은 docs/ui/after/에만 있음)
8. 보안 검증 BLOCKED 항목을 메모리 4GB 이상 환경에서 재실행: 수정 후 로그인 전 ZAP 전체 재스캔, ZAP DOM XSS 규칙, 전체 `scripts/ui_check.py`(/trust 포함)
9. 재검사 후 `ksc/content/trust.json` 갱신 → `scripts/trust_md.py` → 지문은 `python -c "from ksc import trust; print(trust.fingerprint())"`
10. 감사 미수정 Low(AUD-13): 조작된 요청(숫자 아닌 설정 값 등)에 FastAPI 기본 422 JSON — docs/verification/REMEDIATION_REPORT.md
- 알려진 한계: Nuclei quick 프로필도 로컬 대상에 약 5~8분; SIGKILL·전원 차단 시 실행 중 도구는 정리 불가(다음 시작 시 interrupted); 시스템 모니터는 이 호스트만 표시; 프로젝트 없이 Easy Center 진행 상태는 저장하지 않음
