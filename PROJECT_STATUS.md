# PROJECT_STATUS

Version: see `VERSION` · Updated: 2026-12-05

| Milestone | State |
|---|---|
| M0 기반 | ✅ 완료·검증 (VERIFICATION.md) |
| M1 핵심 진단 흐름 | ✅ 완료·검증 (Nmap 실행→XML 파싱→자산·서비스→대시보드) |
| M2 취약점·웹·보고 | ✅ 완료·검증 (curl/sslscan/WhatWeb/Nikto/Nuclei 실행→정규화→조치→재검증→보고서) |
| M3 교육 | ✅ 완료·검증 (카드 71: 취약점 13·포트 25·개념 11·도구 22, 시각화 5, KB, 인증·암호 실습) |
| M4 확장 영역 | ⏳ "준비 중(M4)" 화면만 |

## 구현됨 (실제 동작)
- 로그인(scrypt, 최초 1회 비밀번호 출력·강제 변경, 실패 rate limit), 세션 쿠키 HttpOnly+SameSite=Strict, CSRF, 보안 헤더/CSP
- 한/영, Light/Dark, 학습/Pro 모드, 반응형(사이드바 오프캔버스), About(VERSION 연동)
- 작업 엔진: argv 실행, 프로세스 그룹 취소, 타임아웃, 출력 상한, 동시 실행 제한, 재시작 시 interrupted 처리
- 프로젝트·범위(IP/CIDR/호스트/URL, 제외, 공인 IP 확인, 호스트 IP 고정), 감사 로그
- Network Discovery(Nmap 허용 옵션 목록, 실시간 명령어 미리보기=실행 argv, 옵션 설명, 실시간 출력, 스캔 비교)
- Assets(목록·검색·정렬·상세), Dashboard(실데이터 집계, 스캐너 관점 토폴로지, 포트→학습 카드)
- Tool Center(52개 도구 A/B/C 등급, dpkg 버전 감지, 설치 명령 복사, 다시 감지)
- Learning Center(카드 검색, 퀴즈, 프로젝트 내 발견 위치 연동)
- Findings 엔진: 7단계 상태, 도구 간 병합(dedup_key), 재진단 시 자동 재검증/재발 감지, 이벤트 이력
- Web Security(/web): HTTP 헤더·쿠키(curl), TLS(sslscan), 기술 식별(WhatWeb), 리다이렉트 미추적, 호스트→검증 IP 고정
- Vulnerability Assessment(/vulns): Nuclei(침투적·DoS·퍼징·무차별 대입 태그 제외, interactsh 끔), Nikto(Tuning 123be)
- Remediation(/remediation): 상태 보드, 유형별 체크리스트, 재진단 전후 비교 · Finding 상세(근거/9.2 분석/이력/상태 변경)
- Reports(/reports): DB 데이터만으로 HTML(인쇄→PDF)/Markdown/JSON/CSV, 사실·분석 구분
- 취약점 카드 13종(9.2 구조 6단계, CWE·OWASP 2021·KISA 대상 범주, 변경 영향) → Finding·보고서 '분석' 자동 연결, 카드에 '이 프로젝트에서 발견된 위치'
- 도구 카드 22종(A등급 전부 + B/C 대표, C등급 미실행 사유), 시각화 5종(TCP, HTTP, DNS, TLS 핸드셰이크, 해시 vs 암호화)
- Knowledge Base(/kb): CVE·CWE·CVSS·OWASP·KISA 설명(출처·판·갱신일), 도구 보고 CVE/CWE만 표시, KISA 항목 번호 미표기
- Auth & Crypto(/crypto): 해시·Salt(scrypt), 파일 SHA-256 + file 매직 넘버, openssl x509 인증서 해석 — 로컬 계산, 저장 안 함

## 준비 중 (이유)
- M4 System(Lynis 미설치 — USER_ACTIONS), Traffic, AD, Container(Trivy/Checkov 미설치), Forensics, Threat, Wireless
- Netdiscover 연동: ARP는 raw 권한 필요, nmap 같은 서브넷 ARP 탐색으로 대체 중

## 다음 작업
1. M4 확장 영역별 최소 1개 실제 연동/가져오기 + 교육 콘텐츠:
   - Forensics: 업로드 파일 file/exiftool/sha256sum (도구 설치됨, 가장 먼저)
   - Traffic: PCAP 업로드 → tshark 프로토콜 계층·대화 통계 (설치됨)
   - Threat: Suricata eve.json 가져오기 (파서만)
   - AD: PingCastle XML / BloodHound JSON 가져오기 (파서만)
   - System: Lynis(미설치 → USER_ACTIONS), 설치 전엔 로컬 읽기 전용 점검 안내
   - Container: Trivy/Checkov(미설치) JSON 결과 가져오기
   - Wireless: Kismet 로그 가져오기(어댑터 없음)
2. 1.0.0: M4 완료 후 VERSION 갱신, 체크섬, 최종 보고(REQUIREMENTS §20)
- 알려진 한계: Nuclei quick 프로필도 로컬 대상에 약 8분(3,266 템플릿, -rl 20)
