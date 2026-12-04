# PROJECT_STATUS

Version: see `VERSION` · Updated: 2026-12-05

| Milestone | State |
|---|---|
| M0 기반 | ✅ 완료·검증 (VERIFICATION.md) |
| M1 핵심 진단 흐름 | ✅ 완료·검증 (Nmap 실행→XML 파싱→자산·서비스→대시보드) |
| M2 취약점·웹·보고 | 🚧 진행 중 |
| M3 교육 | 🟡 일부 선행 (포트 카드 25, 개념 8, Nmap 도구 카드, TCP 시각화) |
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

## 준비 중 (이유)
- M2 Vulns/Web/Remediation/Reports: 구현 순서상 다음 단계
- M3 KB, 취약점 9.2 카드 10+, 시각화 4종 추가, 해킹냥이 캐릭터 확장
- M4 System(Lynis 미설치 — USER_ACTIONS), Traffic, AD, Container(Trivy/Checkov 미설치), Forensics, Threat, Wireless
- Netdiscover 연동: ARP는 raw 권한 필요, nmap 같은 서브넷 ARP 탐색으로 대체 중

## 다음 작업
1. M2: findings 엔진 + Nuclei/Nikto 실행·파싱, 웹 헤더/TLS/쿠키 점검(curl/sslscan), 상태 관리, 재진단 비교, 보고서
