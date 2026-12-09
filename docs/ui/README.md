# HackNyang KSC 1.4 — 엔터프라이즈 UI/UX 고도화 기록

이번 작업은 **기능 추가 없이** 기존 기능·API·보안 엔진을 그대로 두고 화면 구조와 품질만 고친 작업이다.
아래 내용은 모두 실제 실행 화면(헤드리스 Chromium, 1440×900 / 420px)을 기준으로 적었다. 확인하지 못한 항목은 마지막 절에 따로 적었다.

## 1. 사전 분석 요약

| 구분 | 확인 내용 |
|---|---|
| 프론트엔드 | FastAPI + Jinja2 서버 렌더링, 바닐라 JS 1개(`app.js` 217줄), CSS 1개(`app.css` 619줄), 템플릿 67개, SVG 아이콘 스프라이트. 빌드 단계 없음 |
| 스타일 상태 | 기본 → 1.1 → 1.2 → 1.3 순서로 덧씌운 4개 계층. 같은 선택자를 여러 번 다시 정의(`.card`, `.nav a.active`, `.explain li` 등) |
| 메뉴 | 23개 메뉴, 5개 그룹. '진단·분석' 그룹 하나에 11개 메뉴가 몰려 있음 |
| 보안 | CSP `default-src 'self'; script-src 'self'`, 세션 쿠키 HttpOnly·SameSite=Strict, CSRF 토큰 + 동일 출처 검사, 범위 기본 거부 |
| 기준 테스트 | `pytest` 127 passed, `ui_check.py` 통과(M4 실제 캡처·가져오기 9종 포함) — 개선 전 캡처 116장 확보 |

개선 전 화면에서 확인한 문제(캡처로 확인):

1. 대시보드 첫 화면을 Kali 호스트 모니터가 차지하고, 보안 상태(발견 사항·위험도)는 스크롤 아래에 있었다.
2. 사이드바에 제품 브랜드(HackNyang)가 없고 'Kali Security Center'만 표시됐다.
3. 420px 이하에서 상단바가 두 줄로 줄바꿈됐다(로그아웃 버튼이 다음 줄로 떨어짐).
4. 표는 서버 필터만 있고 정렬·페이지 이동이 없었다. 휴대폰에서는 상태·심각도 열이 화면 밖으로 밀렸다.
5. 삭제 확인은 브라우저 기본 `confirm()`, 네트워크 오류는 아무 표시 없이 실패, 버튼은 실행 중에도 모양이 그대로였다.
6. 오래된 문구: 대시보드 '취약점 진단은 M2에서 연결됩니다'(이미 구현됨).
7. 라벨이 영문 대문자(UPPERCASE)로 표시돼 영어 화면에서 표 헤더·지표 이름이 거칠게 보였다.

## 2. 디자인 시스템

| 항목 | 결정 |
|---|---|
| 방향 | 고밀도 운영 콘솔(App shell + 필터 가능한 표 + 상세 패널). 장식은 줄이고, 화면에서 가장 큰 색은 심각도에만 쓴다 |
| 브랜드 | HackNyang 네이비 레일(`#0d1727`, 로고 `#273c58` 계열)은 다크/라이트 모두 동일 — 어느 모드에서도 제품이 같아 보이게 |
| 색 역할 | 블루 `#83b6ed`/`#1f5fa8` = 행동(버튼·링크) · 민트 `#57dfa4` = 활성·실시간 · 보라 = 교육 전용 · 심각도 5색 = 위험만 |
| 상태 표시 | 색만으로 구분하지 않음: 모든 배지는 점+글자, 긴급/높음 배지는 테두리 추가, 차트 옆에는 항상 숫자 범례 |
| 글꼴 | Pretendard Variable(한글·라틴 UI), JetBrains Mono(명령어·IP·해시). 둘 다 SIL OFL 1.1, `ksc/static/fonts/`에 원본 그대로 포함 |
| 반경 위계 | 패널 10px · 컨트롤 7px · 칩 5px |
| 명암비 | 텍스트 색 전부 가장 불리한 배경 대비 4.6:1 이상(다크·라이트), 레일 메뉴 10.4:1 |
| 움직임 | 페이지 진입은 짧은 페이드 1회. 나머지 움직임은 사용자의 행동(열기·저장·로딩)에만 반응. `prefers-reduced-motion` 존중 |

## 3. 개선 내역

### 셸·내비게이션
- 사이드바를 **HackNyang KSC** 브랜드 레일로 변경. 메뉴 그룹 재분류: 개요 · 운영(프로젝트·자산·작업 이력) · 진단(7) · 분석·탐지(4) · 대응·보고 · 학습·지식 · 관리
- 활성 메뉴: 민트 막대 + 아이콘 강조 + `aria-current="page"`. 데스크톱에서 **아이콘 레일로 접기**(쿠키로 기억, 접힌 상태에서는 툴팁)
- 상단바: '프로젝트' 컨텍스트 선택기, 사용자 표시, 420px에서도 한 줄 유지. 본문 건너뛰기 링크, 모바일 메뉴 Esc로 닫기
- 화면 상단 그룹 표시(빵부스러기)를 메뉴 정의에서 자동 계산 — 메뉴를 옮겨도 화면 표기가 어긋나지 않음

### 대시보드
- 맨 위에 **보안 상태 요약** 한 줄 계기판: 자산 · 열린 서비스 · 발견 사항(심각도 비율 막대) · 긴급·높음 · 진단 작업. 각 칸은 해당 화면으로 이동
- 위험도 도넛·조치 현황·많이 열린 포트 → 토폴로지·자산별 위험 → 최근 발견/작업 → **Kali 시스템 모니터**(아래로 이동, 기능 동일)
- 토폴로지: 궤도선, 노드별 툴팁(IP·호스트명·열린 포트·발견 사항), 색·선 범례
- 실시간 차트: 첫 표본 2개가 들어오기 전에는 로딩 표시, 통신 실패 시 5초 뒤 재시도

### 표·검색·필터·페이지 이동
- 14개 템플릿의 목록 표 18곳에 `data-grid`: 열 정렬(심각도는 긴급→정보 순위, IP는 숫자 순, 키보드 Enter/Space), 빠른 찾기(서버 검색창이 있는 카드에서는 중복을 피해 생략),
  건수, 25/50/100행 페이지 이동, '일치하는 행 없음' 표시
- 420px 이하: 표의 각 행을 '라벨: 값' 카드로 표시해 상태·심각도가 화면 안에 남음
- 서버의 GET 필터는 그대로이며 기준이다. 표 기능은 이미 받은 행을 다시 배열할 뿐 데이터를 추가로 가져오지 않는다

### 상태 화면·컨트롤·알림
- 버튼 로딩 상태(`aria-busy` 스피너): 실행·업로드·가져오기·로컬 실행·암호 실습·일반 저장 폼
- 네트워크 끊김·서버 오류 → 화면 오른쪽 아래 **알림(토스트)** + 해당 폼 안의 오류 문구. 작업 출력 화면은 마지막 출력을 유지하고 재시도
- 복사 버튼 → '클립보드에 복사했습니다' 알림
- 삭제 확인 → 접근 가능한 `<dialog>` 모달(취소에 기본 초점, Esc로 닫힘)
- 명령어 미리보기: 갱신 중 흐리게 표시, 빠르게 입력할 때 늦게 도착한 이전 응답은 버림
- 입력창·선택 상자·파일 선택 버튼·체크 상자 모양 통일, 터치 기기에서 버튼 최소 높이 40px

### 교육(Learning Center · Easy Center · 시각화)
- 개념도: 도면(점 격자) 배경으로 실제 데이터와 구분, '교육용 개념도' 라벨이 그림을 가리던 문제 수정, 단계 설명을 화면 낭독기가 읽도록 `aria-live`,
  ←/→ 키로 단계 이동
- 퀴즈: 정답 ✓ / 오답 ✕ 기호 병기(색만으로 구분하지 않음)
- 학습 패널·학습 카드·Easy 시나리오 카드·도구 카드의 위계와 여백 정리, 교육 샘플(점선·SAMPLE)은 기존대로 실제 데이터와 분리

### 한국어·영어 일관성
- 새 문구 21개는 `ksc/locales/ux.json`에 한·영 쌍으로만 추가(테스트로 빈 값 검사). 메뉴 그룹 이름 한·영 재정의
- 대문자 라벨 제거로 영어 화면의 표 헤더·지표 이름이 한국어 화면과 같은 위계로 보임

## 4. 개선 전후 캡처

같은 데이터 디렉터리(실제 Nmap·dumpcap·tshark 실행과 테스트용 결과 파일 9종 가져오기)를 개선 전 코드(HEAD `b98df85`, 별도 worktree)와 개선 후 코드로 동시에 띄워 캡처했다.
`scripts/ui_shots.py`로 다시 만들 수 있다. 데스크톱 1440px, 모바일 420px, 전체 페이지.

| 화면 | 개선 전 | 개선 후 |
|---|---|---|
| 대시보드 · 다크 | <a href="before/dashboard-ko-dark-1440.webp"><img src="before/dashboard-ko-dark-1440.webp" width="380" alt="개선 전 대시보드 · 다크"></a> | <a href="after/dashboard-ko-dark-1440.webp"><img src="after/dashboard-ko-dark-1440.webp" width="380" alt="개선 후 대시보드 · 다크"></a> |
| 대시보드 · 라이트 | <a href="before/dashboard-ko-light-1440.webp"><img src="before/dashboard-ko-light-1440.webp" width="380" alt="개선 전 대시보드 · 라이트"></a> | <a href="after/dashboard-ko-light-1440.webp"><img src="after/dashboard-ko-light-1440.webp" width="380" alt="개선 후 대시보드 · 라이트"></a> |
| 대시보드 · English | <a href="before/dashboard-en-dark-1440.webp"><img src="before/dashboard-en-dark-1440.webp" width="380" alt="개선 전 대시보드 · English"></a> | <a href="after/dashboard-en-dark-1440.webp"><img src="after/dashboard-en-dark-1440.webp" width="380" alt="개선 후 대시보드 · English"></a> |
| 대시보드 · 420px 다크 | <a href="before/dashboard-ko-dark-420.webp"><img src="before/dashboard-ko-dark-420.webp" width="380" alt="개선 전 대시보드 · 420px 다크"></a> | <a href="after/dashboard-ko-dark-420.webp"><img src="after/dashboard-ko-dark-420.webp" width="380" alt="개선 후 대시보드 · 420px 다크"></a> |
| 대시보드 · 420px 라이트 | <a href="before/dashboard-ko-light-420.webp"><img src="before/dashboard-ko-light-420.webp" width="380" alt="개선 전 대시보드 · 420px 라이트"></a> | <a href="after/dashboard-ko-light-420.webp"><img src="after/dashboard-ko-light-420.webp" width="380" alt="개선 후 대시보드 · 420px 라이트"></a> |
| 취약점 진단(발견 사항 표) | <a href="before/vulns-ko-dark-1440.webp"><img src="before/vulns-ko-dark-1440.webp" width="380" alt="개선 전 취약점 진단(발견 사항 표)"></a> | <a href="after/vulns-ko-dark-1440.webp"><img src="after/vulns-ko-dark-1440.webp" width="380" alt="개선 후 취약점 진단(발견 사항 표)"></a> |
| 취약점 진단 · 라이트 | <a href="before/vulns-ko-light-1440.webp"><img src="before/vulns-ko-light-1440.webp" width="380" alt="개선 전 취약점 진단 · 라이트"></a> | <a href="after/vulns-ko-light-1440.webp"><img src="after/vulns-ko-light-1440.webp" width="380" alt="개선 후 취약점 진단 · 라이트"></a> |
| 취약점 진단 · English | <a href="before/vulns-en-dark-1440.webp"><img src="before/vulns-en-dark-1440.webp" width="380" alt="개선 전 취약점 진단 · English"></a> | <a href="after/vulns-en-dark-1440.webp"><img src="after/vulns-en-dark-1440.webp" width="380" alt="개선 후 취약점 진단 · English"></a> |
| 취약점 진단 · 420px(행 카드) | <a href="before/vulns-ko-dark-420.webp"><img src="before/vulns-ko-dark-420.webp" width="380" alt="개선 전 취약점 진단 · 420px(행 카드)"></a> | <a href="after/vulns-ko-dark-420.webp"><img src="after/vulns-ko-dark-420.webp" width="380" alt="개선 후 취약점 진단 · 420px(행 카드)"></a> |
| 네트워크 탐색 | <a href="before/discovery-ko-dark-1440.webp"><img src="before/discovery-ko-dark-1440.webp" width="380" alt="개선 전 네트워크 탐색"></a> | <a href="after/discovery-ko-dark-1440.webp"><img src="after/discovery-ko-dark-1440.webp" width="380" alt="개선 후 네트워크 탐색"></a> |
| 네트워크 탐색 · 라이트 | <a href="before/discovery-ko-light-1440.webp"><img src="before/discovery-ko-light-1440.webp" width="380" alt="개선 전 네트워크 탐색 · 라이트"></a> | <a href="after/discovery-ko-light-1440.webp"><img src="after/discovery-ko-light-1440.webp" width="380" alt="개선 후 네트워크 탐색 · 라이트"></a> |
| 네트워크 탐색 · 420px | <a href="before/discovery-ko-dark-420.webp"><img src="before/discovery-ko-dark-420.webp" width="380" alt="개선 전 네트워크 탐색 · 420px"></a> | <a href="after/discovery-ko-dark-420.webp"><img src="after/discovery-ko-dark-420.webp" width="380" alt="개선 후 네트워크 탐색 · 420px"></a> |
| 자산 | <a href="before/assets-ko-dark-1440.webp"><img src="before/assets-ko-dark-1440.webp" width="380" alt="개선 전 자산"></a> | <a href="after/assets-ko-dark-1440.webp"><img src="after/assets-ko-dark-1440.webp" width="380" alt="개선 후 자산"></a> |
| 작업 이력·감사 | <a href="before/jobs-ko-dark-1440.webp"><img src="before/jobs-ko-dark-1440.webp" width="380" alt="개선 전 작업 이력·감사"></a> | <a href="after/jobs-ko-dark-1440.webp"><img src="after/jobs-ko-dark-1440.webp" width="380" alt="개선 후 작업 이력·감사"></a> |
| 작업 이력 · 420px 라이트 | <a href="before/jobs-ko-light-420.webp"><img src="before/jobs-ko-light-420.webp" width="380" alt="개선 전 작업 이력 · 420px 라이트"></a> | <a href="after/jobs-ko-light-420.webp"><img src="after/jobs-ko-light-420.webp" width="380" alt="개선 후 작업 이력 · 420px 라이트"></a> |
| 조치·재검증 | <a href="before/remediation-ko-dark-1440.webp"><img src="before/remediation-ko-dark-1440.webp" width="380" alt="개선 전 조치·재검증"></a> | <a href="after/remediation-ko-dark-1440.webp"><img src="after/remediation-ko-dark-1440.webp" width="380" alt="개선 후 조치·재검증"></a> |
| 보고서 | <a href="before/reports-ko-dark-1440.webp"><img src="before/reports-ko-dark-1440.webp" width="380" alt="개선 전 보고서"></a> | <a href="after/reports-ko-dark-1440.webp"><img src="after/reports-ko-dark-1440.webp" width="380" alt="개선 후 보고서"></a> |
| 패킷·트래픽 | <a href="before/traffic-ko-dark-1440.webp"><img src="before/traffic-ko-dark-1440.webp" width="380" alt="개선 전 패킷·트래픽"></a> | <a href="after/traffic-ko-dark-1440.webp"><img src="after/traffic-ko-dark-1440.webp" width="380" alt="개선 후 패킷·트래픽"></a> |
| 도구 탐험 | <a href="before/tools-ko-dark-1440.webp"><img src="before/tools-ko-dark-1440.webp" width="380" alt="개선 전 도구 탐험"></a> | <a href="after/tools-ko-dark-1440.webp"><img src="after/tools-ko-dark-1440.webp" width="380" alt="개선 후 도구 탐험"></a> |
| 도구 탐험 · 라이트 | <a href="before/tools-ko-light-1440.webp"><img src="before/tools-ko-light-1440.webp" width="380" alt="개선 전 도구 탐험 · 라이트"></a> | <a href="after/tools-ko-light-1440.webp"><img src="after/tools-ko-light-1440.webp" width="380" alt="개선 후 도구 탐험 · 라이트"></a> |
| 도구 탐험 · 420px | <a href="before/tools-ko-dark-420.webp"><img src="before/tools-ko-dark-420.webp" width="380" alt="개선 전 도구 탐험 · 420px"></a> | <a href="after/tools-ko-dark-420.webp"><img src="after/tools-ko-dark-420.webp" width="380" alt="개선 후 도구 탐험 · 420px"></a> |
| 교육센터 | <a href="before/learn-ko-dark-1440.webp"><img src="before/learn-ko-dark-1440.webp" width="380" alt="개선 전 교육센터"></a> | <a href="after/learn-ko-dark-1440.webp"><img src="after/learn-ko-dark-1440.webp" width="380" alt="개선 후 교육센터"></a> |
| 학습 카드 | <a href="before/learn-card-ko-dark-1440.webp"><img src="before/learn-card-ko-dark-1440.webp" width="380" alt="개선 전 학습 카드"></a> | <a href="after/learn-card-ko-dark-1440.webp"><img src="after/learn-card-ko-dark-1440.webp" width="380" alt="개선 후 학습 카드"></a> |
| 학습 카드 · 라이트 | <a href="before/learn-card-ko-light-1440.webp"><img src="before/learn-card-ko-light-1440.webp" width="380" alt="개선 전 학습 카드 · 라이트"></a> | <a href="after/learn-card-ko-light-1440.webp"><img src="after/learn-card-ko-light-1440.webp" width="380" alt="개선 후 학습 카드 · 라이트"></a> |
| 단계별 시각화(TLS) | <a href="before/viz-ko-dark-1440.webp"><img src="before/viz-ko-dark-1440.webp" width="380" alt="개선 전 단계별 시각화(TLS)"></a> | <a href="after/viz-ko-dark-1440.webp"><img src="after/viz-ko-dark-1440.webp" width="380" alt="개선 후 단계별 시각화(TLS)"></a> |
| Easy Center | <a href="before/easy-ko-dark-1440.webp"><img src="before/easy-ko-dark-1440.webp" width="380" alt="개선 전 Easy Center"></a> | <a href="after/easy-ko-dark-1440.webp"><img src="after/easy-ko-dark-1440.webp" width="380" alt="개선 후 Easy Center"></a> |
| Easy Center · 라이트 | <a href="before/easy-ko-light-1440.webp"><img src="before/easy-ko-light-1440.webp" width="380" alt="개선 전 Easy Center · 라이트"></a> | <a href="after/easy-ko-light-1440.webp"><img src="after/easy-ko-light-1440.webp" width="380" alt="개선 후 Easy Center · 라이트"></a> |
| Easy Center · English | <a href="before/easy-en-dark-1440.webp"><img src="before/easy-en-dark-1440.webp" width="380" alt="개선 전 Easy Center · English"></a> | <a href="after/easy-en-dark-1440.webp"><img src="after/easy-en-dark-1440.webp" width="380" alt="개선 후 Easy Center · English"></a> |
| Easy 실습 단계 | <a href="before/easy-step-ko-dark-1440.webp"><img src="before/easy-step-ko-dark-1440.webp" width="380" alt="개선 전 Easy 실습 단계"></a> | <a href="after/easy-step-ko-dark-1440.webp"><img src="after/easy-step-ko-dark-1440.webp" width="380" alt="개선 후 Easy 실습 단계"></a> |
| Easy 실습 단계 · 420px | <a href="before/easy-step-ko-dark-420.webp"><img src="before/easy-step-ko-dark-420.webp" width="380" alt="개선 전 Easy 실습 단계 · 420px"></a> | <a href="after/easy-step-ko-dark-420.webp"><img src="after/easy-step-ko-dark-420.webp" width="380" alt="개선 후 Easy 실습 단계 · 420px"></a> |
| 지식 DB | <a href="before/kb-ko-dark-1440.webp"><img src="before/kb-ko-dark-1440.webp" width="380" alt="개선 전 지식 DB"></a> | <a href="after/kb-ko-dark-1440.webp"><img src="after/kb-ko-dark-1440.webp" width="380" alt="개선 후 지식 DB"></a> |
| 설정 | <a href="before/settings-ko-dark-1440.webp"><img src="before/settings-ko-dark-1440.webp" width="380" alt="개선 전 설정"></a> | <a href="after/settings-ko-dark-1440.webp"><img src="after/settings-ko-dark-1440.webp" width="380" alt="개선 후 설정"></a> |
| 로그인 | <a href="before/login-ko-dark-1440.webp"><img src="before/login-ko-dark-1440.webp" width="380" alt="개선 전 로그인"></a> | <a href="after/login-ko-dark-1440.webp"><img src="after/login-ko-dark-1440.webp" width="380" alt="개선 후 로그인"></a> |

## 5. 테스트 및 검증 결과

| 검증 | 결과 |
|---|---|
| 단위·통합 테스트 `pytest -q` | 개선 전 127 passed → 개선 후 **131 passed**(기존 테스트 수정·삭제 없음, `tests/test_ui.py` 4건 추가: 메뉴 23개 중복 없음·빵부스러기 그룹, 새 문구 한·영, 글꼴 파일·OFL 라이선스·외부 URL 없음, CSP 유지·인라인 스크립트 없음) |
| 브라우저 회귀 `ui_check.py` (KSC_M4=1) | **통과**. 범위 밖 대상(10.9.9.9) 실행 버튼 잠김·공인 IP 무확인 등록 거부, 실제 Nmap 실행에서 미리보기 명령 = 실행 명령, dumpcap 실시간 캡처 → tshark 분석, 가져오기 9종(pcap·포렌식·OpenVAS·Suricata·PingCastle·Trivy·Checkov·Lynis·airodump) 모두 success, 증거 무결성 재확인 |
| 레이아웃 | 49개 화면 × ko/en × dark/light: 카드 밖 넘침·세로 글자 0, 콘솔 오류·HTTP 4xx/5xx 0. 768 / **420** / 390px 전 화면 가로 스크롤 0 |
| 새 상호작용(실제 클릭) | 확인 대화상자(취소=유지, 확인=삭제), 표 빠른 찾기(일치/불일치 행), 심각도 정렬(Critical↔Info), 복사 알림, 미리보기 요청 차단 시 알림+제자리 오류+실행 버튼 잠김, 아이콘 레일 접힘 상태 새로고침 후 유지, 420px 메뉴 열기·Esc 닫기 |
| 시각 검토 | 3회(1차: 대시보드·표·모바일, 2차: 수정 확인·학습/Easy/영문, 3차: 최종 전후 비교·420px). 각 회차에서 찾은 문제는 6절 |
| 명암비 | 계산값: 다크 최저 4.7(faint), 라이트 최저 4.6(faint·accent), 레일 메뉴 10.4, 기본 버튼 글자 9.0(다크)/6.4(라이트) |
| 보안 정책 | CSP 헤더 문자열 변경 없음, 인라인 스크립트 없음(문구는 `data-l-*` 속성으로 전달), 외부 CDN·글꼴 링크 없음, JS가 innerHTML에 넣는 값은 모두 이스케이프 |

## 6. 발견한 문제와 미해결 사항

작업 중 발견해 고친 문제:
- 1차 캡처: 라이트 모드에서 High/Medium 도넛 색이 둘 다 갈색 → 차트 채움색만 별도 지정(텍스트 색은 AA 유지)
- 1차 캡처: 0건 막대에 점이 남음 → 최소 폭 제거
- 1차 캡처: 서버 검색창과 표 빠른 찾기가 한 카드에 두 개 → 서버 검색이 있으면 빠른 찾기 생략
- 1차 캡처: 휴대폰에서 표 상태 열이 화면 밖 → 행 카드 표시
- 2차 캡처: 행 카드에서 배지가 가로로 늘어나고 CVE 칩이 라벨 열로 떨어짐 → 라벨을 절대 위치로 변경
- 2차 캡처: '교육용 개념도' 라벨이 TLS 그림의 '클라이언트' 상자를 가림 → 그림 위 일반 흐름으로 이동
- Kali의 `python3-playwright` 패키지가 node 드라이버 없이 깨져 있음 → 검증은 venv의 `pip install playwright`로 수행(런타임 의존성 아님, TROUBLESHOOTING에 기록)

미해결·제한:
- README의 기존 스크린샷(`docs/screenshots/`)은 1.3 화면 그대로다. 새 화면은 `docs/ui/after/`에 있다.
- 표 정렬·페이지 이동은 서버가 이미 보낸 행 안에서만 동작한다. 서버 쿼리 상한(작업 300행, 감사 로그 50행)은 그대로다.
- 420px 이하의 행 카드 표시에서는 열 정렬 머리글이 숨겨진다(빠른 찾기·페이지 이동은 유지).
- 확인 대화상자의 확인 버튼 문구는 '삭제'다. 현재 `data-confirm`을 쓰는 곳이 범위 항목 삭제 하나뿐이라 그대로 두었다.
- 토폴로지 배치 알고리즘(2개 궤도)은 바꾸지 않았다. 수십 대 이상에서 라벨이 겹칠 수 있다(기존과 동일).
- Pretendard 가변 글꼴은 2.0 MB다. 로컬에서 한 번 받은 뒤 캐시되지만 첫 로그인 화면은 그만큼 늦게 그려질 수 있다.
- 확인하지 않은 것: 실제 화면 낭독기(Orca/NVDA) 사용, Firefox·Safari, 고대비 모드, 확대 200% 이상, 실제 휴대폰 기기(헤드리스 Chromium 420px로만 확인).
