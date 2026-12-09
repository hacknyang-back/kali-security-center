<div align="center">

<img src="docs/screenshots/banner.webp" alt="HackNyang KSC — Kali Security Center" width="100%">

# HackNyang KSC Scout

**Kali Security Center** · Kali Linux 보안 진단 및 실습 교육 플랫폼<br>
<sub>Run real security tools on authorized targets, and learn what they do.</sub>

![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?logo=kalilinux&logoColor=white)
![Python](https://img.shields.io/badge/Python-FastAPI-3776AB?logo=python&logoColor=white)
![Web UI](https://img.shields.io/badge/UI-Web-2ea44f)
![Port 8001](https://img.shields.io/badge/Port-8001-blue)
![Language](https://img.shields.io/badge/%ED%95%9C%EA%B5%AD%EC%96%B4-English-8957e5)
![Education](https://img.shields.io/badge/%EC%8B%A4%EC%8A%B5%C2%B7%EA%B5%90%EC%9C%A1-HackNyang-f59e0b)
![Version](https://img.shields.io/badge/version-1.4.2-555)

[빠른 시작](#빠른-시작) · [핵심 기능](#핵심-기능) · [화면 둘러보기](#화면-둘러보기) · [실습 흐름](#실습-흐름) · [검증 결과](#검증-결과-v142) · [개발 진행도](#개발-진행도) · [주의사항](#주의사항) · [문서](#문서)

</div>

---

**HackNyang KSC Scout**(Kali Security Center)는 **허가된 대상**을 점검하고, 결과의 의미와 조치 방법까지 익히는 로컬 웹 콘솔입니다. 실행 전에 실제 명령어와 옵션 설명을 보여 주고, 발견 사항을 조치·재검증·보고서로 이어 줍니다. KSC 자체가 하나의 살아 있는 정보보안 교재를 목표로 합니다.

<a href="docs/screenshots/kali-dashboard.webp"><img src="docs/screenshots/kali-dashboard.webp" alt="Kali Linux에서 실행한 KSC 대시보드" width="100%"></a>

<sub>Kali Linux에서 실행한 대시보드. 호스트명과 IP 주소는 가렸습니다.</sub>

## 핵심 기능

| | 기능 | 할 수 있는 일 |
| --- | --- | --- |
| 🧭 | **Easy Center** | 11개 시나리오, 48단계의 안내형 실습. 진행 상황은 프로젝트별로 저장됩니다. |
| 🛡️ | **진단 → 조치 → 보고** | 범위 검증, 명령어 미리보기, 발견 사항 정리, 재검증, HTML·Markdown·JSON·CSV 보고서 |
| 📚 | **Learning Center** | 학습 카드 80종, 퀴즈, 단계별 그림, CVE·CWE·CVSS·OWASP 지식 DB |
| 🧰 | **Tool Discovery** | 도구 88개 검색·필터, 10쌍 비교, 설치 상태 감지 |
| 🔍 | **Security & Trust** | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목을 앱 안에서 확인(관리 → 보안 검증) |

## 화면 둘러보기

> **촬영 환경** · 파일 이름이 `kali-`로 시작하는 화면은 Kali Linux에서 촬영했습니다. 나머지는 임시 데이터를 사용한 Ubuntu 테스트 환경에서 로컬 연습 서버와 저장소의 테스트용 샘플 파일로 촬영했으므로, 도구 버전·설치 표시는 Kali와 다를 수 있습니다. 이미지를 누르면 크게 볼 수 있습니다.

### 시작하기

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/login.webp"><img src="docs/screenshots/login.webp" alt="로그인" width="100%"></a><br><b>로그인</b><br><sub>최초 비밀번호는 터미널에 한 번만 표시됩니다.</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/project-scope.webp"><img src="docs/screenshots/project-scope.webp" alt="프로젝트와 점검 범위" width="100%"></a><br><b>프로젝트와 점검 범위</b><br><sub>등록한 범위 밖의 대상은 실행되지 않습니다.</sub></td>
</tr>
</table>

### Easy Center · 안내를 따라 하는 실습

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/kali-easy-center.webp"><img src="docs/screenshots/kali-easy-center.webp" alt="시나리오 선택" width="100%"></a><br><b>시나리오 선택</b><br><sub>분야를 고르면 단계별로 안내합니다.</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/easy-network.webp"><img src="docs/screenshots/easy-network.webp" alt="네트워크 탐험" width="100%"></a><br><b>네트워크 탐험</b><br><sub>실습망 선택부터 시작합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/easy-crypto.webp"><img src="docs/screenshots/easy-crypto.webp" alt="해시와 Salt" width="100%"></a><br><b>해시와 Salt</b><br><sub>직접 입력하고 계산해 봅니다.</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/easy-container.webp"><img src="docs/screenshots/easy-container.webp" alt="컨테이너 격리" width="100%"></a><br><b>컨테이너 격리</b><br><sub>그림으로 위험한 설정을 이해합니다.</sub></td>
</tr>
</table>

### 도구 실행과 결과 분석

<table>
<tr>
<td width="38%" valign="top"><a href="docs/screenshots/web-preview.webp"><img src="docs/screenshots/web-preview.webp" alt="실행 전 명령어와 옵션 설명" width="100%"></a><br><b>① 실행 전 확인</b><br><sub>실제로 실행할 명령어와 옵션의 뜻</sub></td>
<td width="62%" valign="top"><a href="docs/screenshots/job-result.webp"><img src="docs/screenshots/job-result.webp" alt="작업 실행 결과" width="100%"></a><br><b>② 실행 기록</b><br><sub>명령어, 인자 배열, 원본 출력</sub><br><br><a href="docs/screenshots/web-results.webp"><img src="docs/screenshots/web-results.webp" alt="응답 헤더와 쿠키 속성 분석" width="100%"></a><br><b>③ 결과 해석</b><br><sub>없는 보안 헤더와 쿠키 속성</sub></td>
</tr>
</table>

### 발견 사항 → 조치 → 재검증 → 보고

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/findings.webp"><img src="docs/screenshots/findings.webp" alt="발견 사항 목록" width="100%"></a><br><b>발견 사항 목록</b><br><sub>위험도·상태·탐지 도구별 필터</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/finding-detail.webp"><img src="docs/screenshots/finding-detail.webp" alt="근거와 해설" width="100%"></a><br><b>근거와 해설</b><br><sub>확인된 사실과 분석을 구분합니다.</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/remediation.webp"><img src="docs/screenshots/remediation.webp" alt="조치 보드" width="100%"></a><br><b>조치 보드</b><br><sub>조치가 필요한 항목을 한눈에</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/reverified.webp"><img src="docs/screenshots/reverified.webp" alt="재검증 완료" width="100%"></a><br><b>재검증 완료</b><br><sub>같은 도구로 다시 점검해 해결을 확인</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/reports.webp"><img src="docs/screenshots/reports.webp" alt="보고서 내보내기" width="100%"></a><br><b>보고서 내보내기</b><br><sub>HTML·Markdown·JSON·CSV</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/report-html.webp"><img src="docs/screenshots/report-html.webp" alt="HTML 보고서" width="100%"></a><br><b>HTML 보고서</b><br><sub>브라우저 인쇄로 PDF 저장</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/dashboard-project.webp"><img src="docs/screenshots/dashboard-project.webp" alt="프로젝트 현황" width="100%"></a><br><b>프로젝트 현황</b><br><sub>위험도 분포와 스캐너 관점 토폴로지</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/kali-security-assessment.webp"><img src="docs/screenshots/kali-security-assessment.webp" alt="교육 모드" width="100%"></a><br><b>교육 모드</b><br><sub>프로젝트가 없어도 화면과 설명을 둘러봅니다.</sub></td>
</tr>
</table>

### 분야별 결과 가져오기

외부에서 만든 결과 파일을 올리면 형식에 맞게 분석합니다. 아래는 저장소의 테스트용 샘플 파일을 가져온 화면입니다.

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/import-openvas.webp"><img src="docs/screenshots/import-openvas.webp" alt="취약점 · OpenVAS" width="100%"></a><br><b>취약점 · OpenVAS</b><br><sub>XML 보고서</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/import-pingcastle.webp"><img src="docs/screenshots/import-pingcastle.webp" alt="Active Directory · PingCastle" width="100%"></a><br><b>Active Directory · PingCastle</b><br><sub>위험 점수</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/import-suricata.webp"><img src="docs/screenshots/import-suricata.webp" alt="위협 탐지 · Suricata" width="100%"></a><br><b>위협 탐지 · Suricata</b><br><sub>eve.json 경보</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/import-trivy.webp"><img src="docs/screenshots/import-trivy.webp" alt="컨테이너 · Trivy" width="100%"></a><br><b>컨테이너 · Trivy</b><br><sub>이미지 점검 결과</sub></td>
</tr>
</table>

<details>
<summary><b>더 보기</b> · Checkov, Lynis, 무선, 패킷 샘플</summary>
<br>

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/import-checkov.webp"><img src="docs/screenshots/import-checkov.webp" alt="IaC · Checkov" width="100%"></a><br><b>IaC · Checkov</b><br><sub>JSON 결과</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/import-lynis.webp"><img src="docs/screenshots/import-lynis.webp" alt="시스템 보안 · Lynis" width="100%"></a><br><b>시스템 보안 · Lynis</b><br><sub>하드닝 지수</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/import-airodump.webp"><img src="docs/screenshots/import-airodump.webp" alt="무선 · airodump-ng" width="100%"></a><br><b>무선 · airodump-ng</b><br><sub>CSV의 암호화 방식</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/edu-sample.webp"><img src="docs/screenshots/edu-sample.webp" alt="패킷 분석 교육 샘플" width="100%"></a><br><b>패킷 분석 교육 샘플</b><br><sub>SAMPLE 표시가 있는 내장 예시</sub></td>
</tr>
</table>

</details>

### 학습과 지식

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/learn-center.webp"><img src="docs/screenshots/learn-center.webp" alt="교육센터" width="100%"></a><br><b>교육센터</b><br><sub>개념·포트·도구·취약점 카드</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/kali-learning.webp"><img src="docs/screenshots/kali-learning.webp" alt="TLS 핸드셰이크" width="100%"></a><br><b>TLS 핸드셰이크</b><br><sub>단계별 시각화</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/learn-dns.webp"><img src="docs/screenshots/learn-dns.webp" alt="DNS 이름 해석" width="100%"></a><br><b>DNS 이름 해석</b><br><sub>재생·이전·다음으로 따라가기</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/learn-port.webp"><img src="docs/screenshots/learn-port.webp" alt="포트 카드" width="100%"></a><br><b>포트 카드</b><br><sub>위험, 권장 설정, 결과 해석</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/crypto-hash.webp"><img src="docs/screenshots/crypto-hash.webp" alt="해시 실습" width="100%"></a><br><b>해시 실습</b><br><sub>비밀번호 저장 방식 이해</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/crypto-cert.webp"><img src="docs/screenshots/crypto-cert.webp" alt="인증서 해석" width="100%"></a><br><b>인증서 해석</b><br><sub>openssl 결과와 같은 명령어</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/kb.webp"><img src="docs/screenshots/kb.webp" alt="취약점 지식 DB" width="100%"></a><br><b>취약점 지식 DB</b><br><sub>CWE·OWASP·KISA 분류</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/tool-compare.webp"><img src="docs/screenshots/tool-compare.webp" alt="도구 비교" width="100%"></a><br><b>도구 비교</b><br><sub>목적과 활용 방식의 차이</sub></td>
</tr>
</table>

### 한국어 / English · Dark / Light

<table>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/light-ko.webp"><img src="docs/screenshots/light-ko.webp" alt="한국어 · Light" width="100%"></a><br><b>한국어 · Light</b><br><sub>TLS와 인증서</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/en-dark.webp"><img src="docs/screenshots/en-dark.webp" alt="English · Dark" width="100%"></a><br><b>English · Dark</b><br><sub>Easy Center</sub></td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/screenshots/light-findings.webp"><img src="docs/screenshots/light-findings.webp" alt="한국어 · Light" width="100%"></a><br><b>한국어 · Light</b><br><sub>조치·재검증</sub></td>
<td width="50%" valign="top"><a href="docs/screenshots/en-learn.webp"><img src="docs/screenshots/en-learn.webp" alt="English · Dark" width="100%"></a><br><b>English · Dark</b><br><sub>Port card</sub></td>
</tr>
</table>

## 88개 도구 카탈로그

<a href="docs/screenshots/kali-tool-discovery.webp"><img src="docs/screenshots/kali-tool-discovery.webp" alt="도구센터의 활용 방식과 필터" width="100%"></a>

**활용 방식**은 KSC가 도구와 연동하는 방법이며, 모든 도구를 KSC에서 실행하는 것은 아닙니다.

| 활용 방식 | 수량 | KSC에서 할 수 있는 일 |
| --- | ---: | --- |
| 직접 실습 (Run) | 13 | Nmap, curl, sslscan 등 등록된 연동을 화면에서 사용합니다. 도구 설치, 기능별 권한, 프로젝트 범위 등 화면의 실행 조건이 적용됩니다. |
| 결과 가져오기 (Import) | 8 | 지원하는 결과 파일을 업로드하고 형식별로 파싱·분석합니다. |
| 외부 프로그램 (External) | 44 | 도구의 용도, 요구 환경, 설치 정보 또는 공식 문서를 확인합니다. 실행은 외부 환경에서 이루어집니다. |
| 학습 (Learn) | 23 | 도구의 역할, 활용 사례, 관련 학습 자료를 확인합니다. |

## 실습 흐름

```mermaid
flowchart LR
    A[프로젝트 만들기] --> B[점검 범위 등록]
    B --> C[명령어·옵션 확인]
    C --> D[실행 / 결과 가져오기]
    D --> E[발견 사항 해석]
    E --> F[조치]
    F --> G[재검증]
    G --> H[보고서]
    E -.-> L[학습 카드]
```

1. 처음이라면 **Easy Center**에서 주제를 고릅니다.
2. **프로젝트·범위**에 본인 소유이거나 허가받은 대상을 등록합니다.
3. 점검 화면에서 명령어를 읽고 실행합니다.
4. 발견 사항의 근거와 학습 카드를 확인합니다.
5. 대상을 고친 뒤 다시 점검해 **재검증 완료**를 확인하고 보고서를 만듭니다.

## 빠른 시작

**필요한 것:** Kali Linux, 일반 사용자 계정(root 불가), `git`, Python 3(`venv` 포함), 설치 때의 인터넷 연결

### 1. 설치하고 실행

```bash
git clone https://github.com/hacknyang-back/kali-security-center.git
cd kali-security-center
./install.sh
KSC_PORT=8001 ./run.sh
```

브라우저에서 **http://127.0.0.1:8001** 을 엽니다.

- `install.sh`는 프로젝트 안의 `.venv`에만 설치하며 `sudo`를 쓰지 않습니다.
- `KSC_PORT`를 빼고 `./run.sh`만 실행하면 **8000**번부터 사용합니다.
- 포트가 사용 중이면 다음 빈 포트를 고릅니다. 터미널에 출력된 주소로 접속하세요.
- 개별 보안 도구는 [선택 도구 안내](docs/USER_ACTIONS.md)를 참고해 설치합니다.

### 2. 최초 로그인

1. 처음 실행한 터미널에서 `First run. Login: admin / ...` 줄을 확인합니다. **이 비밀번호는 한 번만 표시됩니다.**
2. 사용자 `admin`과 그 비밀번호로 로그인합니다.
3. 안내에 따라 새 비밀번호로 바꿉니다.

### 3. 종료와 재실행

| 하고 싶은 일 | 명령 (저장소 폴더에서) |
| --- | --- |
| 종료 | 실행 중인 터미널에서 `Ctrl+C`, 또는 다른 터미널에서 `./run.sh --stop` |
| 다시 실행 | `KSC_PORT=8001 ./run.sh` |
| 재시작 | `KSC_PORT=8001 ./run.sh --restart` |
| 비밀번호 재설정 | `./run.sh --reset-password` |

비밀번호를 재설정하면 기존 로그인이 만료되고 새 일회용 비밀번호가 출력됩니다. 프로젝트 데이터는 `~/.local/share/ksc`에 남습니다. 실행할 때 `KSC_DATA`를 지정했다면 같은 값을 지정해 재설정하세요.

### 4. 다른 PC에서 접속하기 (필요할 때만)

**권장: SSH 터널.** KSC를 외부에 열지 않습니다. Kali에 SSH 서버가 켜져 있어야 합니다. 접속하는 PC에서 실행한 뒤 `http://127.0.0.1:8001`을 엽니다.

```bash
ssh -L 8001:127.0.0.1:8001 사용자@KALI_IP
```

**격리된 실습망에서만:** 모든 인터페이스에 열고 `http://KALI_IP:8001`로 접속합니다. KSC는 HTTPS를 제공하지 않으므로 비밀번호가 평문으로 전송됩니다.

```bash
KSC_BIND=0.0.0.0 KSC_PORT=8001 ./run.sh
```

문제가 생기면 [문제 해결](TROUBLESHOOTING.md)을 확인하세요.

## 주의사항

- **본인이 소유했거나 명시적으로 허가받은 대상만** 점검하세요. 허가 없는 스캔은 법적 책임이 따를 수 있습니다.
- 범위(Scope)는 기본 거부이지만, 등록한 대상을 점검할 권한이 있는지는 사용자가 확인해야 합니다.
- 스캐너 결과는 의심 항목을 포함합니다. 근거를 확인한 뒤 판단하세요.
- 교육 모드의 **SAMPLE** 결과는 내장 예시이며 DB·대시보드·보고서에 저장되지 않습니다.

## 아키텍처와 보안 설계

```text
브라우저 (Jinja2 UI)
  └─ FastAPI · 인증 / CSRF
       ├─ 범위 검증 → 명령 미리보기 → 실행 직전 재검증 → 작업 엔진
       └─ 지원 파일 업로드 → 해시 기록 → 증거 보관
                                    │
                            형식별 파서 · 정규화
                                    │
              SQLite → 자산 · 서비스 · 발견 사항 · 보고서
```

- **실행 경계** 기본 바인딩은 `127.0.0.1`이며 KSC 웹 프로세스는 일반 사용자 권한으로 실행됩니다. 대상은 기본 거부 방식으로 검사하며, 허용 목록에서 구성한 인자 배열(argv)을 셸 없이 전달합니다.
- **작업 제어** 타임아웃, 취소, 동시 실행 제한, 출력 크기 상한을 적용하고 작업 이력과 원본 출력을 남깁니다.
- **인증과 증거** 관리자 비밀번호의 scrypt 해시, 세션 쿠키, CSRF 검증, 로그인 실패 제한(IP당 1분 5회, 메모리 기반)을 적용합니다. 업로드 파일은 읽기 전용으로 보관하고 SHA-256으로 무결성을 다시 확인할 수 있습니다.

## 검증 결과 (v1.4.2)

v1.4.2는 AI 기능을 붙이기 전, 단독으로 동작하는 Scout의 **안정 기준선**입니다. 아래 수치는 저장소의 검증 보고서에 기록된 실측값입니다.

**기능 검증** ([docs/verification/](docs/verification/FUNCTIONAL_AUDIT.md))
- 기능 70개를 실제 도구와 로컬 실습 대상(127.0.0.1)으로 검증하고 원본 출력과 화면·DB를 대조했습니다. 결함 12건(High 1 · Medium 6 · Low 5)을 수정하고 재검증했습니다.
- Nmap, 웹 점검(curl), SSLScan, WhatWeb을 실제로 실행해 결과 저장까지 확인했습니다.
- 자동 테스트 276개 통과(기능 회귀 + 전 경로 인증·CSRF·입력 검증 + Security & Trust).

**보안 검증** ([공개 보고서](docs/SECURITY_AND_TRUST.md) · [상세 기록](docs/SECURITY_ASSURANCE_REPORT.md))

<a href="docs/screenshots/trust.webp"><img src="docs/screenshots/trust.webp" alt="보안 검증 · Security & Trust 화면" width="100%"></a>

<sub>앱의 관리 → 보안 검증 화면. 실행 중인 빌드가 검증한 빌드와 다르면 경고가 표시됩니다.</sub>

| 분야 | 도구 | 결과 |
| --- | --- | --- |
| 정적 분석 (SAST) | Bandit 1.9.4 | PASS · 경고 59건 모두 실제 경로 확인, 실제 취약점 0 |
| 의존성 취약점 (SCA) | pip-audit 2.10.1 | PASS · 알려진 취약점 0 |
| 비밀정보 노출 | Gitleaks 8.30.1 | PASS · 0건 |
| 동적 분석 (DAST) | OWASP ZAP 2.17.0 | PASS · 높음 0, 실제 문제 2건 수정 — **하위 검사 일부 BLOCKED**(아래) |
| 악성코드 | ClamAV 1.4.7 | PASS · 290개 파일 감염 0 |
| 외부 통신 | TShark 4.6.10 + strace | PASS · KSC 연결은 127.0.0.1뿐 |
| 프로세스·파일 행위 | strace 7.3 | PASS · 셸 실행 없음, 쓰기는 데이터 폴더만 |
| 무결성 | sha256sum | PASS · 검증 시점 287개 파일 불일치 0 |
| 입력 검증 · 접근 통제 | pytest 9.2.0, curl | PASS · 로그인 없는 접근·CSRF·교차 출처 요청 모두 거부 |

- 전체 17개 항목(공통 10 + 제품 특화 7) 중 16개 실행: **PASS 14 · ACCEPTED RISK 2 · NOT TESTED 1 · FAIL 0**. 실행하지 않은 항목은 통과로 세지 않습니다.
- 보안 결함 4건 수정·재검사: 업로드 이름으로 모든 프로젝트의 증거가 삭제될 수 있던 문제(Medium), 사이트 밖 리다이렉트, 로그인 전 응답의 보안 헤더 누락, CSP 지시자 누락(Low).

**검증된 배포 범위:** 한 사람이 쓰는 로컬 설치(기본 `127.0.0.1` 바인딩). 여러 사용자 서비스나 운영망 대상 용도는 검증하지 않았습니다.

### 알려진 제한 사항

아래 위험은 제거된 것이 아니라 남아 있는 것입니다. 수용 여부는 사용 환경에 맞게 판단하세요.

- **로그인 시도 제한이 약함** — IP당 1분 5회 실패 제한은 있지만 메모리에만 기록되어 재시작하면 초기화되고, 계정 잠금은 없습니다.
- **LAN 공개 시 평문 HTTP** — `KSC_BIND=0.0.0.0`이면 비밀번호가 암호화되지 않고 전송됩니다. SSH 터널을 권장합니다.
- **CSP 인라인 스타일 허용** — 스크립트는 인라인을 허용하지 않습니다.
- **SHA256SUMS 미서명** — 손상은 찾지만 저장소 자체를 바꿀 수 있는 공격자의 변조는 막지 못합니다.
- **강제 종료 시 도구 프로세스 잔류 가능** — SIGKILL·전원 차단 시 실행 중이던 외부 도구가 남을 수 있습니다(다음 시작 때 작업은 '중단됨' 표시).
- **데이터베이스·증거 파일 미암호화** — 홈 디렉터리 권한에 의존합니다.
- **원격 실습 VM 대상 진단 미검증** — 모든 실측은 같은 PC의 실습 대상으로 했습니다.
- **메모리 부족(1.9GB VM)으로 완료하지 못한 검사** — 수정 후 로그인 전 ZAP 전체 재스캔, ZAP DOM XSS 규칙, 전체 브라우저 회귀(영어·390px·콘솔 오류). 해당 분야가 PASS여도 이 하위 검사는 완료되지 않았습니다.
- 일부 결과 가져오기(OpenVAS·PingCastle·Suricata·airodump)는 공개 형식 예시 데이터로만 검증했습니다. 대상 환경은 Kali Linux이며, 예를 들어 Ubuntu 22.04의 curl 7.81 실물에서는 확인하지 않았습니다.

## 개발 진행도

| STEP | 개발 단계 | 상태 |
| --- | --- | --- |
| 01 | Core Product Development | Completed |
| 02 | Development Environment | Completed |
| 03 | Enterprise UI/UX Redesign | Completed |
| 04 | Deep Functional Audit & Remediation | Completed |
| 05 | Security Assurance & Trust Center | Completed |
| 06 | Stable Baseline Release (v1.4.2) | In Progress |
| 07 | AI Agent Boarding | Planned |
| 08 | Red Team / Blue Team Integration Validation | Planned |
| 09 | Final Security & Regression | Planned |
| 10 | AI-Integrated Product Release | Planned |

- **STEP 07 계획:** Claude Code·Codex 기반 AI 에이전트를 Scout에 연결합니다. 현재 버전에는 AI 기능이 없습니다.
- **STEP 08 계획:** HackNyang FAC Aegis(방화벽)와 연동한 Red Team / Blue Team 통합 검증.
- 모든 AI 진단과 통합 실증은 **허가된 격리 실습 환경**과 **등록된 진단 범위** 안에서만 수행합니다. 범위 기본 거부·실행 직전 재검증 구조는 AI 에이전트에도 그대로 적용할 계획입니다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [아키텍처](ARCHITECTURE.md) | 모듈, 실행 흐름, 카탈로그와 시나리오 구조 |
| [프로젝트 상태](PROJECT_STATUS.md) · [변경 이력](CHANGELOG.md) | 버전별 구현 현황과 남은 과제 |
| [검증 기록](VERIFICATION.md) · [콘텐츠 검증](docs/CONTENT_VERIFICATION.md) | 자동 테스트, 브라우저 점검, 도구 출력 및 교육 자료 검증 |
| [보안 검증 현황 (Security & Trust)](docs/SECURITY_AND_TRUST.md) | 이 프로그램 자체의 보안 검사 결과·수정 이력·미검증 항목. 앱의 관리 → 보안 검증 화면과 같은 기록 |
| [선택 도구 안내](docs/USER_ACTIONS.md) · [문제 해결](TROUBLESHOOTING.md) | 실습 환경 준비, 선택 의존성, 설치·로그인 문제 |
| [요구사항](docs/REQUIREMENTS.md) | 제품 요구와 개발 목표 |

<div align="center">
  <sub>Product design by HackNyang · Kali Linux 및 OffSec과 독립적으로 개발된 프로젝트</sub>
</div>
