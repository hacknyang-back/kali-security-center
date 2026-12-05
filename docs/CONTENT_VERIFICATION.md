# 교육 콘텐츠·공식 레퍼런스 검증 기록

KSC는 강의 보조교재로 쓰이므로 설명마다 **어떻게 확인했는지**를 구분해 기록한다.

| 표시 | 의미 |
|---|---|
| **원문 확인** | 이번 검증에서 공식 문서 원문을 직접 열어 대조함 |
| **실행 확인** | 이 Kali(VMware 실습망 192.168.111.0/24)에서 KSC로 실제 실행해 출력으로 확인함 |
| **대조(재확인 필요)** | 표준·공식 문서 내용과 일치한다고 판단했으나, 이번 회차에 원문을 다시 열지는 않음 |
| **미확인** | 추가 검토 대상 |

갱신: 2026-12-05 (KSC 1.3.0)

| 구분 | 의미 |
|---|---|
| **픽스처 확인** | 공개 출력 형식에 맞춘 테스트 파일로 파서만 확인함(실제 도구 실행 아님) |

## 1. 원문 확인

| 항목 | 출처 | 결과·조치 |
|---|---|---|
| OWASP Top 10 최신 판 | https://top10.owasp.org/2025/0x00_2025-Introduction | 2025판이 8번째 판. A01 Broken Access Control · A02 Security Misconfiguration · A03 Software Supply Chain Failures · A04 Cryptographic Failures · A05 Injection · A06 Insecure Design · A07 Authentication Failures · A08 Software or Data Integrity Failures · A09 Security Logging & Alerting Failures · A10 Mishandling of Exceptional Conditions. **조치:** KB의 OWASP 설명을 2025판 기준으로 바꾸고, 카드의 2021 ID 옆에 2025 범주를 함께 표시(`kb.json` `owasp2025`). |
| 2021→2025 대응 | 같은 페이지 본문 | A01·A10(SSRF)→A01, A02→A04, A03→A05, A04→A06, A05→A02, A06→A03(범위 확장), A07→A07(이름 변경), A08→A08, A09→A09(이름 변경). 본문에 적힌 대응만 사용했다. 매핑 그림은 읽지 못했다. |

## 2. 실행 확인 (이 VM에서 실제 실행)

| 설명 | 실제 결과 |
|---|---|
| `nmap -sn`은 같은 네트워크에서는 ARP로 장비를 찾는다 (concept-ip, viz discover, ex.nmap.sn) | 192.168.111.0/24 스윕: 4대 발견. XML의 `reason`은 `arp-response` 3건, `localhost-response` 1건. 일반 사용자로 실행했고, Kali nmap의 `cap_net_raw`로 동작했다. |
| `-sn`은 포트를 스캔하지 않는다 | 결과 XML에 포트가 없다. 빌더도 `-sV/-p/-O/-Pn`을 제거한다(테스트로 고정). |
| `-sT -sV`는 열린 포트에서 응답하는 프로그램을 식별한다 | 192.168.111.200:8088 → `http`, `SimpleHTTPServer 0.6 Python 3.14.10` |
| HTTP 응답 헤더로 보안 헤더 누락을 판단한다 (curl 한 번, 리다이렉트 미추적) | HSTS·CSP·XFO·nosniff·Referrer-Policy·Permissions-Policy 없음 → 발견 사항 5건(Server 헤더 노출 Info, 평문 HTTP Medium 포함) |
| 평문 HTTP는 캡처에서 내용이 보이고, HTTPS는 SNI만 보인다 (viz plaintls, concept-plaintext) | dumpcap 30초 캡처(`host 192.168.111.200`) → tshark: HTTP 24, TLSv1.2 13, QUIC 17. HTTP Host `192.168.111.200:8088` 12회, TLS SNI `update.googleapis.com`(HTTPS는 이름만 보임). 평문 HTTP 발견 사항이 생성됐다. |
| 증거 파일은 접수 시 해시를 기록하고 분석 후 다시 비교한다 (viz integrity) | 업로드 → SHA-256 기록, 0444 보관 → exiftool 분석 → '지금 무결성 확인' 결과 일치 |
| Lynis `--pentest`는 일반 사용자로 일부 점검을 수행한다 | Lynis 3.1.7, 수행 점검 255, 경고 1, 제안 53, Hardening index 58 |
| 해시·Salt 실습(scrypt) | 같은 입력에 Salt를 달리하면 해시값이 달라진다(실습 화면) |

## 3. 이번 검증에서 고친 내용

- **concept-encryption:** "공개키(RSA, ECDSA, Ed25519)로 암호화한 것은 개인키로만 푼다"를 바로잡았다. ECDSA와 Ed25519는 서명 전용이다. 고친 설명은 다음과 같다.
  - RSA는 암호화와 서명이 모두 가능하다.
  - ECDSA·Ed25519는 서명 전용이다.
  - (EC)DH·X25519는 키 합의 전용이다.
- **참고 자료를 주장에 맞게 교체**
  - concept-encryption: RFC 8446(TLS 1.3), RFC 8017(RSA), RFC 8032(EdDSA), NIST SP 800-175B Rev.1
  - concept-pubkey: RFC 4252(SSH 인증)
  - concept-ids: Suricata 규칙 문서, NIST SP 800-94
- **새 카드 concept-ip:** RFC 791, RFC 4632(CIDR), RFC 1918(사설 대역), RFC 826(ARP), Nmap 호스트 탐색 문서를 근거로 붙였다.
- **도구 등록 Aircrack-ng(airodump-ng):** B등급(결과 가져오기)으로 등록했다. 모니터 모드 어댑터가 필요하다는 점을 명시했다.

## 4. 대조(재확인 필요) — 표준 내용과 일치한다고 판단

- **TCP Connect와 SYN 스캔**
  - `-sT`는 OS `connect()`로 연결을 끝까지 맺은 뒤 닫는다.
  - `-sS`는 SYN/ACK를 받으면 RST를 보내 연결을 완성하지 않는다(half-open).
  - 닫힌 포트는 RST, 필터된 포트는 무응답 또는 ICMP 오류로 돌아온다.
  - 출처: Nmap Reference Guide "Port Scanning Techniques", RFC 9293
- **열린 포트와 위험:** open은 노출 사실일 뿐이며, 취약점 여부는 필요성·설정·버전 근거로 판단한다.
- **서비스 버전과 취약점:** 배너 버전만으로 취약하다고 확정하지 않는다. 배포판 백포트 때문이다. 출처: Debian Security FAQ, OpenVAS QoD
- **시그니처와 행위 기반 탐지:** 시그니처는 알려진 패턴을 정확히 잡지만 새로운 공격을 놓친다. 행위 기반은 새 공격을 잡지만 오탐이 많다. 출처: NIST SP 800-94
- **해시·암호화·서명:** 해시는 단방향이다. 암호화는 키로 되돌릴 수 있다. 서명은 개인키로 만들고 공개키로 검증한다.
- **CVSS와 실제 위험:** CVSS는 기술적 심각도이며 조직의 위험과 같지 않다. 출처: FIRST CVSS v3.1/v4.0 문서
- **샘플 명령어**(`content/samples.json`): 각 도구 옵션 형식은 현재 설치된 버전의 `--help`와 맞춰 작성했다. 샘플 **출력**은 해석 연습용으로 작성한 값이며 실제 도구 출력이 아니다. 화면에도 "샘플 · 실제 결과 아님"으로 표시된다.

## 5. 미확인 — 추가 검토 대상

1. KISA "주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드"
   - 2026년 시점의 최신 판(연도)과 점검 범주 구성을 확인하지 못했다.
   - KSC는 지금처럼 항목 번호를 쓰지 않고 대상 범주만 연결한다.
2. 학습 카드 80장의 참고 링크
   - 전수 접속·내용 대조를 하지 않았다. 이번에는 주요 개념 카드 6장만 점검했다.
   - 다음 회차에 카드별로 원문 확인 체크를 남길 것.
3. CVSS v4.0의 지표 설명. 현재 KB 문구는 v3.1 기준 지표 이름을 쓴다.
4. Suricata·PingCastle·Trivy·Checkov·airodump-ng 출력 형식
   - 현재 근거는 테스트 픽스처뿐이다.
   - 실제 센서·도메인·이미지 결과로 가져오기 확인이 필요하다. Trivy는 설치되어 있으므로 다음 회차에 로컬 이미지로 확인할 것.
5. sslscan과 Nuclei 단계
   - 실습망에 HTTPS 노드가 없어 Easy Center 안에서 sslscan 단계를 실행해 보지 못했다.
   - Nuclei는 M2 때 실행해 확인했고, 이번 Easy Center 흐름에서는 다시 실행하지 않았다.

## 6. 1.3 검증 (2026-12-05)

### 6.1 원문 확인
| 항목 | 출처 | 결과·조치 |
|---|---|---|
| CVSS v4.0 구조 | https://www.first.org/cvss/v4.0/specification-document | 지표 그룹 Base·Threat·Environmental·Supplemental, Base에 Attack Requirements 신설, User Interaction 수동/능동, 취약 시스템·후속 시스템 영향(Scope 대체), Threat=Exploit Maturity. 등급표(Table 22) 없음 0.0 · 낮음 0.1–3.9 · 중간 4.0–6.9 · 높음 7.0–8.9 · 심각 9.0–10.0 — v3.1과 같음. **조치:** KB CVSS 설명을 v4.0 기준으로 바꾸고 v3.1 점수는 도구 값 그대로 표시한다고 명시. |
| 새 도구 패키지명 | https://pkg.kali.org/pkg/{name}, Debian sid 파일 목록 | arp-scan·fping·traceroute·hashid·gnupg·openscap-scanner(oscap)·aide·auditd(auditctl)·clamav(clamscan)·rkhunter·chkrootkit·ldap-utils·smbclient·krb5-user(kinit)·snort·yara·sigma-cli·grype·syft·autopsy·sleuthkit(fls)·binwalk·foremost·binutils(strings)·androguard·jadx·apktool·wordlists 확인. kube-bench·prowler·falco·volatility3(Kali 페이지 없음)·networkminer·wazuh·mobsf는 Kali 패키지로 확인되지 않아 설치 명령을 만들지 않고 공식 문서만 연결. |
| 비교 10쌍 | 각 도구 공식 홈·문서(tools.json `home`/`docs`) | 목적·환경·출력 형식은 공식 문서의 기능 설명 범위에서 작성(대조, 원문 문장 단위 재확인은 하지 않음). |

### 6.2 참고 링크 전수 접속 (자동, 2026-12-05)
- 대상: tools.json·kb.json·compare.json·easy.json·learn/*.json의 URL 250개
- 200: 237 · 404: 2 → 교체(fping 매뉴얼 → fping.8.html, MS Learn NetBIOS 문서 → RFC 1001/1002) · 403: 1(dev.mysql.com, 자동 접근 차단으로 추정, 유지)
- 나머지 10개는 교육 예시 주소(lab.local, 127.0.0.1 등)로 참고 자료가 아님
- 접속 확인은 '링크가 살아 있음'만 뜻하며, 카드 본문과 원문 내용 대조는 아님

### 6.3 실제 실행으로 확인한 출력 형식
| 도구 | 실행 | 결과 |
|---|---|---|
| Trivy 0.76.2 (Kali) | `trivy fs --scanners vuln --format json`, requests 2.19.0·urllib3 1.24.1 requirements.txt | SchemaVersion 2, Results 1 → KSC 파서 18건(high 8·medium 10). CVSS 원본에 V3·V40·V2 점수가 함께 있으며 KSC는 V3Score만 표시(도구 값, 생성하지 않음) |
| sslscan 2.1.5 | 로컬 `openssl s_server`(자체 서명, 127.0.0.1:8443), `--xml` | 파서: 프로토콜 6, 암호 100, 인증서 self-signed=true 감지 |

### 6.4 픽스처 확인만 (실제 출력 미확인)
- Suricata eve.json, PingCastle XML, Checkov JSON, airodump-ng CSV, OpenVAS XML — `tests/fixtures/import`. 실제 센서·도메인·무선 어댑터·Greenbone이 실습 환경에 없음.

### 6.5 여전히 미확인
1. KISA 상세가이드 최신 판: 공식 사이트(kisa.or.kr 법령·가이드라인)에서 최신 판 발간 연도를 확인하지 못함. 검색에서는 2021년 판과 '2026 가이드라인'을 언급하는 2차 자료만 확인됨 → KSC는 항목 번호를 쓰지 않고 범주만 연결(기존 방침 유지), KB 문구에 확인하지 못했음을 명시.
2. 학습 카드 본문과 각 원문의 문장 단위 대조(링크 접속은 완료).
3. RockYou: 항목 수는 이 Kali의 `/usr/share/wordlists/rockyou.txt.gz`를 직접 세어 14,344,392줄로 **실행 확인**(카드의 "약 1,400만 개"와 일치). 2009년 유출 시점은 원문 출처를 열지 않음(대조).
