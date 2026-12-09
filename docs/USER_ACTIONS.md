# 사용자가 직접 실행할 작업

이 계정은 무비밀번호 sudo가 없으므로(`sudo -n true` 실패) 아래 명령은 직접 실행해야 합니다. 모두 선택 사항이며, 실행하지 않아도 KSC는 동작합니다.

```bash
# M2/M4 연동 도구 (설치 후 Tool Center에서 '다시 감지')
sudo apt install -y lynis trivy testssl.sh   # 2026-12-09 감사 시점: lynis·trivy·checkov는 이미 설치되어 있음
# Checkov (IaC 점검, apt 패키지 없음)
sudo apt install -y pipx && pipx install checkov
```

| 명령 | 이유 |
|---|---|
| lynis | 시스템 보안(M4) 로컬 감사 |
| trivy, checkov | 컨테이너·IaC 점검(M4) |
| testssl.sh | TLS 상세 점검(선택, sslscan으로 기본 기능은 동작) |

권한 설정은 필요 없음: Kali의 `/usr/lib/nmap/nmap`에 이미 `cap_net_raw`가 있어 SYN/OS 스캔이 일반 사용자로 동작합니다.
없을 경우에만: `sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip /usr/lib/nmap/nmap`

선택: Playwright MCP 플러그인이 Google Chrome을 요구합니다. 필요하면 `npx playwright install chrome`(sudo 필요).
KSC 자체 UI 검증은 시스템 Chromium으로 동작하므로 필수가 아닙니다.

패킷 캡처(/traffic)도 추가 권한이 필요 없습니다: Kali의 `/usr/bin/dumpcap`에 `cap_net_raw,cap_net_admin`이 있고 현재 사용자가 `wireshark` 그룹입니다.
그룹에 없다면: `sudo usermod -aG wireshark $USER` 후 재로그인.
OpenVAS·Suricata·PingCastle·Trivy·Checkov·Lynis·airodump-ng 결과 가져오기는 도구 설치 없이 동작합니다.

## 도구 탐험 (1.3) — 선택 사항
- 도구센터의 '미설치' 도구는 상세 화면에 Kali 패키지 설치 명령이 표시됩니다(예: `sudo apt install -y yara clamav aide`). 설치 후 '다시 감지'.
- Kali 패키지가 없는 도구(kube-bench·Prowler·Falco·Volatility 3·NetworkMiner·Wazuh·MobSF·PingCastle)는 공식 문서의 설치 방법을 따르세요.
- '외부 프로그램 활용' 도구는 설치해도 KSC가 실행하지 않습니다. 터미널에서 승인된 대상에만 사용하세요.
- RockYou 목록(`/usr/share/wordlists/rockyou.txt.gz`)은 실제 유출 데이터입니다. 자신이 만든 테스트 해시·정책 점검에만 사용하세요.

## Easy Center (1.2) — 선택 사항
- 웹·HTTPS 단계를 실습하려면 VMware 실습망에 웹 서버 노드(HTTP와 HTTPS)를 하나 두세요. 예: 실습용 VM에서 `sudo apt install -y nginx`.
  sslscan 단계는 HTTPS 주소에서만 실행됩니다.
- PingCastle(Windows)·Suricata 센서·무선 어댑터가 없으면 AD·위협·무선 시나리오는 결과 파일 가져오기로 진행됩니다.
- 모든 실행은 프로젝트 범위 안에서만 이루어집니다. Easy Center의 '범위에 추가'는 이 Kali가 연결된 사설 대역만 제안합니다.
