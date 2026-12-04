# 사용자가 직접 실행할 작업

이 계정은 무비밀번호 sudo가 없으므로(`sudo -n true` 실패) 아래 명령은 직접 실행해야 합니다. 모두 선택 사항이며, 실행하지 않아도 KSC는 동작합니다.

```bash
# M2/M4 연동 도구 (설치 후 Tool Center에서 '다시 감지')
sudo apt install -y lynis trivy testssl.sh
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
