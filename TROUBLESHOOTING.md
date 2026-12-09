# TROUBLESHOOTING

| 증상 | 원인 | 해결 |
|---|---|---|
| 모든 요청이 `TypeError: get_logger() takes 1 positional argument` | opentelemetry-api 1.46 ↔ fastapi 0.165 텔레메트리 비호환 | requirements.txt에서 `opentelemetry-api<1.46` (install.sh가 적용) |
| 폼 저장 시 422 "Field required" | 미들웨어에서 `req.form()` 호출 시 본문 소비 | 미들웨어는 `req.body()` + parse_qs 사용 (수정됨) |
| 초기 비밀번호를 잊음 | 새 데이터 디렉터리에서 처음 실행할 때만 출력 | `./run.sh --reset-password`로 재발급 후 `admin`으로 로그인해 변경. 별도 데이터 디렉터리를 사용했다면 동일한 `KSC_DATA` 지정 |
| 8001에서 접속할 수 없음 | 시작 포트가 사용 중이면 다음 빈 포트로 이동 | `KSC_PORT=8001 ./run.sh` 실행 후 터미널에 표시된 주소로 접속 |
| "KSC is already running" | pid 파일 존재 | `./run.sh --restart` |
| `scripts/ui_check.py`: `Cannot find module '/usr/share/nodejs/playwright/cli.js'` | Kali `python3-playwright` 패키지에 node 드라이버가 없음 | `.venv/bin/pip install playwright` 후 `.venv/bin/python scripts/ui_check.py` (브라우저는 시스템 `/usr/bin/chromium`, 다운로드 불필요) |
| Playwright MCP: `chrome not found` | MCP 플러그인이 Google Chrome 채널 사용 | `scripts/ui_check.py`(시스템 chromium) 사용 |
| SYN 스캔 선택 불가 | nmap에 cap_net_raw 없음 | docs/USER_ACTIONS.md 참고, 또는 -sT 사용 |
