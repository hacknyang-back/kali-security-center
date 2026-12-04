# KSC — Kali Security Center

Web GUI that runs real security tools on authorized targets **and** teaches what they do.
"KSC 자체가 하나의 살아 있는 정보보안 교재" — every feature links to learning content.
Full spec: `docs/REQUIREMENTS.md` (product requirements win over tooling preferences).

## Session start
1. Read `PROJECT_STATUS.md` (current milestone + next tasks). 2. `./run.sh` must keep working.
3. Commit after each meaningful unit; update PROJECT_STATUS "다음 작업".

## Run / test
- `./install.sh` (venv only, no sudo) → `./run.sh` (127.0.0.1:8000, first run prints admin password once)
- `./run.sh --restart | --stop | --reset-password`; `KSC_BIND=0.0.0.0` for LAN (warned); `KSC_DATA` for data dir
- Tests: `.venv/bin/python -m pytest -q`
- Browser check: start an instance with a scratch `KSC_DATA` + `KSC_PORT=8010`, then
  `KSC_URL=http://127.0.0.1:8010 KSC_PASS=... [KSC_INIT_PASS=...] .venv/bin/python scripts/ui_check.py <outdir>`
  (Playwright Python + system `/usr/bin/chromium`; the Playwright MCP plugin needs Google Chrome, which is not installed)

## Decisions to keep
- Stack: FastAPI + Jinja2 server-rendered + vanilla JS, SQLite (`~/.local/share/ksc/ksc.db`), no build step, works offline.
- Web process never runs as root. No root broker / sudoers wrappers. nmap raw scans rely on Kali's existing
  `cap_net_raw` on `/usr/lib/nmap/nmap`; otherwise `-sT`.
- Commands: argv arrays only (no shell). Display string = `shlex.join(argv)` of the same argv (`runner.display`).
- Scope: default deny; `scope.check()` on preview AND again inside the job right before exec (DNS re-resolve).
  Hostnames → verified IP passed to tool. Options only from per-tool allow-lists (no free-text options).
- Tool grades A (run) / B (import) / C (education only) in `ksc/content/tools.json`. C → A needs user approval.
- UI strings: `ksc/locales/*.json` as `{key: [ko, en]}`. Learning content: `ksc/content/learn/*.json` ({ko,en}).
- Real data only on dashboards/reports; samples need `is_sample=1`. Unbuilt menus show "준비 중(Mx)".
- CSRF: per-session token (form field `csrf` or header `X-CSRF-Token`) + same-origin check. Middleware reads
  raw body (not `req.form()`, which consumes the stream).
- Version only in `VERSION`.
