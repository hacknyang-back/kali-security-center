# Kali Security Center (KSC)

**Security Assessment & Education Platform** — Product Design: HackNyang

A Web GUI for Kali Linux that runs real security tools against *authorized* targets, shows the exact command it runs,
parses the results into assets, services and findings, and explains every step so the tool itself becomes a textbook.

> Independent project. Not an official Kali Linux or OffSec product.

## Install & run
```bash
./install.sh          # project virtualenv only (no sudo, no system pip)
./run.sh              # http://127.0.0.1:8000 — first run prints the admin password once
./run.sh --restart    # / --stop / --reset-password
KSC_BIND=0.0.0.0 ./run.sh   # LAN exposure, explicit opt-in (isolated lab networks only)
```
Data and raw tool output: `~/.local/share/ksc` (override with `KSC_DATA`). Optional tools: see `docs/USER_ACTIONS.md`.

## First use
1. Log in with the printed password, set a new one.
2. Projects & Scope → create a project → register only IPs/ranges/hosts you own or have written permission for.
3. Network Discovery → pick a target from the scope → review the command → Run.
4. Click any port to open its learning card. Toggle Learning/Pro mode in the top bar.

## Safety model
Default-deny scope checked on the server and again right before execution · argv-only execution (no shell) ·
allow-listed options · non-root web process · timeouts, cancellation, output caps · tools graded A (run) / B (import) / C (education only).

## Development
`.venv/bin/python -m pytest -q` · `scripts/ui_check.py` (Playwright + system Chromium) · docs: CLAUDE.md, ARCHITECTURE.md, PROJECT_STATUS.md, VERIFICATION.md
