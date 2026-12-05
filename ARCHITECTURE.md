# ARCHITECTURE

```
ksc/
  __main__.py   entry: refuse root, pick port, first-run admin, uvicorn on 127.0.0.1
  app.py        FastAPI routes + auth/CSRF middleware + page() render helper + NAV (incl. "coming Mx" areas)
  db.py         SQLite schema/helpers (data dir outside source tree)
  auth.py       scrypt hashes, DB sessions, per-session CSRF token, login rate limit
  scope.py      default-deny target validation (IP/CIDR/host/URL, excludes, DNS re-resolve, public ack)
  runner.py     job engine: argv exec, process groups, timeout, output cap, cancel, PARSERS registry
  nmap.py       allow-listed option builder (argv + explanations) and XML parser → assets/services
  tools.py      tool registry (content/tools.json) + dpkg/which detection
  content.py    learning cards loader (content/learn/*.json) + educational samples (content/samples.json, never stored)
  sysinfo.py    read-only host monitor: /proc stat/meminfo/net/dev/uptime/loadavg, disk_usage, `ip -j addr` (no root)
  webtools.py / evidence.py / imports.py   web tools, evidence store + tshark/exiftool/dumpcap, result importers
  i18n.py       locales/*.json {key: [ko, en]}
  templates/    Jinja2 pages, macros.html (badges, cmd block, learn panel), _viz_*.html concept diagrams
  static/       app.css (tokens, dark/light), app.js (prefs, live jobs, command preview, quiz, step viz), icons.svg, img/
```
Flow of a tool run: form → `POST /api/<tool>/preview` (scope.check + build → argv/display/explain) →
`POST /api/<tool>/run` → `runner.submit(argv, pre=re-check)` → thread runs argv → parser → DB → pages read DB only.
Education mode (no project): `/api/<tool>/preview` builds the same argv against RFC 5737 `192.0.2.10` (`app.DEMO`),
returns `demo: true`, the run button stays disabled and `/run` still rejects `no_project`. Sample results render from
`content/samples.json` via the same `_sum_<tool>.html` partials inside a dashed "SAMPLE" card (`_sample.html`).
Dashboard monitor: `GET /api/system` polled every 2 s (paused when hidden or by the user), 60-sample SVG sparklines.
Analysis pipeline (kept separable for future AI): collect (runner) → normalize (parsers) → rule analysis → display.

Easy Center (`ksc/easy.py`, `content/easy.json`, `/easy`, `/easy/{sid}`): scenarios are data — steps of kind
network | run | pick | pickurl | services | local | upload | lab | verify | learn | summary. Nothing new executes:
run steps post to the same `/api/{tool}/preview|run` (forms carry `data-return` so the job id comes back as `?job=`),
uploads use `/api/evidence`, labs include `_lab_*.html`. Choices (net/node/url) are stored only after `scope.check`;
progress lives in `easy_progress(project_id, scenario)`. Post-action redirects accept only `/easy…` (`easy.safe_next`).
Step-through diagrams: `_viz_<name>.html` (`data-steps`, shared `m.viz_controls()`), reused by cards and Easy steps.
