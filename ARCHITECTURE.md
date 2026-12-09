# ARCHITECTURE

```
ksc/
  __main__.py   entry: refuse root, pick port, first-run admin, uvicorn on 127.0.0.1
  app.py        FastAPI routes + auth/CSRF middleware + page() render helper + NAV (incl. "coming Mx" areas)
  db.py         SQLite schema/helpers (data dir outside source tree)
  auth.py       scrypt hashes, DB sessions, per-session CSRF token, login rate limit
  scope.py      default-deny target validation (IP/CIDR/host/URL, excludes, DNS re-resolve, public ack); a URL entry authorizes only its scheme+host+port
  runner.py     job engine: argv exec, process groups, timeout, output cap, cancel, live concurrency limit, shutdown kills running tools, PARSERS registry
  nmap.py       allow-listed option builder (argv + explanations) and XML parser → assets/services
  tools.py      tool registry (content/tools.json) + dpkg/which detection
  content.py    learning cards loader (content/learn/*.json) + educational samples (content/samples.json, never stored)
  sysinfo.py    read-only host monitor: /proc stat/meminfo/net/dev/uptime/loadavg, disk_usage, `ip -j addr` (no root)
  webtools.py / evidence.py / imports.py   web tools, evidence store + tshark/exiftool/dumpcap, result importers
  i18n.py       locales/*.json {key: [ko, en]}
  templates/    Jinja2 pages, macros.html (badges, cmd block, learn panel), _viz_*.html concept diagrams
  static/       app.css (one token layer, dark/light), app.js (prefs, live jobs, command preview, quiz, step viz, toasts,
                confirm <dialog>, busy buttons, data grids), icons.svg, img/, fonts/ (Pretendard + JetBrains Mono, OFL, local)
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
Tool Discovery (1.3): `content/tools.json` is the only tool list. `tools.catalog()` merges it with live detection and derives
`mode` (run/import/external/learn; default from grade A/B/C), `status` (installed/missing/windows/service/source/unknown) and
`install_cmd` (apt only when `pkg` is a Kali package and env is kali/service/hardware/dataset). Every screen reads `catalog()`:
`/tools` (filters are GET params), `/tools/{id}`, `/tools/compare/{id}` (`content/compare.json`), the `_related_tools.html` panel
(included right under the page head of discovery/vulns/web/crypto/area templates; `page()` sets `rel_area` when the path is an area key;
`tools.for_area()` orders run → import → external → learn, installed first; 4 featured cards, the rest in `details.rt-more`,
`#work` anchor jumps to the hands-on section), Easy Center's kit/“more tools” and the dashboard.
Adding a tool = one JSON object (id, name, grade, cat, areas, bin, pkg, kind, home, docs, learn, purpose{ko,en}, optional mode/env/req/options/path);
grade A additionally needs a runner spec in `TOOLS`. Adding a comparison = one object in compare.json (rows k ∈ purpose/env/data/output/use/edu).
Adding an Easy scenario = one object in easy.json (steps reuse existing endpoints). `tests/test_discovery.py` checks all references.

Step-through diagrams: `_viz_<name>.html` (`data-steps`, shared `m.viz_controls()`), reused by cards and Easy steps.

UI shell (1.4): `NAV` in app.py is the single menu definition (groups → items); `nav_group(path)` derives the breadcrumb group for every page
(longest matching menu prefix). The sidebar rail is always HackNyang navy; `nav=mini` cookie collapses it to icons (desktop only).
Client behaviours are progressive enhancements over server-rendered HTML: `[data-grid]` tables get sort/quick filter/paging (server GET filters
stay authoritative; rows are never fetched by JS), `form[data-confirm]` opens the shared `<dialog data-confirm-dialog>`, every JSON call goes through
`api()` which turns network/server failures into `{error, message}` + a toast. UI strings for these live in `locales/ux.json`, passed to JS as
`data-l-*` attributes on `<body>` (no inline script, CSP unchanged).
