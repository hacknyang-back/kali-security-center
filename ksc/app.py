"""KSC web application (FastAPI + Jinja2, server-rendered)."""
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from fastapi import FastAPI, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import VERSION, auth, content, db, easy, evidence, findings, i18n, imports, nmap, reports, runner, scope, sysinfo, tools, trust, webtools

BASE = Path(__file__).parent


@asynccontextmanager
async def lifespan(_app):
    yield
    runner.shutdown()  # tools run in their own process group: stop them with the server, never leave them orphaned


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
tpl = Jinja2Templates(directory=BASE / "templates")
tpl.env.filters["fromjson"] = json.loads
runner.PARSERS["nmap"] = nmap.parse_job
runner.PARSERS.update({k: v.parse for k, v in webtools.TOOLS.items()})
runner.PARSERS.update(exiftool=evidence.EXIFTOOL.parse, tshark=evidence.TSHARK.parse, dumpcap=evidence.CAPTURE.parse, lynis=imports.LYNIS.parse)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
# (path, key, icon, milestone-if-not-ready). Unready areas stay visible as "coming (Mx)".
NAV = [
    ("overview", [("/", "nav.dashboard", "gauge", None), ("/easy", "nav.easy", "spark", None)]),
    ("ops", [("/projects", "nav.projects", "folder", None), ("/assets", "nav.assets", "server", None),
             ("/jobs", "nav.jobs", "history", None)]),
    ("assess", [("/discovery", "nav.discovery", "radar", None), ("/vulns", "nav.vulns", "bug", None),
                ("/web", "nav.web", "globe", None), ("/system", "nav.system", "terminal", None),
                ("/ad", "nav.ad", "sitemap", None), ("/container", "nav.container", "box", None),
                ("/wireless", "nav.wireless", "wifi", None)]),
    ("analyze", [("/traffic", "nav.traffic", "activity", None), ("/threat", "nav.threat", "alert", None),
                 ("/forensics", "nav.forensics", "search", None), ("/crypto", "nav.crypto", "key", None)]),
    ("respond", [("/remediation", "nav.remediation", "wrench", None), ("/reports", "nav.reports", "file", None)]),
    ("knowledge", [("/learn", "nav.learn", "book", None), ("/kb", "nav.kb", "library", None),
                   ("/tools", "nav.tools", "toolbox", None)]),
    ("system", [("/trust", "nav.trust", "shield", None), ("/settings", "nav.settings", "settings", None), ("/about", "nav.about", "info", None)]),
]
# path prefix -> nav group, for breadcrumbs (longest match wins; "/" only matches itself)
NAV_GROUP = {path: g for g, items in NAV for path, *_ in items}


def nav_group(path: str) -> str:
    if path == "/":
        return "overview"
    best = max((p for p in NAV_GROUP if p != "/" and (path == p or path.startswith(p + "/"))), key=len, default=None)
    return NAV_GROUP[best] if best else "overview"


PLACEHOLDERS = {p: (k, i, m) for _, items in NAV for p, k, i, m in items if m}
PUBLIC = ("/login", "/static/", "/favicon.ico")


# ---------- helpers ----------
def prefs(req: Request):
    lang = req.cookies.get("lang", "ko")
    return {"lang": lang if lang in ("ko", "en") else "ko",
            "theme": "light" if req.cookies.get("theme") == "light" else "dark"}


def current_project(req: Request):
    pid = req.cookies.get("project")
    p = db.one("SELECT * FROM projects WHERE id=?", int(pid)) if pid and pid.isdigit() else None
    return p or db.one("SELECT * FROM projects ORDER BY id DESC LIMIT 1")


def fmt_ts(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def fmt_dur(a, b):
    if not a:
        return "-"
    s = int((b or time.time()) - a)
    return f"{s // 60}m {s % 60}s" if s >= 60 else f"{s}s"


def fmt_bytes(n):
    n = float(n or 0)
    for u in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or u == "TiB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def page(req: Request, name: str, **ctx):
    p = prefs(req)
    lang = p["lang"]
    ctx.update(p, request=req, sess=req.state.sess, version=VERSION, nav=NAV,
               t=lambda k, **kw: i18n.t(lang, k, **kw), L=lambda o: i18n.L(o, lang),
               untranslated=lambda o: i18n.missing(o, lang),
               project=current_project(req), projects=db.q("SELECT id,name FROM projects ORDER BY id DESC"),
               path=req.url.path, nav_group=nav_group(req.url.path), fmt_ts=fmt_ts, fmt_dur=fmt_dur, fmt_bytes=fmt_bytes, severities=SEVERITIES,
               port_card=content.port_card, card=content.get, samples=content.samples, ftitle=lambda f: findings.title(f, lang),
               area_tools=tools.for_area, area_comps=lambda a: [c for c in content.comparisons()
                                                                 if any(a in (tools.get(x) or {}).get("areas", []) for x in c["tools"])])
    ctx.setdefault("area_icon", AREA_ICON)
    ctx.setdefault("rel_area", req.url.path.strip("/") if req.url.path.strip("/") in AREA_KEYS else None)
    return tpl.TemplateResponse(req, name, ctx)


def err(req, key, code=400):
    lang = prefs(req)["lang"]
    return JSONResponse({"error": key, "message": i18n.t(lang, "err." + key)}, status_code=code)


def back(req: Request, default="/", **params):
    ref = req.headers.get("referer", default)
    u = urlsplit(ref)
    target = u.path or default
    if not target.startswith("/") or target.startswith(("//", "/\\")):  # protocol-relative paths leave the site
        target = default
    if params:
        target += "?" + "&".join(f"{k}={v}" for k, v in params.items())
    return RedirectResponse(target, status_code=303)


# ---------- auth & CSRF middleware ----------
@app.middleware("http")
async def guard(req: Request, call_next):
    req.state.sess = None
    path = req.url.path
    if path.startswith(PUBLIC):
        if req.method == "POST" and not _same_origin(req):
            return Response("forbidden origin", status_code=403)
        return await call_next(req)
    sess = auth.session(req.cookies.get("ksc_session"))
    if not sess:
        if path.startswith("/api/"):
            return JSONResponse({"error": "auth"}, status_code=401)
        return RedirectResponse("/login", status_code=303)
    req.state.sess = sess
    if req.method not in ("GET", "HEAD"):
        token = req.headers.get("x-csrf-token") or req.query_params.get("csrf")
        if token is None and req.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
            # read raw bytes (cached and replayed to the endpoint); req.form() here would consume the stream
            token = (parse_qs((await req.body()).decode("utf-8", "replace")).get("csrf") or [None])[0]
        if not _same_origin(req) or token != sess["csrf"]:
            return Response("CSRF check failed", status_code=403)
    if sess["must_change"] and path not in ("/account/password", "/logout"):
        if req.method != "GET":  # the one-time password only allows changing it
            return JSONResponse({"error": "must_change"}, status_code=403) if path.startswith("/api/") else RedirectResponse("/account/password", status_code=303)
        return RedirectResponse("/account/password", status_code=303)
    return await call_next(req)


@app.middleware("http")
async def harden(req: Request, call_next):
    resp = await call_next(req)  # every response, including /login and redirects, gets the same headers
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    return resp


def _same_origin(req: Request) -> bool:
    origin = req.headers.get("origin") or req.headers.get("referer")
    if not origin:
        return True  # non-browser clients; CSRF token still required for state changes
    return urlsplit(origin).netloc == req.headers.get("host")


# ---------- login ----------
@app.get("/login", response_class=HTMLResponse)
def login_page(req: Request, e: str = ""):
    p = prefs(req)
    return tpl.TemplateResponse(req, "login.html", {**p, "version": VERSION, "error": e,
                                                    "t": lambda k, **kw: i18n.t(p["lang"], k, **kw)})


@app.post("/login")
def login(req: Request, username: str = Form(...), password: str = Form(...)):
    ip = req.client.host if req.client else "?"
    if auth.rate_limited(ip):
        return RedirectResponse("/login?e=rate", status_code=303)
    token = auth.login(username, password, ip)
    if not token:
        return RedirectResponse("/login?e=bad", status_code=303)
    r = RedirectResponse("/", status_code=303)
    r.set_cookie("ksc_session", token, httponly=True, samesite="strict", max_age=auth.SESSION_TTL)
    return r


@app.post("/logout")
def logout(req: Request):
    auth.logout(req.state.sess["token"])
    r = RedirectResponse("/login", status_code=303)
    r.delete_cookie("ksc_session")
    return r


@app.get("/account/password", response_class=HTMLResponse)
def pw_page(req: Request, e: str = "", ok: str = ""):
    return page(req, "password.html", error=e, ok=ok)


@app.post("/account/password")
def pw_change(req: Request, current: str = Form(...), new: str = Form(...), confirm: str = Form(...)):
    u = db.one("SELECT * FROM users WHERE id=?", req.state.sess["user_id"])
    if not auth.verify_pw(current, u["pw_hash"]):
        return RedirectResponse("/account/password?e=current", status_code=303)
    if new != confirm:
        return RedirectResponse("/account/password?e=mismatch", status_code=303)
    if len(new) < 10 or new == current:
        return RedirectResponse("/account/password?e=weak", status_code=303)
    auth.change_password(u["id"], new, keep=req.state.sess["token"])
    db.audit(u["username"], "password_changed")
    return RedirectResponse("/account/password?ok=1", status_code=303)


# ---------- dashboard ----------
def stats(pid):
    if not pid:
        return None
    s = {"assets": db.one("SELECT COUNT(*) n FROM assets WHERE project_id=? AND is_sample=0", pid)["n"],
         "services": db.one("""SELECT COUNT(*) n FROM services s JOIN assets a ON a.id=s.asset_id
                               WHERE a.project_id=? AND s.state='open' AND a.is_sample=0""", pid)["n"],
         "findings": db.one("SELECT COUNT(*) n FROM findings WHERE project_id=? AND is_sample=0 AND status!='false_positive'", pid)["n"],
         "jobs_running": db.one("SELECT COUNT(*) n FROM jobs WHERE project_id=? AND status IN ('queued','running')", pid)["n"],
         "jobs_total": db.one("SELECT COUNT(*) n FROM jobs WHERE project_id=?", pid)["n"],
         "scope": db.one("SELECT COUNT(*) n FROM scope WHERE project_id=? AND exclude=0", pid)["n"]}
    sev = {r["severity"]: r["n"] for r in db.q("""SELECT severity, COUNT(*) n FROM findings WHERE project_id=?
               AND is_sample=0 AND status!='false_positive' GROUP BY severity""", pid)}
    s["sev"] = [(k, sev.get(k, 0)) for k in SEVERITIES]
    st = {r["status"]: r["n"] for r in db.q("SELECT status, COUNT(*) n FROM findings WHERE project_id=? AND is_sample=0 GROUP BY status", pid)}
    s["remed"] = st
    return s


@app.get("/", response_class=HTMLResponse)
def dashboard(req: Request):
    p = current_project(req)
    pid = p["id"] if p else None
    assets = db.q("""SELECT a.*, (SELECT COUNT(*) FROM services s WHERE s.asset_id=a.id AND s.state='open') open_ports,
                     (SELECT COUNT(*) FROM findings f WHERE f.asset_id=a.id AND f.status NOT IN ('false_positive','resolved','reverified')) findings
                     FROM assets a WHERE a.project_id=? AND a.is_sample=0 ORDER BY a.ip""", pid) if pid else []
    for a in assets:
        a["ports"] = db.q("SELECT port, proto, name FROM services WHERE asset_id=? AND state='open' ORDER BY port", a["id"])
    top_ports = db.q("""SELECT s.port, s.proto, MAX(s.name) name, COUNT(*) n FROM services s JOIN assets a ON a.id=s.asset_id
                        WHERE a.project_id=? AND s.state='open' AND a.is_sample=0 GROUP BY s.port, s.proto ORDER BY n DESC, s.port LIMIT 8""", pid) if pid else []
    jobs = db.q("SELECT * FROM jobs WHERE project_id=? ORDER BY id DESC LIMIT 6", pid) if pid else []
    findings = db.q("""SELECT * FROM findings WHERE project_id=? AND is_sample=0 AND status!='false_positive'
                       ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC LIMIT 6""", pid) if pid else []
    cat = tools.catalog()
    toolsum = {mo: (sum(1 for t in cat if t["mode"] == mo and t["installed"]), sum(1 for t in cat if t["mode"] == mo)) for mo in tools.MODES}
    return page(req, "dashboard.html", s=stats(pid), assets=assets, top_ports=top_ports, jobs=jobs,
                findings=findings, toolsum=toolsum, topo=topology(assets), sys=sysinfo.snapshot(), active=active_jobs())


def active_jobs():
    """Queued/running jobs in every project: the host is shared, so the monitor shows all of them."""
    return db.q("""SELECT j.id, j.tool, j.target, j.status, j.started, j.created, p.name project FROM jobs j
                   LEFT JOIN projects p ON p.id=j.project_id WHERE j.status IN ('queued','running') ORDER BY j.id""")


@app.get("/api/system")
def api_system():
    return {**sysinfo.snapshot(), "jobs": active_jobs()}


def topology(assets):
    """Scanner-centric layout: KSC in the middle, discovered hosts on rings grouped by /24."""
    import ipaddress
    import math
    nodes, n = [], len(assets)
    for i, a in enumerate(sorted(assets, key=lambda a: ipaddress.ip_address(a["ip"]))):
        ring = 0 if n <= 12 else i % 2
        ang = 2 * math.pi * i / max(n, 1) - math.pi / 2
        r = 120 if ring == 0 else 75
        nodes.append({**a, "x": round(400 + r * 2.4 * math.cos(ang)), "y": round(160 + r * math.sin(ang))})
    return nodes


# ---------- projects & scope ----------
@app.get("/projects", response_class=HTMLResponse)
def projects(req: Request):
    rows = db.q("""SELECT p.*, (SELECT COUNT(*) FROM scope s WHERE s.project_id=p.id AND s.exclude=0) scope_n,
                   (SELECT COUNT(*) FROM assets a WHERE a.project_id=p.id) assets_n,
                   (SELECT COUNT(*) FROM jobs j WHERE j.project_id=p.id) jobs_n,
                   (SELECT COUNT(*) FROM findings f WHERE f.project_id=p.id AND f.status!='false_positive') findings_n
                   FROM projects p ORDER BY p.id DESC""")
    return page(req, "projects.html", rows=rows)


@app.post("/projects")
def project_create(req: Request, name: str = Form(...), purpose: str = Form(""), description: str = Form(""), next: str = Form("")):
    name = name.strip()[:100]
    if not name:
        return RedirectResponse("/projects", status_code=303)
    pid = db.run("INSERT INTO projects(name,purpose,description,created) VALUES(?,?,?,?)",
                 name, purpose[:300], description[:2000], time.time())
    db.audit(req.state.sess["username"], "project_create", name)
    r = RedirectResponse(easy.safe_next(next, f"/projects/{pid}"), status_code=303)
    r.set_cookie("project", str(pid), samesite="strict")
    return r


@app.get("/projects/{pid}", response_class=HTMLResponse)
def project_detail(req: Request, pid: int, e: str = "", v: str = ""):
    p = db.one("SELECT * FROM projects WHERE id=?", pid)
    if not p:
        return RedirectResponse("/projects", status_code=303)
    sc = db.q("SELECT * FROM scope WHERE project_id=? ORDER BY exclude, id", pid)
    for s in sc:
        s["pinned"] = json.loads(s["pinned"] or "[]")
    jobs = db.q("SELECT * FROM jobs WHERE project_id=? ORDER BY id DESC LIMIT 10", pid)
    r = page(req, "project.html", p=p, scope=sc, jobs=jobs, s=stats(pid), error=e, errval=v)
    r.set_cookie("project", str(pid), samesite="strict")
    return r


@app.post("/projects/{pid}/edit")
def project_edit(req: Request, pid: int, name: str = Form(...), purpose: str = Form(""),
                 description: str = Form(""), status: str = Form("active")):
    status = status if status in ("active", "completed", "archived") else "active"
    db.run("UPDATE projects SET name=?, purpose=?, description=?, status=? WHERE id=?",
           name.strip()[:100] or "project", purpose[:300], description[:2000], status, pid)
    return RedirectResponse(f"/projects/{pid}", status_code=303)


@app.post("/projects/{pid}/delete")
def project_delete(req: Request, pid: int, confirm: str = Form("")):
    p = db.one("SELECT * FROM projects WHERE id=?", pid)
    if p and confirm == p["name"]:
        for j in db.q("SELECT id FROM jobs WHERE project_id=? AND status IN ('queued','running')", pid):
            runner.cancel(j["id"])
        # raw tool output and evidence files go with the project ("assets and results are deleted together")
        dirs = [r["out_dir"] for r in db.q("SELECT out_dir FROM jobs WHERE project_id=?", pid)]
        dirs += [str(db.DATA_DIR / "evidence" / str(r["id"])) for r in db.q("SELECT id FROM evidence WHERE project_id=?", pid)]
        stores = {(db.DATA_DIR / "jobs").resolve(), (db.DATA_DIR / "evidence").resolve()}
        for d in dirs:  # only a per-item folder (jobs/<id>, evidence/<id>), never a whole store or anything outside it
            if d and Path(d).resolve().parent in stores:
                shutil.rmtree(d, ignore_errors=True)
        db.run("DELETE FROM jobs WHERE project_id=?", pid)
        db.run("DELETE FROM evidence WHERE project_id=?", pid)
        db.run("DELETE FROM easy_progress WHERE project_id=?", pid)
        db.run("DELETE FROM projects WHERE id=?", pid)
        db.audit(req.state.sess["username"], "project_delete", p["name"])
        r = RedirectResponse("/projects", status_code=303)
        r.delete_cookie("project")
        return r
    return RedirectResponse(f"/projects/{pid}?e=confirm", status_code=303)


@app.post("/projects/{pid}/scope")
def scope_add(req: Request, pid: int, value: str = Form(...), exclude: str = Form(""),
              public_ack: str = Form(""), note: str = Form(""), next: str = Form("")):
    try:
        scope.add_entry(pid, value, exclude=bool(exclude), public_ack=bool(public_ack), note=note)
        db.audit(req.state.sess["username"], "scope_add", f"project={pid} {'exclude ' if exclude else ''}{value[:100]}")
    except scope.ScopeError as e:
        from urllib.parse import quote
        return RedirectResponse(f"/projects/{pid}?e={e}&v={quote(value[:100])}#scope", status_code=303)
    return RedirectResponse(easy.safe_next(next, f"/projects/{pid}#scope"), status_code=303)


@app.post("/projects/{pid}/scope/{sid}/delete")
def scope_del(req: Request, pid: int, sid: int):
    s = db.one("SELECT value FROM scope WHERE id=? AND project_id=?", sid, pid)
    if s:
        db.run("DELETE FROM scope WHERE id=?", sid)
        db.audit(req.state.sess["username"], "scope_delete", f"project={pid} {s['value']}")
    return RedirectResponse(f"/projects/{pid}#scope", status_code=303)


@app.post("/api/scope/check")
async def scope_check(req: Request):
    body = await req.json()
    p = current_project(req)
    if not p:
        return err(req, "no_project")
    try:
        t = scope.check(p["id"], str(body.get("target", "")), want=body.get("want", "host"))
        return {"ok": True, "value": t.value, "ips": t.ips, "excludes": t.excludes}
    except scope.ScopeError as e:
        return err(req, f"scope.{e}")


# ---------- assets ----------
@app.get("/assets", response_class=HTMLResponse)
def assets(req: Request, q: str = "", sort: str = "ip"):
    p = current_project(req)
    order = {"ip": "a.ip", "last": "a.last_seen DESC", "ports": "open_ports DESC", "risk": "findings DESC"}.get(sort, "a.ip")
    rows = db.q(f"""SELECT a.*, (SELECT COUNT(*) FROM services s WHERE s.asset_id=a.id AND s.state='open') open_ports,
                   (SELECT COUNT(*) FROM findings f WHERE f.asset_id=a.id AND f.status NOT IN ('false_positive','resolved','reverified')) findings,
                   (SELECT GROUP_CONCAT(port, ', ') FROM (SELECT port FROM services s WHERE s.asset_id=a.id AND s.state='open' ORDER BY port)) portlist
                   FROM assets a WHERE a.project_id=? AND (a.ip LIKE ? OR IFNULL(a.hostname,'') LIKE ? OR IFNULL(a.os,'') LIKE ?)
                   ORDER BY {order}""", p["id"] if p else 0, f"%{q}%", f"%{q}%", f"%{q}%")
    return page(req, "assets.html", rows=rows, q=q, sort=sort)


@app.get("/assets/{aid}", response_class=HTMLResponse)
def asset_detail(req: Request, aid: int):
    a = db.one("SELECT * FROM assets WHERE id=?", aid)
    if not a:
        return RedirectResponse("/assets", status_code=303)
    svcs = db.q("SELECT * FROM services WHERE asset_id=? ORDER BY proto, port", aid)
    findings = db.q("SELECT * FROM findings WHERE asset_id=? ORDER BY last_seen DESC", aid)
    jobs = db.q("SELECT * FROM jobs WHERE project_id=? AND (target=? OR target LIKE '%/%') ORDER BY id DESC LIMIT 10",
                a["project_id"], a["ip"])
    return page(req, "asset.html", a=a, svcs=svcs, findings=findings, jobs=jobs)


# ---------- network discovery ----------
@app.get("/discovery", response_class=HTMLResponse)
def discovery(req: Request, target: str = ""):
    p = current_project(req)
    sc = db.q("SELECT * FROM scope WHERE project_id=? ORDER BY exclude, id", p["id"]) if p else []
    jobs = db.q("SELECT * FROM jobs WHERE project_id=? AND tool='nmap' ORDER BY id DESC LIMIT 10", p["id"]) if p else []
    return page(req, "discovery.html", scope=sc, jobs=jobs, target=target, raw=tools.nmap_raw_capable(),
                installed=tools.installed("nmap"), nmap_tool=tools.get("nmap"), defaults=nmap.DEFAULTS)


TOOLS = {"nmap": nmap, **webtools.TOOLS, "dumpcap": evidence.CAPTURE}


# Education mode (no project): commands are previewed against RFC 5737 documentation addresses, never run.
DEMO = {"host": scope.Target("ip", "192.0.2.10", "192.0.2.10", ["192.0.2.10"]),
        "url": scope.Target("url", "https://192.0.2.10:443/", "https://192.0.2.10/", ["192.0.2.10"], host="192.0.2.10", port=443, scheme="https")}


def _prepare(req, tid, body, demo_ok=False):
    tool = TOOLS.get(tid)
    if not tool:
        raise nmap.OptionError("unknown_tool")
    p = current_project(req)
    if not p and not demo_ok:
        raise scope.ScopeError("no_project")
    t = scope.check(p["id"], str(body.get("target", "")), want=tool.want) if p else DEMO[tool.want]
    if tool is nmap:
        argv, ex, opts = nmap.build(t, body.get("options") or {})
    else:
        opts = webtools.normalize(tool, body.get("options") or {})
        argv, ex = tool.build(t, opts)
    return tool, p, t, argv, ex, opts


@app.post("/api/{tid}/preview")
async def tool_preview(req: Request, tid: str):
    body = await req.json()
    lang = prefs(req)["lang"]
    try:
        tool, p, t, argv, ex, opts = _prepare(req, tid, body, demo_ok=True)
    except scope.ScopeError as e:
        return err(req, f"scope.{e}")
    except nmap.OptionError as e:
        return err(req, f"opt.{e}")
    return {"argv": argv, "display": runner.display(argv), "target": t.value, "ips": t.ips, "demo": not p,
            "explain": [{"token": tok, "text": i18n.t(lang, "ex." + k)} for tok, k in ex]}


@app.post("/api/{tid}/run")
async def tool_run(req: Request, tid: str):
    body = await req.json()
    try:
        tool, p, t, argv, ex, opts = _prepare(req, tid, body)
    except scope.ScopeError as e:
        return err(req, f"scope.{e}")
    except nmap.OptionError as e:
        return err(req, f"opt.{e}")
    if not tools.installed(tool.bin):
        return err(req, "tool_missing")
    raw_input = str(body["target"])

    def pre():  # re-check scope (and re-resolve DNS) at exec time; the tool only ever gets the verified value
        if scope.check(p["id"], raw_input, want=tool.want).value != t.value:
            raise scope.ScopeError("changed")
    helper = "nmap (cap_net_raw)" if tool is nmap and (opts["scan"] == "sS" or opts["O"]) else ""
    jid = runner.submit(p["id"], tid, tool.want, raw_input, argv, options={**opts, "_ip": t.ips[0] if t.ips else ""},
                        pre=pre, helper=helper)
    db.audit(req.state.sess["username"], "job_submit", f"#{jid} {tid} {t.value}")
    return {"job": jid}


# ---------- web security / vulnerability assessment ----------
def web_targets(pid):
    """Suggested URLs: URL scope entries + HTTP(S) services Nmap actually found."""
    out = []
    for e in db.q("SELECT value FROM scope WHERE project_id=? AND kind='url' AND exclude=0", pid):
        sch, rest = e["value"].split("://")
        host, port = rest.rsplit(":", 1)
        out.append(f"{sch}://{host}" + ("" if port == ("443" if sch == "https" else "80") else f":{port}") + "/")
    for s in db.q("""SELECT a.ip, s.port, s.name FROM services s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=? AND s.state='open'
                     AND (s.name LIKE '%http%' OR s.port IN (80,443,8000,8008,8080,8443,8888)) ORDER BY a.ip, s.port""", pid):
        sch = "https" if "ssl" in s["name"] or "https" in s["name"] or s["port"] in (443, 8443) else "http"
        host = f"[{s['ip']}]" if ":" in s["ip"] else s["ip"]
        out.append(f"{sch}://{host}" + ("" if s["port"] == (443 if sch == "https" else 80) else f":{s['port']}") + "/")
    return list(dict.fromkeys(out))


def finding_rows(pid, sev="", status="", tool="", q="", open_only=False):
    sql, args = "SELECT * FROM findings WHERE project_id=? AND is_sample=0", [pid]
    for col, v in (("severity", sev), ("status", status)):
        if v:
            sql += f" AND {col}=?"
            args.append(v)
    if tool:
        sql += " AND ','||source_tool||',' LIKE ?"
        args.append(f"%,{tool},%")
    if q:
        sql += " AND (title LIKE ? OR target LIKE ? OR IFNULL(cve,'') LIKE ? OR evidence LIKE ?)"
        args += [f"%{q}%"] * 4
    if open_only:
        sql += " AND status NOT IN ('false_positive','resolved','reverified')"
    return db.q(sql + """ ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                          WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC""", *args)


def tool_page(req, name, tids, **ctx):
    p = current_project(req)
    pid = p["id"] if p else 0
    jobs = db.q(f"SELECT * FROM jobs WHERE project_id=? AND tool IN ({','.join('?' * len(tids))}) ORDER BY id DESC LIMIT 15", pid, *tids)
    for j in jobs:
        j["summary"] = json.loads(j["summary"]) if j["summary"] else None
    return page(req, name, jobs=jobs, targets=web_targets(pid) if p else [],
                specs={t: TOOLS[t] for t in tids}, inst={t: tools.get(TOOLS[t].bin) for t in tids}, **ctx)


@app.get("/vulns", response_class=HTMLResponse)
def vulns(req: Request, sev: str = "", status: str = "", tool: str = "", q: str = "", target: str = ""):
    p = current_project(req)
    rows = finding_rows(p["id"], sev, status, tool, q) if p else []
    return tool_page(req, "vulns.html", ["nuclei", "nikto"], rows=rows, sev=sev, status=status, tool=tool, q=q,
                     target=target, statuses=findings.STATUSES)


@app.get("/web", response_class=HTMLResponse)
def web(req: Request, target: str = ""):
    p = current_project(req)
    latest = {}
    if p:  # newest successful result per origin and tool
        for j in db.q("SELECT * FROM jobs WHERE project_id=? AND tool IN ('webcheck','sslscan','whatweb') AND status IN ('success','failed') AND summary IS NOT NULL ORDER BY id DESC", p["id"]):
            try:
                sch, host, port, _ = scope._split_url(j["target"])
            except scope.ScopeError:
                continue
            o = latest.setdefault(f"{sch}://{host}:{port}", {})
            o.setdefault(j["tool"], {**j, "summary": json.loads(j["summary"])})
    rows = finding_rows(p["id"], tool="webcheck", open_only=True) + finding_rows(p["id"], tool="sslscan", open_only=True) if p else []
    return tool_page(req, "web.html", ["webcheck", "sslscan", "whatweb"], latest=latest, target=target,
                     rows=list({r["id"]: r for r in rows}.values()))


@app.get("/findings/{fid}", response_class=HTMLResponse)
def finding_detail(req: Request, fid: int):
    f = db.one("SELECT * FROM findings WHERE id=?", fid)
    if not f:
        return RedirectResponse("/vulns", status_code=303)
    ev = db.q("SELECT e.*, j.tool, j.display_cmd FROM finding_events e LEFT JOIN jobs j ON j.id=e.job_id WHERE finding_id=? ORDER BY e.id", fid)
    for e in ev:
        if e["kind"] == "status":
            e["detail"] = json.loads(e["detail"])
    a = db.one("SELECT * FROM assets WHERE id=?", f["asset_id"]) if f["asset_id"] else None
    jobs = db.q("SELECT DISTINCT j.* FROM jobs j JOIN finding_events e ON e.job_id=j.id WHERE e.finding_id=? ORDER BY j.id", fid)
    tool0 = f["source_tool"].split(",")[0]
    rerun = "/web" if tool0 in ("webcheck", "sslscan", "whatweb") else "/vulns"
    return page(req, "finding.html", f=f, events=ev, a=a, jobs=jobs, kb=content.get(f["kb_id"]) if f["kb_id"] else None,
                statuses=findings.STATUSES, rerun=f"{rerun}?target={f['target']}/")


@app.post("/findings/{fid}/status")
def finding_status(req: Request, fid: int, status: str = Form(...), note: str = Form("")):
    try:
        findings.set_status(fid, status, note, req.state.sess["username"])
    except ValueError:
        pass
    return RedirectResponse(f"/findings/{fid}", status_code=303)


@app.get("/remediation", response_class=HTMLResponse)
def remediation(req: Request):
    p = current_project(req)
    pid = p["id"] if p else 0
    rows = finding_rows(pid) if p else []
    groups = {"todo": [f for f in rows if f["status"] in ("discovered", "suspected", "needs_review", "confirmed")],
              "resolved": [f for f in rows if f["status"] == "resolved"],
              "verified": [f for f in rows if f["status"] == "reverified"],
              "fp": [f for f in rows if f["status"] == "false_positive"]}
    checklist = {}
    for f in groups["todo"]:
        if f["kb_id"]:
            checklist.setdefault(f["kb_id"], []).append(f)
    verif = db.q("""SELECT e.*, f.title, f.rule_id, f.source_tool, f.target, f.severity FROM finding_events e JOIN findings f ON f.id=e.finding_id
                    WHERE f.project_id=? AND e.kind IN ('reverified','regressed','not_detected') ORDER BY e.id DESC LIMIT 30""", pid)
    return page(req, "remediation.html", groups=groups, checklist=checklist, verif=verif, s=stats(pid) if p else None)


@app.get("/reports", response_class=HTMLResponse)
def reports_page(req: Request):
    p = current_project(req)
    d = reports.data(p["id"], prefs(req)["lang"]) if p else None
    return page(req, "reports.html", d=d)


@app.get("/reports/{pid}/report.{fmt}")
def report_export(req: Request, pid: int, fmt: str):
    lang = prefs(req)["lang"]
    if not db.one("SELECT id FROM projects WHERE id=?", pid):
        return Response("not found", status_code=404)
    d = reports.data(pid, lang)
    t = lambda k, **kw: i18n.t(lang, k, **kw)
    name = f"ksc-report-{pid}-{time.strftime('%Y%m%d-%H%M')}"
    db.audit(req.state.sess["username"], "report_export", f"project={pid} {fmt}")
    if fmt == "json":
        return Response(reports.to_json(d), media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    if fmt == "csv":
        return Response("\ufeff" + reports.to_csv(d), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
    if fmt == "md":
        return Response(reports.to_md(d, t), media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}.md"'})
    if fmt == "html":
        p = prefs(req)
        return tpl.TemplateResponse(req, "report.html", {"d": d, "t": t, "L": lambda o: i18n.L(o, lang), "lang": lang,
                                                         "fmt_ts": fmt_ts, "version": VERSION, "theme": p["theme"]})
    return Response("unknown format", status_code=400)


# ---------- M4 areas: evidence upload, result imports, local tools ----------
AREAS = {  # area -> (concept card, import kinds, tools whose jobs/findings belong here)
    "system": ("concept-hardening", ["lynis"], ["lynis"]),
    "ad": ("concept-ad", ["pingcastle"], ["pingcastle"]),
    "traffic": ("concept-packet", [], ["tshark", "dumpcap"]),
    "wireless": ("concept-wifi", ["airodump"], ["airodump"]),
    "threat": ("concept-ids", ["suricata"], ["suricata"]),
    "container": ("concept-container", ["trivy", "checkov"], ["trivy", "checkov"]),
    "forensics": ("concept-forensics", [], ["exiftool"]),
}


@app.post("/api/evidence")
async def evidence_upload(req: Request, f: UploadFile, kind: str = Form(...)):
    p = current_project(req)
    if not p:
        return err(req, "scope.no_project")
    if kind not in ("forensics", "pcap", *imports.KINDS):
        return err(req, "opt.unknown_tool")
    try:
        ev = await evidence.intake(p["id"], f, req.state.sess["username"])
    except nmap.OptionError:
        return err(req, "file.too_large")
    if kind in imports.KINDS:
        return {"job": imports.run(p["id"], kind, ev, req.state.sess["username"])}
    tool = evidence.TSHARK if kind == "pcap" else evidence.EXIFTOOL
    if kind == "pcap" and ev["kind"] != "pcap":
        return err(req, "file.not_pcap")
    if not tools.installed(tool.bin):
        return err(req, "tool_missing")
    jid = runner.submit(p["id"], tool.id, "analyse", ev["name"], tool.build(ev), {"evidence_id": ev["id"]})
    db.audit(req.state.sess["username"], "job_submit", f"#{jid} {tool.id} evidence #{ev['id']}")
    return {"job": jid}


@app.post("/evidence/{eid}/verify")
def evidence_verify(req: Request, eid: int, next: str = Form("")):
    ev = db.one("SELECT * FROM evidence WHERE id=?", eid)
    if ev:
        ok = evidence.verify(ev)
        db.audit(req.state.sess["username"], "evidence_verify", f"#{eid} {ev['name']} {'match' if ok else 'MISMATCH'}")
    if not next.startswith("/easy"):
        return back(req, "/forensics", verified=eid)  # area pages (traffic, forensics) show the result where it was asked
    dest = easy.safe_next(next, "/forensics")
    return RedirectResponse(f"{dest}{'&' if '?' in dest else '?'}verified={eid}", status_code=303)


@app.post("/api/local/lynis")
def lynis_run(req: Request):
    p = current_project(req)
    if not p:
        return err(req, "scope.no_project")
    if not tools.installed("lynis"):
        return err(req, "tool_missing")
    argv, _ = imports.LYNIS.build()
    jid = runner.submit(p["id"], "lynis", "audit", "localhost", argv)
    db.audit(req.state.sess["username"], "job_submit", f"#{jid} lynis local audit")
    return {"job": jid}


def area_view(req: Request, area: str, verified: int = 0):
    card_id, kinds, tids = AREAS[area]
    p = current_project(req)
    pid = p["id"] if p else 0
    jobs = db.q(f"SELECT * FROM jobs WHERE project_id=? AND tool IN ({','.join('?' * len(tids))}) ORDER BY id DESC LIMIT 15", pid, *tids)
    for j in jobs:
        j["summary"] = json.loads(j["summary"]) if j["summary"] else None
    latest = {}
    for j in jobs:
        if j["status"] == "success" and j["summary"] and not j["summary"].get("error"):
            latest.setdefault(j["tool"], j)
    rows = [r for t in tids for r in (finding_rows(pid, tool=t) if p else [])]
    ev = db.q("SELECT * FROM evidence WHERE project_id=? ORDER BY id DESC LIMIT 30", pid) if area in ("forensics", "traffic") else []
    if area == "traffic":
        ev = [e for e in ev if e["kind"] == "pcap"]
    ok = None
    if verified:
        v = db.one("SELECT * FROM evidence WHERE id=? AND project_id=?", verified, pid)
        ok = v and evidence.verify(v)
    card = content.get(card_id)
    icon = next(i for _, items in NAV for path, _k, i, _m in items if path == f"/{area}")
    return page(req, "area.html", area=area, icon=icon, kinds=kinds, tids=tids, jobs=jobs, latest=latest, rows=list({r["id"]: r for r in rows}.values()),
                evidence_rows=ev, verified=verified, verified_ok=ok, acard=card, inst={t: tools.get(t) for t in ("lynis", "tshark", "exiftool", "dumpcap", "file")},
                capture=evidence.CAPTURE, targets=[e["value"] for e in db.q("SELECT value FROM scope WHERE project_id=? AND kind IN ('ip','host') AND exclude=0", pid)])


def _area_route(area):
    def view(req: Request, verified: int = 0):
        return area_view(req, area, verified)
    return view


for _a in AREAS:  # registered before the generic placeholder route
    app.add_api_route(f"/{_a}", _area_route(_a), methods=["GET"], response_class=HTMLResponse)


# ---------- jobs / audit ----------
@app.get("/jobs", response_class=HTMLResponse)
def jobs(req: Request, status: str = "", tool: str = "", all: str = ""):
    p = current_project(req)
    sql, args = "SELECT j.*, p.name project_name FROM jobs j LEFT JOIN projects p ON p.id=j.project_id WHERE 1=1", []
    if not all and p:
        sql += " AND j.project_id=?"
        args.append(p["id"])
    if status:
        sql += " AND j.status=?"
        args.append(status)
    if tool:
        sql += " AND j.tool=?"
        args.append(tool)
    rows = db.q(sql + " ORDER BY j.id DESC LIMIT 300", *args)
    audit = db.q("SELECT * FROM audit ORDER BY id DESC LIMIT 50")
    return page(req, "jobs.html", rows=rows, status=status, tool=tool, all=all, audit=audit)


@app.get("/jobs/{jid}", response_class=HTMLResponse)
def job_detail(req: Request, jid: int, compare: int = 0):
    j = db.one("SELECT j.*, p.name project_name FROM jobs j LEFT JOIN projects p ON p.id=j.project_id WHERE j.id=?", jid)
    if not j:
        return RedirectResponse("/jobs", status_code=303)
    j["summary"] = json.loads(j["summary"]) if j["summary"] else None
    j["argv"] = json.loads(j["argv"])
    j["options"] = json.loads(j["options"] or "{}")
    hosts, diff, others = [], None, []
    if j["tool"] == "nmap" and j["out_dir"] and (Path(j["out_dir"]) / "nmap.xml").exists():
        try:
            hosts = nmap.parse_xml(Path(j["out_dir"]) / "nmap.xml")
        except Exception:
            hosts = []
        others = db.q("SELECT id, target, finished FROM jobs WHERE project_id=? AND tool='nmap' AND status='success' AND id!=? ORDER BY id DESC LIMIT 20",
                      j["project_id"], jid)
        if compare:
            o = db.one("SELECT summary FROM jobs WHERE id=? AND project_id=?", compare, j["project_id"])
            if o and o["summary"]:
                older, newer = (json.loads(o["summary"]), j["summary"]) if compare < jid else (j["summary"], json.loads(o["summary"]))
                diff = nmap.diff(older, newer)
    jf = db.q("""SELECT f.*, e.kind ev FROM finding_events e JOIN findings f ON f.id=e.finding_id WHERE e.job_id=?
                 AND e.kind IN ('created','seen','reverified','regressed','not_detected') ORDER BY e.kind='not_detected', f.id""", jid)
    spec = TOOLS.get(j["tool"])
    return page(req, "job.html", j=j, hosts=hosts, diff=diff, others=others, compare=compare, jf=jf,
                nmap_tool=tools.get("nmap"), tool_info=tools.get(spec.bin) if spec else None,
                rerun=("/discovery" if j["tool"] == "nmap" else "/web" if j["tool"] in ("webcheck", "sslscan", "whatweb") else "/vulns"))


@app.get("/api/jobs/{jid}")
def job_api(jid: int, offset: int = 0):
    j = db.one("SELECT id,status,exit_code,started,finished,error,summary FROM jobs WHERE id=?", jid)
    if not j:
        return JSONResponse({"error": "not_found"}, status_code=404)
    out, nxt = runner.tail(jid, max(0, offset))
    j["summary"] = json.loads(j["summary"]) if j["summary"] else None
    return {**j, "output": out, "offset": nxt, "elapsed": fmt_dur(j["started"], j["finished"])}


@app.post("/api/jobs/{jid}/cancel")
def job_cancel(req: Request, jid: int):
    ok = runner.cancel(jid)
    if ok:
        db.audit(req.state.sess["username"], "job_cancel", f"#{jid}")
    return {"ok": ok}


# ---------- tools ----------
AREA_KEYS = ["discovery", "vulns", "web", "system", "ad", "traffic", "crypto", "wireless", "threat", "container", "forensics"]
AREA_ICON = {p.strip("/"): i for _, items in NAV for p, k, i, m in items}


@app.get("/tools", response_class=HTMLResponse)
def tool_center(req: Request, q: str = "", area: str = "", mode: str = "", status: str = "", env: str = ""):
    """Tool Discovery catalog: one registry (content/tools.json) + live detection; filters are plain GET params."""
    lang = prefs(req)["lang"]
    allt = tools.catalog()
    rows = []
    for t in allt:
        hay = " ".join([t["id"], t["name"], i18n.L(t["purpose"], lang), *t.get("areas", []), *(o["flag"] for o in t.get("options", []))]).lower()
        if (q and q.lower() not in hay or area and area not in t.get("areas", []) or mode and t["mode"] != mode
                or status and t["status"] != status or env and t.get("env", "kali") != env):
            continue
        rows.append(t)
    counts = {a: sum(1 for t in allt if a in t.get("areas", [])) for a in AREA_KEYS}
    return page(req, "tools.html", rows=rows, total=len(allt), q=q, area=area, mode=mode, status=status, env=env,
                areas=AREA_KEYS, area_icon=AREA_ICON, counts=counts, modes=tools.MODES,
                mcount={mo: sum(1 for t in allt if t["mode"] == mo) for mo in tools.MODES},
                comps=content.comparisons(), easy_tools={x for sc in easy.SCENARIOS for x in sc["tools"]})


@app.get("/tools/compare/{cid}", response_class=HTMLResponse)
def tool_compare(req: Request, cid: str):
    c = next((c for c in content.comparisons() if c["id"] == cid), None)
    if not c:
        return RedirectResponse("/tools", status_code=303)
    cat = {t["id"]: t for t in tools.catalog()}
    return page(req, "tool_compare.html", c=c, a=cat[c["tools"][0]], b=cat[c["tools"][1]], area_icon=AREA_ICON)


@app.post("/tools/redetect")
def tools_redetect(req: Request):
    tools.detect(force=True)
    return back(req, "/tools")


@app.get("/tools/{tid}", response_class=HTMLResponse)
def tool_detail(req: Request, tid: str):
    cat = {t["id"]: t for t in tools.catalog()}
    t = cat.get(tid)
    if not t:
        return RedirectResponse("/tools", status_code=303)
    runs = db.q("SELECT * FROM jobs WHERE tool=? ORDER BY id DESC LIMIT 10", tid)
    peers = [x for x in cat.values() if x["id"] != tid and set(x.get("areas", [])) & set(t.get("areas", []))]
    return page(req, "tool.html", tl=t, runs=runs, raw=tools.nmap_raw_capable() if tid == "nmap" else None,
                scens=[sc for sc in easy.SCENARIOS if tid in sc["tools"] or sc["area"].strip("/") in t.get("areas", [])],
                comps=[c for c in content.comparisons() if tid in c["tools"]], peers=peers[:12], area_icon=AREA_ICON)


# ---------- learning ----------
@app.get("/learn", response_class=HTMLResponse)
def learn(req: Request, type: str = "", q: str = ""):
    lang = prefs(req)["lang"]
    cs = list(content.cards().values())
    if type:
        cs = [c for c in cs if c["type"] == type]
    if q:
        ql = q.lower()
        cs = [c for c in cs if ql in json.dumps(c, ensure_ascii=False).lower()]
    return page(req, "learn.html", cs=cs, type=type, q=q,
                counts={k: len(content.by_type(k)) for k in ("concept", "port", "tool", "vuln")})


@app.get("/kb", response_class=HTMLResponse)
def kb(req: Request, q: str = ""):
    p = current_project(req)
    vulns = [c for c in content.cards().values() if c["type"] == "vuln"]
    if q:
        ql = q.lower()
        vulns = [c for c in vulns if ql in json.dumps([c["title"], c.get("cwe"), c.get("owasp"), c["summary"]], ensure_ascii=False).lower()]
    tool_ids = db.q("""SELECT id, cve, cwe, cvss, severity, source_tool, target, title, rule_id, status FROM findings
                       WHERE project_id=? AND is_sample=0 AND (IFNULL(cve,'')!='' OR IFNULL(cwe,'')!='') ORDER BY cvss DESC""", p["id"]) if p else []
    counts = {r["kb_id"]: r["n"] for r in db.q("SELECT kb_id, COUNT(*) n FROM findings WHERE project_id=? AND kb_id!='' AND is_sample=0 GROUP BY kb_id", p["id"])} if p else {}
    return page(req, "kb.html", kb=content.kb(), vulns=vulns, tool_ids=tool_ids, counts=counts, q=q)


# ---------- auth & crypto labs (local only; nothing stored) ----------
@app.get("/crypto", response_class=HTMLResponse)
def crypto(req: Request):
    cards = [c for c in content.cards().values() if "crypto" in c.get("areas", []) or "auth" in c.get("areas", [])]
    return page(req, "crypto.html", cards=sorted(cards, key=lambda c: (c["type"] != "concept", c["id"])))


def _local_tool(argv, data: bytes) -> str:
    """Run a fixed local tool on stdin (no shell, short timeout); returns stdout or an error marker."""
    try:
        r = subprocess.run(argv, input=data, capture_output=True, timeout=5, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
        return (r.stdout or r.stderr).decode("utf-8", "replace").strip()
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return f"[{type(e).__name__}]"


@app.post("/api/crypto/hash")
async def crypto_hash(req: Request):
    text = str((await req.json()).get("text", ""))[:1000]
    b = text.encode()
    salt1, salt2 = os.urandom(8), os.urandom(8)
    scr = lambda salt: hashlib.scrypt(b, salt=salt, n=2**14, r=8, p=1, dklen=32).hex()
    return {"md5": hashlib.md5(b, usedforsecurity=False).hexdigest(), "sha1": hashlib.sha1(b, usedforsecurity=False).hexdigest(), "sha256": hashlib.sha256(b).hexdigest(),
            "sha256_tool": _local_tool(["sha256sum"], b).split()[0],  # real coreutils result, to compare with hashlib
            "cmd": f"printf %s {shlex.quote(text)} | sha256sum",
            "scrypt": [{"salt": s.hex(), "hash": scr(s)} for s in (salt1, salt2)]}


@app.post("/api/crypto/file")
async def crypto_file(req: Request, f: UploadFile):
    h, size, head = hashlib.sha256(), 0, b""
    while chunk := await f.read(1 << 20):
        size += len(chunk)
        if size > 100 << 20:
            return err(req, "file.too_large")
        head = head or chunk[:65536]
        h.update(chunk)
    name = os.path.basename(f.filename or "file")
    return {"name": name, "size": size, "sha256": h.hexdigest(), "magic": _local_tool(["file", "-b", "-"], head),
            "mime": _local_tool(["file", "-b", "--mime-type", "-"], head), "first": head[:16].hex(" "),
            "cmd": f"sha256sum {shlex.quote(name)} && file {shlex.quote(name)}"}


@app.post("/api/crypto/cert")
async def crypto_cert(req: Request):
    pem = str((await req.json()).get("pem", ""))[:20000]
    if "-----BEGIN CERTIFICATE-----" not in pem:
        return err(req, "cert.not_pem")
    argv = ["openssl", "x509", "-noout", "-subject", "-issuer", "-dates", "-serial", "-fingerprint", "-sha256", "-ext", "subjectAltName,basicConstraints,keyUsage"]
    return {"out": _local_tool(argv, pem.encode()), "cmd": shlex.join(argv) + " < cert.pem"}


@app.get("/learn/{cid}", response_class=HTMLResponse)
def learn_card(req: Request, cid: str):
    c = content.get(cid)
    if not c:
        return RedirectResponse("/learn", status_code=303)
    p = current_project(req)
    seen = []
    if c["type"] == "port" and p:
        seen = db.q("""SELECT a.id, a.ip, s.port, s.proto, s.product, s.version FROM services s JOIN assets a ON a.id=s.asset_id
                       WHERE a.project_id=? AND s.state='open' AND s.port IN (%s)""" % ",".join("?" * len(c["ports"])),
                    p["id"], *c["ports"])
    if c["type"] == "vuln" and p:
        seen = db.q("SELECT * FROM findings WHERE project_id=? AND kb_id=? AND is_sample=0 ORDER BY last_seen DESC", p["id"], cid)
    tl = next((t for t in tools.catalog() if t["id"] == c["tool"]), None) if c.get("tool") else None
    return page(req, "card.html", c=c, seen=seen, tl=tl)


# ---------- settings / about ----------
@app.get("/settings", response_class=HTMLResponse)
def settings_page(req: Request, ok: str = ""):
    return page(req, "settings.html", lim=runner.limits(), data_dir=str(db.DATA_DIR), ok=ok,
                bind=os.environ.get("KSC_BIND", "127.0.0.1"), port=os.environ.get("KSC_PORT", ""),
                raw=tools.nmap_raw_capable(), uid=os.getuid())


@app.post("/settings")
def settings_save(req: Request, max_concurrent: int = Form(2), timeout_min: int = Form(30), max_output_mb: int = Form(50)):
    db.set_setting("max_concurrent", max(1, min(max_concurrent, 8)))
    db.set_setting("timeout_min", max(1, min(timeout_min, 240)))
    db.set_setting("max_output_mb", max(1, min(max_output_mb, 500)))
    db.audit(req.state.sess["username"], "settings", f"{max_concurrent}/{timeout_min}/{max_output_mb}")
    return RedirectResponse("/settings?ok=1", status_code=303)


@app.get("/trust", response_class=HTMLResponse)
def trust_page(req: Request):
    d = trust.load()
    return page(req, "trust.html", d=d, fp=trust.fingerprint(), statuses=trust.STATUSES)


@app.get("/about", response_class=HTMLResponse)
def about(req: Request):
    return page(req, "about.html")


@app.get("/api/version")
def version():
    return {"name": "Kali Security Center", "version": VERSION}


@app.get("/favicon.ico")
def favicon():
    return Response((BASE / "static/img/logo.svg").read_bytes(), media_type="image/svg+xml")


# ---------- Easy Center: guided labs over the same engine (scope/run/import/labs), progress kept per project ----------
@app.get("/easy", response_class=HTMLResponse)
def easy_hub(req: Request):
    p = current_project(req)
    return page(req, "easy.html", scenarios=easy.SCENARIOS, prog=easy.all_progress(p["id"] if p else 0),
                tinfo={t["id"]: t for t in tools.catalog()})


def _easy_target(st, prog):
    return {"network": prog.get("net"), "node": prog.get("node"), "url": prog.get("url")}.get(st.get("target"), "")


@app.get("/easy/{sid}", response_class=HTMLResponse)
def easy_scenario(req: Request, sid: str, step: int = -1, job: int = 0):
    s = easy.BY_ID.get(sid)
    if not s:
        return RedirectResponse("/easy", status_code=303)
    p = current_project(req)
    pid = p["id"] if p else 0
    prog = easy.progress(pid, sid)
    i = min(max(step if step >= 0 else prog["step"], 0), len(s["steps"]) - 1)
    st = s["steps"][i]
    if job and p and db.one("SELECT 1 FROM jobs WHERE id=? AND project_id=?", job, pid):  # a job this step just started
        prog["jobs"][st["id"]] = job
        prog["done"] = list(dict.fromkeys(prog["done"] + [st["id"]]))
    if p:
        prog["step"] = i
        easy.save(pid, sid, prog)
    j, jf = None, []
    if st["id"] in prog["jobs"]:
        j = db.one("SELECT * FROM jobs WHERE id=? AND project_id=?", prog["jobs"][st["id"]], pid)
        if j:
            j["summary"] = json.loads(j["summary"]) if j["summary"] else None
            nxt = (j["summary"] or {}).get("analysis_job")  # a capture hands its pcap to a tshark job: show that analysis
            a = db.one("SELECT * FROM jobs WHERE id=? AND project_id=?", nxt, pid) if nxt else None
            if a:
                j = {**a, "summary": json.loads(a["summary"]) if a["summary"] else None}
            jf = db.q("""SELECT DISTINCT f.* FROM finding_events e JOIN findings f ON f.id=e.finding_id WHERE e.job_id=?
                         AND e.kind IN ('created','seen','reverified','regressed') ORDER BY f.id""", j["id"])
    ctx = {}
    if st["kind"] == "network" and p:
        sc = db.q("SELECT value FROM scope WHERE project_id=? AND exclude=0 AND kind IN ('ip','cidr') ORDER BY id", pid)
        ctx["nets"] = [r["value"] for r in sc]
        ctx["suggest"] = [n for n in easy.lab_networks() if n not in ctx["nets"]]
    if st["kind"] == "pick" and p:
        ctx["assets"] = db.q("""SELECT a.*, (SELECT COUNT(*) FROM services s WHERE s.asset_id=a.id AND s.state='open') nopen
                                FROM assets a WHERE a.project_id=? AND a.is_sample=0 ORDER BY a.last_seen DESC, a.ip LIMIT 200""", pid)
        ctx["assets"] = easy.in_network(ctx["assets"], prog.get("net"))
    if st["kind"] == "pickurl" and p:
        ctx["urls"] = web_targets(pid)
    if (st["kind"] == "services" or st["id"] == "ports") and p:
        ctx["svcs"] = db.q("""SELECT s.* FROM services s JOIN assets a ON a.id=s.asset_id WHERE a.project_id=? AND a.ip=?
                              AND s.state='open' ORDER BY s.port""", pid, prog.get("node") or "")
        easy.service_hints(ctx["svcs"], content.port_card, content.get)
    if st["kind"] == "verify" and p:
        eid = (db.one("SELECT options FROM jobs WHERE id=?", prog["jobs"].get("analyse", 0)) or {}).get("options")
        eid = json.loads(eid or "{}").get("evidence_id")
        ctx["ev"] = db.one("SELECT * FROM evidence WHERE id=? AND project_id=?", eid, pid) if eid else None
        if ctx["ev"] and req.query_params.get("verified"):
            ctx["verified_ok"] = evidence.verify(ctx["ev"])
    if st["kind"] == "summary" and p:
        ids = [v for v in prog["jobs"].values()]
        ctx["sjobs"] = db.q(f"SELECT * FROM jobs WHERE project_id=? AND id IN ({','.join('?' * len(ids))}) ORDER BY id", pid, *ids) if ids else []
        ctx["sfind"] = db.q(f"""SELECT DISTINCT f.* FROM finding_events e JOIN findings f ON f.id=e.finding_id
                                WHERE e.job_id IN ({','.join('?' * len(ids))}) ORDER BY f.id""", *ids) if ids else []
    return page(req, "easy_scenario.html", s=s, st=st, i=i, prog=prog, j=j, jf=jf, target=_easy_target(st, prog),
                tinfo={t["id"]: t for t in tools.catalog()},
                capture=evidence.CAPTURE, **ctx)


@app.post("/easy/{sid}/go")
def easy_go(req: Request, sid: str, step: int = Form(...), key: str = Form(""), value: str = Form("")):
    """Move to `step`; marks the step being left as done and optionally stores a choice (net/node/url) after validating it."""
    s, p = easy.BY_ID.get(sid), current_project(req)
    if not s:
        return RedirectResponse("/easy", status_code=303)
    if not p:
        return RedirectResponse(f"/easy/{sid}?step={step}", status_code=303)
    prog = easy.progress(p["id"], sid)
    if key:
        want = {"net": "host", "node": "host", "url": "url"}.get(key)
        try:
            if not want:
                raise scope.ScopeError("invalid")
            scope.check(p["id"], value, want=want)  # only in-scope choices are kept
        except scope.ScopeError as e:
            return RedirectResponse(f"/easy/{sid}?step={prog['step']}&e={e}", status_code=303)
        prog[key] = value
    cur = s["steps"][min(prog["step"], len(s["steps"]) - 1)]["id"]
    prog["done"] = list(dict.fromkeys(prog["done"] + [cur]))
    prog["step"] = min(max(step, 0), len(s["steps"]) - 1)
    easy.save(p["id"], sid, prog)
    return RedirectResponse(f"/easy/{sid}?step={prog['step']}", status_code=303)


@app.post("/easy/{sid}/reset")
def easy_reset(req: Request, sid: str):
    p = current_project(req)
    if p:
        db.run("DELETE FROM easy_progress WHERE project_id=? AND scenario=?", p["id"], sid)
    return RedirectResponse(f"/easy/{sid}?step=0", status_code=303)


# ---------- not-yet-built areas: visible, honest placeholders ----------
@app.get("/{area}", response_class=HTMLResponse)
def placeholder(req: Request, area: str):
    key = "/" + area
    if key not in PLACEHOLDERS:
        return HTMLResponse("Not found", status_code=404)
    k, icon, m = PLACEHOLDERS[key]
    related = [c for c in content.cards().values() if area in c.get("areas", [])]
    return page(req, "placeholder.html", area=area, key=k, icon=icon, milestone=m, related=related)
