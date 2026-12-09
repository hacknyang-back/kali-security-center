"""Web & vulnerability tools (grade A): curl header check, sslscan, whatweb, nuclei, nikto.

Every tool = option spec (allow-list) + build(target, opts) -> argv + explanation keys + parse(job, out).
Targets are scope.Target objects of kind 'url' (already validated; re-validated right before exec).
"""
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from . import VERSION, findings, scope

UA = f"KSC/{VERSION} (authorized assessment)"


from .nmap import OptionError  # one error type for every tool

def normalize(tool, opts: dict) -> dict:
    o = {}
    for spec in tool.OPTIONS:
        v = (opts or {}).get(spec["name"], spec["default"])
        if spec["kind"] == "check":
            o[spec["name"]] = v in (True, "true", "1", "on", 1)
        elif v in spec["choices"]:
            o[spec["name"]] = v
        else:
            raise OptionError(spec["name"])
    return o


def _origin(t):
    return f"{t.scheme}://{t.host}:{t.port}"


def _ctx(job):
    """Rebuild target facts for parsing from the stored job (target was validated at submit time)."""
    scheme, host, port, _ = scope._split_url(job["target"])
    opts = json.loads(job["options"] or "{}")
    return {"origin": f"{scheme}://{host}:{port}", "host": host, "port": port, "scheme": scheme, "ip": opts.get("_ip")}


def _rule(project_id, job_id, tool, ctx, rule_id, evidence, **kw):
    sev, kb, ttl = findings.RULES[rule_id]
    return findings.upsert(project_id, job_id, tool, ctx["origin"], ctx["host"], ctx["port"], rule_id, ttl["en"], sev,
                           ip=ctx["ip"], kb_id=kb, evidence=evidence, confidence="confirmed", **kw)


# ---------------------------------------------------------------- curl
class WebCheck:
    id, bin, want, learn = "webcheck", "curl", "url", "concept-http"
    OPTIONS = [{"name": "method", "kind": "select", "choices": ["GET", "HEAD"], "default": "GET"}]

    def build(self, t, o):
        argv = ["curl", "-sS", "-k", "--max-time", "15", "--max-filesize", "2097152", "-A", UA,
                "-X" if o["method"] == "HEAD" else None, "HEAD" if o["method"] == "HEAD" else None,
                "-D", "headers.txt", "-o", "body.bin", "-w", "%{json}"]
        argv = [a for a in argv if a]
        ex = [("-sS", "curl.sS"), ("-k", "curl.k"), ("--max-time 15", "curl.maxtime"),
              ("-D headers.txt", "curl.D"), ("-o body.bin", "curl.o"), ("-w %{json}", "curl.w")]
        if t.host != t.ips[0]:
            ip = f"[{t.ips[0]}]" if ":" in t.ips[0] else t.ips[0]
            argv += ["--resolve", f"{t.host}:{t.port}:{ip}"]
            ex.append((f"--resolve {t.host}:{t.port}:{ip}", "curl.resolve"))
        argv.append(t.value)
        ex.append((t.value, "curl.url"))
        return argv, ex

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        txt = (out / "output.txt").read_text("utf-8", "replace")
        meta = _curl_json(txt)
        hdr_raw = (out / "headers.txt").read_text("latin-1") if (out / "headers.txt").exists() else ""
        if not hdr_raw:
            return {"error": "no_response", "curl": meta.get("errormsg")}
        headers = analyse_headers(hdr_raw)
        body = (out / "body.bin").read_bytes()[:200000].decode("utf-8", "replace") if (out / "body.bin").exists() else ""
        seen = set()
        for rule, evidence in header_rules(ctx["scheme"], headers, body, meta):
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, rule, evidence))
        findings.reconcile(job["project_id"], job["id"], self.id, ctx["origin"], seen)
        # curl exits 56 when a server drops TLS without close_notify after a full response: the data is still valid
        return {**({"status_override": "success"} if meta.get("http_code") else {}), "status_code": meta.get("http_code"), "redirect": meta.get("redirect_url"),
                "ssl_verify_result": meta.get("ssl_verify_result"), "ip": meta.get("remote_ip"),
                "headers": headers["list"], "cookies": headers["cookies"], "findings": len(seen)}


def _curl_json(txt: str) -> dict:
    """`-w %{json}` prints one JSON object line (curl 8 starts it with "certs", 7.81 with "content_type")."""
    for line in reversed(txt.splitlines()):
        if line.startswith("{") and "http_code" in line:
            try:
                return json.loads(line)
            except ValueError:
                pass
    return {}


def analyse_headers(raw: str) -> dict:
    """Last response block only (curl without -L writes one; keep it robust anyway)."""
    block = [b for b in re.split(r"\r?\n\r?\n", raw.strip()) if b.startswith("HTTP/")][-1:]
    lines = block[0].splitlines() if block else []
    lst, d, cookies = [], {}, []
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k, v = k.strip(), v.strip()
        lst.append([k, v])
        d.setdefault(k.lower(), []).append(v)
        if k.lower() == "set-cookie":
            attrs = [a.strip().lower() for a in v.split(";")[1:]]
            cookies.append({"name": v.split("=", 1)[0], "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                            "samesite": next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=")), "")})
    return {"status_line": lines[0] if lines else "", "list": lst, "map": d, "cookies": cookies}


def header_rules(scheme, h, body, meta):
    """Rule-based web checks -> [(rule_id, evidence)]. Evidence quotes exactly what was (not) received."""
    d, out = h["map"], []
    code = meta.get("http_code") or 0
    sl = h["status_line"]
    is_redirect = 300 <= code < 400
    if scheme == "https" and "strict-transport-security" not in d:
        out.append(("hdr-hsts", f"{sl}\nStrict-Transport-Security: (absent)"))
    if not is_redirect:
        csp = " ".join(d.get("content-security-policy", []))
        if not csp:
            out.append(("hdr-csp", f"{sl}\nContent-Security-Policy: (absent)"))
        if "x-frame-options" not in d and "frame-ancestors" not in csp:
            out.append(("hdr-xfo", f"{sl}\nX-Frame-Options: (absent), CSP frame-ancestors: (absent)"))
        if [v.lower() for v in d.get("x-content-type-options", [])] != ["nosniff"]:
            out.append(("hdr-xcto", f"{sl}\nX-Content-Type-Options: {', '.join(d.get('x-content-type-options', [])) or '(absent)'}"))
    for v in d.get("server", []):
        if re.search(r"\d", v):
            out.append(("info-server", f"Server: {v}"))
    for v in d.get("x-powered-by", []):
        out.append(("info-powered", f"X-Powered-By: {v}"))
    for c in h["cookies"]:
        raw = next((v for v in d.get("set-cookie", []) if v.startswith(c["name"] + "=")), "")
        shown = re.sub(r"=([^;]{4})[^;]*", r"=\1…", raw, count=1)  # never store full session values
        if scheme == "https" and not c["secure"]:
            out.append(("cookie-secure", f"Set-Cookie: {shown}"))
        if not c["httponly"]:
            out.append(("cookie-httponly", f"Set-Cookie: {shown}"))
        if not c["samesite"]:
            out.append(("cookie-samesite", f"Set-Cookie: {shown}"))
    if scheme == "http" and 200 <= code < 300:
        out.append(("http-plain", f"{sl} (served over http://, no redirect to https)"))
    if re.search(r"<title>\s*(Index of|Directory listing for)", body, re.I):
        m = re.search(r"<title>[^<]*</title>", body, re.I)
        out.append(("dir-listing", f"{sl}\n{m.group(0) if m else ''}"))
    if scheme == "https" and meta.get("ssl_verify_result") not in (0, None):
        out.append(("tls-cert-invalid", f"curl ssl_verify_result={meta.get('ssl_verify_result')} (0 = valid)"))
    return out


# ---------------------------------------------------------------- sslscan
class SSLScan:
    id, bin, want, learn = "sslscan", "sslscan", "url", "concept-tls"
    OPTIONS = []

    def build(self, t, o):
        if t.scheme != "https":
            raise OptionError("https_only")
        ip = f"[{t.ips[0]}]" if ":" in t.ips[0] else t.ips[0]
        argv = ["sslscan", "--no-colour", "--xml=sslscan.xml", f"--sni-name={t.host}", f"{ip}:{t.port}"]
        return argv, [("--no-colour", "sslscan.nocolour"), ("--xml=sslscan.xml", "sslscan.xml"),
                      (f"--sni-name={t.host}", "sslscan.sni"), (f"{ip}:{t.port}", "sslscan.target")]

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        x = out / "sslscan.xml"
        if not x.exists():
            return {"error": "no_xml"}
        r = parse_sslscan(x)
        seen = set()
        old = [f"{p['type'].upper()}v{p['version']}" for p in r["protocols"] if p["enabled"] and (p["type"] == "ssl" or p["version"] in ("1.0", "1.1"))]
        if old:
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-old-protocol", "enabled: " + ", ".join(old)))
        weak = [c["cipher"] for c in r["ciphers"] if c["strength"] in ("weak", "null", "anonymous", "medium")]
        if weak:
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-weak-cipher", "accepted: " + ", ".join(sorted(set(weak))[:15])))
        cert = r["cert"]
        if cert.get("expired") == "true":
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-cert-expired", f"not-valid-after: {cert.get('not-valid-after')}"))
        if cert.get("self-signed") == "true":
            seen.add(_rule(job["project_id"], job["id"], self.id, ctx, "tls-self-signed", f"subject: {cert.get('subject')} / issuer: {cert.get('issuer')}"))
        findings.reconcile(job["project_id"], job["id"], self.id, ctx["origin"], seen)
        return {**r, "findings": len(seen)}


def parse_sslscan(path: Path) -> dict:
    root = ET.parse(path).getroot()
    t = root.find("ssltest")
    if t is None:
        return {"protocols": [], "ciphers": [], "cert": {}}
    protos = [{"type": p.get("type"), "version": p.get("version"), "enabled": p.get("enabled") == "1"} for p in t.findall("protocol")]
    ciphers = [{"sslversion": c.get("sslversion"), "cipher": c.get("cipher"), "bits": c.get("bits"), "strength": c.get("strength", "")}
               for c in t.findall("cipher")]
    cert = {}
    c = t.find("certificates/certificate")
    c = c if c is not None else t.find("certificate")  # Element truthiness = has children, so no `or`
    if c is not None:
        for k in ("subject", "issuer", "not-valid-before", "not-valid-after", "self-signed", "expired", "signature-algorithm", "altnames"):
            e = c.find(k)
            if e is not None:
                cert[k] = (e.text or "").strip()
        pk = c.find("pk")
        if pk is not None:
            cert["pk"] = f"{pk.get('type')} {pk.get('bits')}"
    return {"protocols": protos, "ciphers": ciphers, "cert": cert}


# ---------------------------------------------------------------- whatweb
class WhatWeb:
    id, bin, want, learn = "whatweb", "whatweb", "url", "tool-whatweb"
    OPTIONS = []

    def build(self, t, o):
        argv = ["whatweb", "-a", "1", "--color=never", "--follow-redirect=never", "-U", UA, "--log-json=whatweb.json", t.value]
        return argv, [("-a 1", "whatweb.a1"), ("--follow-redirect=never", "whatweb.noredir"),
                      ("--log-json=whatweb.json", "whatweb.json"), (t.value, "curl.url")]

    def parse(self, job, out: Path):
        f = out / "whatweb.json"
        techs = []
        if f.exists():
            try:
                data = json.loads(f.read_text() or "[]")
            except json.JSONDecodeError:
                data = [json.loads(l) for l in f.read_text().splitlines() if l.strip().startswith("{")]
            for entry in data if isinstance(data, list) else [data]:
                for name, v in (entry.get("plugins") or {}).items():
                    techs.append({"name": name, "version": ", ".join(map(str, v.get("version", []))),
                                  "string": ", ".join(map(str, v.get("string", [])))[:200]})
        return {"technologies": techs}


# ---------------------------------------------------------------- nuclei
class Nuclei:
    id, bin, want, learn = "nuclei", "nuclei", "url", "tool-nuclei"
    EXCLUDED = "intrusive,dos,fuzz,brute-force,bruteforce,default-login"
    OPTIONS = [{"name": "profile", "kind": "select", "choices": ["quick", "cve", "full"], "default": "quick"},
               {"name": "info", "kind": "check", "default": True}]
    PROFILE_TAGS = {"quick": "misconfig,exposure,tech,headers,ssl", "cve": "cve"}

    def build(self, t, o):
        argv = ["nuclei", "-u", t.value, "-jsonl", "-o", "nuclei.jsonl", "-or", "-etags", self.EXCLUDED, "-ni", "-duc",
                "-nc", "-rl", "20", "-timeout", "10", "-stats", "-si", "15"]
        ex = [("-u", "nuclei.u"), ("-jsonl -o nuclei.jsonl", "nuclei.jsonl"), ("-or", "nuclei.or"),
              ("-etags " + self.EXCLUDED, "nuclei.etags"), ("-ni", "nuclei.ni"), ("-duc", "nuclei.duc"),
              ("-rl 20", "nuclei.rl"), ("-stats -si 15", "nuclei.stats")]
        if o["profile"] in self.PROFILE_TAGS:
            argv += ["-tags", self.PROFILE_TAGS[o["profile"]]]
            ex.append(("-tags " + self.PROFILE_TAGS[o["profile"]], "nuclei.tags"))
        sev = "critical,high,medium,low" + (",info" if o["info"] else "")
        argv += ["-severity", sev]
        ex.append(("-severity " + sev, "nuclei.severity"))
        return argv, ex

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        f = out / "nuclei.jsonl"
        seen, count = set(), {}
        for line in (f.read_text("utf-8", "replace").splitlines() if f.exists() else []):
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = r.get("info", {})
            cl = info.get("classification") or {}
            sev = info.get("severity", "info")
            count[sev] = count.get(sev, 0) + 1
            ev = "\n".join(filter(None, [f"matched-at: {r.get('matched-at', '')}",
                                         f"matcher: {r.get('matcher-name', '')}" if r.get("matcher-name") else "",
                                         "extracted: " + ", ".join(map(str, r.get("extracted-results", []))) if r.get("extracted-results") else "",
                                         f"template: {r.get('template-id')} ({r.get('template-path', '').rsplit('/', 1)[-1]})"]))
            rule = r.get("template-id", "?") + (":" + r["matcher-name"] if r.get("matcher-name") else "")
            seen.add(findings.upsert(
                job["project_id"], job["id"], self.id, ctx["origin"], ctx["host"], ctx["port"], rule,
                info.get("name", rule), sev, ip=r.get("ip") or ctx["ip"], evidence=ev,
                confidence="firm", description=info.get("description", "") or "",
                remediation=info.get("remediation", "") or "",
                cve=",".join(cl.get("cve-id") or []).upper(), cwe=",".join(cl.get("cwe-id") or []).upper(),
                cvss=str(cl.get("cvss-score") or ""), kb_id=nuclei_kb(r)))
        findings.reconcile(job["project_id"], job["id"], self.id, ctx["origin"], seen)
        return {"findings": len(seen), "by_severity": count}


def nuclei_kb(r):
    tid, tags = r.get("template-id", ""), r.get("info", {}).get("tags") or []
    tags = tags if isinstance(tags, list) else str(tags).split(",")
    if "http-missing-security-headers" in tid:
        return "vuln-missing-headers"
    if "directory-listing" in tid or "dir-listing" in tid:
        return "vuln-dir-listing"
    if "weak-cipher" in tid or "deprecated-tls" in tid:
        return "vuln-weak-tls"
    if "default-login" in tags:
        return "vuln-default-creds"
    return ""


# ---------------------------------------------------------------- nikto
NIKTO_HDR = {"x-content-type-options": "hdr-xcto", "content-security-policy": "hdr-csp",
             "strict-transport-security": "hdr-hsts", "x-frame-options": "hdr-xfo"}


class Nikto:
    id, bin, want, learn = "nikto", "nikto", "url", "tool-nikto"
    TUNING = "123be"  # interesting files, misconfig, info disclosure, software id, admin consoles
    OPTIONS = [{"name": "maxtime", "kind": "select", "choices": ["5m", "10m", "20m"], "default": "10m"}]

    def build(self, t, o):
        argv = ["nikto", "-h", t.value, "-Format", "json", "-o", "nikto.json", "-Tuning", self.TUNING,
                "-maxtime", o["maxtime"], "-nointeractive", "-ask", "no", "-useragent", UA]
        return argv, [("-h", "nikto.h"), ("-Format json -o nikto.json", "nikto.json"),
                      ("-Tuning " + self.TUNING, "nikto.tuning"), ("-maxtime " + o["maxtime"], "nikto.maxtime"),
                      ("-nointeractive -ask no", "nikto.noint")]

    def parse(self, job, out: Path):
        ctx = _ctx(job)
        f = out / "nikto.json"
        if not f.exists():
            return {"error": "no_json"}
        txt = f.read_text("utf-8", "replace").strip()
        try:
            data = json.loads(txt)
        except json.JSONDecodeError:  # nikto may leave a truncated file when stopped by -maxtime
            return {"error": "json_incomplete"}
        seen = set()
        for host in data if isinstance(data, list) else [data]:
            for v in host.get("vulnerabilities", []):
                msg, url = v.get("msg", ""), v.get("url", "")
                m = re.search(r"security header missing: ([\w-]+)", msg, re.I)
                ev = f"{v.get('method', '')} {url}\n{msg}" + (f"\nref: {v['references']}" if v.get("references") else "")
                if m and m.group(1).lower() in NIKTO_HDR:
                    rid = NIKTO_HDR[m.group(1).lower()]
                    sev, kb, ttl = findings.RULES[rid]
                    seen.add(findings.upsert(job["project_id"], job["id"], self.id, ctx["origin"], ctx["host"], ctx["port"],
                                             rid, ttl["en"], sev, ip=ctx["ip"], kb_id=kb, evidence=ev, confidence="firm"))
                    continue
                if re.search(r"directory indexing", msg, re.I):
                    kb, sev, st, conf = "vuln-dir-listing", "medium", "discovered", "firm"
                elif re.search(r"appears to be outdated", msg, re.I):
                    # version-banner based: never a confirmed vulnerability (REQUIREMENTS 6.05)
                    kb, sev, st, conf = "vuln-outdated-version", "low", "suspected", "tentative"
                else:
                    kb, sev, st, conf = "", "info", "needs_review", "tentative"
                seen.add(findings.upsert(job["project_id"], job["id"], self.id, ctx["origin"], ctx["host"], ctx["port"],
                                         f"nikto-{v.get('id', '?')}:{url}" + (f":{m.group(1).lower()}" if m else ""), msg[:200], sev, ip=ctx["ip"], kb_id=kb,
                                         evidence=ev, confidence=conf, status=st))
        findings.reconcile(job["project_id"], job["id"], self.id, ctx["origin"], seen)
        return {"findings": len(seen)}


TOOLS = {t.id: t for t in (WebCheck(), SSLScan(), WhatWeb(), Nuclei(), Nikto())}
