"""Parsers and findings lifecycle, using real output captured from local lab targets (tests/fixtures/web)."""
import csv
import io
import json
import shlex
from pathlib import Path

import pytest

from ksc import db, findings, i18n, reports, runner, scope, webtools

FIX = Path(__file__).parent / "fixtures" / "web"


def job(pid, jid, target):
    return {"id": jid, "project_id": pid, "target": target, "options": json.dumps({"_ip": "127.0.0.1"})}


def fnd(pid):
    return {f["rule_id"]: f for f in db.q("SELECT * FROM findings WHERE project_id=?", pid)}


@pytest.mark.parametrize("tid,url", [("webcheck", "https://127.0.0.1:8443/"), ("sslscan", "https://127.0.0.1:8443/"),
                                     ("whatweb", "http://127.0.0.1:8099/"), ("nuclei", "http://127.0.0.1:8099/"),
                                     ("nikto", "http://127.0.0.1:8099/")])
def test_display_matches_argv(project, tid, url):
    scope.add_entry(project, "127.0.0.1")
    t = webtools.TOOLS[tid]
    argv, ex = t.build(scope.check(project, url, want="url"), webtools.normalize(t, {}))
    assert shlex.split(runner.display(argv)) == argv
    assert all("ex." + k in i18n.table("en") for _, k in ex), [k for _, k in ex]  # every token explained
    assert not any(a in ("-L", "--location", "--follow-redirect=always") for a in argv)  # never follow redirects out of scope


def test_option_allowlist(project):
    with pytest.raises(webtools.OptionError):
        webtools.normalize(webtools.TOOLS["nuclei"], {"profile": "intrusive"})
    with pytest.raises(webtools.OptionError):
        webtools.normalize(webtools.TOOLS["nikto"], {"maxtime": "1h; id"})


def test_sslscan_https_only(project):
    scope.add_entry(project, "127.0.0.1")
    with pytest.raises(webtools.OptionError):
        webtools.TOOLS["sslscan"].build(scope.check(project, "http://127.0.0.1:8099/", want="url"), {})


def test_webcheck_rules_and_reverify(project):
    url = "https://127.0.0.1:8443/"
    s = webtools.TOOLS["webcheck"].parse(job(project, 1, url), FIX / "webcheck")
    assert s["status_code"] == 200 and s["status_override"] == "success"
    f = fnd(project)
    for rule in ("cookie-httponly", "cookie-secure", "cookie-samesite", "hdr-hsts", "hdr-csp", "tls-cert-invalid", "info-powered"):
        assert rule in f and f[rule]["confidence"] == "confirmed", rule
    assert "abcdef123456" not in f["cookie-httponly"]["evidence"]  # cookie values are masked
    fid = f["cookie-httponly"]["id"]
    findings.set_status(fid, "resolved", "flags set", "admin")
    webtools.TOOLS["webcheck"].parse(job(project, 2, url), FIX / "webcheck_fixed")  # server now sets Secure/HttpOnly/SameSite
    f = fnd(project)
    assert f["cookie-httponly"]["status"] == "reverified"
    assert f["hdr-hsts"]["status"] == "discovered"  # still missing, untouched
    # regression: the old response comes back
    webtools.TOOLS["webcheck"].parse(job(project, 3, url), FIX / "webcheck")
    assert fnd(project)["cookie-httponly"]["status"] == "needs_review"
    kinds = [e["kind"] for e in db.q("SELECT kind FROM finding_events WHERE finding_id=? ORDER BY id", fid)]
    assert kinds == ["created", "status", "reverified", "regressed", "seen"]


def test_sslscan_parse(project):
    s = webtools.parse_sslscan(FIX / "sslscan" / "sslscan.xml")
    enabled = {p["version"] for p in s["protocols"] if p["enabled"]}
    assert {"1.2", "1.3"} <= enabled and s["cert"]["self-signed"] == "true"


def test_nikto_and_nuclei_merge_with_webcheck(project):
    url = "http://127.0.0.1:8099/"
    webtools.TOOLS["nikto"].parse(job(project, 1, url), FIX / "nikto")
    webtools.TOOLS["nuclei"].parse(job(project, 2, url), FIX / "nuclei")
    f = fnd(project)
    assert set(f["hdr-csp"]["source_tool"].split(",")) >= {"nikto"}
    out = db.one("SELECT * FROM findings WHERE project_id=? AND kb_id=?", project, "vuln-outdated-version")
    # a version banner alone is never a confirmed vulnerability
    assert out["status"] == "suspected" and out["confidence"] == "tentative" and not out["cve"]
    assert db.one("SELECT COUNT(*) n FROM findings WHERE project_id=? AND source_tool LIKE '%nuclei%'", project)["n"] > 0
    # same header from different tools is one finding, not duplicates
    assert db.one("SELECT COUNT(*) n FROM findings WHERE project_id=? AND rule_id='hdr-csp'", project)["n"] == 1


def test_report_is_db_only(project):
    webtools.TOOLS["webcheck"].parse(job(project, 1, "https://127.0.0.1:8443/"), FIX / "webcheck")
    d = reports.data(project, "en")
    assert d["findings"] and all(x["evidence"] for x in d["findings"])
    md = reports.to_md(d, lambda k, **kw: k)
    assert "rep.fact" in md
    assert len(list(csv.reader(io.StringIO(reports.to_csv(d))))) == len(d["findings"]) + 1
    assert json.loads(reports.to_json(d))["project"]["id"] == project


def test_learning_content_links_resolve():
    """Every kb_id a rule can produce, every tool's learn card and every 'related' link must exist."""
    from ksc import content, tools
    ids = set(content.cards())
    need = {kb for _, kb, _ in findings.RULES.values() if kb} | {"vuln-outdated-version", "vuln-dir-listing"}
    need |= {t["learn"] for t in tools.registry() if t.get("learn")}
    need |= {r for c in content.cards().values() for r in c.get("related", [])}
    assert need <= ids, sorted(need - ids)
    vulns = [c for c in content.cards().values() if c["type"] == "vuln"]
    assert len(vulns) >= 10 and all(set(c["steps"]) == {"discovery", "evidence", "understanding", "risk", "remediation", "verification"} for c in vulns)
