"""System monitor (real /proc data) and education mode without a project (previews only, samples never stored)."""
import json

import pytest

import ksc.app as appmod
from ksc import content, db, sysinfo


def test_system_snapshot_is_real():
    s = sysinfo.snapshot()
    assert 0 <= s["cpu"] <= 100 and len(s["cores"]) >= 1
    assert 0 < s["mem"]["used"] <= s["mem"]["total"] and s["disks"][0]["total"] > 0
    assert s["uptime"] > 0 and s["kernel"] and s["host"] and any(i["name"] == "lo" for i in s["ifaces"])


def test_system_api_requires_login_and_returns_jobs(client):
    from fastapi.testclient import TestClient
    assert TestClient(appmod.app, base_url="http://127.0.0.1:8000").get("/api/system", follow_redirects=False).status_code in (303, 401)
    r = client.get("/api/system").json()
    assert {"cpu", "mem", "net", "ifaces", "jobs"} <= set(r)


@pytest.fixture
def no_project(monkeypatch):
    monkeypatch.setattr(appmod, "current_project", lambda req: None)


@pytest.mark.parametrize("path", ["/", "/discovery", "/web", "/vulns", "/remediation", "/reports",
                                  "/system", "/ad", "/traffic", "/wireless", "/threat", "/container", "/forensics"])
def test_pages_teach_without_project(client, no_project, path):
    for lang in ("ko", "en"):
        client.cookies.set("lang", lang)
        html = client.get(path).text
        assert ('class="card start"' if path == "/" else 'class="alert demo"') in html
        if path in ("/discovery", "/web", "/vulns", "/traffic"):
            assert "data-run disabled hidden" in html  # the run button exists but can never be enabled here
        assert "Traceback" not in html
    client.cookies.set("lang", "ko")


def test_demo_preview_never_runs(client, no_project):
    before = db.one("SELECT COUNT(*) n FROM jobs")["n"]
    for tid, opts in [("nmap", {"scan": "sT"}), ("webcheck", {}), ("sslscan", {}), ("nuclei", {}), ("dumpcap", {"iface": "lo", "duration": "10"})]:
        r = client.post(f"/api/{tid}/preview", json={"target": "10.0.0.1", "options": opts}).json()
        assert r["demo"] is True and "192.0.2.10" in r["display"] and "10.0.0.1" not in r["display"], r
        assert client.post(f"/api/{tid}/run", json={"target": "192.0.2.10", "options": opts}).json()["error"] == "scope.no_project"
    assert db.one("SELECT COUNT(*) n FROM jobs")["n"] == before


def test_samples_are_documentation_only_and_never_stored(client, no_project):
    import ipaddress
    import re
    raw = (content.LEARN.parent / "samples.json").read_text()
    for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", raw)) - {"0.0.0.0"}:  # "0.0.0.0/0" = any, not a host
        assert any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")), ip
    for tool in json.loads(raw):
        assert content.samples(tool)
    html = client.get("/traffic").text
    assert "sample-card" in html and "web01.example" in html
    assert not db.one("SELECT 1 FROM findings WHERE target LIKE '%192.0.2.%'")
