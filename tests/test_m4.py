"""M4: evidence store, tshark/exiftool analysis of real files, scope-limited capture, result imports."""
import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from ksc import db, evidence, i18n, imports, runner, scope

FIX = Path(__file__).parent / "fixtures"


def _store(project, src: Path):
    tmp = db.DATA_DIR / f"tmp-{src.name}"
    shutil.copy(src, tmp)
    return evidence.store(project, src.name, tmp, "test", "t")


def _run(tool, ev, project):
    """Run the real tool exactly as the runner would, then the parser."""
    out = db.DATA_DIR / "jobs" / f"t{ev['id']}{tool.id}"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "output.txt", "w") as fh:
        subprocess.run(tool.build(ev), stdout=fh, stderr=subprocess.STDOUT, cwd=out, timeout=60)
    job = {"id": 9000 + ev["id"], "project_id": project, "options": json.dumps({"evidence_id": ev["id"]})}
    return tool.parse(job, out)


def test_intake_is_readonly_and_hashed(project):
    ev = _store(project, FIX / "lab.pcapng")
    assert ev["kind"] == "pcap" and len(ev["sha256"]) == 64 and evidence.verify(ev)
    assert oct(os.stat(ev["path"]).st_mode)[-3:] == "444"
    os.chmod(ev["path"], 0o644)
    Path(ev["path"]).write_bytes(b"tampered")
    assert not evidence.verify(ev)  # any change to the original is detected


@pytest.mark.skipif(not shutil.which("tshark"), reason="tshark not installed")
def test_tshark_real_pcap(project):
    ev = _store(project, FIX / "lab.pcapng")
    s = _run(evidence.TSHARK, ev, project)
    protos = dict(s["protocols"])
    assert s["packets"] > 0 and "HTTP" in protos and any(p.startswith("TLS") for p in protos)
    assert s["plaintext"].get("HTTP") and s["integrity_ok"]
    f = db.one("SELECT * FROM findings WHERE project_id=? AND rule_id='pcap-plaintext-http'", project)
    assert f and f["kb_id"] == "vuln-plain-http" and ev["sha256"][:16] in f["evidence"]


@pytest.mark.skipif(not shutil.which("exiftool"), reason="exiftool not installed")
def test_exiftool_real_file(project):
    ev = _store(project, Path(__file__).parent.parent / "ksc" / "static" / "img" / "logo.svg")
    s = _run(evidence.EXIFTOOL, ev, project)
    assert s["groups"]["File"]["MIMEType"] == "image/svg+xml" and s["integrity_ok"]


def test_capture_is_scope_limited(project):
    scope.add_entry(project, "127.0.0.1")
    t = scope.check(project, "127.0.0.1")
    from ksc.webtools import normalize
    o = normalize(evidence.CAPTURE, {"iface": "lo", "duration": "10"})
    argv, ex = evidence.CAPTURE.build(t, o)
    assert argv[argv.index("-f") + 1] == "host 127.0.0.1" and shlex.split(runner.display(argv)) == argv
    assert all("ex." + k in i18n.table("en") for _, k in ex)
    with pytest.raises(evidence.OptionError):
        normalize(evidence.CAPTURE, {"iface": "eth0; rm -rf /", "duration": "10"})
    with pytest.raises(scope.ScopeError):
        scope.check(project, "10.9.9.9")


@pytest.mark.parametrize("kind,fname,expect", [
    ("openvas", "openvas.xml", 3), ("suricata", "eve.json", 0), ("pingcastle", "pingcastle.xml", 3), ("trivy", "trivy.json", 3),
    ("checkov", "checkov.json", 2), ("lynis", "lynis-report.dat", 3), ("airodump", "airodump.csv", 2)])
def test_imports(client, kind, fname, expect):
    pid = client.post("/projects", data={"name": f"imp-{kind}", "purpose": "", "description": ""}, follow_redirects=False)
    p = db.one("SELECT id FROM projects WHERE name=?", f"imp-{kind}")["id"]
    client.cookies.set("project", str(p))
    r = client.post("/api/evidence", data={"kind": kind}, files={"f": (fname, (FIX / "import" / fname).read_bytes())}).json()
    j = db.one("SELECT * FROM jobs WHERE id=?", r["job"])
    assert j["status"] == "success", j["error"]
    s = json.loads(j["summary"])
    assert s["findings"] == expect
    rows = db.q("SELECT * FROM findings WHERE project_id=?", p)
    assert "AKIAFAKE" not in json.dumps(rows)  # secret values are never stored
    if kind == "openvas":
        ssh = next(x for x in rows if "OpenSSH" in x["title"])
        assert ssh["status"] == "suspected" and ssh["confidence"] == "tentative" and ssh["cve"] == "CVE-2023-38408"
    assert client.get(f"/jobs/{r['job']}").status_code == 200


def test_upload_rejects(client):
    assert client.post("/api/evidence", data={"kind": "nope"}, files={"f": ("x", b"x")}).status_code == 400
    r = client.post("/api/evidence", data={"kind": "pcap"}, files={"f": ("x.pcap", b"not a pcap")})
    assert r.status_code == 400 and r.json()["error"] == "file.not_pcap"
    bad = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><report>&x;</report>'
    j = client.post("/api/evidence", data={"kind": "openvas"}, files={"f": ("r.xml", bad)}).json()
    assert db.one("SELECT status FROM jobs WHERE id=?", j["job"])["status"] == "failed"  # DTDs refused


@pytest.mark.parametrize("area", ["system", "ad", "traffic", "wireless", "threat", "container", "forensics"])
def test_area_pages(client, area):
    r = client.get(f"/{area}")
    assert r.status_code == 200 and "준비 중" not in r.text
