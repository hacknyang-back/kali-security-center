"""Regression tests for defects found by the 1.4.1 functional audit (docs/verification/REMEDIATION_REPORT.md)."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from ksc import auth, db, evidence, imports, nmap, runner, scope, webtools
from ksc.scope import ScopeError

FIX = Path(__file__).parent / "fixtures"


def _wait(jid, done=("success", "failed", "cancelled", "interrupted"), t=10):
    for _ in range(int(t / 0.1)):
        j = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if j["status"] in done:
            return j
        time.sleep(0.1)
    return db.one("SELECT * FROM jobs WHERE id=?", jid)


# AUD-01: a URL scope entry authorizes that origin (scheme, host, port) only, not the whole host
def test_url_scope_entry_is_origin_only(project):
    scope.add_entry(project, "http://127.0.0.1:8099")
    assert scope.check(project, "http://127.0.0.1:8099/app?x=1", want="url").port == 8099
    for bad in ["http://127.0.0.1:22/", "https://127.0.0.1:8099/", "http://127.0.0.1/"]:
        with pytest.raises(ScopeError, match="out_of_scope"):
            scope.check(project, bad, want="url")
    with pytest.raises(ScopeError, match="out_of_scope"):
        scope.check(project, "127.0.0.1")  # no host-level (nmap) authorization from a URL entry


def test_url_scope_by_hostname_and_ip_entry_still_covers_all_ports(project):
    scope.add_entry(project, "http://localhost:8099")
    assert "127.0.0.1" in scope.check(project, "http://localhost:8099/", want="url").ips
    scope.add_entry(project, "127.0.0.1")
    assert scope.check(project, "http://127.0.0.1:22/", want="url")


# AUD-03: a saved concurrency limit applies to the next jobs without a restart
def test_concurrency_limit_change_applies_without_restart():
    _wait(runner.submit(None, "test", "t", "-", ["true"]))  # engine already started with the default limit
    db.set_setting("max_concurrent", 1)
    try:
        a = runner.submit(None, "test", "t", "-", ["sleep", "2"])
        b = runner.submit(None, "test", "t", "-", ["sleep", "2"])
        time.sleep(0.8)
        assert [db.one("SELECT status FROM jobs WHERE id=?", x)["status"] for x in (a, b)] == ["running", "queued"]
        assert _wait(b, t=10)["status"] == "success"
    finally:
        db.set_setting("max_concurrent", 2)


# AUD-02: stopping the server must not leave tool processes running without control
def test_shutdown_kills_running_jobs():
    jid = runner.submit(None, "test", "t", "-", ["sleep", "60"])
    time.sleep(0.8)
    pid = runner._procs[jid].pid
    try:
        runner.shutdown()
        j = _wait(jid)
    finally:
        runner._stopping = False  # the test process keeps using the engine
    assert j["status"] == "interrupted"
    time.sleep(0.5)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


# AUD-04: a well-formed file with the wrong structure fails the import job; it never stays 'running'
@pytest.mark.parametrize("kind,data", [("trivy", b"[]"), ("trivy", b'"x"'), ("checkov", b"42"), ("suricata", b"1\n[]\n"),
                                       ("pingcastle", b"<x/>"), ("openvas", b"<report/>")])
def test_import_wrong_shape_reaches_final_state(project, tmp_path, kind, data):
    f = tmp_path / "in"
    f.write_bytes(data)
    ev = evidence.store(project, "in", f, "upload", "t")
    j = db.one("SELECT * FROM jobs WHERE id=?", imports.run(project, kind, ev, "t"))
    assert j["status"] in ("success", "failed") and j["finished"]


# AUD-05: distinct raw items that share a tool id must stay distinct findings (no silent loss, title == evidence)
def _job(project, jid, target, out):
    db.run("INSERT INTO jobs(id,project_id,tool,target,options,status,out_dir) VALUES(?,?,?,?,?,?,?)",
           jid, project, "nikto", target, json.dumps({"_ip": "127.0.0.1"}), "running", str(out))
    return db.one("SELECT * FROM jobs WHERE id=?", jid)


def test_nikto_items_with_same_id_are_not_merged(project, tmp_path):
    msgs = ["Suggested security header missing: permissions-policy.", "Suggested security header missing: referrer-policy."]
    (tmp_path / "nikto.json").write_text(json.dumps([{"vulnerabilities": [{"id": "013587", "method": "GET", "url": "/", "msg": m} for m in msgs]}]))
    jid = 990000 + project
    webtools.TOOLS["nikto"].parse(_job(project, jid, "http://127.0.0.1:8099/", tmp_path), tmp_path)
    rows = db.q("SELECT title, evidence FROM findings WHERE project_id=? ORDER BY id", project)
    assert len(rows) == 2 and all(r["title"] in r["evidence"] for r in rows)


def test_lynis_suggestions_with_same_test_id_are_not_merged(tmp_path):
    rep = tmp_path / "r.dat"
    rep.write_text("suggestion[]=AUTH-9286|Configure minimum password age in /etc/login.defs|-|-|\n"
                   "suggestion[]=AUTH-9286|Configure maximum password age in /etc/login.defs|-|-|\n")
    _, items = imports.lynis(rep)
    assert len({i["rule_id"] for i in items}) == 2


# AUD-06: deleting a project removes its jobs, evidence rows and their files
def test_project_delete_removes_jobs_and_evidence_files(client, tmp_path):
    pid = int(client.post("/projects", data={"name": "del-me"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
    jid = runner.submit(pid, "test", "t", "-", ["true"])
    _wait(jid)
    jdir = Path(db.one("SELECT out_dir FROM jobs WHERE id=?", jid)["out_dir"])
    src = tmp_path / "cap.pcapng"
    src.write_bytes((FIX / "lab.pcapng").read_bytes())
    ev = evidence.store(pid, "cap.pcapng", src, "upload", "t")
    assert jdir.exists() and Path(ev["path"]).exists()
    client.post(f"/projects/{pid}/delete", data={"confirm": "del-me"}, follow_redirects=False)
    assert not db.q("SELECT id FROM jobs WHERE project_id=?", pid) and not db.q("SELECT id FROM evidence WHERE project_id=?", pid)
    assert not jdir.exists() and not Path(ev["path"]).exists()


# AUD-07: ports nmap scanned and reported only as <extraports> closed are no longer shown open
def test_nmap_rescan_closes_ports_hidden_in_extraports(project, tmp_path):
    def xml(ports_xml):
        return ('<?xml version="1.0"?><nmaprun><scaninfo type="connect" protocol="tcp" numservices="3" services="22,8000-8001"/>'
                '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>' + ports_xml + '</ports></host></nmaprun>')
    open_ = '<port protocol="tcp" portid="{}"><state state="open"/><service name="x"/></port>'
    for i, body in enumerate([open_.format(22) + open_.format(8000), '<extraports state="closed" count="2"/>' + open_.format(22)]):
        d = tmp_path / str(i)
        d.mkdir()
        (d / "nmap.xml").write_text(xml(body))
        nmap.parse_job({"project_id": project, "id": 1000 + i}, d)
    st = {r["port"]: r["state"] for r in db.q("""SELECT s.port, s.state FROM services s JOIN assets a ON a.id=s.asset_id
                                               WHERE a.project_id=?""", project)}
    assert st == {22: "open", 8000: "closed"}


# AUD-08: a password change ends every other session of that user
def test_password_change_ends_other_sessions():
    db.run("INSERT INTO users(username,pw_hash,must_change) VALUES('aud08',?,0)", auth.hash_pw("first-password-1"))
    uid = db.one("SELECT id FROM users WHERE username='aud08'")["id"]
    a, b = auth.login("aud08", "first-password-1", "t"), auth.login("aud08", "first-password-1", "t")
    auth.change_password(uid, "second-password-2", keep=a)
    assert auth.session(a) and not auth.session(b)
    db.run("DELETE FROM users WHERE id=?", uid)


# AUD-09: until the one-time password is changed, state-changing requests are refused
def test_must_change_blocks_state_changes(client):
    uid = db.one("SELECT id FROM users WHERE username='admin'")["id"]
    db.run("UPDATE users SET must_change=1 WHERE id=?", uid)
    try:
        before = db.one("SELECT COUNT(*) n FROM projects")["n"]
        r = client.post("/projects", data={"name": "blocked"}, follow_redirects=False)
        assert r.status_code in (303, 403) and db.one("SELECT COUNT(*) n FROM projects")["n"] == before
        assert client.post("/api/scope/check", json={"target": "127.0.0.1"}).status_code == 403
    finally:
        db.run("UPDATE users SET must_change=0 WHERE id=?", uid)


# AUD-10: a second server on the same data directory is refused (it would mark live jobs 'interrupted')
def test_second_instance_on_same_data_dir_is_refused(tmp_path):
    env = {**os.environ, "KSC_DATA": str(tmp_path), "KSC_PORT": "8790"}
    code = "import ksc.__main__ as m, sys; m.single_instance(); import subprocess; " \
           "r = subprocess.run([sys.executable, '-m', 'ksc'], timeout=20, capture_output=True, text=True); print(r.returncode, r.stdout, r.stderr)"
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=40,
                         cwd=Path(__file__).parent.parent).stdout
    assert out.startswith("1") and "already running" in out


# AUD-11: curl < 7.88 prints %{json} without a leading "certs" key (Ubuntu 22.04 curl 7.81)
def test_webcheck_parses_curl_json_without_certs_key(project, tmp_path):
    (tmp_path / "headers.txt").write_text("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n")
    meta = {"content_type": "text/html", "errormsg": None, "http_code": 200, "remote_ip": "127.0.0.1", "ssl_verify_result": 0}
    (tmp_path / "output.txt").write_text(json.dumps(meta))
    job = _job(project, 980000 + project, "http://127.0.0.1:8099/", tmp_path)
    s = webtools.TOOLS["webcheck"].parse({**job, "tool": "webcheck"}, tmp_path)
    assert s["status_code"] == 200 and s["ip"] == "127.0.0.1"


# AUD-12: integrity check returns to the page it was started from
def test_evidence_verify_returns_to_referring_area(client, tmp_path):
    pid = int(client.post("/projects", data={"name": "ev"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
    src = tmp_path / "c.pcapng"
    src.write_bytes((FIX / "lab.pcapng").read_bytes())
    ev = evidence.store(pid, "c.pcapng", src, "upload", "t")
    r = client.post(f"/evidence/{ev['id']}/verify", headers={"Referer": "http://127.0.0.1:8000/traffic"}, follow_redirects=False)
    assert r.headers["location"] == f"/traffic?verified={ev['id']}"


def test_shutdown_during_pre_exec_check_still_kills_tool():
    """Review finding: a job inside pre() (scope re-check) when shutdown() runs must not start an unwatched tool."""
    jid = runner.submit(None, "test", "t", "-", ["sleep", "61"], pre=lambda: time.sleep(1))
    time.sleep(0.4)
    try:
        runner.shutdown()
        j = _wait(jid)
        time.sleep(1.5)  # let pre() finish while still stopping; resetting earlier would let the job start sleep afterwards
    finally:
        runner._stopping = False
    assert j["status"] == "interrupted"
    assert subprocess.run(["pgrep", "-fx", "sleep 61"], capture_output=True).returncode == 1
