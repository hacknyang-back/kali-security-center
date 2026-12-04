import os
import time
from pathlib import Path

from fastapi.testclient import TestClient

from ksc import db, runner
from ksc.app import app


def test_web_process_not_root():
    assert os.geteuid() != 0


def test_requires_login():
    c = TestClient(app)
    assert c.get("/", follow_redirects=False).headers["location"] == "/login"
    assert c.post("/api/nmap/run", json={}).status_code == 401


def test_csrf_required(client):
    tok = client.headers.pop("X-CSRF-Token")
    try:
        assert client.post("/projects", data={"name": "x"}).status_code == 403
    finally:
        client.headers["X-CSRF-Token"] = tok
    assert client.post("/projects", data={"name": "x"}, headers={"Origin": "http://evil"}).status_code == 403


def test_pages_render(client):
    for p in ["/", "/projects", "/assets", "/discovery", "/jobs", "/tools", "/tools/nmap", "/learn", "/learn/port-ssh",
              "/learn/tool-nmap", "/settings", "/about", "/vulns", "/web", "/remediation", "/reports", "/kb", "/crypto", "/learn/vuln-sqli", "/learn/tool-c-grade", "/learn/concept-pubkey", "/account/password"]:
        for lang in ("ko", "en"):
            client.cookies.set("lang", lang)
            r = client.get(p)
            assert r.status_code == 200, p
            assert "Traceback" not in r.text


def test_out_of_scope_run_rejected(client):
    r = client.post("/projects", data={"name": "api"}, follow_redirects=False)
    pid = r.headers["location"].rsplit("/", 1)[1]
    client.cookies.set("project", pid)
    assert client.post("/api/nmap/run", json={"target": "127.0.0.1"}).json()["error"] == "scope.empty_scope"
    client.post(f"/projects/{pid}/scope", data={"value": "127.0.0.1"})
    for bad in ["10.1.1.1", "127.0.0.1;id", "localhost", "127.0.0.0/8"]:
        assert "error" in client.post("/api/nmap/run", json={"target": bad}).json(), bad
    before = db.one("SELECT COUNT(*) n FROM jobs")["n"]
    client.post("/api/nmap/run", json={"target": "10.0.0.1"})
    assert db.one("SELECT COUNT(*) n FROM jobs")["n"] == before


def test_job_engine_timeout_cancel_and_cap(tmp_path):
    db.set_setting("timeout_min", 0.02)  # ~1s
    jid = runner.submit(None, "test", "t", "-", ["sleep", "30"])
    for _ in range(40):
        if db.one("SELECT status FROM jobs WHERE id=?", jid)["status"] not in ("queued", "running"):
            break
        time.sleep(0.25)
    j = db.one("SELECT * FROM jobs WHERE id=?", jid)
    assert j["status"] == "failed" and j["error"] == "timeout"
    db.set_setting("timeout_min", 30)
    jid = runner.submit(None, "test", "t", "-", ["sleep", "30"])
    time.sleep(1)
    assert runner.cancel(jid)
    for _ in range(40):
        if db.one("SELECT status FROM jobs WHERE id=?", jid)["status"] == "cancelled":
            break
        time.sleep(0.25)
    assert db.one("SELECT status FROM jobs WHERE id=?", jid)["status"] == "cancelled"
    jid = runner.submit(None, "test", "t", "-", ["no-such-binary-xyz"])
    time.sleep(1)
    assert db.one("SELECT error FROM jobs WHERE id=?", jid)["error"] == "tool_not_installed"


def test_plain_html_form_with_csrf_field(client):
    """Browsers send the token as a form field; the middleware must not consume the body."""
    tok = client.headers.pop("X-CSRF-Token")
    try:
        r = client.post("/projects", data={"csrf": tok, "name": "form-post"}, follow_redirects=False)
        assert r.status_code == 303 and "/projects/" in r.headers["location"]
    finally:
        client.headers["X-CSRF-Token"] = tok


def test_crypto_labs(client):
    import hashlib
    r = client.post("/api/crypto/hash", json={"text": "password1"}).json()
    assert r["sha256"] == r["sha256_tool"] == hashlib.sha256(b"password1").hexdigest()  # hashlib == real sha256sum
    assert r["scrypt"][0]["hash"] != r["scrypt"][1]["hash"]  # different salts, different results
    r = client.post("/api/crypto/file", files={"f": ("x.pdf", b"%PDF-1.4\n%test\n")}).json()
    assert r["sha256"] == hashlib.sha256(b"%PDF-1.4\n%test\n").hexdigest() and "PDF" in r["magic"]
    assert client.post("/api/crypto/cert", json={"pem": "hello"}).status_code == 400
    pem = (Path(__file__).parent / "fixtures" / "cert.pem").read_text()
    out = client.post("/api/crypto/cert", json={"pem": pem}).json()["out"]
    assert "subject=" in out and "notAfter=" in out
