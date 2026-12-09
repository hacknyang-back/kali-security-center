"""Security Assurance (1.4.2): access control over every registered route, and input-validation regressions."""
import re

import pytest
from fastapi.testclient import TestClient
from starlette.routing import Route

from ksc import app as appmod, db, evidence
from ksc.app import app

PUBLIC = ("/login", "/static", "/favicon.ico")


def _routes():
    out = []
    for r in app.routes:
        if not isinstance(r, Route) or r.path.startswith(PUBLIC):
            continue
        path = re.sub(r"\{[^}]+\}", "1", r.path)
        for m in sorted(r.methods - {"HEAD"}):
            out.append((m, path))
    return out


ROUTES = _routes()


def test_route_inventory_is_complete():
    assert len(ROUTES) >= 55 and ("POST", "/api/1/run") in ROUTES and ("GET", "/trust") in ROUTES


@pytest.mark.parametrize("method,path", ROUTES)
def test_every_route_requires_login(method, path):
    anon = TestClient(app, base_url="http://127.0.0.1:8000")
    r = anon.request(method, path, follow_redirects=False)
    if path.startswith("/api/"):
        assert r.status_code == 401, (method, path, r.status_code)
    else:
        assert r.status_code == 303 and r.headers["location"] == "/login", (method, path, r.status_code)


@pytest.mark.parametrize("method,path", [x for x in ROUTES if x[0] != "GET"])
def test_every_state_change_requires_csrf_and_same_origin(client, method, path):
    tok = client.headers["X-CSRF-Token"]
    no_token = TestClient(app, base_url="http://127.0.0.1:8000", cookies={c.name: c.value for c in client.cookies.jar})  # jar: other tests may leave same-name cookies
    assert no_token.request(method, path, follow_redirects=False).status_code == 403, (method, path)
    wrong = no_token.request(method, path, headers={"X-CSRF-Token": tok + "x"}, follow_redirects=False)
    assert wrong.status_code == 403, (method, path)
    cross = no_token.request(method, path, headers={"X-CSRF-Token": tok, "Origin": "http://evil.example"}, follow_redirects=False)
    assert cross.status_code == 403, (method, path)


@pytest.mark.parametrize("name", [".", "..", "...", "", "/", "../../etc/passwd", "a/../../b", "‮"])
def test_upload_name_stays_a_file_inside_its_own_evidence_folder(project, tmp_path, name):
    src = tmp_path / "in"
    src.write_bytes(b"x")
    ev = evidence.store(project, name, src, "upload", "t")
    p = (db.DATA_DIR / "evidence" / str(ev["id"])).resolve()
    assert ev["path"] and evidence.Path(ev["path"]).resolve().parent == p and evidence.Path(ev["path"]).is_file()


def test_project_delete_never_removes_other_projects_evidence(client, tmp_path):
    keep = int(client.post("/projects", data={"name": "keep"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
    gone = int(client.post("/projects", data={"name": "gone"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
    for pid, name in ((keep, "k.bin"), (gone, ".")):
        src = tmp_path / f"{pid}"
        src.write_bytes(b"x")
        evidence.store(pid, name, src, "upload", "t")
    kept = db.one("SELECT path FROM evidence WHERE project_id=?", keep)["path"]
    client.post(f"/projects/{gone}/delete", data={"confirm": "gone"}, follow_redirects=False)
    assert evidence.Path(kept).exists()


@pytest.mark.parametrize("ref", ["http://127.0.0.1:8000//evil.example/x", "http://127.0.0.1:8000/\\evil.example"])
def test_referer_redirect_stays_on_this_site(client, ref):
    r = client.post("/tools/redetect", headers={"Referer": ref}, follow_redirects=False)
    loc = r.headers["location"]
    assert loc.startswith("/") and not loc.startswith(("//", "/\\"))


def test_safe_next_only_accepts_easy_center_paths():
    for bad in ["//evil.example", "https://evil.example", "/easy\\@evil", "/projects"]:
        assert appmod.easy.safe_next(bad, "/d") == "/d"


def test_project_delete_ignores_store_level_paths_from_old_rows(client, tmp_path):
    """Rows written before 1.4.2 could point a job's out_dir at evidence/ itself (upload named '.')."""
    keep = int(client.post("/projects", data={"name": "keep2"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
    gone = int(client.post("/projects", data={"name": "gone2"}, follow_redirects=False).headers["location"].rsplit("/", 1)[1])
    src = tmp_path / "k"
    src.write_bytes(b"x")
    kept = evidence.store(keep, "k.bin", src, "upload", "t")["path"]
    db.run("INSERT INTO jobs(project_id,tool,status,out_dir) VALUES(?,?,?,?)", gone, "trivy", "failed", str(db.DATA_DIR / "evidence"))
    db.run("INSERT INTO jobs(project_id,tool,status,out_dir) VALUES(?,?,?,?)", gone, "x", "failed", str(db.DATA_DIR))
    client.post(f"/projects/{gone}/delete", data={"confirm": "gone2"}, follow_redirects=False)
    assert evidence.Path(kept).exists() and (db.DATA_DIR / "ksc.db").exists()


@pytest.mark.parametrize("path", ["/login", "/login?e=bad", "/", "/static/app.css", "/api/jobs"])
def test_security_headers_on_every_response_even_before_login(path):
    from fastapi.testclient import TestClient
    r = TestClient(appmod.app).get(path, follow_redirects=False)
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "form-action 'self'" in r.headers["content-security-policy"] and "base-uri 'none'" in r.headers["content-security-policy"]


def test_login_attempts_are_limited_per_ip(client, monkeypatch):
    from ksc import auth
    monkeypatch.setattr(auth, "_fails", {})
    anon = TestClient(app, base_url="http://127.0.0.1:8000")
    codes = [anon.post("/login", data={"username": "admin", "password": "wrong-password"},
                       follow_redirects=False).headers["location"] for _ in range(6)]
    assert codes == ["/login?e=bad"] * 5 + ["/login?e=rate"]
    # while limited even the right password is refused (no oracle for brute force)
    r = anon.post("/login", data={"username": "admin", "password": "a-much-better-password"}, follow_redirects=False)
    assert r.headers["location"] == "/login?e=rate"
