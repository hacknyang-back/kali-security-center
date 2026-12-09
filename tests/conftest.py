import os
import re
import tempfile

os.environ["KSC_DATA"] = tempfile.mkdtemp(prefix="ksc-test-")

import pytest
from fastapi.testclient import TestClient

from ksc import auth, db
from ksc.app import app

db.init()


@pytest.fixture
def project():
    return db.run("INSERT INTO projects(name,created) VALUES('t',0)")


@pytest.fixture(scope="session")
def client():
    db.run("DELETE FROM users")
    pw = auth.ensure_admin()
    c = TestClient(app, base_url="http://127.0.0.1:8000")
    r = c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
    assert r.status_code == 303
    u = db.one("SELECT id FROM users")
    auth.change_password(u["id"], "a-much-better-password", keep=c.cookies.get("ksc_session"))
    html = c.get("/").text
    c.headers["X-CSRF-Token"] = re.search(r'name="csrf" content="([^"]+)"', html).group(1)
    return c
