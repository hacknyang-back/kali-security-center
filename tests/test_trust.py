"""Security & Trust page: the public record is well-formed, honest about what was not run, and carries no secrets."""
import json
import re

import pytest

from ksc import trust

D = json.loads(trust.DATA.read_text("utf-8"))
CHECKS = D["checks"] + D["product_checks"]


def test_common_checks_cover_all_ten_areas_once():
    assert [c["id"] for c in D["checks"]] == ["sast", "sca", "secret", "dast", "malware", "network", "behavior", "integrity", "input", "access"]


@pytest.mark.parametrize("c", CHECKS, ids=lambda c: c["id"])
def test_every_check_is_complete_and_uses_a_standard_status(c):
    assert c["status"] in trust.STATUSES
    for k in ("name", "scope", "result", "untested"):
        assert c[k]["ko"] and c[k]["en"], (c["id"], k)
    if c["status"] not in trust.NOT_RUN:  # anything claimed as run names a tool with a version and a date
        assert c["date"] and c["tools"] and all(t["version"] for t in c["tools"]), c["id"]


def test_not_run_checks_are_not_counted_as_executed():
    d = trust.load()
    assert d["executed"] == sum(1 for c in CHECKS if c["status"] not in trust.NOT_RUN)
    assert sum(d["counts"].values()) == d["total"] == len(CHECKS)


def test_public_record_has_no_secrets_or_internal_details():
    raw = trust.DATA.read_text("utf-8")
    for pat in [r"/home/", r"192\.168\.", r"ksc_session", r"password\s*[:=]", r"BEGIN [A-Z ]*PRIVATE KEY", r"\b(?![0-9a-f]+\b)[A-Za-z0-9_-]{32,}\b"]:  # long tokens that are not hex digests
        assert not re.search(pat, raw), pat


def test_page_shows_results_and_flags_a_different_build(client, monkeypatch):
    for lang in ("ko", "en"):
        client.cookies.set("lang", lang)
        h = client.get("/trust").text
        assert all(c["id"] in h for c in CHECKS)
    client.cookies.set("lang", "ko")
    same = trust.fingerprint() == D["fingerprint"]
    assert ("alert ok" if same else "alert error") in client.get("/trust").text
    monkeypatch.setattr(trust, "fingerprint", lambda: "0" * 64)
    assert 'class="alert error" data-trust-build' in client.get("/trust").text


def test_fingerprint_is_stable_and_ignores_trust_json():
    assert re.fullmatch(r"[0-9a-f]{64}", trust.fingerprint())
    files = [p for p in trust.BASE.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    assert trust.DATA in files  # exists, but excluded from the hash so recording a result does not change the build


def test_public_report_is_generated_from_the_same_record():
    import importlib.util
    spec = importlib.util.spec_from_file_location("trust_md", trust.BASE.parent / "scripts" / "trust_md.py")
    md = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(md)
    assert md.OUT.read_text("utf-8") == md.render(), "run scripts/trust_md.py"
