"""Security & Trust: the public, de-identified record of the latest security assurance run (content/trust.json).

The page compares the build that was verified (fingerprint in trust.json) with the build that is running,
so results are never shown as current for code they were not produced on.
Update after a new run: put `python -c "from ksc import trust; print(trust.fingerprint())"` into trust.json.
"""
import hashlib
import json
from datetime import date
from functools import cache
from pathlib import Path

BASE = Path(__file__).parent
DATA = BASE / "content" / "trust.json"
STATUSES = ["PASS", "FAIL", "NOT TESTED", "N/A", "BLOCKED", "RETEST REQUIRED", "DEFERRED", "MITIGATED", "ACCEPTED RISK"]
NOT_RUN = {"NOT TESTED", "N/A", "BLOCKED", "DEFERRED"}  # never counted as executed checks


@cache
def fingerprint() -> str:
    """SHA-256 over the shipped source: every file under ksc/ except trust.json and caches, plus requirements.txt and VERSION."""
    root = BASE.parent
    files = sorted(p for p in BASE.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p != DATA)
    h = hashlib.sha256()
    for p in files + [root / "requirements.txt", root / "VERSION"]:
        h.update(str(p.relative_to(root)).encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


def load() -> dict:
    d = json.loads(DATA.read_text("utf-8"))
    checks = d["checks"] + d["product_checks"]
    d["counts"] = {s: sum(1 for c in checks if c["status"] == s) for s in STATUSES}
    d["executed"] = sum(1 for c in checks if c["status"] not in NOT_RUN)
    d["total"] = len(checks)
    d["open_serious"] = [f for f in d["findings"] if f["severity"] in ("critical", "high") and f["state"] != "fixed"]
    d["age_days"] = (date.today() - date.fromisoformat(d["verified_at"])).days
    return d
