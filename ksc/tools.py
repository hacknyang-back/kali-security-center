"""Tool registry (content/tools.json) + real installation/version detection."""
import json
import shutil
import subprocess
import time
from pathlib import Path

CONTENT = Path(__file__).parent / "content"
_cache = {"ts": 0, "data": {}}


def registry() -> list[dict]:
    return json.loads((CONTENT / "tools.json").read_text())


def _version(pkg: str) -> str:
    if not pkg:
        return ""
    try:
        r = subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True, timeout=5)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def nmap_raw_capable() -> bool:
    """Kali ships nmap with cap_net_raw on /usr/lib/nmap/nmap, so SYN/OS scans work without root."""
    try:
        r = subprocess.run(["getcap", "/usr/lib/nmap/nmap"], capture_output=True, text=True, timeout=5)
        return "cap_net_raw" in r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return False


def detect(force=False) -> dict:
    if force or time.time() - _cache["ts"] > 300:
        data = {}
        for t in registry():
            path = shutil.which(t["bin"]) if t["bin"] else None
            data[t["id"]] = {"installed": bool(path), "path": path or "",
                             "version": _version(t["pkg"]) if path else ""}
        _cache.update(ts=time.time(), data=data)
    return _cache["data"]


def get(tid: str) -> dict | None:
    t = next((t for t in registry() if t["id"] == tid), None)
    if t:
        t = {**t, **detect().get(tid, {})}
    return t


def install_cmd(t: dict) -> str:
    return t.get("install") or (f"sudo apt install -y {t['pkg']}" if t.get("pkg") else "")


def installed(tid: str) -> bool:
    return detect().get(tid, {}).get("installed", False)
