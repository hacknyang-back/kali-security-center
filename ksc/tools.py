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
            path = shutil.which(t["bin"]) if t["bin"] else (t["path"] if t.get("path") and Path(t["path"]).exists() else None)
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
    """Only commands backed by a real Kali/Debian package (or an explicit official command) are offered."""
    return t.get("install") or (f"sudo apt install -y {t['pkg']}" if t.get("pkg") and t.get("env", "kali") in ("kali", "dataset", "hardware", "service") else "")


def installed(tid: str) -> bool:
    return detect().get(tid, {}).get("installed", False)


# What the user can do with a tool in KSC (independent of whether it is installed).
MODES = ("run", "import", "external", "learn")


def mode(t: dict) -> str:
    return t.get("mode") or {"A": "run", "B": "import"}.get(t["grade"], "learn")


def status(t: dict) -> str:
    """installed | missing | windows | service | source | unknown — measured on this host, then by environment."""
    if t.get("installed"):
        return "installed"
    env = t.get("env", "kali")
    if env in ("windows", "service", "source"):
        return env
    return "missing" if t.get("bin") or t.get("path") else "unknown"


def catalog() -> list[dict]:
    """Registry + detection + derived fields; the one source for Tool Center, area pages and Easy Center."""
    det = detect()
    out = []
    for t in registry():
        t = {**t, **det.get(t["id"], {})}
        t.update(mode=mode(t), status=status(t), install_cmd=install_cmd(t))
        out.append(t)
    return out


def for_area(area: str) -> list[dict]:
    """Tools of one area, most hands-on first: what KSC runs or imports, then installed, then the rest (stable within)."""
    rank = {m: i for i, m in enumerate(MODES)}
    return sorted((t for t in catalog() if area in t.get("areas", [])), key=lambda t: (rank[t["mode"]], not t["installed"]))
