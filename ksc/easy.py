"""Easy Center: guided labs (content/easy.json) assembled from existing engine pieces; progress per project."""
import ipaddress
import json
import time
from pathlib import Path

from . import db, scope, sysinfo

SCENARIOS = json.loads((Path(__file__).parent / "content" / "easy.json").read_text())
BY_ID = {s["id"]: s for s in SCENARIOS}
# open port -> scenario worth trying next (services step); HTTP on any port is matched by service name
NEXT_BY_PORT = {88: "ad", 389: "ad", 636: "ad", 445: "ad", 3268: "ad"}


def service_hints(svcs: list[dict], port_card, get_card) -> list[dict]:
    """Attach the learning card and the next scenario to each open service."""
    for sv in svcs:
        web = "http" in (sv["name"] or "") or sv["port"] in (80, 443, 8080, 8443)
        sv["card"] = port_card(sv["port"]) or (get_card("port-https" if "ssl" in (sv["name"] or "") or "https" in (sv["name"] or "") else "port-http") if web else None)
        sv["next"] = "web" if web else NEXT_BY_PORT.get(sv["port"])
    return svcs


def progress(pid: int, sid: str) -> dict:
    r = db.one("SELECT step, data FROM easy_progress WHERE project_id=? AND scenario=?", pid, sid) if pid else None
    d = json.loads(r["data"]) if r else {}
    d.setdefault("jobs", {})
    d.setdefault("done", [])
    d["step"] = r["step"] if r else 0
    return d


def save(pid: int, sid: str, prog: dict):
    data = json.dumps({k: v for k, v in prog.items() if k != "step"})
    db.run("""INSERT INTO easy_progress(project_id, scenario, step, data, updated) VALUES(?,?,?,?,?)
              ON CONFLICT(project_id, scenario) DO UPDATE SET step=excluded.step, data=excluded.data, updated=excluded.updated""",
           pid, sid, prog["step"], data, time.time())


def all_progress(pid: int) -> dict:
    return {r["scenario"]: {"step": r["step"], **json.loads(r["data"])}
            for r in db.q("SELECT scenario, step, data FROM easy_progress WHERE project_id=?", pid)} if pid else {}


def lab_networks() -> list[str]:
    """Private IPv4 networks this Kali is attached to: one-click scope suggestions. Public ranges are never offered."""
    out = []
    for i in sysinfo.snapshot()["ifaces"]:
        for a in i["addrs"]:
            n = ipaddress.ip_interface(a).network
            if n.version == 4 and n.is_private and not n.is_loopback and not n.is_link_local and n.prefixlen >= scope.MAX_PREFIX[4]:
                out.append(str(n))
    return list(dict.fromkeys(out))


def safe_next(nxt: str, default: str) -> str:
    """Only same-app Easy Center paths are accepted as a post-action redirect."""
    return nxt if nxt.startswith("/easy") and "//" not in nxt and "\\" not in nxt else default


def in_network(assets: list[dict], net: str | None) -> list[dict]:
    """Nodes inside the network chosen earlier in this lab (all nodes when none was chosen)."""
    try:
        n = ipaddress.ip_network(net, strict=False) if net else None
    except ValueError:
        n = None
    return [a for a in assets if not n or ipaddress.ip_address(a["ip"]) in n][:60]
