"""Authorized-scope validation. Default deny: every target must be proven inside the project's scope.

Rules (REQUIREMENTS 14.2):
- entries: ip, cidr, host, url (+ exclude flag)
- hostnames are resolved right before execution; every resolved IP must be in scope, and the tool
  receives the verified IP (DNS rebinding defence). Host entries pin their IPs at registration.
- public ranges need an explicit ownership/authorization acknowledgement.
"""
import ipaddress
import json
import re
import socket
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import db

HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
URL_PATH_RE = re.compile(r"^[A-Za-z0-9/._~%!$&'()*+,;=:@?-]*$")
MAX_PREFIX = {4: 22, 6: 120}  # largest network a single job may scan


class ScopeError(ValueError):
    pass


@dataclass
class Target:
    kind: str                 # ip | cidr | url
    value: str                # what the tool receives (verified IP / CIDR / URL)
    display: str              # what the user typed
    ips: list = field(default_factory=list)
    host: str = ""            # URL host as typed (for Host header / SNI)
    port: int = 0
    scheme: str = ""
    excludes: list = field(default_factory=list)


def _ip(raw: str):
    if "%" in raw:
        raise ScopeError("zone_id")
    a = ipaddress.ip_address(raw)
    return a.ipv4_mapped or a if a.version == 6 else a


def _valid_host(h: str) -> bool:
    return bool(HOST_RE.match(h)) and not h.rsplit(".", 1)[-1].isdigit()


def is_public(net) -> bool:
    return not (net.is_private or net.is_loopback or net.is_link_local)


def resolve(host: str) -> list:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ScopeError("resolve_failed")
    return sorted({_ip(i[4][0]) for i in infos}, key=lambda a: (a.version, a))


def parse_entry(raw: str):
    """-> (kind, normalized value, network-or-None). Raises ScopeError on anything unexpected."""
    raw = raw.strip()
    if not raw or len(raw) > 300 or any(c.isspace() for c in raw):
        raise ScopeError("invalid")
    if raw.startswith(("http://", "https://")):
        u = _split_url(raw)
        return "url", f"{u[0]}://{u[1]}:{u[2]}", None
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise ScopeError("invalid")
        return "cidr", str(net), net
    try:
        a = _ip(raw)
        return "ip", str(a), ipaddress.ip_network(a)
    except ValueError:
        pass
    if _valid_host(raw):
        return "host", raw.lower(), None
    raise ScopeError("invalid")


def _split_url(raw: str):
    try:
        p = urlsplit(raw)
        port = p.port
    except ValueError:
        raise ScopeError("invalid_url")
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
        raise ScopeError("invalid_url")
    host = p.hostname.lower()
    try:
        _ip(host)
    except ValueError:
        if not _valid_host(host):
            raise ScopeError("invalid_url")
    path = p.path + (("?" + p.query) if p.query else "")
    if not URL_PATH_RE.match(path) or p.fragment:
        raise ScopeError("invalid_url")
    return p.scheme, host, port or (443 if p.scheme == "https" else 80), path or "/"


def add_entry(project_id: int, raw: str, exclude=False, public_ack=False, note=""):
    kind, value, net = parse_entry(raw)
    pinned = []
    if kind in ("host", "url"):
        host = value if kind == "host" else value.split("://")[1].rsplit(":", 1)[0]
        try:
            pinned = [str(a) for a in resolve(host)] if not _is_ip(host) else [host]
        except ScopeError:
            if not exclude:
                raise
        nets = [ipaddress.ip_network(p) for p in pinned]
    else:
        nets = [net]
    if not exclude and any(is_public(n) for n in nets) and not public_ack:
        raise ScopeError("public_ack_required")
    if kind == "cidr" and not exclude and net.prefixlen < (8 if net.version == 4 else 64):
        raise ScopeError("too_large")
    if db.one("SELECT id FROM scope WHERE project_id=? AND value=? AND exclude=?", project_id, value, int(exclude)):
        raise ScopeError("duplicate")
    return db.run("INSERT INTO scope(project_id,kind,value,exclude,pinned,note,created) VALUES(?,?,?,?,?,?,?)",
                  project_id, kind, value, int(exclude), json.dumps(pinned), note[:200], time.time())


def _is_ip(s):
    try:
        _ip(s)
        return True
    except ValueError:
        return False


def _load(project_id):
    """-> allow nets (ip/cidr/host entries), deny nets, registered hostnames, URL origins {(scheme, host, port): pinned nets}.
    A URL entry authorizes only its own origin, never the whole host (REQUIREMENTS 14.2: scheme·host·port)."""
    rows = db.q("SELECT * FROM scope WHERE project_id=?", project_id)
    allow_nets, deny_nets, hosts, origins = [], [], set(), {}
    for r in rows:
        pinned = [ipaddress.ip_network(p) for p in json.loads(r["pinned"] or "[]")]
        nets = [ipaddress.ip_network(r["value"])] if r["kind"] in ("ip", "cidr") else pinned
        if r["exclude"]:
            deny_nets += nets
            continue
        if r["kind"] == "url":
            sch, rest = r["value"].split("://")
            host, port = rest.rsplit(":", 1)
            origins[(sch, host, int(port))] = nets
            hosts.add(host)
            continue
        allow_nets += nets
        if r["kind"] == "host":
            hosts.add(r["value"])
    return allow_nets, deny_nets, hosts, origins


def _check_ip(a, allow, deny):
    if any(a in n for n in deny if n.version == a.version):
        raise ScopeError("excluded")
    if not any(a in n for n in allow if n.version == a.version):
        raise ScopeError("out_of_scope")


def check(project_id: int, raw: str, want="host") -> Target:
    """Validate a job target. want='host' accepts ip/cidr/hostname, want='url' accepts http(s) URLs."""
    raw = (raw or "").strip()
    allow, deny, hosts, origins = _load(project_id)
    if not allow and not origins:
        raise ScopeError("empty_scope")
    if not raw or raw.startswith("-") or any(c.isspace() for c in raw) or len(raw) > 300:
        raise ScopeError("invalid")

    if want == "url":
        scheme, host, port, path = _split_url(raw)
        # IP/CIDR/host entries cover every port; a URL entry adds only its own scheme+host+port
        ips = _host_ips(host, hosts, allow + origins.get((scheme, host, port), []), deny)
        url = f"{scheme}://{host}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}") + path
        return Target("url", url, raw, [str(i) for i in ips], host, port, scheme)

    if not allow:
        raise ScopeError("out_of_scope")  # only URL origins are authorized: no host-level (port scan) targets
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise ScopeError("invalid")
        if net.prefixlen < MAX_PREFIX[net.version]:
            raise ScopeError("too_large")
        if not any(net.version == n.version and net.subnet_of(n) for n in allow):
            raise ScopeError("out_of_scope")
        if any(n.version == net.version and net.subnet_of(n) for n in deny):
            raise ScopeError("excluded")
        ex = [str(n) for n in deny if n.version == net.version and n.overlaps(net)]
        return Target("cidr", str(net), raw, excludes=ex)

    ips = _host_ips(raw, hosts, allow, deny)
    return Target("ip", str(ips[0]), raw, [str(i) for i in ips])


def _host_ips(host, hosts, allow, deny):
    if _is_ip(host):
        a = _ip(host)
        _check_ip(a, allow, deny)
        return [a]
    if not _valid_host(host):
        raise ScopeError("invalid")
    if host.lower() not in hosts:
        raise ScopeError("host_not_registered")
    ips = resolve(host)
    for a in ips:  # every address must be in scope, otherwise a DNS change could redirect the scan
        _check_ip(a, allow, deny)
    return ips
