"""Read-only Kali host status from /proc and iproute2, for the dashboard monitor. No root, no changes."""
import json
import os
import platform
import shutil
import socket
import subprocess
import threading
import time

from . import db

_prev = {}  # last CPU/net counters, so each call reports the rate since the previous call
_lock = threading.Lock()


def _cpu_times():
    out = {}
    with open("/proc/stat") as f:
        for line in f:
            if not line.startswith("cpu"):
                break
            name, *v = line.split()
            v = list(map(int, v))
            idle = v[3] + v[4]  # idle + iowait
            out[name] = (sum(v[:8]), idle)
    return out


def _net():
    out = {}
    with open("/proc/net/dev") as f:
        for line in list(f)[2:]:
            name, data = line.split(":", 1)
            v = data.split()
            out[name.strip()] = (int(v[0]), int(v[8]))
    return out


def _meminfo():
    m = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":")
            m[k] = int(v.split()[0]) * 1024
    return m


def _os_name():
    try:
        with open("/etc/os-release") as f:
            d = dict(line.rstrip().split("=", 1) for line in f if "=" in line)
        return d.get("PRETTY_NAME", "").strip('"')
    except OSError:
        return platform.system()


def _interfaces():
    try:
        r = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=3)
        data = json.loads(r.stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return []
    return [{"name": i["ifname"], "state": i.get("operstate", ""), "mac": i.get("address", ""),
             "addrs": [f"{a['local']}/{a['prefixlen']}" for a in i.get("addr_info", []) if a.get("scope") != "link"]}
            for i in data]


def _cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            return next((ln.split(":", 1)[1].strip() for ln in f if ln.startswith("model name")), "")
    except OSError:
        return ""


def snapshot():
    now = time.monotonic()
    cpu, net = _cpu_times(), _net()
    with _lock:
        if "cpu" not in _prev:  # first call: take a short baseline so the first answer is already a real rate
            _prev.update(cpu=cpu, net=net, t=now)
            time.sleep(0.25)
            now, cpu, net = time.monotonic(), _cpu_times(), _net()
        pc, pn, dt = _prev["cpu"], _prev["net"], max(now - _prev["t"], 1e-3)
        _prev.update(cpu=cpu, net=net, t=now)

    def pct(k):
        tot, idle = cpu[k][0] - pc.get(k, cpu[k])[0], cpu[k][1] - pc.get(k, cpu[k])[1]
        return round(100 * (tot - idle) / tot, 1) if tot > 0 else 0.0

    m = _meminfo()
    mem_used = m["MemTotal"] - m.get("MemAvailable", m["MemFree"])
    disks = []
    for label, path in (("/", "/"), ("KSC data", str(db.DATA_DIR))):
        try:
            u = shutil.disk_usage(path)
            disks.append({"label": label, "path": path, "total": u.total, "used": u.used, "pct": round(100 * u.used / u.total, 1)})
        except OSError:
            pass
    rates = {k: {"rx": max(0, (v[0] - pn.get(k, v)[0]) / dt), "tx": max(0, (v[1] - pn.get(k, v)[1]) / dt), "rx_total": v[0], "tx_total": v[1]}
             for k, v in net.items()}
    ext = [k for k in rates if k != "lo"]
    with open("/proc/uptime") as f:
        uptime = float(f.read().split()[0])
    with open("/proc/loadavg") as f:
        load = f.read().split()[:3]
    ifaces = _interfaces()
    for i in ifaces:
        i.update(rates.get(i["name"], {}))
    return {
        "time": time.time(),
        "cpu": pct("cpu"), "cores": [pct(k) for k in sorted((k for k in cpu if k != "cpu"), key=lambda k: int(k[3:]))],
        "cpu_model": _cpu_model(), "load": load,
        "mem": {"total": m["MemTotal"], "used": mem_used, "pct": round(100 * mem_used / m["MemTotal"], 1),
                "swap_total": m.get("SwapTotal", 0), "swap_used": m.get("SwapTotal", 0) - m.get("SwapFree", 0)},
        "disks": disks,
        "net": {"rx": sum(rates[k]["rx"] for k in ext), "tx": sum(rates[k]["tx"] for k in ext)},
        "ifaces": ifaces,
        "host": socket.gethostname(), "os": _os_name(), "kernel": platform.release(), "arch": platform.machine(),
        "uptime": int(uptime), "procs": sum(1 for d in os.listdir("/proc") if d.isdigit()),
    }
