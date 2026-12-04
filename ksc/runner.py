"""Job engine: argv-only execution (no shell), process-group kill on cancel/timeout,
output size cap, concurrency limit, full history in the jobs table."""
import json
import os
import shlex
import signal
import subprocess
import threading
import time
import traceback
from pathlib import Path

from . import db

PARSERS = {}           # tool -> callable(job: dict, out_dir: Path) -> dict summary
_procs: dict[int, subprocess.Popen] = {}
_cancelled: set[int] = set()
_lock = threading.Lock()
_sem = None


def limits():
    return {"max_concurrent": db.get_setting("max_concurrent", 2),
            "timeout_min": db.get_setting("timeout_min", 30),
            "max_output_mb": db.get_setting("max_output_mb", 50)}


def display(argv: list[str]) -> str:
    """The on-screen command is always derived from the exact argv that runs."""
    return shlex.join(argv)


def recover():
    """Jobs left running by a previous process cannot be resumed."""
    db.run("UPDATE jobs SET status='interrupted', finished=? WHERE status IN ('queued','running')", time.time())


def submit(project_id, tool, action, target, argv, options=None, helper="", out_dir=None, pre=None) -> int:
    global _sem
    if _sem is None:
        _sem = threading.BoundedSemaphore(limits()["max_concurrent"])
    jid = db.run("""INSERT INTO jobs(project_id,tool,action,target,argv,display_cmd,options,status,created,helper)
                    VALUES(?,?,?,?,?,?,?,'queued',?,?)""",
                 project_id, tool, action, target, json.dumps(argv), display(argv),
                 json.dumps(options or {}), time.time(), helper)
    out = Path(out_dir) if out_dir else job_dir(jid)
    out.mkdir(parents=True, exist_ok=True)
    db.run("UPDATE jobs SET out_dir=? WHERE id=?", str(out), jid)
    threading.Thread(target=_run, args=(jid, argv, out, pre), daemon=True).start()
    return jid


def job_dir(jid: int) -> Path:
    return db.DATA_DIR / "jobs" / str(jid)


def _run(jid, argv, out: Path, pre):
    with _sem:
        if jid in _cancelled:
            db.run("UPDATE jobs SET status='cancelled', finished=? WHERE id=?", time.time(), jid)
            return
        lim = limits()
        log = out / "output.txt"
        start = time.time()
        db.run("UPDATE jobs SET status='running', started=? WHERE id=?", start, jid)
        status, code, err = "failed", None, None
        try:
            if pre:
                pre()  # last-moment re-validation (e.g. DNS re-resolution) right before exec
            with open(log, "wb") as fh:
                p = subprocess.Popen(argv, stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                     cwd=out, start_new_session=True, env=_env())
                with _lock:
                    _procs[jid] = p
                while p.poll() is None:
                    time.sleep(0.5)
                    if time.time() - start > lim["timeout_min"] * 60:
                        err = "timeout"
                        _kill(p)
                    elif log.stat().st_size > lim["max_output_mb"] * 1024 * 1024:
                        err = "output_limit"
                        _kill(p)
                code = p.returncode
            if jid in _cancelled:
                status = "cancelled"
            elif err:
                status = "failed"
            else:
                status = "success" if code == 0 else "failed"
        except FileNotFoundError:
            err = "tool_not_installed"
        except Exception as e:  # the job row must always reach a final state
            err = f"{type(e).__name__}: {e}"
        finally:
            with _lock:
                _procs.pop(jid, None)
        summary = None
        job = db.one("SELECT * FROM jobs WHERE id=?", jid)
        if status in ("success", "failed") and job["tool"] in PARSERS and err is None:
            try:
                summary = PARSERS[job["tool"]](job, out)
                if summary and summary.get("status_override"):
                    status = summary.pop("status_override")
            except Exception:
                err = "parse_error: " + traceback.format_exc(limit=2)[-500:]
        db.run("UPDATE jobs SET status=?, exit_code=?, finished=?, error=?, summary=? WHERE id=?",
               status, code, time.time(), err, json.dumps(summary) if summary else None, jid)


def _env():
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "USER", "TERM")
    return {k: os.environ[k] for k in keep if k in os.environ}


def _kill(p: subprocess.Popen):
    try:
        os.killpg(p.pid, signal.SIGTERM)
        for _ in range(10):
            if p.poll() is not None:
                return
            time.sleep(0.3)
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def cancel(jid: int) -> bool:
    _cancelled.add(jid)
    with _lock:
        p = _procs.get(jid)
    if p:
        threading.Thread(target=_kill, args=(p,), daemon=True).start()
        return True
    return bool(db.one("SELECT id FROM jobs WHERE id=? AND status='queued'", jid))


def tail(jid: int, offset: int = 0, limit: int = 64 * 1024):
    job = db.one("SELECT out_dir FROM jobs WHERE id=?", jid)
    if not job or not job["out_dir"]:
        return "", offset
    f = Path(job["out_dir"]) / "output.txt"
    if not f.exists():
        return "", offset
    with open(f, "rb") as fh:
        fh.seek(offset)
        data = fh.read(limit)
    return data.decode("utf-8", "replace"), offset + len(data)
