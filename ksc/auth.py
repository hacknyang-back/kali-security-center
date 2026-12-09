"""Single admin account, scrypt hashes, DB-backed sessions with per-session CSRF token."""
import hashlib
import hmac
import secrets
import time

from . import db

SESSION_TTL = 12 * 3600
_fails: dict[str, list[float]] = {}


def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${h.hex()}"


def verify_pw(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
        return hmac.compare_digest(calc.hex(), h)
    except ValueError:
        return False


def ensure_admin() -> str | None:
    """Create the admin on first run. Returns the one-time password (never stored in plain text)."""
    if db.one("SELECT id FROM users"):
        return None
    pw = secrets.token_urlsafe(12)
    db.run("INSERT INTO users(username,pw_hash,must_change) VALUES('admin',?,1)", hash_pw(pw))
    return pw


def rate_limited(ip: str) -> bool:
    now = time.time()
    recent = [t for t in _fails.get(ip, []) if now - t < 60]
    _fails[ip] = recent
    return len(recent) >= 5


def login(username: str, pw: str, ip: str) -> str | None:
    u = db.one("SELECT * FROM users WHERE username=?", username)
    if not u or not verify_pw(pw, u["pw_hash"]):
        _fails.setdefault(ip, []).append(time.time())
        db.audit(username[:40], "login_failed", ip)
        return None
    token = secrets.token_urlsafe(32)
    db.run("INSERT INTO sessions(token,user_id,csrf,expires) VALUES(?,?,?,?)",
           token, u["id"], secrets.token_urlsafe(24), time.time() + SESSION_TTL)
    db.audit(username, "login", ip)
    return token


def session(token: str | None):
    if not token:
        return None
    return db.one("""SELECT s.token, s.csrf, u.id AS user_id, u.username, u.must_change
                     FROM sessions s JOIN users u ON u.id=s.user_id
                     WHERE s.token=? AND s.expires>?""", token, time.time())


def logout(token: str):
    db.run("DELETE FROM sessions WHERE token=?", token)


def change_password(user_id: int, new: str, keep: str | None = None):
    """New hash; every other session of the user ends (a stolen session must not outlive the old password)."""
    db.run("UPDATE users SET pw_hash=?, must_change=0 WHERE id=?", hash_pw(new), user_id)
    db.run("DELETE FROM sessions WHERE user_id=? AND token IS NOT ?", user_id, keep)
