"""Findings: normalized issues from any tool, deduplicated per project, with a status workflow.

dedup_key = host:port:<kb_id or tool:rule_id> so two tools reporting the same KB issue on the same
endpoint merge into one finding (source_tool lists both).
Re-verification: when a later run of the same tool against the same target no longer reports a finding,
a 'resolved' finding becomes 'reverified'; otherwise a 'not_detected' event is recorded (no silent closure).
"""
import json
import time

from . import db

STATUSES = ["discovered", "suspected", "needs_review", "confirmed", "false_positive", "resolved", "reverified"]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Rule-based findings KSC derives itself. kb = learning card id (9.2 structure).
RULES = {
    "hdr-hsts": ("low", "vuln-missing-headers", {"ko": "HSTS 헤더 없음", "en": "Missing HSTS header"}),
    "hdr-csp": ("low", "vuln-missing-headers", {"ko": "Content-Security-Policy 헤더 없음", "en": "Missing Content-Security-Policy"}),
    "hdr-xfo": ("low", "vuln-missing-headers", {"ko": "클릭재킹 방어 헤더 없음 (X-Frame-Options / frame-ancestors)", "en": "No clickjacking protection (X-Frame-Options / frame-ancestors)"}),
    "hdr-xcto": ("low", "vuln-missing-headers", {"ko": "X-Content-Type-Options: nosniff 없음", "en": "Missing X-Content-Type-Options: nosniff"}),
    "info-server": ("info", "vuln-info-disclosure", {"ko": "Server 헤더에 제품·버전 노출", "en": "Server header discloses product/version"}),
    "info-powered": ("info", "vuln-info-disclosure", {"ko": "X-Powered-By 헤더로 기술 스택 노출", "en": "X-Powered-By header discloses technology"}),
    "cookie-secure": ("medium", "vuln-cookie-flags", {"ko": "HTTPS 쿠키에 Secure 속성 없음", "en": "HTTPS cookie without Secure flag"}),
    "cookie-httponly": ("low", "vuln-cookie-flags", {"ko": "쿠키에 HttpOnly 속성 없음", "en": "Cookie without HttpOnly flag"}),
    "cookie-samesite": ("low", "vuln-cookie-flags", {"ko": "쿠키에 SameSite 속성 없음", "en": "Cookie without SameSite attribute"}),
    "http-plain": ("medium", "vuln-plain-http", {"ko": "평문 HTTP로 콘텐츠 제공 (HTTPS 리다이렉트 없음)", "en": "Content served over plain HTTP (no HTTPS redirect)"}),
    "dir-listing": ("medium", "vuln-dir-listing", {"ko": "디렉터리 리스팅 활성화", "en": "Directory listing enabled"}),
    "tls-cert-invalid": ("medium", "vuln-cert-invalid", {"ko": "TLS 인증서 검증 실패", "en": "TLS certificate verification failed"}),
    "tls-old-protocol": ("medium", "vuln-weak-tls", {"ko": "오래된 SSL/TLS 프로토콜 허용", "en": "Legacy SSL/TLS protocol enabled"}),
    "tls-weak-cipher": ("low", "vuln-weak-tls", {"ko": "약한 암호 스위트 허용", "en": "Weak cipher suites accepted"}),
    "tls-cert-expired": ("medium", "vuln-cert-invalid", {"ko": "만료된 인증서", "en": "Expired certificate"}),
    "tls-self-signed": ("low", "vuln-cert-invalid", {"ko": "자체 서명 인증서", "en": "Self-signed certificate"}),
}


def title(f: dict, lang: str) -> str:
    r = RULES.get(f.get("rule_id") or "")
    return (r[2].get(lang) or r[2]["ko"]) if r else f["title"]


def _asset(project_id, ip, job_id):
    if not ip:
        return None
    a = db.one("SELECT id FROM assets WHERE project_id=? AND ip=?", project_id, ip)
    if a:
        return a["id"]
    now = time.time()
    return db.run("INSERT INTO assets(project_id,ip,first_seen,last_seen,last_job_id) VALUES(?,?,?,?,?)",
                  project_id, ip, now, now, job_id)


def upsert(project_id, job_id, tool, target, host_key, port, rule_id, title, severity, *, ip=None,
           confidence="firm", evidence="", description="", remediation="", cve="", cwe="", cvss="", kb_id="",
           status="discovered") -> str:
    """Insert or refresh a finding; returns its dedup_key."""
    severity = severity if severity in SEV_ORDER else "info"
    key = f"{host_key}:{port or ''}:{kb_id + ':' + rule_id if kb_id else tool + ':' + rule_id}"
    now = time.time()
    f = db.one("SELECT * FROM findings WHERE project_id=? AND dedup_key=?", project_id, key)
    if f:
        tools = sorted(set(f["source_tool"].split(",")) | {tool})
        new_status = f["status"]
        if f["status"] in ("resolved", "reverified"):
            new_status = "needs_review"
            event(f["id"], "regressed", job_id, f"{tool} reported it again")
        db.run("""UPDATE findings SET last_seen=?, job_id=?, evidence=?, source_tool=?, status=?,
                  severity=CASE WHEN ? < (CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END) THEN ? ELSE severity END
                  WHERE id=?""", now, job_id, evidence[:8000], ",".join(tools), new_status,
               SEV_ORDER[severity], severity, f["id"])
        event(f["id"], "seen", job_id, tool)
    else:
        fid = db.run("""INSERT INTO findings(project_id,asset_id,port,target,source_tool,job_id,rule_id,title,severity,
                        confidence,status,cve,cwe,cvss,evidence,description,remediation,kb_id,dedup_key,first_seen,last_seen)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                     project_id, _asset(project_id, ip, job_id), port, target, tool, job_id, rule_id, title[:300],
                     severity, confidence, status, cve, cwe, cvss, evidence[:8000], description[:4000],
                     remediation[:4000], kb_id, key, now, now)
        event(fid, "created", job_id, tool)
    return key


def reconcile(project_id, job_id, tool, target, seen: set):
    """Findings this tool previously reported for this target but did not report now."""
    for f in db.q("SELECT * FROM findings WHERE project_id=? AND target=? AND ','||source_tool||',' LIKE ?",
                  project_id, target, f"%,{tool},%"):
        if f["dedup_key"] in seen:
            continue
        if f["status"] == "resolved":
            db.run("UPDATE findings SET status='reverified', resolved_at=COALESCE(resolved_at, ?) WHERE id=?", time.time(), f["id"])
            event(f["id"], "reverified", job_id, f"{tool} no longer reports it")
        elif f["status"] not in ("reverified", "false_positive"):
            event(f["id"], "not_detected", job_id, f"{tool} did not report it in this run")


def event(fid, kind, job_id=None, detail=""):
    db.run("INSERT INTO finding_events(finding_id,ts,kind,job_id,detail) VALUES(?,?,?,?,?)",
           fid, time.time(), kind, job_id, detail[:500])


def set_status(fid: int, status: str, note: str, actor: str):
    if status not in STATUSES:
        raise ValueError(status)
    f = db.one("SELECT status FROM findings WHERE id=?", fid)
    if not f:
        return
    db.run("UPDATE findings SET status=?, note=?, resolved_at=CASE WHEN ?='resolved' THEN ? ELSE resolved_at END WHERE id=?",
           status, note[:2000], status, time.time(), fid)
    event(fid, "status", None, json.dumps({"from": f["status"], "to": status, "by": actor, "note": note[:300]}, ensure_ascii=False))
