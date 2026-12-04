"""Reports are built only from DB rows (REQUIREMENTS M2). Facts (tool evidence) and analysis (rule/KB text)
are kept in separate fields so every output format can label them."""
import csv
import io
import json
import time

from . import VERSION, content, db, findings, i18n

FIELDS = ["id", "severity", "status", "title", "target", "port", "source_tool", "confidence", "cve", "cwe", "cvss",
          "first_seen", "last_seen", "evidence"]


def data(project_id: int, lang: str) -> dict:
    p = db.one("SELECT * FROM projects WHERE id=?", project_id)
    sc = db.q("SELECT kind, value, exclude, note FROM scope WHERE project_id=? ORDER BY exclude, id", project_id)
    assets = db.q("SELECT * FROM assets WHERE project_id=? AND is_sample=0 ORDER BY ip", project_id)
    for a in assets:
        a["services"] = db.q("SELECT port, proto, name, product, version FROM services WHERE asset_id=? AND state='open' ORDER BY port", a["id"])
    fs = db.q("""SELECT * FROM findings WHERE project_id=? AND is_sample=0
                 ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id""", project_id)
    for f in fs:
        f["title_l"] = findings.title(f, lang)
        card = content.get(f["kb_id"]) if f["kb_id"] else None
        steps = (card or {}).get("steps", {})
        f["analysis"] = {k: i18n.L(steps.get(k), lang) for k in ("understanding", "risk", "remediation", "verification") if steps.get(k)}
        f["events"] = db.q("SELECT ts, kind, job_id, detail FROM finding_events WHERE finding_id=? ORDER BY id", f["id"])
    jobs = db.q("SELECT id, tool, target, display_cmd, status, exit_code, started, finished FROM jobs WHERE project_id=? ORDER BY id", project_id)
    sev = {k: sum(1 for f in fs if f["severity"] == k and f["status"] != "false_positive") for k in findings.SEV_ORDER}
    st = {k: sum(1 for f in fs if f["status"] == k) for k in findings.STATUSES}
    return {"generator": f"Kali Security Center {VERSION}", "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "project": p, "scope": sc, "assets": assets, "findings": fs, "jobs": jobs, "severity": sev, "status": st,
            "open_services": sum(len(a["services"]) for a in assets)}


def to_json(d) -> str:
    return json.dumps(d, ensure_ascii=False, indent=2, default=str)


def to_csv(d) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(FIELDS)
    for f in d["findings"]:
        w.writerow([f["title_l"] if k == "title" else f.get(k, "") for k in FIELDS])
    return buf.getvalue()


def to_md(d, t) -> str:
    p, L = d["project"], []
    L += [f"# {t('rep.title')}: {p['name']}", "", f"_{d['generator']} · {d['generated']}_", "",
          f"## 1. {t('rep.purpose')}", p["purpose"] or "-", "", p["description"] or "", "",
          f"## 2. {t('rep.scope')}", ""]
    L += [f"- {'EXCLUDE ' if s['exclude'] else ''}`{s['value']}` ({s['kind']}) {s['note'] or ''}" for s in d["scope"]]
    L += ["", f"## 3. {t('rep.summary')}", "",
          f"| {t('kpi.assets')} | {t('kpi.services')} | {t('kpi.findings')} | Critical | High | Medium | Low | Info |",
          "|---|---|---|---|---|---|---|---|",
          f"| {len(d['assets'])} | {d['open_services']} | {len(d['findings'])} | " + " | ".join(str(d['severity'][k]) for k in findings.SEV_ORDER) + " |",
          "", f"## 4. {t('rep.assets')}", "", f"| IP | {t('asset.hostname')} | {t('asset.os')} | {t('asset.open_ports')} |", "|---|---|---|---|"]
    L += [f"| {a['ip']} | {a['hostname'] or '-'} | {a['os'] or '-'} | " + ", ".join(f"{s['port']}/{s['proto']} {s['name']} {s['product'] or ''} {s['version'] or ''}".strip() for s in a["services"]) + " |" for a in d["assets"]]
    L += ["", f"## 5. {t('rep.findings')}", "", f"> {t('rep.fact_vs_analysis')}", ""]
    for f in d["findings"]:
        L += [f"### [{f['severity'].upper()}] {f['title_l']}", "",
              f"- {t('job.target')}: `{f['target']}`{' port ' + str(f['port']) if f['port'] else ''}",
              f"- {t('finding.status')}: {t('fs.' + f['status'])} · {t('finding.confidence')}: {t('conf.' + f['confidence'])} · {t('finding.tool')}: {f['source_tool']}"]
        if f["cve"] or f["cwe"] or f["cvss"]:
            L.append(f"- CVE: {f['cve'] or '-'} · CWE: {f['cwe'] or '-'} · CVSS: {f['cvss'] or '-'} ({t('rep.from_tool')})")
        L += ["", f"**{t('rep.fact')}**", "", "```", f["evidence"] or "-", "```", ""]
        if f["analysis"]:
            L += [f"**{t('rep.analysis')}**", ""] + [f"- {t('steps92.' + k)}: {v}" for k, v in f["analysis"].items()] + [""]
        if f["note"]:
            L += [f"_{t('finding.note')}: {f['note']}_", ""]
        verif = [e for e in f["events"] if e["kind"] in ("reverified", "regressed", "not_detected")]
        if verif:
            L += [f"{t('rep.verification')}: " + "; ".join(f"{e['kind']} (job #{e['job_id']})" for e in verif), ""]
    L += [f"## 6. {t('rep.jobs')}", "", f"| # | {t('job.tool')} | {t('cmd.executed')} | {t('job.status')} | {t('job.exit')} |", "|---|---|---|---|---|"]
    L += [f"| {j['id']} | {j['tool']} | `{j['display_cmd']}` | {j['status']} | {j['exit_code'] if j['exit_code'] is not None else '-'} |" for j in d["jobs"]]
    return "\n".join(L) + "\n"
