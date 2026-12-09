"""Write docs/SECURITY_AND_TRUST.md from ksc/content/trust.json, so the public report and the in-app page share one record.

Usage: .venv/bin/python scripts/trust_md.py   (tests/test_trust.py fails if the committed file is out of date)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ksc import trust  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "docs" / "SECURITY_AND_TRUST.md"


def render() -> str:
    d = trust.load()
    ko = lambda o: (o or {}).get("ko", "") if isinstance(o, dict) else (o or "")  # noqa: E731
    tools = lambda c: ", ".join(f"{t['name']} {t['version']}".strip() for t in c["tools"]) or "—"  # noqa: E731
    counts = " · ".join(f"{s} {n}" for s, n in d["counts"].items() if n)
    out = [
        "# 보안 검증 현황 · Security & Trust",
        "",
        "> 이 문서는 `ksc/content/trust.json`에서 생성됩니다(`scripts/trust_md.py`). 앱의 **시스템 → 보안 검증** 화면과 같은 기록입니다.",
        "> 안전을 보증하는 배지가 아니라, 무엇을 어떤 도구로 어디까지 검사했고 무엇을 검증하지 못했는지에 대한 기록입니다.",
        "",
        f"- 제품: **{d['product']} {d['version']}** · 검증일 **{d['verified_at']}** · 기준 커밋 `{d['commit']}`",
        f"- 검증 빌드 지문(SHA-256, `ksc/` 소스 + `requirements.txt` + `VERSION`): `{d['fingerprint']}`",
        f"- 실제 실행한 검사 **{d['executed']} / {d['total']}** (미검사·해당 없음·불가·연기 제외) · 상태별: {counts}",
        f"- 미해결 중대(높음 이상) 위험: **{len(d['open_serious'])}건**",
        f"- 배포 적합성 범위: {ko(d['deploy'])}",
        "",
        "직접 확인: 실행 중인 KSC의 지문은 `.venv/bin/python -c \"from ksc import trust; print(trust.fingerprint())\"`로 계산합니다. "
        "위 지문과 다르면 이 기록은 그 빌드에 그대로 적용되지 않습니다(앱 화면에도 경고가 표시됩니다).",
        "",
    ]
    for title, items in (("공통 보안 검사 10개 분야", d["checks"]), ("Scout(KSC) 특화 검증", d["product_checks"])):
        out += [f"## {title}", "", "| 검사 | 도구 | 결과 | 검증일 |", "| --- | --- | --- | --- |"]
        out += [f"| {ko(c['name'])} | {tools(c)} | **{c['status']}** | {c['date'] or '—'} |" for c in items]
        out.append("")
        for c in items:
            out += [f"### {ko(c['name'])} — {c['status']}", "",
                    f"- 무엇을 검사했나: {ko(c['scope'])}",
                    f"- 실제 결과: {ko(c['result'])}",
                    f"- 발견한 문제: {ko(c['issues']) or '없음'}",
                    f"- 수정과 재검사: {ko(c['fix']) or '없음'}",
                    f"- 아직 검증하지 못한 것: {ko(c['untested']) or '없음'}"]
            refs = [f"[{t['name']}]({t['url']})" for t in c["tools"] if t.get("url")]
            out += ([f"- 도구 공식 자료: {', '.join(refs)}"] if refs else []) + [""]
    out += ["## 발견 사항과 보완 이력", "",
            "공격 절차·인증정보·내부 경로는 공개하지 않습니다.", "",
            "| ID | 유형 | 위험도 | 위험 | 수정 | 재검사 | 남은 제한 |", "| --- | --- | --- | --- | --- | --- | --- |"]
    out += [f"| {f['id']} | {ko(f['type'])} | {f['severity']} | {ko(f['risk'])} | {f['fixed_in'] or f.get('state_status', '')} | {f['retest']} | {ko(f['limits']) or '—'} |"
            for f in d["findings"]]
    out += ["", "## 알려진 한계와 미검증 항목", ""] + [f"- {ko(x)}" for x in d["limits"]]
    out += ["", "상태 정의: PASS(정의된 범위에서 기준 충족) · FAIL · NOT TESTED(수행 안 함) · N/A · BLOCKED(환경 문제로 불가) · "
            "RETEST REQUIRED · DEFERRED · MITIGATED(대체 방어 효과 확인) · ACCEPTED RISK(평가 후 수용, 통과 아님)", ""]
    return "\n".join(out)


if __name__ == "__main__":
    OUT.write_text(render(), "utf-8")
    print(f"written {OUT.relative_to(OUT.parent.parent)}")
