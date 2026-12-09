"""Browser check (REQUIREMENTS 15.1): drive a running KSC with Playwright + system Chromium.

Usage: KSC_URL=http://127.0.0.1:8010 KSC_PASS=... [KSC_INIT_PASS=...] .venv/bin/python scripts/ui_check.py [outdir]
- If KSC_INIT_PASS is set, performs the first-login password change to KSC_PASS.
- Creates a project scoped to 127.0.0.1 (if missing), runs a real nmap scan, then screenshots
  every main page in ko/en x dark/light and fails on console errors or HTTP errors.
"""
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = os.environ.get("KSC_URL", "http://127.0.0.1:8000")
PW = os.environ["KSC_PASS"]
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "screenshots")
OUT.mkdir(parents=True, exist_ok=True)
PAGES = ["/", "/projects", "/assets", "/discovery", "/jobs", "/tools", "/tools/nmap", "/learn", "/learn/port-ssh",
         "/learn/tool-nmap", "/learn/concept-hash", "/settings", "/trust", "/about", "/vulns", "/web", "/remediation", "/reports", "/kb", "/crypto",
         "/learn/vuln-cookie-flags", "/learn/concept-tls", "/learn/concept-dns",
         "/system", "/ad", "/traffic", "/wireless", "/threat", "/container", "/forensics",
         "/easy", "/easy/network", "/easy/network?step=1", "/easy/web?step=2", "/easy/packet?step=0", "/easy/crypto?step=0",
         "/easy/forensics?step=1", "/easy/vuln?step=4", "/easy/ad?step=0", "/easy/network?step=5", "/tools/nuclei",
         "/tools?area=crypto", "/tools?mode=external&status=missing", "/tools?q=zzzz", "/tools/rockyou", "/tools/pingcastle", "/tools/volatility3",
         "/tools/compare/nmap-netdiscover", "/tools/compare/burp-zap", "/learn/concept-ip"]

OPEN_JS = "document.querySelectorAll('details.rt-more').forEach(d => d.open = true)"

# Layout defects a person would see: content spilling out of its card, and text squeezed into a 1-2 character column.
LAYOUT_JS = """() => {
  const bad = [];
  const skip = el => el.closest('.table-wrap, pre, .cmd, svg, .stepper, details:not([open]), .rt-featured');
  for (const card of document.querySelectorAll('.card')) {
    const r = card.getBoundingClientRect();
    for (const el of card.querySelectorAll('*')) {
      if (skip(el) || !el.getClientRects().length) continue;
      const e = el.getBoundingClientRect();
      if (e.width && e.right > r.right + 2) { bad.push('spills out of card: ' + (el.className || el.tagName) + ' ' + (el.textContent || '').trim().slice(0, 40)); break; }
    }
  }
  for (const el of document.querySelectorAll('li, td, th, p, span, h2, h3, dd')) {
    const tx = (el.textContent || '').trim();
    if (tx.length < 8 || el.closest('svg') || !el.getClientRects().length) continue;
    const e = el.getBoundingClientRect();
    if (e.width > 0 && e.width < 34 && e.height > 70) bad.push('vertical text: ' + tx.slice(0, 40));
  }
  return [...new Set(bad)].slice(0, 5);
}"""
errors = []


def run_tool(pg, page, tid, target, timeout=900_000):
    pg.goto(URL + page)
    f = pg.locator(f"form[data-tool-form={tid}]")
    f.locator("input[name=target]").fill(target)
    f.locator("[data-cmd-preview]", has_text=target.split("//")[1].split("/")[0].split(":")[0]).wait_for()
    shown = f.locator("[data-cmd-preview]").inner_text().strip()
    f.locator("[data-run]").click()
    pg.wait_for_url("**/jobs/*")
    pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=timeout)
    pg.wait_for_timeout(2500)  # the page reloads itself on job completion
    pg.goto(pg.url)
    assert pg.inner_text(".cmd code").strip() == shown, f"{tid}: preview != executed"
    status = pg.inner_text("[data-job-status]")
    print(f"  {tid:9} {target:28} -> {pg.url.rsplit('/', 1)[1]:>4} {status}", flush=True)
    return pg.url


def m2_flow(pg):
    """Real M2 runs against local lab targets, then a fix + re-verification cycle."""
    http, https = os.environ["KSC_LAB_HTTP"], os.environ["KSC_LAB_HTTPS"]
    pg.goto(URL + "/projects")
    pid = pg.locator("a", has_text="Localhost lab").first.get_attribute("href").rsplit("/", 1)[1]
    print("M2 runs:")
    run_tool(pg, "/web", "webcheck", http)
    run_tool(pg, "/web", "webcheck", https)
    run_tool(pg, "/web", "sslscan", https)
    run_tool(pg, "/web", "whatweb", http)
    run_tool(pg, "/vulns", "nikto", http)
    if not os.environ.get("KSC_SKIP_NUCLEI"):  # ~8 min against a local target
        run_tool(pg, "/vulns", "nuclei", http)
    pg.goto(URL + "/vulns?tool=webcheck&q=" + https.split("//")[1].rstrip("/"))
    pg.screenshot(path=OUT / "vulns-findings.png", full_page=True)
    # resolve the HttpOnly finding on the https lab app, then re-scan after the lab app is "fixed"
    pg.goto(URL + "/vulns?q=HttpOnly")
    pg.locator("a[href^='/findings/']").first.click()
    pg.select_option("#st", "resolved"); pg.fill("#nt", "Set HttpOnly/Secure/SameSite on session cookie")
    pg.click("form[action$='/status'] .btn.primary")
    fid = pg.url.rsplit("/", 1)[1]
    if os.environ.get("KSC_LAB_FIX"):
        os.system(os.environ["KSC_LAB_FIX"])
        run_tool(pg, "/web", "webcheck", https)
        pg.goto(URL + f"/findings/{fid}")
        st = pg.inner_text(".kv dd .badge")
        print("  re-verification status:", st)
        assert "재검증" in st or "Re-verified" in st, "finding was not re-verified"
        pg.screenshot(path=OUT / "finding-reverified.png", full_page=True)
    pg.goto(URL + "/remediation"); pg.screenshot(path=OUT / "remediation.png", full_page=True)
    pg.goto(URL + "/web"); pg.screenshot(path=OUT / "web-results.png", full_page=True)
    for fmt in ("md", "json", "csv"):
        r = pg.request.get(URL + f"/reports/{pid}/report.{fmt}")
        assert r.ok and len(r.body()) > 200, fmt
        (OUT / f"report.{fmt}").write_bytes(r.body())
    pg.goto(URL + f"/reports/{pid}/report.html"); pg.screenshot(path=OUT / "report.png", full_page=True)


def m4_flow(pg):
    """Real M4 runs: live capture of in-scope traffic, PCAP/evidence analysis, and every result import."""
    import subprocess, threading
    fx = Path(__file__).parent.parent / "tests" / "fixtures"
    print("M4 runs:")
    pg.goto(URL + "/traffic")
    f = pg.locator("form[data-tool-form=dumpcap]")
    f.locator("input[name=target]").fill("127.0.0.1")
    f.locator("select[name=iface]").select_option("lo"); f.locator("select[name=duration]").select_option("10")
    f.locator("[data-cmd-preview]", has_text="host 127.0.0.1").wait_for()
    shown = f.locator("[data-cmd-preview]").inner_text().strip()
    # generate in-scope traffic while capturing: plaintext HTTP to the lab server
    threading.Timer(3, lambda: [subprocess.run(["curl", "-s", "-o", "/dev/null", os.environ.get("KSC_LAB_HTTP", "http://127.0.0.1:8099/")]) for _ in range(3)]).start()
    f.locator("[data-run]").click(); pg.wait_for_url("**/jobs/*")
    pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=60_000); pg.wait_for_timeout(2500); pg.goto(pg.url)
    assert pg.inner_text(".cmd code").strip() == shown, "capture: preview != executed"
    print("  dumpcap  ->", pg.url.rsplit("/", 1)[1], pg.inner_text("[data-job-status]"))
    pg.click("a[href^='/jobs/'] >> text=tshark"); pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=60_000)
    pg.wait_for_timeout(2500); pg.goto(pg.url); pg.screenshot(path=OUT / "m4-capture-analysis.png", full_page=True)
    print("  tshark   ->", pg.url.rsplit("/", 1)[1], pg.inner_text("[data-job-status]"))
    for page, kind, file in [("/traffic", "pcap", fx / "lab.pcapng"), ("/forensics", "forensics", Path(__file__).parent.parent / "ksc/static/img/logo.svg"),
                             ("/vulns", "openvas", fx / "import/openvas.xml"), ("/threat", "suricata", fx / "import/eve.json"),
                             ("/ad", "pingcastle", fx / "import/pingcastle.xml"), ("/container", "trivy", fx / "import/trivy.json"),
                             ("/container", "checkov", fx / "import/checkov.json"), ("/system", "lynis", fx / "import/lynis-report.dat"),
                             ("/wireless", "airodump", fx / "import/airodump.csv")]:
        pg.goto(URL + page)
        form = pg.locator(f"form[data-upload={kind}]")
        form.locator("input[type=file]").set_input_files(str(file))
        form.locator("button.primary").click(); pg.wait_for_url("**/jobs/*")
        pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=60_000); pg.wait_for_timeout(1500); pg.goto(pg.url)
        st = pg.inner_text("[data-job-status]")
        print(f"  {kind:9} -> {pg.url.rsplit('/', 1)[1]:>4} {st}", flush=True)
        assert "실패" not in st and "Failed" not in st, kind
        pg.goto(URL + page); pg.screenshot(path=OUT / f"m4-{page.strip('/')}-{kind}.png", full_page=True)
    pg.goto(URL + "/forensics"); pg.locator("form[action$='/verify'] button").first.click()
    assert "일치" in pg.inner_text("[data-verify-result]") or "matches" in pg.inner_text("[data-verify-result]"), "integrity re-check"


def ux_flow(pg):
    """1.4 shell/component behaviour through the real UI: confirm dialog, data grid, toasts, rail, mobile nav."""
    print("UX checks:")
    # confirm dialog: cancel keeps the scope entry, confirm deletes it
    pg.goto(URL + "/projects")
    pg.locator("a", has_text="Localhost lab").first.click()
    pg.fill("#sv", "192.0.2.77"); pg.click("#scope .btn.primary")
    row = pg.locator("#scope tr", has_text="192.0.2.77")
    row.locator("form[data-confirm] button").click()
    assert pg.locator("dialog[data-confirm-dialog][open]").is_visible(), "confirm dialog did not open"
    pg.click("dialog[data-confirm-dialog] .btn.ghost")
    assert row.count() == 1, "cancel still deleted the entry"
    row.locator("form[data-confirm] button").click()
    with pg.expect_navigation():
        pg.click("dialog[data-confirm-dialog] [data-confirm-ok]")
    assert pg.locator("#scope tr", has_text="192.0.2.77").count() == 0, "confirm did not delete"
    print("  confirm dialog: cancel keeps, confirm deletes")
    # data grid: severity sort, quick filter, row count
    pg.goto(URL + "/jobs")
    rows = pg.locator(".is-grid").first.locator("tbody tr:not(.grid-empty):not([hidden])")
    n = rows.count(); assert n >= 2, "jobs grid has no rows"
    pg.fill(".grid-bar input[type=search]", "nmap")
    assert 0 < rows.count() < n, "quick filter did not narrow rows"
    pg.fill(".grid-bar input[type=search]", "zz-no-such-row")
    assert pg.locator(".grid-empty:not([hidden])").count() == 1, "no-match row missing"
    pg.fill(".grid-bar input[type=search]", "")
    pg.goto(URL + "/vulns")
    th = pg.locator(".is-grid thead th").first
    th.click(); first_asc = pg.locator(".is-grid tbody tr:not([hidden]) td").first.inner_text()
    th.click(); first_desc = pg.locator(".is-grid tbody tr:not([hidden]) td").first.inner_text()
    assert th.get_attribute("aria-sort") == "descending" and first_asc != first_desc, (first_asc, first_desc)
    print(f"  data grid: filter {n}->match/no-match, severity sort {first_asc.strip()} / {first_desc.strip()}")
    # copy feedback toast
    pg.goto(URL + "/settings"); pg.click(".cmd [data-copy]")
    pg.wait_for_selector(".toast.ok"); print("  copy toast shown")
    # a failed request becomes an in-place error + toast instead of a silent failure
    pg.goto(URL + "/discovery")
    pg.route("**/api/nmap/preview", lambda r: r.abort())
    pg.fill("#target", "127.0.0.1"); pg.wait_for_selector(".toast.error")
    assert pg.is_visible("[data-cmd-error]") and pg.is_disabled("[data-run]"), "network error not shown in place"
    pg.unroute("**/api/nmap/preview"); errors[:] = [e for e in errors if "net::" not in e]
    print("  network failure: toast + inline error, run stays disabled")
    # icon rail: collapses, survives reload, expands back
    pg.goto(URL + "/"); pg.click("[data-rail-toggle]"); pg.reload()
    assert "nav-mini" in (pg.get_attribute("html", "class") or ""), "rail state not remembered"
    assert pg.evaluate("document.querySelector('.sidebar').getBoundingClientRect().width") < 80
    pg.click("[data-rail-toggle]"); pg.reload()
    assert "nav-mini" not in (pg.get_attribute("html", "class") or "")
    print("  icon rail: collapse remembered, expand restored")
    # phone: off-canvas menu opens with the button and closes with Escape
    pg.set_viewport_size({"width": 420, "height": 900}); pg.goto(URL + "/")
    pg.click(".menu-btn"); assert pg.get_attribute(".menu-btn", "aria-expanded") == "true"
    pg.wait_for_timeout(300); assert pg.evaluate("document.querySelector('.sidebar').getBoundingClientRect().left") >= -1
    pg.keyboard.press("Escape"); assert pg.get_attribute(".menu-btn", "aria-expanded") == "false"
    print("  420px: menu opens, Escape closes")
    pg.set_viewport_size({"width": 1440, "height": 900})


def main():
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = ctx.new_page()
        pg.on("console", lambda m: m.type == "error" and errors.append(f"{pg.url}: {m.text}"))
        pg.on("response", lambda r: r.status >= 400 and errors.append(f"HTTP {r.status} {r.url}"))

        pg.goto(URL + "/login")
        pg.fill("#p", os.environ.get("KSC_INIT_PASS", PW))
        pg.click("button.btn.primary")
        if os.environ.get("KSC_INIT_PASS"):
            pg.wait_for_url("**/account/password")
            pg.fill("#c", os.environ["KSC_INIT_PASS"]); pg.fill("#n", PW); pg.fill("#f", PW)
            pg.click("form .btn.primary")
            pg.wait_for_url("**/account/password?ok=1", timeout=10_000)

        pg.goto(URL + "/projects")
        if "Localhost lab" not in pg.content():
            pg.fill("#pn", "Localhost lab"); pg.fill("#pp", "KSC self-verification on 127.0.0.1")
            pg.click("form.card .btn.primary")
            pg.fill("#sv", "127.0.0.1"); pg.click("#scope .btn.primary")
            # negative check through the real UI: public IP without ack must be refused
            pg.fill("#sv", "8.8.8.8"); pg.click("#scope .btn.primary")
            assert pg.locator(".alert.error").count() == 1, "public IP accepted without acknowledgement"
            errors.clear()

        # out-of-scope target: preview shows the error, run button stays disabled
        pg.goto(URL + "/discovery")
        pg.fill("#target", "10.9.9.9")
        pg.wait_for_selector("[data-cmd-error]:not([hidden])")
        assert pg.is_disabled("[data-run]")
        errors.clear()  # the 400 from that rejected preview is the expected result
        # in-scope real run
        pg.fill("#target", "127.0.0.1")
        pg.select_option("select[name=ports]", "common")
        pg.locator("[data-cmd-preview]", has_text="21,22,23").wait_for()
        shown = pg.inner_text("[data-cmd-preview]")
        pg.screenshot(path=OUT / "discovery-form.png", full_page=True)
        pg.click("[data-run]")
        pg.wait_for_url("**/jobs/*")
        pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=180_000)
        pg.wait_for_timeout(1200)
        executed = pg.inner_text(".cmd code").strip()
        assert shown.strip() == executed, f"preview != executed\n{shown}\n{executed}"
        pg.screenshot(path=OUT / "job.png", full_page=True)

        if os.environ.get("KSC_LAB_HTTP"):
            m2_flow(pg)
        if os.environ.get("KSC_M4"):
            m4_flow(pg)
        ux_flow(pg)

        for lang in ("ko", "en"):
            for theme in ("dark", "light"):
                ctx.add_cookies([{"name": "lang", "value": lang, "url": URL}, {"name": "theme", "value": theme, "url": URL}])
                for path in PAGES:
                    pg.goto(URL + path)
                    pg.evaluate(OPEN_JS)
                    pg.wait_for_timeout(350)  # let the entry animation settle before measuring
                    for problem in pg.evaluate(LAYOUT_JS):
                        errors.append(f"{path} [{lang}/{theme}] {problem}")
                    name = (path.strip("/").replace("/", "_").replace("?", "_").replace("=", "") or "dashboard")
                    if theme == "dark" or path in ("/", "/discovery", "/learn/port-ssh"):
                        pg.screenshot(path=OUT / f"{name}-{lang}-{theme}.png", full_page=True)
        ctx.add_cookies([{"name": "lang", "value": "ko", "url": URL}, {"name": "theme", "value": "dark", "url": URL}])
        for w, h in ((768, 1024), (420, 900), (390, 844)):
            pg.set_viewport_size({"width": w, "height": h})
            for path in PAGES:
                pg.goto(URL + path)
                pg.evaluate(OPEN_JS)
                if path in ("/", "/easy", "/easy/network?step=1", "/tools", "/crypto"):
                    pg.screenshot(path=OUT / f"{(path.strip('/').replace('/', '_').replace('?', '_').replace('=', '') or 'dashboard')}-{w}.png", full_page=True)
                if pg.evaluate("document.documentElement.scrollWidth > window.innerWidth + 1"):
                    errors.append(f"horizontal overflow at {w}px: {path}")
        b.close()
    print("screenshots:", OUT.resolve())
    if errors:
        print("ERRORS:\n" + "\n".join(errors))
        sys.exit(1)
    print("UI check passed: command preview == executed command; no console/HTTP errors")


if __name__ == "__main__":
    main()
