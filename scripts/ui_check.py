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
         "/learn/tool-nmap", "/learn/concept-hash", "/settings", "/about", "/vulns", "/web", "/remediation", "/reports", "/kb", "/crypto",
         "/learn/vuln-cookie-flags", "/learn/concept-tls", "/learn/concept-dns"]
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

        for lang in ("ko", "en"):
            for theme in ("dark", "light"):
                ctx.add_cookies([{"name": "lang", "value": lang, "url": URL}, {"name": "theme", "value": theme, "url": URL}])
                for path in PAGES:
                    pg.goto(URL + path)
                    name = (path.strip("/").replace("/", "_") or "dashboard")
                    if theme == "dark" or path in ("/", "/discovery", "/learn/port-ssh"):
                        pg.screenshot(path=OUT / f"{name}-{lang}-{theme}.png", full_page=True)
        ctx.add_cookies([{"name": "lang", "value": "ko", "url": URL}, {"name": "theme", "value": "dark", "url": URL}])
        for w, h in ((768, 1024), (390, 844)):
            pg.set_viewport_size({"width": w, "height": h})
            pg.goto(URL + "/")
            pg.screenshot(path=OUT / f"dashboard-{w}.png", full_page=True)
            overflow = pg.evaluate("document.documentElement.scrollWidth > window.innerWidth + 1")
            if overflow:
                errors.append(f"horizontal overflow at {w}px")
        b.close()
    print("screenshots:", OUT.resolve())
    if errors:
        print("ERRORS:\n" + "\n".join(errors))
        sys.exit(1)
    print("UI check passed: command preview == executed command; no console/HTTP errors")


if __name__ == "__main__":
    main()
