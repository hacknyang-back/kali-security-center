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
         "/learn/tool-nmap", "/learn/concept-hash", "/settings", "/about", "/vulns", "/web", "/remediation", "/reports"]
errors = []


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
        pg.wait_for_selector("#cmd-error:not([hidden])")
        assert pg.is_disabled("[data-run]")
        errors.clear()  # the 400 from that rejected preview is the expected result
        # in-scope real run
        pg.fill("#target", "127.0.0.1")
        pg.select_option("select[name=ports]", "common")
        pg.locator("#cmd-preview", has_text="21,22,23").wait_for()
        shown = pg.inner_text("#cmd-preview")
        pg.screenshot(path=OUT / "discovery-form.png", full_page=True)
        pg.click("[data-run]")
        pg.wait_for_url("**/jobs/*")
        pg.wait_for_selector(".badge.st-success, .badge.st-failed", timeout=180_000)
        pg.wait_for_timeout(1200)
        executed = pg.inner_text(".cmd code").strip()
        assert shown.strip() == executed, f"preview != executed\n{shown}\n{executed}"
        pg.screenshot(path=OUT / "job.png", full_page=True)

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
