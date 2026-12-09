"""Curated before/after screenshots for docs/ui (desktop 1440 + mobile 420, dark/light, ko/en).

Usage: KSC_URL=http://127.0.0.1:8010 KSC_PASS=... .venv/bin/python scripts/ui_shots.py <outdir>
Writes PNG files named <page>-<lang>-<theme>-<width>.png; convert to WebP for the repo separately.
"""
import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = os.environ.get("KSC_URL", "http://127.0.0.1:8000")
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "shots")
OUT.mkdir(parents=True, exist_ok=True)
PAGES = {"dashboard": "/", "discovery": "/discovery", "vulns": "/vulns", "assets": "/assets", "jobs": "/jobs",
         "remediation": "/remediation", "reports": "/reports", "traffic": "/traffic", "tools": "/tools",
         "learn": "/learn", "learn-card": "/learn/port-ssh", "viz": "/learn/concept-tls", "easy": "/easy",
         "easy-step": "/easy/network?step=1", "kb": "/kb", "settings": "/settings"}
# (lang, theme, width, pages); full-page shots, mobile = 420 px as requested
SETS = [("ko", "dark", 1440, list(PAGES)),
        ("ko", "light", 1440, ["dashboard", "discovery", "vulns", "tools", "learn-card", "easy"]),
        ("en", "dark", 1440, ["dashboard", "vulns", "easy"]),
        ("ko", "dark", 420, ["dashboard", "discovery", "vulns", "tools", "easy-step"]),
        ("ko", "light", 420, ["dashboard", "jobs"])]


def main():
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
        anon = b.new_page(viewport={"width": 1440, "height": 900})
        anon.goto(URL + "/login"); anon.wait_for_timeout(400); anon.screenshot(path=OUT / "login-ko-dark-1440.png")
        anon.close()
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = ctx.new_page()
        pg.goto(URL + "/login"); pg.fill("#p", os.environ["KSC_PASS"]); pg.click("button.btn.primary"); pg.wait_for_url(URL + "/")
        for lang, theme, w, names in SETS:
            ctx.add_cookies([{"name": "lang", "value": lang, "url": URL}, {"name": "theme", "value": theme, "url": URL}])
            pg.set_viewport_size({"width": w, "height": 900 if w > 600 else 860})
            for n in names:
                pg.goto(URL + PAGES[n]); pg.wait_for_timeout(2600 if n == "dashboard" else 500)  # dashboard: two monitor samples
                pg.screenshot(path=OUT / f"{n}-{lang}-{theme}-{w}.png", full_page=True)
        b.close()
    print("shots:", OUT.resolve())


if __name__ == "__main__":
    main()
