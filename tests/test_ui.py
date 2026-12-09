"""1.4 UI shell: menu groups, breadcrumbs, bundled assets, security headers unchanged."""
import json
import re
from pathlib import Path

from ksc import app as appmod
from ksc import i18n

STATIC = Path(appmod.__file__).parent / "static"


def test_every_menu_once_and_group_breadcrumb():
    paths = [p for _, items in appmod.NAV for p, *_ in items]
    assert len(paths) == len(set(paths)) == 23
    assert set(appmod.AREA_KEYS) <= {p.strip("/") for p in paths}
    assert appmod.nav_group("/") == "overview"
    assert appmod.nav_group("/discovery") == "assess"
    assert appmod.nav_group("/learn/port-ssh") == "knowledge"
    assert appmod.nav_group("/tools/compare/burp-zap") == "knowledge"
    assert appmod.nav_group("/traffic") == "analyze"
    assert appmod.nav_group("/jobs/3") == "ops"
    assert appmod.nav_group("/easyish") == "overview"  # prefix must end at a path segment
    for g, _ in appmod.NAV:
        for lang in i18n.LANGS:
            assert i18n.t(lang, "navg." + g) != "navg." + g


def test_ui_strings_in_both_languages():
    for f in ("ux.json",):
        for k, v in json.loads((Path(i18n.LOC) / f).read_text()).items():
            assert len(v) == 2 and all(v), k


def test_fonts_bundled_with_license():
    css = (STATIC / "app.css").read_text()
    for url in re.findall(r"url\((/static/fonts/[^)]+)\)", css):
        assert (STATIC / url.removeprefix("/static/")).is_file(), url
    for lic in ("Pretendard-OFL.txt", "JetBrainsMono-OFL.txt"):
        assert "SIL OPEN FONT LICENSE" in (STATIC / "fonts" / lic).read_text().upper()
    assert "http" not in re.sub(r"http://www\.w3\.org/2000/svg", "", css), "no external URLs in the stylesheet"


def test_shell_renders_and_csp_unchanged(client):
    r = client.get("/jobs")
    html = r.text
    assert 'aria-current="page"' in html and "HackNyang" in html and "data-confirm-dialog" in html
    assert 'class="skip"' in html and 'data-toasts' in html and "data-grid" in html
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "default-src 'self'" in csp and "unsafe-eval" not in csp
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline scripts would break the CSP"
    client.cookies.set("nav", "mini")
    try:
        assert 'class="nav-mini"' in client.get("/").text
    finally:
        client.cookies.delete("nav")
