"""Tool Discovery (1.3): one registry feeds the Tool Center, detail pages, comparisons, area panels and Easy Center;
install status, KSC mode and environment stay independent, and no apt command is offered without a Kali package."""
import json
from pathlib import Path

import pytest

import ksc.app as appmod
from ksc import content, i18n, tools

LOC = Path(appmod.__file__).parent / "locales"


def test_registry_integrity():
    reg = tools.registry()
    ids = [t["id"] for t in reg]
    cards = content.cards()
    assert len(ids) == len(set(ids))
    for t in reg:
        assert t.get("areas") and set(t["areas"]) <= set(appmod.AREA_KEYS), t["id"]
        assert t["home"].startswith("https://") and (not t.get("docs") or t["docs"].startswith("https://")), t["id"]
        assert t["purpose"]["ko"] and t["purpose"]["en"], t["id"]
        assert not t.get("learn") or t["learn"] in cards, (t["id"], t.get("learn"))
        m = tools.mode(t)
        assert m in tools.MODES
        # "run" only for tools KSC really executes; a C-grade tool is never runnable
        assert m != "run" or t["grade"] == "A", t["id"]
        if t["grade"] == "C":
            assert m in ("external", "learn")
        if m == "run":
            assert t["id"] in appmod.TOOLS or t["id"] in {"openssl", "lynis", "file", "exiftool", "sha256sum", "curl", "tshark"}, t["id"]


def test_install_commands_only_for_packages():
    for t in tools.catalog():
        cmd = t["install_cmd"]
        if t.get("env") in ("windows", "source"):
            assert not cmd or t.get("install"), t["id"]
        if cmd.startswith("sudo apt"):
            assert cmd == f"sudo apt install -y {t['pkg']}" and t["pkg"]


def test_status_is_measured_not_implied():
    t = {"id": "x", "grade": "A", "bin": "definitely-not-a-binary-ksc", "env": "kali"}
    assert tools.status(t) == "missing"
    assert tools.status({**t, "installed": True}) == "installed"
    assert tools.status({**t, "env": "windows"}) == "windows"
    assert tools.status({**t, "bin": "", "env": "kali"}) == "unknown"


def test_comparisons_reference_tools_and_criteria():
    reg = {t["id"] for t in tools.registry()}
    comps = content.comparisons()
    assert len(comps) == 10
    for c in comps:
        assert set(c["tools"]) <= reg, c["id"]
        assert [r["k"] for r in c["rows"]] == ["purpose", "env", "data", "output", "use", "edu"], c["id"]
        for r in c["rows"]:
            assert r["a"]["ko"] and r["a"]["en"] and r["b"]["ko"] and r["b"]["en"]


def test_locale_keys_for_discovery():
    keys = set(json.loads((LOC / "m7.json").read_text()))
    for t in tools.catalog():
        for k in (f"mode.{t['mode']}", f"tst.{t['status']}", f"env.{t.get('env', 'kali')}", f"kind.{t['kind']}"):
            assert k in keys or i18n.t("en", k) != k, k


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_catalog_and_detail_pages(client, lang):
    client.cookies.set("lang", lang)
    r = client.get("/tools")
    assert r.status_code == 200 and r.text.count('class="tool-card"') == len(tools.registry())
    for t in tools.registry():
        assert client.get(f"/tools/{t['id']}").status_code == 200, t["id"]
    for c in content.comparisons():
        assert client.get(f"/tools/compare/{c['id']}").status_code == 200, c["id"]
    assert client.get("/tools/compare/nope", follow_redirects=False).status_code == 303


def test_filters(client):
    n = lambda url: client.get(url).text.count('class="tool-card"')
    cat = tools.catalog()
    assert n("/tools?area=forensics") == sum("forensics" in t["areas"] for t in cat)
    assert n("/tools?mode=run") == sum(t["mode"] == "run" for t in cat)
    assert n("/tools?status=installed") == sum(t["status"] == "installed" for t in cat)
    assert n("/tools?env=windows") == sum(t.get("env") == "windows" for t in cat)
    assert n("/tools?q=hashcat") >= 1 and n("/tools?q=zzzz-none") == 0


def test_related_tools_on_every_area_page(client):
    """Discovery sits right under each menu's title (nothing else in between), featured tools first, the rest expandable."""
    for a in appmod.AREA_KEYS:
        html = client.get(f"/{a}").text
        head, panel = html.index("</h1>"), html.index('<section class="card related-tools"')
        between = html[head:panel]
        assert head < panel and "<section" not in between and "<form" not in between, a
        assert f'/tools?area={a}"' in html and 'href="#work"' in html and 'id="work"' in html, a
        rel = tools.for_area(a)
        assert html.count('class="tool-card"') == len(rel), a
        if len(rel) > 4:
            assert 'class="rt-more"' in html, a
        ranks = [tools.MODES.index(t["mode"]) for t in rel]
        assert ranks == sorted(ranks), a  # hands-on tools are featured first
    assert "related-tools" not in client.get("/").text and "related-tools" not in client.get("/tools").text


def test_easy_side_lists_other_area_tools(client):
    html = client.get("/easy/forensics").text
    assert "mini-tool" in html and "/tools/autopsy" in html
