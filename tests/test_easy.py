"""Easy Center: scenarios reference real cards/tools/viz, every step renders with and without a project,
choices are scope-checked, progress persists, and redirects never leave the app."""
import json
from pathlib import Path

import pytest

import ksc.app as appmod
from ksc import content, db, easy, scope, tools

TPL = Path(appmod.__file__).parent / "templates"


def test_scenarios_reference_existing_assets():
    cards, reg = content.cards(), {t["id"] for t in tools.registry()}
    assert len(easy.SCENARIOS) == 11
    for s in easy.SCENARIOS:
        assert set(s["tools"]) <= reg, s["id"]
        assert set(s["learn"]) <= set(cards), s["id"]
        ids = [st["id"] for st in s["steps"]]
        assert len(ids) == len(set(ids)) and s["steps"][-1]["kind"] == "summary"
        for st in s["steps"]:
            assert set(st.get("cards", [])) <= set(cards), (s["id"], st["id"])
            if st.get("viz"):
                assert (TPL / f"_viz_{st['viz']}.html").exists(), st["viz"]
            if st["kind"] == "run":
                assert st["tool"] in appmod.TOOLS and st["target"] in ("network", "node", "url")
            assert st["title"]["ko"] and st["title"]["en"] and st["goal"]["ko"] and st["goal"]["en"]


def test_every_card_viz_exists():
    for c in content.cards().values():
        if c.get("viz"):
            assert (TPL / f"_viz_{c['viz']}.html").exists(), c["id"]


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_every_step_renders_without_project(client, monkeypatch, lang):
    monkeypatch.setattr(appmod, "current_project", lambda req: None)
    client.cookies.set("lang", lang)
    assert 'class="card scen"' in client.get("/easy").text
    for s in easy.SCENARIOS:
        for i, st in enumerate(s["steps"]):
            html = client.get(f"/easy/{s['id']}?step={i}").text
            assert "Traceback" not in html and 'class="card step-card"' in html, (s["id"], st["id"])
            if st["kind"] == "run":
                assert "data-run disabled hidden" in html  # never runnable without a project
    client.cookies.set("lang", "ko")


def test_flow_with_project(client, project):
    client.cookies.set("project", str(project))
    scope.add_entry(project, "192.0.2.0/24")
    # choices must be in scope
    r = client.post("/easy/network/go", data={"step": 2, "key": "node", "value": "198.51.100.7"}, follow_redirects=False)
    assert "e=out_of_scope" in r.headers["location"]
    r = client.post("/easy/network/go", data={"step": 1, "key": "net", "value": "192.0.2.0/24"}, follow_redirects=False)
    assert r.headers["location"] == "/easy/network?step=1"
    prog = easy.progress(project, "network")
    assert prog["net"] == "192.0.2.0/24" and prog["step"] == 1 and "net" in prog["done"]
    html = client.get("/easy/network?step=1").text
    assert 'data-tool-form="nmap"' in html and 'value="192.0.2.0/24"' in html and 'name="scan" value="sn"' in html
    # the run step uses the normal engine preview: -sn host discovery against the chosen network
    pv = client.post("/api/nmap/preview", json={"target": "192.0.2.0/24", "options": {"scan": "sn"}}).json()
    assert pv["display"].startswith("nmap -sn ") and "-sV" not in pv["display"] and pv["display"].endswith("192.0.2.0/24")
    # a job started from the step is attached to it (only jobs of this project)
    jid = db.run("INSERT INTO jobs(project_id,tool,target,argv,status,summary,created) VALUES(?,?,?,?,?,?,0)",
                 project, "nmap", "192.0.2.0/24", "[]", "success", json.dumps({"hosts": [{"ip": "192.0.2.5", "hostname": "", "ports": []}]}))
    other = db.run("INSERT INTO jobs(project_id,tool,target,argv,status,created) VALUES(?,?,?,?,?,0)", project + 999, "nmap", "x", "[]", "success")
    client.get(f"/easy/network?step=1&job={other}")
    assert "sweep" not in easy.progress(project, "network")["jobs"]
    html = client.get(f"/easy/network?step=1&job={jid}").text
    assert easy.progress(project, "network")["jobs"]["sweep"] == jid and "192.0.2.5" in html
    # summary lists the real job; reset clears progress
    assert f"#{jid}" in client.get("/easy/network?step=5").text
    client.post("/easy/network/reset")
    assert easy.progress(project, "network")["jobs"] == {}


def test_safe_next_only_allows_easy_paths():
    assert easy.safe_next("/easy/web?step=2", "/x") == "/easy/web?step=2"
    for bad in ("https://evil.example/", "//evil.example", "/projects", "/easy\\@evil", "/easy//evil"):
        assert easy.safe_next(bad, "/x") == "/x"


def test_lab_networks_are_private_only():
    import ipaddress
    for n in easy.lab_networks():
        assert ipaddress.ip_network(n).is_private


def test_nmap_sn_drops_port_options():
    from ksc import nmap
    t = scope.Target("cidr", "192.0.2.0/24", "192.0.2.0/24")
    argv, _, o = nmap.build(t, {"scan": "sn", "sV": True, "ports": "all", "O": True})
    assert "-sn" in argv and not {"-sV", "-p-", "-O", "-Pn"} & set(argv)


def test_service_hints_match_http_by_name():
    sv = easy.service_hints([{"port": 8088, "name": "http"}, {"port": 389, "name": "ldap"}, {"port": 5999, "name": "x"}],
                            content.port_card, content.get)
    assert sv[0]["next"] == "web" and sv[0]["card"]["id"] == "port-http"
    assert sv[1]["next"] == "ad" and sv[2]["next"] is None


def test_pick_lists_only_nodes_in_chosen_network():
    a = [{"ip": "192.0.2.5"}, {"ip": "198.51.100.9"}, {"ip": "::1"}]
    assert [x["ip"] for x in easy.in_network(a, "192.0.2.0/24")] == ["192.0.2.5"]
    assert len(easy.in_network(a, None)) == 3


def test_lynis_endpoint_is_not_shadowed_by_generic_tool_route(client, project, monkeypatch):
    client.cookies.set("project", str(project))
    monkeypatch.setattr(tools, "installed", lambda tid: False)  # don't start a real audit in tests
    assert client.post("/api/local/lynis", json={}).json()["error"] == "tool_missing"
