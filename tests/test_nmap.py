import shlex
from pathlib import Path

import pytest

from ksc import nmap, runner, scope

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize("opts", [
    {}, {"scan": "sT", "ports": "top100", "sV": False}, {"ports": "common", "sC": True, "Pn": True, "timing": "T2"},
    {"ports": "all", "sV": True},
])
def test_display_matches_argv(project, opts):
    scope.add_entry(project, "127.0.0.1")
    argv, ex, o = nmap.build(scope.check(project, "127.0.0.1"), opts)
    # what the user sees parses back to exactly what runs
    assert shlex.split(runner.display(argv)) == argv
    assert argv[0] == "nmap" and argv[-1] == "127.0.0.1"
    assert "-oX" in argv and not any(a.startswith("-T4") or a.startswith("-T5") for a in argv)


@pytest.mark.parametrize("bad", [{"scan": "sU"}, {"timing": "T5"}, {"ports": "1-65535;id"}])
def test_options_allowlist(project, bad):
    scope.add_entry(project, "127.0.0.1")
    with pytest.raises(nmap.OptionError):
        nmap.build(scope.check(project, "127.0.0.1"), bad)


def test_unknown_options_ignored(project):
    scope.add_entry(project, "127.0.0.1")
    argv, _, _ = nmap.build(scope.check(project, "127.0.0.1"), {"script": "vuln", "extra": "--script=exploit"})
    assert not any("script" in a or "exploit" in a for a in argv)


def test_parse_fixture():
    hosts = nmap.parse_xml(FIX / "nmap_localhost.xml")
    assert hosts[0]["ip"] == "127.0.0.1"
    p = hosts[0]["ports"][0]
    assert p["port"] == 22 and p["state"] == "open" and p["name"] == "ssh"


def test_store_and_diff(project):
    from ksc import db
    hosts = nmap.parse_xml(FIX / "nmap_localhost.xml")
    nmap.store(project, 1, hosts)
    nmap.store(project, 2, hosts)  # re-scan merges, no duplicates
    assert db.one("SELECT COUNT(*) n FROM assets WHERE project_id=?", project)["n"] == 1
    d = nmap.diff({"hosts": [{"ip": "1.1.1.1", "ports": ["22/tcp", "23/tcp"]}]}, {"hosts": [{"ip": "1.1.1.1", "ports": ["22/tcp"]}]})
    assert d[0]["removed"] == ["23/tcp"] and d[0]["same"] == ["22/tcp"]
