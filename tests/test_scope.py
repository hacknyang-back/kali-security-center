import pytest

from ksc import scope
from ksc.scope import ScopeError


@pytest.fixture
def pid(project):
    scope.add_entry(project, "192.168.56.0/24")
    scope.add_entry(project, "192.168.56.99", exclude=True)
    scope.add_entry(project, "127.0.0.1")
    scope.add_entry(project, "localhost")
    return project


def test_empty_scope_denies(project):
    with pytest.raises(ScopeError, match="empty_scope"):
        scope.check(project, "127.0.0.1")


@pytest.mark.parametrize("ok", ["192.168.56.10", "192.168.56.0/28", "127.0.0.1", "localhost"])
def test_in_scope(pid, ok):
    assert scope.check(pid, ok)


@pytest.mark.parametrize("bad,reason", [
    ("10.0.0.1", "out_of_scope"), ("192.168.57.1", "out_of_scope"), ("192.168.0.0/16", "too_large"),
    ("192.168.56.0/23", "out_of_scope"), ("192.168.55.0/24", "out_of_scope"), ("192.168.56.99", "excluded"),
    ("::ffff:10.0.0.1", "out_of_scope"), ("::2", "out_of_scope"), ("fe80::1%eth0", "invalid"),
    ("example.com", "host_not_registered"), ("127.0.0.1;id", "invalid"), ("127.0.0.1 -oN /tmp/x", "invalid"),
    ("-iL/etc/passwd", "invalid"), ("$(id)", "invalid"), ("`id`", "invalid"), ("127.1", "invalid"),
    ("0x7f000001", "host_not_registered"), ("", "invalid"), ("a" * 400, "invalid"),
])
def test_out_of_scope_rejected(pid, bad, reason):
    with pytest.raises(ScopeError, match=reason):
        scope.check(pid, bad)


def test_ipv4_mapped_ipv6_is_normalized(pid):
    assert scope.check(pid, "::ffff:192.168.56.10").value == "192.168.56.10"


def test_cidr_overlapping_exclusion_is_passed_on(pid):
    assert scope.check(pid, "192.168.56.96/29").excludes == ["192.168.56.99/32"]


def test_hostname_resolves_to_verified_ip(pid):
    t = scope.check(pid, "localhost")
    assert t.value == "127.0.0.1" and t.kind == "ip"


@pytest.mark.parametrize("bad,reason", [
    ("http://10.0.0.1/", "out_of_scope"), ("ftp://127.0.0.1/", "invalid_url"), ("http://user:pw@127.0.0.1/", "invalid_url"),
    ("http://127.0.0.1/<script>", "invalid_url"), ("http://127.0.0.1/a b", "invalid"), ("http://evil.example/", "host_not_registered"),
])
def test_url_rejected(pid, bad, reason):
    with pytest.raises(ScopeError, match=reason):
        scope.check(pid, bad, want="url")


def test_url_ok(pid):
    t = scope.check(pid, "http://localhost:8080/app?x=1", want="url")
    assert "127.0.0.1" in t.ips and t.port == 8080 and t.value == "http://localhost:8080/app?x=1"


def test_public_range_needs_ack(project):
    with pytest.raises(ScopeError, match="public_ack_required"):
        scope.add_entry(project, "8.8.8.8")
    assert scope.add_entry(project, "8.8.8.8", public_ack=True)


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "10.0.0.0/7", "not a host", "a;b", "http://x/../<>"])
def test_bad_scope_entries(project, bad):
    with pytest.raises(ScopeError):
        scope.add_entry(project, bad, public_ack=True)
