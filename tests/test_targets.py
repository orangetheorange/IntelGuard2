import pytest

from intelguard.models import TargetKind
from intelguard.targets import ScopeError, TargetError, authorize, expand, in_scope, parse_target


@pytest.mark.parametrize(
    ("raw", "kind", "host"),
    [
        ("10.0.0.5", TargetKind.IP, "10.0.0.5"),
        ("Example.COM", TargetKind.DOMAIN, "example.com"),
        ("https://app.example.com:8443/x?id=1", TargetKind.URL, "app.example.com"),
        ("192.168.1.0/30", TargetKind.CIDR, "192.168.1.0/30"),
        ("localhost", TargetKind.DOMAIN, "localhost"),
    ],
)
def test_parse(raw, kind, host):
    t = parse_target(raw)
    assert t.kind is kind
    assert t.host == host


def test_url_port_defaults():
    assert parse_target("https://example.com").port == 443
    assert parse_target("http://example.com").port == 80
    assert parse_target("http://example.com:8080/").port == 8080


@pytest.mark.parametrize("bad", ["", "999.1.1.1", "ftp://x.com", "not a host", "10.0.0.0/16", "-bad-.com"])
def test_rejects(bad):
    with pytest.raises(TargetError):
        parse_target(bad)


def test_private_detection():
    assert parse_target("127.0.0.1").is_private
    assert parse_target("10.1.2.3").is_private
    assert not parse_target("8.8.8.8").is_private


def test_authorization_required_for_public():
    public = parse_target("8.8.8.8")
    with pytest.raises(ScopeError):
        authorize(public)
    authorize(public, authorized=True)
    authorize(public, scope=["8.8.8.0/24"])
    authorize(parse_target("127.0.0.1"))  # private needs nothing


def test_scope_matching():
    assert in_scope(parse_target("api.example.com"), ["*.example.com"])
    assert not in_scope(parse_target("example.org"), ["*.example.com"])
    assert in_scope(parse_target("10.0.0.0/28"), ["10.0.0.0/24"])


def test_expand_cidr():
    assert expand(parse_target("10.0.0.0/30")) == ["10.0.0.1", "10.0.0.2"]
