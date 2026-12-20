"""Target parsing and scope enforcement.

IntelGuard classified input with three regexes and let anything through. IntelGuard2
parses strictly (IP, CIDR, domain, URL), and refuses to touch a public target
unless the operator has explicitly asserted authorization or listed it in a
scope file.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlparse

from .models import Target, TargetKind

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$", re.IGNORECASE
)
MAX_CIDR_HOSTS = 256


class TargetError(ValueError):
    pass


class ScopeError(PermissionError):
    pass


def _is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host in {"localhost"} or host.endswith((".localhost", ".test", ".local", ".internal")):
            return True
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return False
        addrs = {i[4][0] for i in infos}
        return bool(addrs) and all(_is_private_host(a) for a in addrs)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def parse_target(raw: str) -> Target:
    value = raw.strip()
    if not value:
        raise TargetError("empty target")

    if "://" in value:
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise TargetError(f"unsupported URL: {raw!r}")
        host = parsed.hostname
        return Target(
            raw=raw,
            kind=TargetKind.URL,
            host=host,
            url=value,
            port=parsed.port or (443 if parsed.scheme == "https" else 80),
            is_private=_is_private_host(host),
        )

    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise TargetError(f"invalid CIDR: {raw!r}") from exc
        if net.num_addresses > MAX_CIDR_HOSTS:
            raise TargetError(f"CIDR {value} has more than {MAX_CIDR_HOSTS} addresses")
        return Target(raw=raw, kind=TargetKind.CIDR, host=str(net), is_private=net.is_private)

    try:
        ip = ipaddress.ip_address(value)
        return Target(raw=raw, kind=TargetKind.IP, host=str(ip), is_private=_is_private_host(str(ip)))
    except ValueError:
        pass

    if value.lower() == "localhost" or _DOMAIN_RE.match(value):
        return Target(raw=raw, kind=TargetKind.DOMAIN, host=value.lower(), is_private=_is_private_host(value))

    raise TargetError(f"could not classify target {raw!r} (expected IP, CIDR, domain or http(s) URL)")


def expand(target: Target) -> list[str]:
    if target.kind is TargetKind.CIDR:
        net = ipaddress.ip_network(target.host, strict=False)
        hosts = list(net.hosts()) or [net.network_address]
        return [str(h) for h in hosts]
    return [target.host]


def load_scope(path: Path) -> list[str]:
    lines = path.read_text().splitlines()
    return [ln.split("#", 1)[0].strip() for ln in lines if ln.split("#", 1)[0].strip()]


def in_scope(target: Target, scope: Iterable[str]) -> bool:
    for entry in scope:
        entry = entry.lower()
        if entry == target.host.lower():
            return True
        if entry.startswith("*.") and target.host.lower().endswith(entry[1:]):
            return True
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if target.kind is TargetKind.CIDR:
                if ipaddress.ip_network(target.host, strict=False).subnet_of(net):  # type: ignore[arg-type]
                    return True
            elif ipaddress.ip_address(target.host) in net:
                return True
        except ValueError:
            continue
    return False


def authorize(target: Target, *, authorized: bool = False, scope: Iterable[str] | None = None) -> None:
    """Raise ScopeError unless scanning *target* has been explicitly permitted."""
    if target.is_private:
        return
    if scope is not None and in_scope(target, scope):
        return
    if authorized:
        return
    raise ScopeError(
        f"{target.host} is a public target. IntelGuard2 only scans public hosts you are authorized to test: "
        "pass --authorized (CLI) / authorized=true (API), or list it in a scope file."
    )
