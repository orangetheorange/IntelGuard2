"""Asynchronous TCP connect scanner with banner grabbing.

Needs no root, no Nmap and no pkexec prompt (the workaround IntelGuard used
for `nmap -O`). If Nmap is installed, `recon.nmap` can be used instead for
deeper fingerprinting.
"""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from collections.abc import Awaitable, Callable, Iterable

from ..models import Service
from .fingerprint import HTTP_PORTS, TLS_PORTS, identify

TOP_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 88, 102, 110, 111, 135, 139, 143, 389, 443, 445, 465, 502, 554, 587,
    631, 636, 873, 993, 995, 1080, 1433, 1521, 1883, 2049, 2121, 2375, 2376, 3000, 3268, 3306, 3389,
    5000, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 8000, 8080, 8443, 8888, 9000, 9090,
    9100, 9200, 10250, 11211, 27017, 47808,
]

OnService = Callable[[Service], Awaitable[None]]


def parse_ports(spec: str | None) -> list[int]:
    if not spec or spec == "top":
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            ports.update(range(lo, hi + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise ValueError(f"invalid port(s): {bad[:5]}")
    return sorted(ports)


def _insecure_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _grab(host: str, port: int, timeout: float) -> tuple[bytes | None, bool]:
    """Return (banner, tls) for an open port.

    Probe order mirrors Nmap's: known HTTP/Redis ports get their protocol probe
    straight away; other ports first wait for a server greeting (NULL probe), and
    if the server stays silent we try an HTTP request, which also elicits a
    recognisable error from Redis and many other text protocols.
    """
    use_tls = port in TLS_PORTS
    attempts = [use_tls, not use_tls] if port in HTTP_PORTS else [use_tls]
    http_probe = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: IntelGuard2\r\n\r\n".encode()
    for tls in attempts:
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=_insecure_ctx() if tls else None,
                                        server_hostname=host if tls else None),
                timeout,
            )
            if port in HTTP_PORTS:
                writer.write(http_probe)
                await writer.drain()
            elif port == 6379:
                writer.write(b"INFO server\r\n")
                await writer.drain()
            else:
                try:
                    data = await asyncio.wait_for(reader.read(2048), min(timeout, 1.2))
                except TimeoutError:
                    data = b""
                if data:
                    return data, tls
                writer.write(http_probe)
                await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout)
            if data:
                return data, tls
        except (TimeoutError, OSError, ssl.SSLError):
            continue
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()
    return None, use_tls


async def probe(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (TimeoutError, OSError):
        return False
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()
    return True


async def scan_host(
    host: str,
    ports: Iterable[int],
    *,
    concurrency: int = 200,
    timeout: float = 1.5,
    on_service: OnService | None = None,
) -> list[Service]:
    sem = asyncio.Semaphore(concurrency)
    found: list[Service] = []

    async def worker(port: int) -> None:
        async with sem:
            if not await probe(host, port, timeout):
                return
            banner, tls = await _grab(host, port, timeout * 2)
            svc = identify(port, banner, tls)
            found.append(svc)
            if on_service:
                await on_service(svc)

    await asyncio.gather(*(worker(p) for p in ports))
    return sorted(found, key=lambda s: s.port)


async def is_reachable(host: str, timeout: float = 1.5) -> bool:
    """ICMP needs root, so treat 'any common port answers or refuses fast' as alive."""
    async def attempt(port: int) -> bool:
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
            w.close()
            return True
        except ConnectionRefusedError:
            return True  # an RST means a live host
        except (TimeoutError, OSError):
            return False

    results = await asyncio.gather(*(attempt(p) for p in (80, 443, 22, 445, 3389)))
    return any(results)
