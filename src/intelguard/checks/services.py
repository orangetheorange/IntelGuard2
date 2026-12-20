"""Network-service checks. All are read-only protocol probes: nothing is written or brute-forced."""

from __future__ import annotations

import asyncio
import contextlib
import struct

import httpx

from ..models import Finding, Service, Severity
from .base import Check, CheckContext, register


async def _exchange(host: str, port: int, payload: bytes | None, timeout: float, read: int = 4096) -> bytes:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    try:
        if payload is None:
            return await asyncio.wait_for(reader.read(read), timeout)
        banner = b""
        with contextlib.suppress(TimeoutError):
            banner = await asyncio.wait_for(reader.read(read), 0.5)
        writer.write(payload)
        await writer.drain()
        return banner + await asyncio.wait_for(reader.read(read), timeout)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


def _finding(check: Check, svc: Service, **kw) -> Finding:
    return Finding(check_id=check.id, port=svc.port, **kw)


@register
class FTPAnonymous(Check):
    id = "ftp.anonymous"
    title = "Anonymous FTP login"
    summary = "Tries the public `anonymous` login that FTP servers advertise by convention."
    service_names = frozenset({"ftp"})
    roles = frozenset({"file-server"})
    base_priority = 0.7
    nse = ("ftp-anon", "ftp-vuln*")

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ctx.host, svc.port), ctx.timeout)
            except (TimeoutError, OSError):
                continue
            try:
                await asyncio.wait_for(reader.readline(), ctx.timeout)
                writer.write(b"USER anonymous\r\n")
                await writer.drain()
                await asyncio.wait_for(reader.readline(), ctx.timeout)
                writer.write(b"PASS intelguard@example.invalid\r\n")
                await writer.drain()
                resp = (await asyncio.wait_for(reader.readline(), ctx.timeout)).decode(errors="replace")
                writer.write(b"QUIT\r\n")
            except (TimeoutError, OSError):
                continue
            finally:
                writer.close()
            if resp.startswith("230"):
                out.append(_finding(
                    self, svc, title="Anonymous FTP access enabled", severity=Severity.HIGH, cwe="CWE-287",
                    attack=["T1078.001"], evidence=resp.strip(),
                    description="Anyone can log in to the FTP server without credentials.",
                    remediation="Disable anonymous login (`anonymous_enable=NO`) unless it is an intentional public mirror; migrate to SFTP.",
                ))
        return out


@register
class RedisNoAuth(Check):
    id = "redis.no-auth"
    title = "Unauthenticated Redis"
    summary = "Sends `PING` and checks whether Redis answers without AUTH."
    service_names = frozenset({"redis"})
    roles = frozenset({"database"})
    base_priority = 0.85
    nse = ("redis-info",)

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                resp = await _exchange(ctx.host, svc.port, b"PING\r\n", ctx.timeout)
            except (TimeoutError, OSError):
                continue
            if b"+PONG" in resp:
                out.append(_finding(
                    self, svc, title="Redis accepts commands without authentication", severity=Severity.CRITICAL,
                    cwe="CWE-306", attack=["T1190", "T1505"], evidence="PING -> +PONG",
                    description="An unauthenticated Redis instance can be read, wiped, or abused to write files and gain code execution.",
                    remediation="Bind Redis to localhost/private interfaces, enable `requirepass` or ACLs, and enable protected-mode.",
                ))
        return out


@register
class MemcachedOpen(Check):
    id = "memcached.open"
    title = "Exposed Memcached"
    summary = "Sends `stats` to detect an open Memcached instance."
    service_names = frozenset({"memcached"})
    roles = frozenset({"database"})
    base_priority = 0.6
    nse = ("memcached-info",)

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                resp = await _exchange(ctx.host, svc.port, b"stats\r\n", ctx.timeout)
            except (TimeoutError, OSError):
                continue
            if b"STAT pid" in resp:
                out.append(_finding(
                    self, svc, title="Memcached reachable without authentication", severity=Severity.HIGH,
                    cwe="CWE-306", attack=["T1498.002"], evidence="stats -> STAT pid ...",
                    description="Open Memcached leaks cached data and has been abused for large DDoS amplification attacks.",
                    remediation="Bind to localhost, disable UDP (`-U 0`), and firewall port 11211.",
                ))
        return out


@register
class MongoNoAuth(Check):
    id = "mongodb.no-auth"
    title = "Unauthenticated MongoDB"
    summary = "Runs the read-only `listDatabases` command and checks whether it is permitted."
    service_names = frozenset({"mongodb"})
    roles = frozenset({"database"})
    base_priority = 0.8
    nse = ("mongodb-info", "mongodb-databases")

    @staticmethod
    def _op_msg(doc: bytes, request_id: int = 1) -> bytes:
        body = struct.pack("<I", 0) + b"\x00" + doc
        return struct.pack("<iiii", 16 + len(body), request_id, 0, 2013) + body

    @staticmethod
    def _bson_list_databases() -> bytes:
        def elem_int(name: str, v: int) -> bytes:
            return b"\x10" + name.encode() + b"\x00" + struct.pack("<i", v)

        def elem_str(name: str, v: str) -> bytes:
            raw = v.encode() + b"\x00"
            return b"\x02" + name.encode() + b"\x00" + struct.pack("<i", len(raw)) + raw

        body = elem_int("listDatabases", 1) + elem_int("nameOnly", 1) + elem_str("$db", "admin")
        return struct.pack("<i", len(body) + 5) + body + b"\x00"

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                resp = await _exchange(ctx.host, svc.port, self._op_msg(self._bson_list_databases()), ctx.timeout)
            except (TimeoutError, OSError):
                continue
            if b"databases" in resp and b"Unauthorized" not in resp and b"requires authentication" not in resp:
                out.append(_finding(
                    self, svc, title="MongoDB allows unauthenticated access", severity=Severity.CRITICAL,
                    cwe="CWE-306", attack=["T1190", "T1530"], evidence="listDatabases succeeded without credentials",
                    description="Anyone who can reach this port can read and delete every database.",
                    remediation="Enable `security.authorization`, bind to private interfaces, and firewall 27017.",
                ))
        return out


@register
class ElasticsearchOpen(Check):
    id = "elasticsearch.open"
    title = "Unauthenticated Elasticsearch"
    summary = "Requests `/_cat/indices` without credentials."
    service_names = frozenset({"elasticsearch"})
    ports = frozenset({9200})
    roles = frozenset({"database"})
    base_priority = 0.8

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                r = await ctx.http.get(ctx.base_url(svc) + "/_cat/indices?format=json", timeout=ctx.timeout)
            except httpx.HTTPError:
                continue
            if r.status_code == 200 and r.text.lstrip().startswith("["):
                out.append(_finding(
                    self, svc, title="Elasticsearch indices readable without authentication",
                    severity=Severity.CRITICAL, cwe="CWE-306", attack=["T1530"],
                    evidence=f"GET /_cat/indices -> 200 ({len(r.json())} indices)",
                    description="All indexed data can be read or deleted by anyone who can reach the cluster.",
                    remediation="Enable Elastic security (TLS + authentication) and restrict network access.",
                ))
        return out


@register
class DockerAPI(Check):
    id = "docker.api-exposed"
    title = "Exposed Docker Engine API"
    summary = "Requests `/version` on the Docker API port."
    service_names = frozenset({"docker"})
    ports = frozenset({2375})
    roles = frozenset({"container"})
    base_priority = 0.9
    nse = ("docker-version",)

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                r = await ctx.http.get(f"http://{ctx.host}:{svc.port}/version", timeout=ctx.timeout)
            except httpx.HTTPError:
                continue
            if r.status_code == 200 and "ApiVersion" in r.text:
                out.append(_finding(
                    self, svc, title="Docker Engine API exposed without TLS/auth", severity=Severity.CRITICAL,
                    cwe="CWE-306", attack=["T1610", "T1611"], evidence=f"GET /version -> {r.json().get('Version')}",
                    description="Unauthenticated Docker API access is equivalent to root on the host.",
                    remediation="Never expose 2375. Use the local socket, or mutual-TLS on 2376 behind a firewall.",
                ))
        return out


@register
class KubeletAnon(Check):
    id = "kubelet.anonymous"
    title = "Anonymous kubelet API"
    summary = "Requests `/pods` on the kubelet API."
    ports = frozenset({10250})
    service_names = frozenset({"kubelet"})
    roles = frozenset({"container"})
    base_priority = 0.85

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                r = await ctx.http.get(f"https://{ctx.host}:{svc.port}/pods", timeout=ctx.timeout)
            except httpx.HTTPError:
                continue
            if r.status_code == 200 and '"items"' in r.text:
                out.append(_finding(
                    self, svc, title="Kubelet API allows anonymous access", severity=Severity.CRITICAL,
                    cwe="CWE-306", attack=["T1609", "T1613"], evidence="GET /pods -> 200",
                    description="Anonymous kubelet access allows listing pods and executing commands in containers.",
                    remediation="Set `--anonymous-auth=false` and `--authorization-mode=Webhook` on every kubelet.",
                ))
        return out


@register
class VNCNoAuth(Check):
    id = "vnc.no-auth"
    title = "VNC without authentication"
    summary = "Reads the RFB security-type list and checks for type 1 (None)."
    service_names = frozenset({"vnc"})
    roles = frozenset({"remote-admin"})
    base_priority = 0.75
    nse = ("vnc-info", "realvnc-auth-bypass")

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(ctx.host, svc.port), ctx.timeout)
            except (TimeoutError, OSError):
                continue
            try:
                ver = await asyncio.wait_for(reader.readexactly(12), ctx.timeout)
                if not ver.startswith(b"RFB 003.00") or ver[10:11] < b"7":
                    continue
                writer.write(b"RFB 003.008\n")
                await writer.drain()
                n = (await asyncio.wait_for(reader.readexactly(1), ctx.timeout))[0]
                types = await asyncio.wait_for(reader.readexactly(n), ctx.timeout) if n else b""
            except (TimeoutError, OSError, asyncio.IncompleteReadError):
                continue
            finally:
                writer.close()
            if 1 in types:
                out.append(_finding(
                    self, svc, title="VNC server offers 'None' authentication", severity=Severity.CRITICAL,
                    cwe="CWE-306", attack=["T1021.005"], evidence=f"security types {list(types)}",
                    description="Anyone can take interactive control of this desktop.",
                    remediation="Require VNC authentication, tunnel VNC over SSH/VPN, and never expose it publicly.",
                ))
        return out


_SSH_WEAK = {
    "kex": {"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1"},
    "cipher": {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "arcfour", "arcfour128", "arcfour256"},
    "mac": {"hmac-md5", "hmac-md5-96", "hmac-sha1-96", "umac-64@openssh.com"},
}


def parse_kexinit(data: bytes) -> dict[str, list[str]]:
    """Parse the server's SSH_MSG_KEXINIT packet (RFC 4253 section 7.1)."""
    idx = data.find(b"\n")
    pkt = data[idx + 1:] if data.startswith(b"SSH-") else data
    if len(pkt) < 6:
        return {}
    pad = pkt[4]
    payload = pkt[5:5 + struct.unpack(">I", pkt[:4])[0] - pad - 1]
    if not payload or payload[0] != 20:
        return {}
    pos = 17
    lists: list[list[str]] = []
    for _ in range(8):
        if pos + 4 > len(payload):
            break
        (ln,) = struct.unpack(">I", payload[pos:pos + 4])
        lists.append(payload[pos + 4:pos + 4 + ln].decode(errors="replace").split(","))
        pos += 4 + ln
    if len(lists) < 6:
        return {}
    return {"kex": lists[0], "hostkey": lists[1], "cipher": lists[2], "mac": lists[4]}


@register
class SSHAlgorithms(Check):
    id = "ssh.weak-algorithms"
    title = "Weak SSH algorithms"
    summary = "Reads the server KEXINIT and flags SHA-1 key exchange, CBC/RC4 ciphers and MD5 MACs."
    service_names = frozenset({"ssh"})
    roles = frozenset({"remote-admin"})
    base_priority = 0.5
    nse = ("ssh2-enum-algos", "ssh-auth-methods")

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            try:
                data = await _exchange(ctx.host, svc.port, b"SSH-2.0-IntelGuard2_0.1\r\n", ctx.timeout, read=8192)
            except (TimeoutError, OSError):
                continue
            algos = parse_kexinit(data)
            weak = {k: sorted(set(v) & _SSH_WEAK[k]) for k, v in algos.items() if k in _SSH_WEAK}
            weak = {k: v for k, v in weak.items() if v}
            if weak:
                out.append(_finding(
                    self, svc, title="SSH server offers weak algorithms", severity=Severity.LOW, cwe="CWE-327",
                    evidence="; ".join(f"{k}: {', '.join(v)}" for k, v in weak.items()),
                    description="Legacy key-exchange, cipher or MAC algorithms weaken confidentiality against capable attackers.",
                    remediation="Restrict `KexAlgorithms`, `Ciphers` and `MACs` in sshd_config to modern defaults (curve25519, chacha20/aes-gcm, etm MACs).",
                ))
        return out


_EXPOSURE = {
    23: ("Telnet exposed", Severity.HIGH, "CWE-319", "Telnet sends credentials in cleartext. Replace with SSH.", ["T1021"]),
    445: ("SMB exposed", Severity.HIGH, "CWE-668", "SMB should never be reachable from untrusted networks (WannaCry, EternalBlue).", ["T1021.002"]),
    3389: ("RDP exposed", Severity.MEDIUM, "CWE-668", "Internet-facing RDP is a top ransomware entry point. Put it behind a VPN or gateway with MFA.", ["T1021.001", "T1133"]),
    5900: ("VNC exposed", Severity.MEDIUM, "CWE-668", "Restrict VNC to a VPN or SSH tunnel.", ["T1021.005"]),
    3306: ("MySQL exposed", Severity.MEDIUM, "CWE-668", "Bind the database to private interfaces and allow only application hosts.", ["T1190"]),
    5432: ("PostgreSQL exposed", Severity.MEDIUM, "CWE-668", "Bind the database to private interfaces and restrict pg_hba.conf.", ["T1190"]),
    1433: ("MSSQL exposed", Severity.MEDIUM, "CWE-668", "Firewall MSSQL to application hosts only.", ["T1190"]),
    1521: ("Oracle TNS exposed", Severity.MEDIUM, "CWE-668", "Firewall the listener to application hosts only.", ["T1190"]),
    5985: ("WinRM (HTTP) exposed", Severity.MEDIUM, "CWE-319", "Use WinRM over HTTPS and restrict to management networks.", ["T1021.006"]),
    502: ("Modbus/TCP exposed", Severity.CRITICAL, "CWE-306", "Modbus has no authentication. ICS protocols must never be reachable outside the OT network.", ["T0883"]),
    102: ("Siemens S7 exposed", Severity.CRITICAL, "CWE-306", "Isolate PLCs behind an industrial DMZ.", ["T0883"]),
    47808: ("BACnet exposed", Severity.HIGH, "CWE-306", "Isolate building-automation controllers behind a firewall.", ["T0883"]),
    1883: ("MQTT broker exposed", Severity.MEDIUM, "CWE-306", "Require authentication and TLS on the broker.", ["T1190"]),
    9100: ("Raw printing port exposed", Severity.LOW, "CWE-668", "Restrict JetDirect to the print server.", []),
}


@register
class RiskyExposure(Check):
    id = "net.risky-exposure"
    title = "Risky services reachable from scan origin"
    summary = "Flags management, database, file-sharing and ICS services that should not be broadly reachable."
    ports = frozenset(_EXPOSURE)
    roles = frozenset({"windows", "database", "ics", "remote-admin", "file-server"})
    base_priority = 0.55
    _NSE = {445: ("smb-vuln*", "smb-protocols"), 3389: ("rdp-vuln-ms12-020", "rdp-enum-encryption"),
            23: ("telnet-encryption",), 502: ("modbus-discover",), 102: ("s7-info",), 47808: ("bacnet-info",),
            3306: ("mysql-info", "mysql-empty-password"), 1433: ("ms-sql-info",), 5432: (),
            5900: ("vnc-info",)}

    def nse_for(self, services: list[Service]) -> tuple[str, ...]:
        return tuple(s for svc in services for s in self._NSE.get(svc.port, ()))

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out = []
        for svc in services:
            title, sev, cwe, fix, attack = _EXPOSURE[svc.port]
            if ctx.target.is_private and sev is not Severity.CRITICAL:
                sev = Severity(["info", "info", "low", "medium", "high"][sev.rank])  # internal exposure: one notch lower
            out.append(_finding(
                self, svc, title=title, severity=sev, cwe=cwe, attack=attack, evidence=svc.banner or svc.label,
                description=f"Port {svc.port} ({svc.label}) is reachable from where this scan ran.", remediation=fix,
            ))
        return out
