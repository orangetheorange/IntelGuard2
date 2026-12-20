"""TLS posture: certificate validity/expiry and legacy protocol support."""

from __future__ import annotations

import asyncio
import contextlib
import ssl
from datetime import UTC, datetime

from ..models import Finding, Service, Severity
from .base import Check, CheckContext, register


async def _handshake(
    host: str, port: int, ctx: ssl.SSLContext, timeout: float
) -> tuple[ssl.SSLObject | None, str | None]:
    """Return (ssl_object, verification_error)."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=host), timeout
        )
    except ssl.SSLCertVerificationError as exc:
        return None, exc.verify_message or str(exc)
    except (TimeoutError, OSError, ssl.SSLError):
        return None, None
    obj = writer.get_extra_info("ssl_object")
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()
    return obj, None


@register
class TLSPosture(Check):
    id = "tls.posture"
    title = "TLS certificate and protocol posture"
    summary = "Validates the certificate chain and expiry, and probes for TLS 1.0/1.1 support."
    roles = frozenset({"web", "mail", "directory"})
    base_priority = 0.65
    nse = ("ssl-cert", "ssl-enum-ciphers")

    def matches(self, svc: Service) -> bool:
        return svc.tls

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out: list[Finding] = []
        for svc in services:
            ok, verr = await _handshake(ctx.host, svc.port, ssl.create_default_context(), ctx.timeout)
            if ok is not None:
                cert = ok.getpeercert() or {}
                if "notAfter" in cert:
                    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
                    days = (expires - datetime.now(UTC)).days
                    if days < 21:
                        out.append(Finding(
                            check_id=self.id, title="TLS certificate expiring soon", severity=Severity.LOW,
                            port=svc.port, evidence=f"notAfter {expires:%Y-%m-%d}",
                            description=f"The certificate expires in {days} day(s).",
                            remediation="Renew now and automate renewal (e.g. ACME).",
                        ))
            elif verr and "expired" in verr.lower():
                out.append(Finding(
                    check_id=self.id, title="TLS certificate expired", severity=Severity.HIGH,
                    port=svc.port, cwe="CWE-298", evidence=verr,
                    description="The certificate presented by the server has expired.",
                    remediation="Renew the certificate and automate renewal (e.g. ACME).",
                ))
            elif verr:
                out.append(Finding(
                    check_id=self.id, title="Untrusted TLS certificate", severity=Severity.MEDIUM,
                    port=svc.port, cwe="CWE-295", attack=["T1557"], evidence=verr,
                    description="The certificate failed validation (self-signed, wrong hostname or incomplete chain).",
                    remediation="Install a certificate from a trusted CA that matches the hostname, including intermediates.",
                ))
            else:
                continue  # no TLS handshake at all
            for version, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
                legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                legacy.check_hostname = False
                legacy.verify_mode = ssl.CERT_NONE
                try:
                    legacy.minimum_version = version
                    legacy.maximum_version = version
                    legacy.set_ciphers("ALL:@SECLEVEL=0")
                except (ValueError, ssl.SSLError):
                    continue  # local OpenSSL cannot speak it; cannot test
                if (await _handshake(ctx.host, svc.port, legacy, ctx.timeout))[0]:
                    out.append(Finding(
                        check_id=self.id, title=f"Legacy protocol {label} enabled", severity=Severity.MEDIUM,
                        port=svc.port, cwe="CWE-327",
                        description=f"The server accepts {label}, which is deprecated (RFC 8996).",
                        remediation="Disable TLS 1.0/1.1; allow TLS 1.2 and 1.3 only.",
                    ))
        return out
