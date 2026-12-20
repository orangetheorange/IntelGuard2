"""Passive web checks: headers, cookies, disclosure and exposed sensitive files."""

from __future__ import annotations

import asyncio
import re

import httpx

from ..models import Finding, Service, Severity
from .base import HTTP_NAMES, Check, CheckContext, register

_SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS missing", Severity.MEDIUM, "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`."),
    "content-security-policy": ("Content-Security-Policy missing", Severity.MEDIUM, "Define a restrictive CSP (start with `default-src 'self'`)."),
    "x-content-type-options": ("X-Content-Type-Options missing", Severity.LOW, "Add `X-Content-Type-Options: nosniff`."),
    "x-frame-options": ("Clickjacking protection missing", Severity.LOW, "Add `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`."),
    "referrer-policy": ("Referrer-Policy missing", Severity.INFO, "Add `Referrer-Policy: strict-origin-when-cross-origin`."),
}


async def _get(ctx: CheckContext, url: str, **kw) -> httpx.Response | None:
    try:
        return await ctx.http.get(url, timeout=ctx.timeout, **kw)
    except httpx.HTTPError:
        return None


@register
class SecurityHeaders(Check):
    id = "http.security-headers"
    title = "HTTP security headers"
    summary = "Checks for HSTS, CSP, X-Content-Type-Options, framing and referrer policy."
    service_names = frozenset(HTTP_NAMES)
    roles = frozenset({"web"})
    base_priority = 0.6
    nse = ("http-security-headers",)

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out: list[Finding] = []
        for svc in services:
            r = await _get(ctx, ctx.base_url(svc) + "/")
            if r is None:
                continue
            headers = {k.lower() for k in r.headers}
            is_tls = str(r.url).startswith("https")
            for name, (title, sev, fix) in _SECURITY_HEADERS.items():
                if name == "strict-transport-security" and not is_tls:
                    continue
                if name == "x-frame-options" and "frame-ancestors" in r.headers.get("content-security-policy", ""):
                    continue
                if name not in headers:
                    out.append(Finding(
                        check_id=self.id, title=title, severity=sev, port=svc.port,
                        description=f"`{r.url}` does not send the `{name}` response header.",
                        remediation=fix, cwe="CWE-693", evidence=f"HTTP {r.status_code}",
                        references=["https://owasp.org/www-project-secure-headers/"],
                    ))
        return out


@register
class CookieFlags(Check):
    id = "http.cookie-flags"
    title = "Cookie security attributes"
    summary = "Flags session cookies set without Secure, HttpOnly or SameSite."
    service_names = frozenset(HTTP_NAMES)
    roles = frozenset({"web"})
    base_priority = 0.45
    nse = ("http-cookie-flags",)

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out: list[Finding] = []
        for svc in services:
            r = await _get(ctx, ctx.base_url(svc) + "/")
            if r is None:
                continue
            for raw in r.headers.get_list("set-cookie"):
                name = raw.split("=", 1)[0].strip()
                attrs = raw.lower()
                missing = [a for a in ("secure", "httponly", "samesite") if a not in attrs]
                if str(r.url).startswith("http://") and "secure" in missing:
                    missing.remove("secure")
                if missing:
                    out.append(Finding(
                        check_id=self.id, title=f"Cookie `{name}` missing {', '.join(missing)}",
                        severity=Severity.LOW if "httponly" not in missing else Severity.MEDIUM,
                        port=svc.port, cwe="CWE-1004",
                        description=f"The cookie `{name}` is set without the {', '.join(missing)} attribute(s).",
                        remediation="Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session cookies.",
                        evidence=raw[:200], attack=["T1539"],
                    ))
        return out


@register
class VersionDisclosure(Check):
    id = "http.version-disclosure"
    title = "Server version disclosure"
    summary = "Detects Server / X-Powered-By headers that reveal exact software versions."
    service_names = frozenset(HTTP_NAMES)
    roles = frozenset({"web"})
    base_priority = 0.4
    nse = ("http-server-header", "http-headers")

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out: list[Finding] = []
        for svc in services:
            r = await _get(ctx, ctx.base_url(svc) + "/")
            if r is None:
                continue
            leaks = [f"{h}: {r.headers[h]}" for h in ("server", "x-powered-by", "x-aspnet-version")
                     if h in r.headers and re.search(r"\d", r.headers[h])]
            if leaks:
                out.append(Finding(
                    check_id=self.id, title="Software version disclosed in HTTP headers",
                    severity=Severity.LOW, port=svc.port, cwe="CWE-200", attack=["T1592.002"],
                    description="Exact version strings help attackers match the host to known exploits.",
                    remediation="Suppress version tokens (e.g. `ServerTokens Prod`, `server_tokens off`, remove X-Powered-By).",
                    evidence="; ".join(leaks),
                ))
        return out


_SENSITIVE_PATHS: list[tuple[str, str, Severity, re.Pattern[str]]] = [
    ("/.git/HEAD", "Exposed Git repository", Severity.HIGH, re.compile(r"^ref: refs/", re.M)),
    ("/.env", "Exposed environment file", Severity.CRITICAL, re.compile(r"^[A-Z0-9_]+=", re.M)),
    ("/.DS_Store", "Exposed .DS_Store file", Severity.LOW, re.compile(r"Bud1")),
    ("/server-status", "Apache server-status exposed", Severity.MEDIUM, re.compile(r"Apache Server Status")),
    ("/phpinfo.php", "phpinfo() page exposed", Severity.MEDIUM, re.compile(r"PHP Version")),
    ("/actuator/env", "Spring Boot actuator exposed", Severity.HIGH, re.compile(r"propertySources")),
    ("/.aws/credentials", "Exposed AWS credentials", Severity.CRITICAL, re.compile(r"aws_access_key_id")),
    ("/backup.zip", "Backup archive exposed", Severity.HIGH, re.compile(r"^PK\x03\x04")),
    ("/wp-config.php.bak", "WordPress config backup exposed", Severity.CRITICAL, re.compile(r"DB_PASSWORD")),
]


@register
class SensitiveFiles(Check):
    id = "http.sensitive-files"
    title = "Exposed sensitive files"
    summary = "Requests a short list of well-known secrets/backup paths and validates their content."
    service_names = frozenset(HTTP_NAMES)
    roles = frozenset({"web"})
    base_priority = 0.75
    nse = ("http-git", "http-backup-finder", "http-config-backup")

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        out: list[Finding] = []

        async def one(svc: Service, path: str, title: str, sev: Severity, sig: re.Pattern[str]) -> None:
            r = await _get(ctx, ctx.base_url(svc) + path, follow_redirects=False)
            if r is None or r.status_code != 200:
                return
            body = r.content[:4096].decode("latin-1")
            if sig.search(body):
                out.append(Finding(
                    check_id=self.id, title=title, severity=sev, port=svc.port, cwe="CWE-538",
                    attack=["T1552.001"], evidence=f"GET {path} -> 200, content matched signature",
                    description=f"`{path}` is publicly readable and contains what looks like sensitive data.",
                    remediation="Remove the file from the web root and block dot-files at the web server; rotate any exposed secrets.",
                ))

        await asyncio.gather(*(one(s, *p) for s in services for p in _SENSITIVE_PATHS))
        return out


@register
class CleartextHTTP(Check):
    id = "http.no-https-redirect"
    title = "HTTP without HTTPS redirect"
    summary = "Plain-HTTP endpoints that serve content instead of redirecting to HTTPS."
    service_names = frozenset({"http", "http-proxy"})
    roles = frozenset({"web"})
    base_priority = 0.35

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        has_https = any(s.tls for s in ctx.services)
        out: list[Finding] = []
        for svc in services:
            if svc.tls:
                continue
            r = await _get(ctx, ctx.base_url(svc) + "/", follow_redirects=False)
            if r is None:
                continue
            loc = r.headers.get("location", "")
            if not (r.is_redirect and loc.startswith("https://")):
                out.append(Finding(
                    check_id=self.id, title="Content served over cleartext HTTP", port=svc.port,
                    severity=Severity.MEDIUM if has_https else Severity.LOW, cwe="CWE-319", attack=["T1557"],
                    description="Traffic to this endpoint can be read or modified by anyone on the network path.",
                    remediation="Redirect all HTTP requests to HTTPS (301) and enable HSTS.",
                    evidence=f"GET / -> {r.status_code}",
                ))
        return out
