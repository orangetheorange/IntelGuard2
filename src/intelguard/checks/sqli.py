"""Active SQL-injection detection (requires --active).

IntelGuard shelled out to a bundled copy of sqlmap at --level=3 --risk=2.
IntelGuard2 does its own *detection only*: it never extracts data. For each query
parameter it sends three probes and compares responses:

1. error-based: a lone quote, looking for database error signatures;
2. boolean-based: `AND 1=1` vs `AND 1=2` variants, looking for a stable
   true/false response split that the baseline does not show.

Confirmed candidates can then be handed to sqlmap by the operator.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from ..models import Finding, Service, Severity, TargetKind
from .base import HTTP_NAMES, Check, CheckContext, register

DB_ERRORS = re.compile(
    r"(SQL syntax.*MySQL|Warning.*mysql_|MySqlException|valid MySQL result|"
    r"PostgreSQL.*ERROR|pg_query\(\)|PSQLException|unterminated quoted string|"
    r"ORA-\d{5}|Oracle error|Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark|"
    r"SQLServerException|SQLite3::|sqlite3\.OperationalError|SQLITE_ERROR|near \".*\": syntax error)",
    re.I,
)


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    params = [(k, value if k == name else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunparse(parts._replace(query=urlencode(params)))


def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a[:5000], b[:5000]).quick_ratio()


@register
class SQLInjection(Check):
    id = "web.sqli"
    title = "SQL injection (detection)"
    summary = "Error- and boolean-based SQLi detection on URL query parameters. Never extracts data."
    service_names = frozenset(HTTP_NAMES)
    roles = frozenset({"web"})
    base_priority = 0.7
    active = True
    nse = ("http-sql-injection",)

    def targets(self, services: list[Service]) -> list[Service]:
        return services[:1] if services else []

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        if ctx.target.kind is not TargetKind.URL or not ctx.target.url:
            return []
        url = ctx.target.url
        params = parse_qsl(urlparse(url).query, keep_blank_values=True)
        if not params:
            return []

        async def fetch(u: str) -> httpx.Response | None:
            try:
                return await ctx.http.get(u, timeout=ctx.timeout)
            except httpx.HTTPError:
                return None

        base = await fetch(url)
        base2 = await fetch(url)
        if base is None or base2 is None:
            return []
        noise = _similar(base.text, base2.text)
        out: list[Finding] = []
        for name, value in params:
            err = await fetch(_with_param(url, name, value + "'"))
            if err is not None and DB_ERRORS.search(err.text) and not DB_ERRORS.search(base.text):
                out.append(self._finding(ctx, name, "error-based", DB_ERRORS.search(err.text).group(0)))
                continue
            for wrap in ("{v} AND 1=1", "{v}' AND '1'='1"):
                t = await fetch(_with_param(url, name, wrap.format(v=value)))
                f = await fetch(_with_param(url, name, wrap.replace("1=1", "1=2").replace("'1'='1", "'1'='2").format(v=value)))
                if t is None or f is None:
                    continue
                true_sim, false_sim = _similar(base.text, t.text), _similar(base.text, f.text)
                if true_sim >= min(noise, 0.98) - 0.02 and false_sim < true_sim - 0.15:
                    out.append(self._finding(
                        ctx, name, "boolean-based",
                        f"true-condition similarity {true_sim:.2f}, false-condition {false_sim:.2f}",
                    ))
                    break
        return out

    def _finding(self, ctx: CheckContext, param: str, kind: str, evidence: str) -> Finding:
        return Finding(
            check_id=self.id, title=f"SQL injection in parameter `{param}` ({kind})", severity=Severity.CRITICAL,
            port=ctx.target.port, cwe="CWE-89", attack=["T1190"], evidence=evidence,
            description=f"The `{param}` parameter of {ctx.target.url} is concatenated into a SQL query.",
            remediation="Use parameterized queries / prepared statements everywhere; validate input types; run the DB account with least privilege.",
            references=["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"],
        )
