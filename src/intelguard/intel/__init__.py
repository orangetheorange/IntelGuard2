"""Threat-intelligence enrichment: NVD CVEs, CISA KEV and FIRST EPSS.

Every source is cached on disk (``$INTELGUARD_HOME/cache``) and every failure is
non-fatal: a scan without network access still completes, just without CVEs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from ..models import Finding, Service, Severity
from ..paths import intelguard_home

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# Banner product -> NVD CPE "vendor:product". Extend freely.
CPE_MAP: dict[str, str] = {
    "openssh": "openbsd:openssh",
    "apache httpd": "apache:http_server",
    "apache tomcat": "apache:tomcat",
    "nginx": "f5:nginx",
    "microsoft iis": "microsoft:internet_information_services",
    "lighttpd": "lighttpd:lighttpd",
    "vsftpd": "beasts:vsftpd",
    "proftpd": "proftpd:proftpd",
    "exim": "exim:exim",
    "mysql": "oracle:mysql",
    "mariadb": "mariadb:mariadb",
    "postgresql": "postgresql:postgresql",
    "redis": "redis:redis",
    "dropbear": "dropbear_ssh_project:dropbear_ssh",
    "samba": "samba:samba",
    "jetty": "eclipse:jetty",
    "werkzeug": "palletsprojects:werkzeug",
    "filezilla server": "filezilla-project:filezilla_server",
}

_VERSION_RE = re.compile(r"^\d+(\.\d+)*")


@dataclass
class CVE:
    id: str
    cvss: float | None
    severity: Severity
    summary: str
    kev: bool = False
    epss: float | None = None


def _severity(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def cpe_for(svc: Service) -> str | None:
    if not svc.product or not svc.version:
        return None
    vendor_product = CPE_MAP.get(svc.product.lower())
    if not vendor_product:
        return None
    version = svc.version
    if svc.product.lower() == "openssh":
        version = version.split("p")[0]  # NVD versions OpenSSH as 8.9, not 8.9p1
    else:
        m = _VERSION_RE.match(version)
        if not m:
            return None
        version = m.group(0)
    return f"cpe:2.3:a:{vendor_product}:{version}:*:*:*:*:*:*:*"


class Cache:
    def __init__(self, root: Path | None = None, ttl: float = 86400):
        self.root = (root or intelguard_home() / "cache")
        self.root.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl

    def _path(self, key: str) -> Path:
        return self.root / (hashlib.sha256(key.encode()).hexdigest()[:24] + ".json")

    def get(self, key: str) -> object | None:
        p = self._path(key)
        if p.exists() and time.time() - p.stat().st_mtime < self.ttl:
            try:
                return json.loads(p.read_text())
            except json.JSONDecodeError:
                return None
        return None

    def put(self, key: str, value: object) -> None:
        self._path(key).write_text(json.dumps(value))


class IntelClient:
    def __init__(self, http: httpx.AsyncClient, cache: Cache | None = None, nvd_api_key: str | None = None):
        self.http = http
        self.cache = cache or Cache()
        self.nvd_api_key = nvd_api_key or os.environ.get("NVD_API_KEY")
        self._kev: set[str] | None = None

    async def kev_ids(self) -> set[str]:
        if self._kev is not None:
            return self._kev
        data = self.cache.get(KEV_URL)
        if data is None:
            try:
                r = await self.http.get(KEV_URL, timeout=30)
                r.raise_for_status()
                data = [v["cveID"] for v in r.json().get("vulnerabilities", [])]
                self.cache.put(KEV_URL, data)
            except (httpx.HTTPError, ValueError, KeyError):
                data = []
        self._kev = set(data)  # type: ignore[arg-type]
        return self._kev

    async def epss(self, cve_ids: list[str]) -> dict[str, float]:
        if not cve_ids:
            return {}
        key = "epss:" + ",".join(sorted(cve_ids))
        data = self.cache.get(key)
        if data is None:
            data = {}
            try:
                for i in range(0, len(cve_ids), 100):
                    r = await self.http.get(EPSS_URL, params={"cve": ",".join(cve_ids[i:i + 100])}, timeout=20)
                    r.raise_for_status()
                    data.update({row["cve"]: float(row["epss"]) for row in r.json().get("data", [])})
                self.cache.put(key, data)
            except (httpx.HTTPError, ValueError, KeyError):
                pass
        return data  # type: ignore[return-value]

    async def cves_for_cpe(self, cpe: str, limit: int = 500) -> list[CVE]:
        cache_key = f"nvd:{limit}:{cpe}"
        data = self.cache.get(cache_key)
        if data is None:
            headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else {}
            try:
                r = await self.http.get(
                    NVD_URL, params={"virtualMatchString": cpe, "resultsPerPage": limit, "noRejected": ""},
                    headers=headers, timeout=30,
                )
                r.raise_for_status()
                data = r.json()
                self.cache.put(cache_key, data)
            except (httpx.HTTPError, ValueError):
                return []
        out: list[CVE] = []
        for item in data.get("vulnerabilities", []):  # type: ignore[union-attr]
            cve = item.get("cve", {})
            metrics = cve.get("metrics", {})
            score = None
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    score = metrics[key][0]["cvssData"].get("baseScore")
                    break
            desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
            out.append(CVE(id=cve.get("id", "?"), cvss=score, severity=_severity(score), summary=desc))
        return out

    async def enrich_service(self, svc: Service) -> list[CVE]:
        cpe = cpe_for(svc)
        if not cpe:
            return []
        cves = await self.cves_for_cpe(cpe)
        if not cves:
            return []
        kev = await self.kev_ids()
        epss = await self.epss([c.id for c in cves])
        for c in cves:
            c.kev = c.id in kev
            c.epss = epss.get(c.id)
        return cves


def cve_findings(check_id: str, svc: Service, cves: list[CVE], top: int = 8) -> list[Finding]:
    """Summarize matched CVEs: one finding per KEV entry, plus one roll-up for the rest."""
    if not cves:
        return []

    def prio(c: CVE) -> tuple:
        return (c.kev, c.epss or 0, c.cvss or 0)

    ranked = sorted(cves, key=prio, reverse=True)
    out: list[Finding] = []
    for c in [c for c in ranked if c.kev][:top]:
        out.append(Finding(
            check_id=check_id, title=f"{c.id} in {svc.label} (actively exploited)",
            severity=Severity.CRITICAL if (c.cvss or 0) >= 7 else Severity.HIGH, port=svc.port,
            description=c.summary[:600], cves=[c.id], kev=True, epss=c.epss, attack=["T1190"],
            remediation=f"Patch {svc.product} immediately: this CVE is in CISA's Known Exploited Vulnerabilities catalog.",
            references=[f"https://nvd.nist.gov/vuln/detail/{c.id}"],
            evidence=f"CVSS {c.cvss}, EPSS {c.epss}",
        ))
    rest = [c for c in ranked if not c.kev]
    if rest:
        worst = max((c.severity for c in rest), key=lambda s: s.rank)
        ids = [c.id for c in rest[:top]]
        out.append(Finding(
            check_id=check_id, title=f"{len(rest)} known CVE(s) affect {svc.label}", severity=worst, port=svc.port,
            description="NVD lists vulnerabilities for this exact product version. Top by exploit probability: "
            + ", ".join(f"{c.id} (CVSS {c.cvss}, EPSS {c.epss:.3f})" if c.epss is not None else f"{c.id} (CVSS {c.cvss})"
                        for c in rest[:5]),
            cves=ids, epss=max((c.epss or 0) for c in rest) or None,
            remediation=f"Upgrade {svc.product} to a supported, patched release; check vendor advisories for backports.",
            references=[f"https://nvd.nist.gov/vuln/detail/{i}" for i in ids[:3]],
            evidence=f"Matched via CPE {cpe_for(svc)}",
        ))
    return out
