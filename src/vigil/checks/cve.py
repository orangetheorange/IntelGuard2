"""Version -> CVE matching, prioritized by CISA KEV and EPSS."""

from __future__ import annotations

import asyncio

from ..intel import IntelClient, cpe_for, cve_findings
from ..models import Finding, Service
from .base import Check, CheckContext, register


@register
class KnownCVEs(Check):
    id = "intel.known-cves"
    title = "Known vulnerabilities for detected versions"
    summary = "Maps product/version banners to NVD CVEs, then ranks by CISA KEV membership and EPSS."
    base_priority = 0.8
    nse = ("vulners",)

    def matches(self, svc: Service) -> bool:
        return cpe_for(svc) is not None

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:
        client = ctx.notes.get("intel")
        if not isinstance(client, IntelClient):
            client = IntelClient(ctx.http)
        results = await asyncio.gather(*(client.enrich_service(s) for s in services))
        out: list[Finding] = []
        for svc, cves in zip(services, results, strict=True):
            out.extend(cve_findings(self.id, svc, cves))
        return out
