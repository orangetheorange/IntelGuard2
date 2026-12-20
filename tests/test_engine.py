import json

import httpx

from intelguard.engine import run_scan
from intelguard.intel import IntelClient, cpe_for, cve_findings
from intelguard.models import ScanStatus, Service
from intelguard.report import to_html, to_markdown, to_sarif
from intelguard.store import Store, diff
from intelguard.targets import parse_target


async def test_full_scan_against_lab(lab):
    target = parse_target(f"http://127.0.0.1:{lab['http']}/item?id=1")
    events = []

    async def emit(ev):
        events.append(ev)

    store = Store()
    ports = ",".join(str(p) for p in lab.values())
    scan = await run_scan(target, ports=ports, active=True, use_intel=False, use_ai=False, store=store, emit=emit)

    assert scan.status is ScanStatus.DONE, scan.error
    titles = {f.title for f in scan.findings}
    checks = {f.check_id for f in scan.findings}
    assert "Redis accepts commands without authentication" in titles
    assert "Anonymous FTP access enabled" in titles
    assert "Exposed environment file" in titles
    assert "Exposed Git repository" in titles
    assert "web.sqli" in checks
    assert "http.security-headers" in checks
    assert "http.version-disclosure" in checks
    assert scan.risk_score >= 90
    assert scan.narrative and scan.narrative.generated_by == "intelguard-template"
    assert scan.plan and {r.id for r in scan.plan.roles} >= {"web", "database"}

    kinds = [e["type"] for e in events]
    assert kinds[0] == "stage" and kinds[-1] == "done"
    assert kinds.count("service") == 3 and "plan" in kinds and "finding" in kinds

    # persistence, learning, and diffing
    assert store.get(scan.id).risk_score == scan.risk_score
    assert store.stats()[("web", "web.sqli")] == (1, 1)
    second = await run_scan(target, ports=str(lab["http"]), use_intel=False, use_ai=False, store=store)
    d = diff(store.previous(second), second)
    assert d["closed_ports"] == sorted([lab["redis"], lab["ftp"]])
    assert "Redis accepts commands without authentication" in d["resolved_findings"]

    # renderers
    md, html, sarif = to_markdown(scan, d), to_html(scan), json.loads(to_sarif(scan))
    assert "Exposed environment file" in md and "<script" not in html.lower()
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


async def test_public_target_refused_without_authorization():
    import pytest

    from intelguard.targets import ScopeError

    with pytest.raises(ScopeError):
        await run_scan(parse_target("1.1.1.1"), use_ai=False)


def test_cpe_mapping():
    assert cpe_for(Service(port=22, product="OpenSSH", version="8.9p1")) == "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"
    assert cpe_for(Service(port=80, product="Apache httpd", version="2.4.49")).startswith("cpe:2.3:a:apache:http_server:2.4.49")
    assert cpe_for(Service(port=80, product="Apache httpd")) is None


async def test_intel_enrichment_with_mocked_feeds(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if "nvd.nist.gov" in str(request.url):
            assert request.url.params["virtualMatchString"].startswith("cpe:2.3:a:apache:http_server:2.4.49")
            return httpx.Response(200, json={"vulnerabilities": [
                {"cve": {"id": "CVE-2021-41773", "descriptions": [{"lang": "en", "value": "Path traversal"}],
                         "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}},
                {"cve": {"id": "CVE-2021-0001", "descriptions": [{"lang": "en", "value": "Minor"}],
                         "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3}}]}}},
            ]})
        if "cisa.gov" in str(request.url):
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2021-41773"}]})
        if "first.org" in str(request.url):
            return httpx.Response(200, json={"data": [{"cve": "CVE-2021-41773", "epss": "0.97"}]})
        return httpx.Response(404)

    from intelguard.intel import Cache

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = IntelClient(http, cache=Cache(tmp_path))
        svc = Service(port=80, name="http", product="Apache httpd", version="2.4.49")
        cves = await client.enrich_service(svc)
    assert {c.id for c in cves if c.kev} == {"CVE-2021-41773"}
    findings = cve_findings("intel.known-cves", svc, cves)
    kev = [f for f in findings if f.kev]
    assert kev and kev[0].severity.value == "critical" and kev[0].epss == 0.97
    assert any("1 known CVE" in f.title for f in findings)
