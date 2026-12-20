"""MCP server: lets an AI assistant drive an IntelGuard2 instance.

`intelguard mcp` speaks the Model Context Protocol over stdio and talks to a running IntelGuard2
service through its REST API, authenticated with a personal API token (Account page ▸ API tokens).
Scans an assistant starts therefore appear live in the web app, are limited by that user's role,
respect the instance's scope rules and are recorded in the audit log under that user's name.

    INTELGUARD_URL=http://127.0.0.1:8765 INTELGUARD_API_TOKEN=igt_... intelguard mcp
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Annotated, Any, Literal

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__

DEFAULT_URL = "http://127.0.0.1:8765"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

INSTRUCTIONS = """\
IntelGuard2 is a self-hosted exposure-assessment service for blue teams. These tools run scans
against hosts the user is responsible for and read the results.

Typical flow: `run_scan` (or `start_scan` then `wait_for_scan`) -> read the summary -> `get_finding`
or `get_report` for detail -> `compare_scans` against the previous scan of the same host ->
`add_monitoring` to rescan on an interval.

Rules:
- Only scan systems the user owns or is explicitly authorized to test. Private and loopback
  addresses are allowed by default; a public target needs `authorized=true`, which you may set only
  after the user has confirmed in this conversation that they are authorized to test that target.
- `active=true` sends attack-like payloads (for example SQL-injection probes). Use it only when the
  user has asked for active testing of that target.
- The instance may restrict scanning further with a scope list; a 403 means the target is out of
  scope. Tell the user rather than retrying with different flags.
- Report findings faithfully, including severity, KEV status and evidence; do not invent fixes the
  report does not support.
"""


class IntelGuardAPI:
    """Thin async client for the IntelGuard2 REST API."""

    def __init__(self, base_url: str, token: str | None, transport: httpx.AsyncBaseTransport | None = None):
        headers = {"User-Agent": f"intelguard-mcp/{__version__}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.AsyncClient(base_url=base_url.rstrip("/"), headers=headers, timeout=30,
                                      transport=transport)

    async def request(self, method: str, path: str, **kw: Any) -> Any:
        try:
            r = await self.http.request(method, "/api" + path, **kw)
        except httpx.HTTPError as exc:
            raise ToolError(f"cannot reach IntelGuard2 at {self.http.base_url}: {exc}") from exc
        if r.status_code == 401:
            raise ToolError("IntelGuard2 rejected the API token. Create one on the Account page and set "
                            "INTELGUARD_API_TOKEN.")
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            if isinstance(detail, list):  # FastAPI validation errors
                detail = "; ".join(d.get("msg", str(d)) for d in detail)
            raise ToolError(f"IntelGuard2 returned {r.status_code}: {detail}")
        ctype = r.headers.get("content-type", "")
        return r.json() if "json" in ctype and not path.endswith((".md", ".sarif")) else r.text

    async def get(self, path: str, **params: Any) -> Any:
        return await self.request("GET", path, params={k: v for k, v in params.items() if v is not None})

    async def post(self, path: str, body: dict) -> Any:
        return await self.request("POST", path, json=body)

    async def patch(self, path: str, body: dict) -> Any:
        return await self.request("PATCH", path, json=body)


# ---------------------------------------------------------------- shaping
def _finding_brief(f: dict) -> dict:
    return {k: v for k, v in {
        "id": f["id"], "severity": f["severity"], "title": f["title"], "port": f.get("port"),
        "kev": f.get("kev") or None, "epss": f.get("epss"), "cves": f.get("cves")[:3] if f.get("cves") else None,
    }.items() if v is not None}


def _scan_digest(payload: dict) -> dict:
    """A compact view of a scan that fits comfortably in a model's context."""
    s = payload["scan"]
    findings = sorted(s.get("findings", []), key=lambda f: (not f.get("kev"), SEV_ORDER.get(f["severity"], 9),
                                                           -(f.get("epss") or 0)))
    counts: dict[str, int] = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    n = s.get("narrative") or {}
    d = payload.get("diff") or {}
    out: dict[str, Any] = {
        "id": s["id"], "target": s["target"]["host"], "status": s["status"],
        "started_at": s.get("started_at"), "finished_at": s.get("finished_at"),
        "risk_score": s.get("risk_score"), "error": s.get("error"),
        "host_roles": [f"{r['name']} ({r['confidence']:.0%})" for r in (s.get("plan") or {}).get("roles", [])],
        "open_services": [f"{v['port']}/{v.get('product') or v['name']}" + (f" {v['version']}" if v.get("version") else "")
                          for v in s.get("services", [])],
        "finding_counts": counts,
        "findings": [_finding_brief(f) for f in findings[:25]],
        "web_url_path": f"/scans/{s['id']}",
    }
    if len(findings) > 25:
        out["findings_truncated"] = len(findings) - 25
    if n:
        out["summary"] = {"risk_rating": n.get("risk_rating"), "executive_summary": n.get("executive_summary"),
                          "fix_first": n.get("prioritized_actions", [])[:5], "written_by": n.get("generated_by")}
    if d and not d.get("baseline"):
        out["since_previous_scan"] = {"risk_delta": d.get("risk_delta"), "new_findings": d.get("new_findings", [])[:10],
                                      "resolved_findings": d.get("resolved_findings", [])[:10],
                                      "opened_ports": d.get("opened_ports"), "closed_ports": d.get("closed_ports")}
    return {k: v for k, v in out.items() if v not in (None, [], {})}


# ---------------------------------------------------------------- tool parameters
Target = Annotated[str, Field(description="One host: IP address, hostname or http(s) URL. CIDR ranges are not "
                                          "accepted by the service.")]
Ports = Annotated[str, Field(description="'top' (common ports), 'all', or a list such as '22,80,8000-8100'.")]
Active = Annotated[bool, Field(description="Send attack-like payloads (SQL-injection probes). Only when the user "
                                           "asked for active testing of this target.")]
Authorized = Annotated[bool, Field(description="Required for public targets. Set only after the user confirmed "
                                               "they are authorized to test this target.")]

Intel = Annotated[bool, Field(description="Look findings up in NVD, CISA KEV and EPSS. Turn off for a faster, "
                                          "offline pass.")]


# ---------------------------------------------------------------- server
def create_server(base_url: str | None = None, token: str | None = None,
                  transport: httpx.AsyncBaseTransport | None = None) -> MCPServer:
    logging.getLogger("httpx").setLevel(logging.WARNING)  # one INFO line per poll is noise in client logs
    api = IntelGuardAPI(base_url or os.environ.get("INTELGUARD_URL", DEFAULT_URL),
                        token if token is not None else os.environ.get("INTELGUARD_API_TOKEN"), transport)
    mcp = MCPServer("intelguard2", title="IntelGuard2", version=__version__, instructions=INSTRUCTIONS,
                    website_url="https://github.com/orangetheorange/IntelGuard2")
    ro = ToolAnnotations(read_only_hint=True, open_world_hint=False)
    scan_ann = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=True)

    async def _start(target: str, ports: str, active: bool, authorized: bool, intel: bool = True) -> str:
        res = await api.post("/scans", {"target": target, "ports": ports, "active": active, "authorized": authorized,
                                        "intel": intel})
        return res["id"]

    async def _wait(scan_id: str, timeout: float, ctx: Context | None) -> dict:
        deadline = time.monotonic() + timeout
        tick = 0
        while True:
            payload = await api.get(f"/scans/{scan_id}")
            status = payload["scan"]["status"]
            if status in ("done", "failed"):
                return payload
            if time.monotonic() >= deadline:
                return payload
            if ctx is not None:
                found = len(payload["scan"].get("findings", []))
                await ctx.report_progress(tick, None, f"{status}: {len(payload['scan'].get('services', []))} services, "
                                                      f"{found} findings so far")
            tick += 1
            await asyncio.sleep(2)

    @mcp.tool(annotations=ro, structured_output=True)
    async def instance_status() -> dict:
        """Version of the IntelGuard2 instance, whether AI reports are active, and which optional
        integrations (Nmap, NVD key) are available. Call this first to confirm the connection works."""
        s = await api.get("/system")
        return {"version": s["version"], "ai_reports": s["ai"]["state"], "model": s["ai"]["model"],
                "checks_loaded": s["checks"], "nmap": s["nmap"], "nvd_api_key": s["nvd_api_key"]}

    @mcp.tool(annotations=scan_ann, structured_output=True)
    async def run_scan(target: Target, ports: Ports = "top", active: Active = False, authorized: Authorized = False,
                       threat_intel: Intel = True, timeout_seconds: Annotated[float, Field(ge=10, le=1800)] = 300,
                       ctx: Context | None = None) -> dict:
        """Scan one host and wait for the result. Discovers open services, infers what the host is,
        runs the checks those services call for, enriches findings with NVD, CISA KEV and EPSS, and
        returns a digest: risk score, findings (KEV first, then by severity) and the fix-first plan.
        If the scan is still running at the timeout, returns its current state; call wait_for_scan."""
        scan_id = await _start(target, ports, active, authorized, threat_intel)
        return _scan_digest(await _wait(scan_id, timeout_seconds, ctx))

    @mcp.tool(annotations=scan_ann, structured_output=True)
    async def start_scan(target: Target, ports: Ports = "top", active: Active = False,
                         authorized: Authorized = False, threat_intel: Intel = True) -> dict:
        """Start a scan without waiting. Returns the scan id; use wait_for_scan or get_scan later."""
        scan_id = await _start(target, ports, active, authorized, threat_intel)
        return {"scan_id": scan_id, "status": "running", "web_url_path": f"/scans/{scan_id}"}

    @mcp.tool(annotations=ro, structured_output=True)
    async def wait_for_scan(scan_id: str, timeout_seconds: Annotated[float, Field(ge=5, le=1800)] = 300,
                            ctx: Context | None = None) -> dict:
        """Wait until a scan finishes (or the timeout passes) and return its digest."""
        return _scan_digest(await _wait(scan_id, timeout_seconds, ctx))

    @mcp.tool(annotations=ro, structured_output=True)
    async def get_scan(scan_id: str) -> dict:
        """Digest of one scan: status, risk, services, findings, summary and change since the previous scan."""
        return _scan_digest(await api.get(f"/scans/{scan_id}"))

    @mcp.tool(annotations=ro, structured_output=True)
    async def get_finding(scan_id: str, finding_id: str) -> dict:
        """Full detail of one finding: description, evidence, remediation, CWE, ATT&CK techniques, CVEs,
        KEV and EPSS, and references."""
        s = (await api.get(f"/scans/{scan_id}"))["scan"]
        for f in s.get("findings", []):
            if f["id"] == finding_id:
                return f
        raise ToolError(f"no finding {finding_id} in scan {scan_id}")

    @mcp.tool(annotations=ro, structured_output=True)
    async def list_scans(host: Annotated[str | None, Field(description="Only scans of this host")] = None,
                         limit: Annotated[int, Field(ge=1, le=200)] = 20) -> list[dict]:
        """Recent scans, newest first, with risk score and finding counts."""
        rows = await api.get("/scans", host=host, limit=limit)
        return [{"id": r["id"], "target": r["target"], "status": r["status"], "started_at": r["started_at"],
                 "risk_score": r["risk_score"], "findings": r["findings"], "kev": r["kev"],
                 "created_by": r.get("created_by")} for r in rows]

    @mcp.tool(annotations=ro, structured_output=True)
    async def list_assets() -> list[dict]:
        """Every host IntelGuard2 has scanned, with its latest risk score and trend."""
        rows = await api.get("/assets")
        return [{k: r[k] for k in r if k not in ("history",)} for r in rows]

    @mcp.tool(annotations=ro, structured_output=True)
    async def compare_scans(older_scan_id: str, newer_scan_id: str) -> dict:
        """What changed between two scans of a host: ports opened or closed, service versions that
        changed, new, resolved and persisting findings, and the change in risk score."""
        d = await api.get("/compare", a=older_scan_id, b=newer_scan_id)
        brief = lambda fs: [_finding_brief(f) for f in fs]  # noqa: E731
        return {"risk_delta": d["risk_delta"], "opened_ports": [s["port"] for s in d["opened"]],
                "closed_ports": [s["port"] for s in d["closed"]], "changed_services": d["changed"],
                "new_findings": brief(d["new_findings"]), "resolved_findings": brief(d["resolved_findings"]),
                "persisting_findings": brief(d["persisting"])}

    @mcp.tool(annotations=ro)
    async def get_report(scan_id: str, format: Literal["md", "json", "sarif"] = "md") -> str:
        """The full report for a scan: Markdown for people, JSON for tooling, SARIF for code-scanning
        dashboards."""
        return await api.request("GET", f"/scans/{scan_id}/report.{format}")

    @mcp.tool(annotations=ro, structured_output=True)
    async def list_checks() -> list[dict]:
        """The checks IntelGuard2 can run, which host roles trigger them, and which are active (send payloads)."""
        return await api.get("/checks")

    @mcp.tool(annotations=ro, structured_output=True)
    async def list_monitoring() -> list[dict]:
        """Hosts that are rescanned on a schedule, with interval, next run and last scan."""
        return await api.get("/schedules")

    @mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True), structured_output=True)
    async def add_monitoring(target: Target, interval_hours: Annotated[float, Field(ge=0.25, le=720)],
                             ports: Ports = "top", active: Active = False, authorized: Authorized = False) -> dict:
        """Rescan a host automatically every `interval_hours`. Each run is compared with the previous one."""
        return await api.post("/schedules", {"target": target, "interval_hours": interval_hours, "ports": ports,
                                             "active": active, "authorized": authorized})

    @mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=True), structured_output=True)
    async def set_monitoring_enabled(schedule_id: str, enabled: bool) -> dict:
        """Pause or resume a monitoring schedule."""
        return await api.patch(f"/schedules/{schedule_id}", {"enabled": enabled})

    return mcp


def main() -> None:
    create_server().run("stdio")
