"""Scan orchestration: recon -> plan -> checks -> intel -> narrative, with live events."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from . import __version__
from .checks import CheckContext, all_checks
from .intel import IntelClient
from .models import ScanResult, ScanStatus, Service, utcnow
from .planner import build_plan
from .recon import nmap as nmap_backend
from .recon.portscan import is_reachable, parse_ports, scan_host
from .report import build_narrative, risk_score
from .store import Store
from .targets import Target, TargetKind, authorize, expand

log = logging.getLogger(__name__)

Event = dict[str, Any]
Emit = Callable[[Event], Awaitable[None]]


async def _noop(_: Event) -> None:
    return None


async def run_scan(
    target: Target,
    *,
    ports: str | None = None,
    active: bool = False,
    authorized: bool = False,
    scope: list[str] | None = None,
    use_nmap: bool = False,
    use_intel: bool = True,
    use_ai: bool = True,
    max_checks: int | None = None,
    store: Store | None = None,
    emit: Emit = _noop,
    scan: ScanResult | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> ScanResult:
    authorize(target, authorized=authorized, scope=scope)
    if target.kind is TargetKind.CIDR:
        raise ValueError("run_scan scans one host; use run_sweep for CIDR ranges")

    scan = scan or ScanResult(target=target)
    scan.options = {"ports": ports or "top", "active": active, "nmap": use_nmap, "intel": use_intel, "ai": use_ai}
    scan.status = ScanStatus.RUNNING
    host = expand(target)[0]

    async def stage(name: str, **data: Any) -> None:
        await emit({"type": "stage", "stage": name, **data})

    try:
        await stage("reachability")
        scan.reachable = await is_reachable(host)
        await emit({"type": "reachability", "reachable": scan.reachable})

        await stage("discovery")

        async def on_service(svc: Service) -> None:
            await emit({"type": "service", "service": svc.model_dump()})

        port_list = parse_ports(ports)
        if target.kind is TargetKind.URL and target.port and target.port not in port_list:
            port_list.append(target.port)

        if use_nmap and nmap_backend.available():
            services, os_guess = await nmap_backend.scan(host, ports or "--top-ports=1000")
            if os_guess:
                scan.options["os_guess"] = os_guess
            for s in services:
                await on_service(s)
        else:
            services = await scan_host(host, port_list, on_service=on_service)
        scan.services = services

        stats = store.stats() if store else {}
        scan.plan = build_plan(services, active=active, stats=stats, max_checks=max_checks, host=host)
        await emit({"type": "plan", "plan": scan.plan.model_dump()})

        registry = all_checks()
        headers = {"User-Agent": f"IntelGuard2/{__version__} (+https://github.com/orangetheorange/IntelGuard2)"}
        async with httpx.AsyncClient(verify=False, headers=headers, transport=http_transport,
                                     follow_redirects=True, timeout=8) as http:
            ctx = CheckContext(target=target, host=host, services=services, http=http, active=active)
            if use_intel:
                ctx.notes["intel"] = IntelClient(http)
            sem = asyncio.Semaphore(6)

            async def run_check(check_id: str) -> None:
                check = registry[check_id]
                if check_id == "intel.known-cves" and not use_intel:
                    return
                async with sem:
                    await emit({"type": "check_start", "check_id": check_id})
                    try:
                        findings = await check.run(ctx, check.targets(services))
                    except Exception as exc:  # one broken check must not sink the scan
                        log.exception("check %s failed", check_id)
                        await emit({"type": "check_error", "check_id": check_id, "error": str(exc)})
                        return
                    scan.findings.extend(findings)
                    for f in findings:
                        await emit({"type": "finding", "finding": f.model_dump()})
                    await emit({"type": "check_done", "check_id": check_id, "findings": len(findings)})

            await stage("checks", total=len(scan.plan.checks))
            await asyncio.gather(*(run_check(pc.check_id) for pc in scan.plan.checks))

        scan.risk_score = risk_score(scan)
        await stage("narrative")
        scan.narrative = await asyncio.to_thread(build_narrative, scan, use_ai)
        scan.status = ScanStatus.DONE
    except Exception as exc:
        scan.status = ScanStatus.FAILED
        scan.error = str(exc)
        log.exception("scan failed")
    finally:
        scan.finished_at = utcnow()
        if store:
            store.save(scan)
            if scan.status is ScanStatus.DONE:
                store.record_outcomes(scan)
        await emit({"type": "done", "status": scan.status.value, "risk_score": scan.risk_score, "error": scan.error})
    return scan


async def run_sweep(target: Target, **kw: Any) -> list[ScanResult]:
    """Scan every host in a CIDR, sequentially (keeps load on the network modest)."""
    from .targets import parse_target

    authorize(target, authorized=kw.get("authorized", False), scope=kw.get("scope"))
    results = []
    for host in expand(target):
        sub = parse_target(host)
        if await is_reachable(host, timeout=0.8):
            results.append(await run_scan(sub, **{**kw, "authorized": True}))
    return results
