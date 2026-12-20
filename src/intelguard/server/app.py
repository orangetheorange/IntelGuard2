"""IntelGuard2 self-hosted service: REST + Server-Sent Events API and the bundled web app.

Run with `intelguard serve` (or the Docker image). Set INTELGUARD_TOKEN to require a login.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import os
import shutil
from collections import Counter
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from ..binary import analyze_bytes
from ..checks import all_checks
from ..engine import run_scan
from ..models import ScanResult, Severity, utcnow
from ..paths import intelguard_home
from ..report import RENDERERS
from ..store import Store, diff
from ..targets import ScopeError, TargetError, TargetKind, authorize, parse_target

log = logging.getLogger("intelguard.server")
WEB_DIST = Path(os.environ.get("INTELGUARD_WEB_DIST", Path(__file__).parent / "web"))
MAX_UPLOAD = 64 * 1024 * 1024
COOKIE = "intelguard_session"


def _token() -> str | None:
    return os.environ.get("INTELGUARD_TOKEN") or None


# ---------------------------------------------------------------- live events
class Live:
    """Fan-out of scan events to any number of SSE subscribers, with replay for late joiners."""

    def __init__(self) -> None:
        self.events: list[dict] = []
        self.subscribers: set[asyncio.Queue] = set()
        self.done = False

    async def emit(self, ev: dict) -> None:
        self.events.append(ev)
        if ev["type"] == "done":
            self.done = True
        for q in list(self.subscribers):
            q.put_nowait(ev)


LIVE: dict[str, Live] = {}
TASKS: set[asyncio.Task] = set()
store: Store


async def _scheduler() -> None:
    """Re-scan scheduled targets when due (continuous monitoring)."""
    while True:
        try:
            for sch in store.due_schedules():
                opts = sch["options"]
                try:
                    scan_id = launch(parse_target(sch["target"]), **opts)
                    store.mark_schedule_run(sch["id"], scan_id, sch["interval_hours"])
                except (TargetError, ScopeError) as exc:
                    log.warning("schedule %s disabled: %s", sch["id"], exc)
                    store.set_schedule_enabled(sch["id"], False)
        except Exception:
            log.exception("scheduler tick failed")
        await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(_: FastAPI):
    global store
    store = Store()
    task = asyncio.create_task(_scheduler())
    yield
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task


app = FastAPI(title="IntelGuard2", version=__version__, lifespan=lifespan)


@app.middleware("http")
async def auth(request: Request, call_next):
    token = _token()
    path = request.url.path
    if token and path.startswith("/api/") and path not in {"/api/health", "/api/auth/login", "/api/auth/status"}:
        supplied = request.cookies.get(COOKIE) or request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not supplied or not hmac.compare_digest(supplied, token):
            return JSONResponse({"detail": "authentication required"}, status_code=401)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    return response


# ---------------------------------------------------------------- auth
class Login(BaseModel):
    token: str


@app.get("/api/auth/status")
async def auth_status(request: Request) -> dict:
    token = _token()
    ok = not token or hmac.compare_digest(request.cookies.get(COOKIE, ""), token)
    return {"required": bool(token), "authenticated": ok}


@app.post("/api/auth/login")
async def login(body: Login, response: Response) -> dict:
    token = _token()
    if not token:
        return {"ok": True}
    if not hmac.compare_digest(body.token, token):
        raise HTTPException(401, "invalid token")
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=60 * 60 * 24 * 30,
                        secure=os.environ.get("INTELGUARD_SECURE_COOKIE") == "1")
    return {"ok": True}


@app.post("/api/auth/logout")
async def logout(response: Response) -> dict:
    response.delete_cookie(COOKIE)
    return {"ok": True}


# ---------------------------------------------------------------- system
@app.get("/api/health")
async def health() -> dict:
    return {"ok": True, "version": __version__}


@app.get("/api/system")
async def system() -> dict:
    try:
        import anthropic  # noqa: F401

        sdk = True
    except ImportError:
        sdk = False
    ai_creds = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")
                    or (Path.home() / ".config" / "anthropic").exists())
    return {
        "version": __version__,
        "ai": {"sdk_installed": sdk, "credentials": ai_creds, "model": os.environ.get("INTELGUARD_MODEL", "claude-opus-5-5"),
               "disabled": bool(os.environ.get("INTELGUARD_NO_AI"))},
        "nmap": shutil.which("nmap") is not None,
        "nvd_api_key": bool(os.environ.get("NVD_API_KEY")),
        "data_dir": str(intelguard_home()),
        "auth": bool(_token()),
        "checks": len(all_checks()),
    }


@app.get("/api/checks")
async def checks() -> list[dict]:
    return [{"id": c.id, "title": c.title, "summary": c.summary, "active": c.active,
             "roles": sorted(c.roles)} for c in all_checks().values()]


# ---------------------------------------------------------------- scans
class ScanRequest(BaseModel):
    target: str
    ports: str = "top"
    active: bool = False
    authorized: bool = False
    intel: bool = True
    ai: bool = True
    max_checks: int | None = Field(default=None, ge=1, le=100)


def launch(target, *, ports: str = "top", active: bool = False, authorized: bool = False, intel: bool = True,
           ai: bool = True, max_checks: int | None = None) -> str:
    if target.kind is TargetKind.CIDR:
        raise TargetError("the web service scans one host at a time; use the CLI for CIDR sweeps")
    authorize(target, authorized=authorized)
    scan = ScanResult(target=target)
    live = LIVE[scan.id] = Live()
    store.save(scan)
    task = asyncio.create_task(run_scan(
        target, ports=ports, active=active, authorized=authorized, use_intel=intel, use_ai=ai,
        max_checks=max_checks, store=store, emit=live.emit, scan=scan,
    ))
    TASKS.add(task)
    task.add_done_callback(TASKS.discard)
    return scan.id


@app.post("/api/scans", status_code=202)
async def start_scan(req: ScanRequest) -> dict:
    try:
        sid = launch(parse_target(req.target), ports=req.ports, active=req.active, authorized=req.authorized,
                     intel=req.intel, ai=req.ai, max_checks=req.max_checks)
    except TargetError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ScopeError as exc:
        raise HTTPException(403, str(exc)) from exc
    return {"id": sid}


def _summary(s: ScanResult) -> dict:
    return {
        "id": s.id, "target": s.target.host, "raw": s.target.raw, "started_at": s.started_at,
        "finished_at": s.finished_at, "status": s.status, "risk_score": s.risk_score,
        "findings": s.severity_counts(), "services": len(s.services),
        "kev": sum(f.kev for f in s.findings), "roles": [r.name for r in (s.plan.roles if s.plan else [])],
    }


@app.get("/api/scans")
async def list_scans(limit: int = 100, host: str | None = None) -> list[dict]:
    return [_summary(s) for s in store.list(limit, host)]


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str) -> dict:
    s = store.get(scan_id)
    if not s:
        raise HTTPException(404, "scan not found")
    prev = store.previous(s)
    return {"scan": json.loads(s.model_dump_json()), "diff": diff(prev, s), "live": scan_id in LIVE and not LIVE[scan_id].done}


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str) -> dict:
    if not store.delete(scan_id):
        raise HTTPException(404, "scan not found")
    return {"ok": True}


@app.get("/api/scans/{scan_id}/events")
async def events(scan_id: str) -> StreamingResponse:
    live = LIVE.get(scan_id)
    if live is None:
        raise HTTPException(404, "no live stream for this scan")

    async def stream():
        q: asyncio.Queue = asyncio.Queue()
        live.subscribers.add(q)
        try:
            for ev in list(live.events):
                yield f"data: {json.dumps(ev, default=str)}\n\n"
            if live.done:
                return
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), 15)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield f"data: {json.dumps(ev, default=str)}\n\n"
                if ev["type"] == "done":
                    return
        finally:
            live.subscribers.discard(q)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/scans/{scan_id}/report.{fmt}")
async def report(scan_id: str, fmt: str) -> Response:
    s = store.get(scan_id)
    if not s or fmt not in RENDERERS:
        raise HTTPException(404, "not found")
    body = RENDERERS[fmt](s, diff(store.previous(s), s))
    if fmt == "html":
        return HTMLResponse(body, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
    media = {"md": "text/markdown", "json": "application/json", "sarif": "application/sarif+json"}[fmt]
    return PlainTextResponse(body, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="intelguard-{s.target.host}-{s.id}.{fmt}"'})


@app.get("/api/compare")
async def compare(a: str, b: str) -> dict:
    """Detailed diff between two scans (a = older/baseline, b = newer)."""
    sa, sb = store.get(a), store.get(b)
    if not sa or not sb:
        raise HTTPException(404, "scan not found")
    pa, pb = {s.port: s for s in sa.services}, {s.port: s for s in sb.services}
    fa, fb = {f.fingerprint: f for f in sa.findings}, {f.fingerprint: f for f in sb.findings}
    changed = [{"port": p, "before": pa[p].label, "after": pb[p].label}
               for p in pa.keys() & pb.keys() if pa[p].label != pb[p].label]
    dump = lambda f: json.loads(f.model_dump_json())  # noqa: E731
    return {
        "a": _summary(sa), "b": _summary(sb),
        "opened": [json.loads(pb[p].model_dump_json()) for p in sorted(pb.keys() - pa.keys())],
        "closed": [json.loads(pa[p].model_dump_json()) for p in sorted(pa.keys() - pb.keys())],
        "changed": changed,
        "new_findings": [dump(fb[k]) for k in fb.keys() - fa.keys()],
        "resolved_findings": [dump(fa[k]) for k in fa.keys() - fb.keys()],
        "persisting": [dump(fb[k]) for k in fb.keys() & fa.keys()],
        "risk_delta": sb.risk_score - sa.risk_score,
    }


# ---------------------------------------------------------------- fleet views
@app.get("/api/assets")
async def assets() -> list[dict]:
    out = []
    for a in store.assets():
        s: ScanResult = a["latest"]
        out.append({**_summary(s), "host": a["host"], "history": a["history"],
                    "ports": [{"port": x.port, "name": x.name} for x in s.services]})
    return out


@app.get("/api/overview")
async def overview(days: int = 30) -> dict:
    assets = store.assets()
    latest = [a["latest"] for a in assets]
    sev = Counter()
    titles = Counter()
    ports = Counter()
    for s in latest:
        for f in s.findings:
            sev[f.severity.value] += 1
            titles[(f.title, f.severity.value)] += 1
        for svc in s.services:
            ports[f"{svc.port}/{svc.name}"] += 1
    trend_rows = store.done_since(utcnow() - timedelta(days=days))
    by_day: dict[str, list[int]] = {}
    for _, at, risk in trend_rows:
        by_day.setdefault(at[:10], []).append(risk)
    return {
        "assets": len(assets),
        "scans": store.count_scans(),
        "avg_risk": round(sum(s.risk_score for s in latest) / len(latest)) if latest else 0,
        "kev": sum(f.kev for s in latest for f in s.findings),
        "severity": {k.value: sev.get(k.value, 0) for k in Severity},
        "trend": [{"day": d, "avg_risk": round(sum(v) / len(v)), "scans": len(v)} for d, v in sorted(by_day.items())],
        "top_assets": [{"host": a["host"], "risk": a["latest"].risk_score, "id": a["latest"].id,
                        "history": [h["risk"] for h in a["history"]]} for a in assets[:6]],
        "top_findings": [{"title": t, "severity": s, "count": c} for (t, s), c in titles.most_common(8)],
        "top_services": [{"service": p, "count": c} for p, c in ports.most_common(10)],
        "running": [sid for sid, live in LIVE.items() if not live.done],
    }


# ---------------------------------------------------------------- schedules
class ScheduleRequest(ScanRequest):
    interval_hours: float = Field(ge=0.25, le=24 * 30)


@app.get("/api/schedules")
async def list_schedules() -> list[dict]:
    return store.schedules()


@app.post("/api/schedules", status_code=201)
async def add_schedule(req: ScheduleRequest) -> dict:
    try:
        t = parse_target(req.target)
        if t.kind is TargetKind.CIDR:
            raise TargetError("schedules target a single host")
        authorize(t, authorized=req.authorized)
    except TargetError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ScopeError as exc:
        raise HTTPException(403, str(exc)) from exc
    opts = req.model_dump(exclude={"target", "interval_hours"})
    return store.add_schedule(req.target, req.interval_hours, opts)


class ScheduleToggle(BaseModel):
    enabled: bool


@app.patch("/api/schedules/{sid}")
async def toggle_schedule(sid: str, body: ScheduleToggle) -> dict:
    if not store.schedule(sid):
        raise HTTPException(404, "schedule not found")
    store.set_schedule_enabled(sid, body.enabled)
    return store.schedule(sid)  # type: ignore[return-value]


@app.delete("/api/schedules/{sid}")
async def delete_schedule(sid: str) -> dict:
    if not store.delete_schedule(sid):
        raise HTTPException(404, "schedule not found")
    return {"ok": True}


# ---------------------------------------------------------------- files & learning
@app.post("/api/binary")
async def binary(file: UploadFile = File(...)) -> dict:
    data = await file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "file larger than 64 MiB")
    rep = await asyncio.to_thread(analyze_bytes, data, file.filename or "upload")
    return json.loads(rep.model_dump_json())


@app.get("/api/learning")
async def learning() -> list[dict]:
    return [{"role": r, "check_id": c, "runs": n, "hits": h} for (r, c), (n, h) in store.stats().items()]


# ---------------------------------------------------------------- web app (SPA)
if (WEB_DIST / "assets").is_dir():
    app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str) -> Response:
    if path.startswith("api/"):
        raise HTTPException(404, "not found")
    candidate = (WEB_DIST / path).resolve()
    if path and candidate.is_file() and WEB_DIST.resolve() in candidate.parents:
        return FileResponse(candidate)
    index = WEB_DIST / "index.html"
    if index.exists():
        return FileResponse(index)
    return HTMLResponse(
        "<h1>IntelGuard2 API is running</h1><p>The web app is not built. Run <code>npm ci &amp;&amp; npm run build</code> "
        "in <code>web/</code>, or use the Docker image. API docs: <a href='/docs'>/docs</a>.</p>", status_code=200)
