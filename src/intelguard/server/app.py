"""IntelGuard2 self-hosted service: REST + Server-Sent Events API and the bundled web app.

Run with `intelguard serve` (or the Docker image). The first visitor creates the
administrator account; after that every API call needs a signed-in user (or the
optional INTELGUARD_TOKEN for automation).
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import math
import os
import shutil
from collections import Counter
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from .. import ai as ai_switch
from ..auth import (
    DUMMY_HASH,
    MAX_PASSWORD,
    REGISTRATION_MODES,
    ROLE_HELP,
    ROLES,
    SESSION_TTL,
    AccountError,
    Throttle,
    check_password,
    hash_password,
    new_session_token,
    normalize_username,
    token_hash,
    verify_password,
)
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
                    owner = sch.get("created_by")
                    scan_id = launch(parse_target(sch["target"]), **opts,
                                     created_by=f"{owner} · monitoring" if owner else "monitoring")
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


PUBLIC = {"/api/health", "/api/auth/status", "/api/auth/login", "/api/auth/register", "/api/auth/setup"}
SELF_SERVICE = ("/api/auth/logout", "/api/auth/password", "/api/auth/tokens")
SESSION_ONLY = ("/api/auth/password", "/api/auth/tokens")  # a leaked API token must not mint more tokens
API_TOKEN_PREFIX = "igt_"
MAX_API_TOKENS = 20
ADMIN_ONLY = ("/api/users", "/api/audit", "/api/instance")
READ_METHODS = {"GET", "HEAD", "OPTIONS"}
API_USER = {"id": "api-token", "username": "api-token", "role": "admin", "active": True,
            "created_at": None, "last_login": None}
LOGIN_THROTTLE = Throttle(limit=5, window=15 * 60)
SIGNUP_THROTTLE = Throttle(limit=5, window=60 * 60)


def _resolve_user(request: Request) -> dict | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        supplied = header[7:].strip()
        if supplied.startswith(API_TOKEN_PREFIX):
            return store.api_token_user(token_hash(supplied))
        api_token = _token()
        return API_USER if api_token and supplied and hmac.compare_digest(supplied, api_token) else None
    cookie = request.cookies.get(COOKIE)
    return store.session_user(token_hash(cookie)) if cookie else None


def _cross_origin(request: Request) -> bool:
    """Reject cookie-authenticated writes from other sites (defence in depth on top of SameSite)."""
    origin = request.headers.get("origin")
    if not origin or "authorization" in request.headers:
        return False
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    return origin.split("://", 1)[-1] != host


@app.middleware("http")
async def auth(request: Request, call_next):
    path = request.url.path
    request.state.user = None
    if path.startswith("/api/"):
        if request.method not in READ_METHODS and _cross_origin(request):
            return JSONResponse({"detail": "cross-site request refused"}, status_code=403)
        user = request.state.user = _resolve_user(request)
        if path not in PUBLIC:
            if user is None:
                return JSONResponse({"detail": "authentication required"}, status_code=401)
            if path.startswith(ADMIN_ONLY) and user["role"] != "admin":
                return JSONResponse({"detail": "administrators only"}, status_code=403)
            if path.startswith(SESSION_ONLY) and "authorization" in request.headers:
                return JSONResponse({"detail": "sign in to the web app to manage passwords and API tokens"},
                                    status_code=403)
            if request.method not in READ_METHODS and user["role"] == "viewer" and not path.startswith(SELF_SERVICE):
                return JSONResponse({"detail": "your account is read-only"}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    return response


def _me(request: Request) -> dict:
    return request.state.user


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _registration() -> str:
    return store.setting("registration", "approval")


def _default_role() -> str:
    return store.setting("default_role", "viewer")


def _start_session(response: Response, user: dict) -> None:
    token = new_session_token()
    store.create_session(user["id"], token_hash(token), SESSION_TTL)
    store.touch_login(user["id"])
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=SESSION_TTL, path="/",
                        secure=os.environ.get("INTELGUARD_SECURE_COOKIE") == "1")


def _validated(username: str, password: str) -> str:
    try:
        name = normalize_username(username)
        check_password(password, name)
    except AccountError as exc:
        raise HTTPException(422, str(exc)) from exc
    return name


# ---------------------------------------------------------------- auth
class Credentials(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=MAX_PASSWORD * 4)


@app.get("/api/auth/status")
def auth_status(request: Request) -> dict:
    return {"setup_required": store.count_users() == 0, "registration": _registration(), "user": _me(request)}


@app.post("/api/auth/setup")
def setup(body: Credentials, response: Response) -> dict:
    """Create the first administrator. Only works while the instance has no accounts."""
    name = _validated(body.username, body.password)
    user = store.create_user(name, hash_password(body.password), "admin", only_if_empty=True)
    if not user:
        raise HTTPException(409, "This instance already has an administrator. Sign in instead.")
    store.audit(name, "setup", "created the first administrator account")
    _start_session(response, user)
    return {"user": user}


@app.post("/api/auth/register")
def register(body: Credentials, request: Request, response: Response) -> dict:
    if store.count_users() == 0:
        raise HTTPException(409, "This instance has not been set up yet.")
    mode = _registration()
    if mode == "closed":
        raise HTTPException(403, "Registration is closed. Ask an administrator to create an account for you.")
    ip = _client_ip(request)
    if SIGNUP_THROTTLE.blocked(f"ip:{ip}"):
        raise HTTPException(429, "Too many sign-ups from this address. Try again later.")
    name = _validated(body.username, body.password)
    SIGNUP_THROTTLE.fail(f"ip:{ip}")
    active = mode == "open"
    role = _default_role()
    user = store.create_user(name, hash_password(body.password), role, active=active)
    if not user:
        raise HTTPException(409, "That username is taken.")
    store.audit(name, "register", f"as {role}" + ("" if active else ", awaiting approval") + f" from {ip}")
    if not active:
        return {"user": None, "pending": True}
    _start_session(response, user)
    return {"user": user, "pending": False}


@app.post("/api/auth/login")
def login(body: Credentials, request: Request, response: Response) -> dict:
    ip = _client_ip(request)
    name = body.username.strip().lower()
    keys = (f"ip:{ip}", f"user:{name}")
    wait = LOGIN_THROTTLE.blocked(*keys)
    if wait:
        raise HTTPException(429, f"Too many failed sign-ins. Try again in {math.ceil(wait / 60)} min.")
    found = store.user_with_password(name)
    ok = verify_password(body.password, found[1] if found else DUMMY_HASH)
    if not found or not ok:
        LOGIN_THROTTLE.fail(*keys)
        store.audit(name or "?", "login_failed", f"from {ip}")
        raise HTTPException(401, "Wrong username or password.")
    user = found[0]
    if not user["active"]:
        raise HTTPException(403, "Your account is waiting for an administrator to approve it.")
    LOGIN_THROTTLE.reset(*keys)
    _start_session(response, user)
    store.audit(name, "login", f"from {ip}")
    return {"user": store.user(user["id"])}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response) -> dict:
    if cookie := request.cookies.get(COOKIE):
        store.delete_session(token_hash(cookie))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


class PasswordChange(BaseModel):
    current: str = Field(max_length=MAX_PASSWORD * 4)
    new: str = Field(max_length=MAX_PASSWORD * 4)


@app.post("/api/auth/password")
def change_password(body: PasswordChange, request: Request) -> dict:
    me = _me(request)
    if me["id"] == API_USER["id"]:
        raise HTTPException(400, "The API token has no password.")
    if not verify_password(body.current, store.password_hash(me["id"]) or DUMMY_HASH):
        raise HTTPException(403, "Your current password is wrong.")
    _validated(me["username"], body.new)
    store.update_user(me["id"], password_hash=hash_password(body.new))
    store.delete_sessions(me["id"], keep=token_hash(request.cookies.get(COOKIE, "")))
    store.audit(me["username"], "password_changed", "other sessions signed out")
    return {"ok": True}


# ---------------------------------------------------------------- personal API tokens
class NewToken(BaseModel):
    name: str = Field(min_length=1, max_length=60)


@app.get("/api/auth/tokens")
def list_tokens(request: Request) -> list[dict]:
    return store.api_tokens(_me(request)["id"])


@app.post("/api/auth/tokens", status_code=201)
def create_token(body: NewToken, request: Request) -> dict:
    me = _me(request)
    if me["id"] == API_USER["id"]:
        raise HTTPException(403, "sign in to the web app to manage API tokens")
    if len(store.api_tokens(me["id"])) >= MAX_API_TOKENS:
        raise HTTPException(409, f"you already have {MAX_API_TOKENS} tokens; revoke one first")
    secret = API_TOKEN_PREFIX + new_session_token()
    row = store.create_api_token(me["id"], body.name.strip(), token_hash(secret), secret[:12])
    store.audit(me["username"], "api_token_created", body.name.strip())
    return {**row, "token": secret}


@app.delete("/api/auth/tokens/{tid}")
def revoke_token(tid: str, request: Request) -> dict:
    me = _me(request)
    if not store.delete_api_token(me["id"], tid):
        raise HTTPException(404, "token not found")
    store.audit(me["username"], "api_token_revoked", tid)
    return {"ok": True}


# ---------------------------------------------------------------- user admin
class NewUser(Credentials):
    role: Literal["admin", "analyst", "viewer"] = "analyst"


class UserPatch(BaseModel):
    role: Literal["admin", "analyst", "viewer"] | None = None
    active: bool | None = None
    password: str | None = Field(default=None, max_length=MAX_PASSWORD * 4)


@app.get("/api/users")
def list_users() -> dict:
    return {"users": store.users(), "roles": [{"id": r, "help": ROLE_HELP[r]} for r in ROLES]}


@app.post("/api/users", status_code=201)
def create_user(body: NewUser, request: Request) -> dict:
    name = _validated(body.username, body.password)
    user = store.create_user(name, hash_password(body.password), body.role)
    if not user:
        raise HTTPException(409, "That username is taken.")
    store.audit(_me(request)["username"], "user_created", f"{name} as {body.role}")
    return user


@app.patch("/api/users/{uid}")
def update_user(uid: str, body: UserPatch, request: Request) -> dict:
    target = store.user(uid)
    if not target:
        raise HTTPException(404, "user not found")
    demotes = target["role"] == "admin" and target["active"] and (
        (body.role is not None and body.role != "admin") or body.active is False)
    if demotes and store.count_active_admins() <= 1:
        raise HTTPException(409, "IntelGuard2 needs at least one active administrator.")
    pw_hash = None
    if body.password is not None:
        _validated(target["username"], body.password)
        pw_hash = hash_password(body.password)
    user = store.update_user(uid, role=body.role, active=body.active, password_hash=pw_hash)
    if body.active is False or pw_hash:
        store.delete_sessions(uid)
        store.delete_api_tokens(uid)
    changes = [f"role → {body.role}" if body.role else "", "approved/enabled" if body.active else "",
               "disabled" if body.active is False else "", "password reset" if pw_hash else ""]
    store.audit(_me(request)["username"], "user_updated", f"{target['username']}: " + ", ".join(c for c in changes if c))
    return user  # type: ignore[return-value]


@app.delete("/api/users/{uid}")
def delete_user(uid: str, request: Request) -> dict:
    me = _me(request)
    target = store.user(uid)
    if not target:
        raise HTTPException(404, "user not found")
    if uid == me["id"]:
        raise HTTPException(409, "You can't delete your own account.")
    if target["role"] == "admin" and target["active"] and store.count_active_admins() <= 1:
        raise HTTPException(409, "IntelGuard2 needs at least one active administrator.")
    store.delete_user(uid)
    store.audit(me["username"], "user_deleted", target["username"])
    return {"ok": True}


class InstanceSettings(BaseModel):
    registration: Literal["open", "approval", "closed"] | None = None
    default_role: Literal["analyst", "viewer"] | None = None


@app.get("/api/instance")
def get_instance() -> dict:
    return {"registration": _registration(), "default_role": _default_role(), "modes": list(REGISTRATION_MODES)}


@app.put("/api/instance")
def put_instance(body: InstanceSettings, request: Request) -> dict:
    if body.registration:
        store.set_setting("registration", body.registration)
    if body.default_role:
        store.set_setting("default_role", body.default_role)
    store.audit(_me(request)["username"], "settings_changed",
                f"registration={_registration()}, default role={_default_role()}")
    return get_instance()


class AIKey(BaseModel):
    api_key: str = Field(min_length=20, max_length=400)


@app.put("/api/instance/ai")
async def set_ai_key(body: AIKey, request: Request) -> dict:
    key = body.api_key.strip()
    if any(c.isspace() for c in key):
        raise HTTPException(422, "the key contains spaces or line breaks")
    if not ai_switch.sdk_installed():
        raise HTTPException(409, "install the AI extra first: pip install 'intelguard2[ai]'")
    check = await asyncio.to_thread(ai_switch.verify_key, key)
    if check == "rejected":
        raise HTTPException(422, "Anthropic rejected this key. Check that it is an active API key.")
    store.set_setting(ai_switch.SETTING_KEY, key)
    store.audit(_me(request)["username"], "ai_key_saved", f"key …{key[-4:]}")
    return {"ai": ai_switch.status(store), "verified": check == "ok"}


@app.delete("/api/instance/ai")
def clear_ai_key(request: Request) -> dict:
    store.delete_setting(ai_switch.SETTING_KEY)
    store.audit(_me(request)["username"], "ai_key_removed")
    return {"ai": ai_switch.status(store)}


@app.get("/api/audit")
def audit_log(limit: int = 200) -> list[dict]:
    return store.audit_log(min(limit, 1000))


# ---------------------------------------------------------------- system
@app.get("/api/health")
async def health() -> dict:
    return {"ok": True, "version": __version__}


@app.get("/api/system")
async def system() -> dict:
    return {
        "version": __version__,
        "ai": ai_switch.status(store),
        "nmap": shutil.which("nmap") is not None,
        "nvd_api_key": bool(os.environ.get("NVD_API_KEY")),
        "data_dir": str(intelguard_home()),
        "auth": {"users": store.count_users(), "api_token": bool(_token()), "registration": _registration()},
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
           ai: bool = True, max_checks: int | None = None, created_by: str | None = None) -> str:
    if target.kind is TargetKind.CIDR:
        raise TargetError("the web service scans one host at a time; use the CLI for CIDR sweeps")
    authorize(target, authorized=authorized)
    scan = ScanResult(target=target, created_by=created_by)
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
async def start_scan(req: ScanRequest, request: Request) -> dict:
    me = _me(request)["username"]
    try:
        sid = launch(parse_target(req.target), ports=req.ports, active=req.active, authorized=req.authorized,
                     intel=req.intel, ai=req.ai, max_checks=req.max_checks, created_by=me)
    except TargetError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ScopeError as exc:
        raise HTTPException(403, str(exc)) from exc
    store.audit(me, "scan_started", f"{req.target}" + (" (active tests)" if req.active else ""))
    return {"id": sid}


def _summary(s: ScanResult) -> dict:
    return {
        "id": s.id, "target": s.target.host, "raw": s.target.raw, "started_at": s.started_at,
        "finished_at": s.finished_at, "status": s.status, "risk_score": s.risk_score,
        "findings": s.severity_counts(), "services": len(s.services),
        "kev": sum(f.kev for f in s.findings), "roles": [r.name for r in (s.plan.roles if s.plan else [])],
        "created_by": s.created_by,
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
async def delete_scan(scan_id: str, request: Request) -> dict:
    s = store.get(scan_id)
    if not s or not store.delete(scan_id):
        raise HTTPException(404, "scan not found")
    store.audit(_me(request)["username"], "scan_deleted", f"{s.target.host} ({scan_id})")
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
async def add_schedule(req: ScheduleRequest, request: Request) -> dict:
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
    me = _me(request)["username"]
    store.audit(me, "monitoring_added", f"{req.target} every {req.interval_hours:g} h")
    return store.add_schedule(req.target, req.interval_hours, opts, created_by=me)


class ScheduleToggle(BaseModel):
    enabled: bool


@app.patch("/api/schedules/{sid}")
async def toggle_schedule(sid: str, body: ScheduleToggle) -> dict:
    if not store.schedule(sid):
        raise HTTPException(404, "schedule not found")
    store.set_schedule_enabled(sid, body.enabled)
    return store.schedule(sid)  # type: ignore[return-value]


@app.delete("/api/schedules/{sid}")
async def delete_schedule(sid: str, request: Request) -> dict:
    sch = store.schedule(sid)
    if not sch or not store.delete_schedule(sid):
        raise HTTPException(404, "schedule not found")
    store.audit(_me(request)["username"], "monitoring_removed", sch["target"])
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
