"""SQLite persistence: scan history, planner statistics, accounts and scan-to-scan diffs."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path

from .models import ScanResult, new_id, utcnow
from .paths import intelguard_home

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    started_at TEXT NOT NULL,
    status TEXT NOT NULL,
    risk INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scans_host ON scans(host, started_at);
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    interval_hours REAL NOT NULL,
    options TEXT NOT NULL,
    next_run TEXT NOT NULL,
    last_scan_id TEXT,
    enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS plan_stats (
    role TEXT NOT NULL,
    check_id TEXT NOT NULL,
    runs INTEGER NOT NULL DEFAULT 0,
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (role, check_id)
);
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used TEXT
);
CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens(user_id);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""

USER_COLS = "id, username, role, active, created_at, last_login"


class Store:
    def __init__(self, path: Path | str | None = None):
        self.path = str(path or intelguard_home() / "intelguard.db")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(SCHEMA)
        cols = {r[1] for r in self._db.execute("PRAGMA table_info(schedules)")}
        if "created_by" not in cols:
            with self._db:
                self._db.execute("ALTER TABLE schedules ADD COLUMN created_by TEXT")

    def close(self) -> None:
        self._db.close()

    def save(self, scan: ScanResult) -> None:
        with self._lock, self._db:
            self._db.execute(
                "INSERT OR REPLACE INTO scans(id, host, started_at, status, risk, body) VALUES (?,?,?,?,?,?)",
                (scan.id, scan.target.host, scan.started_at.isoformat(), scan.status.value,
                 scan.risk_score, scan.model_dump_json()),
            )

    def get(self, scan_id: str) -> ScanResult | None:
        row = self._db.execute("SELECT body FROM scans WHERE id=?", (scan_id,)).fetchone()
        return ScanResult.model_validate_json(row[0]) if row else None

    def list(self, limit: int = 50, host: str | None = None) -> list[ScanResult]:
        q = "SELECT body FROM scans"
        args: tuple = ()
        if host:
            q += " WHERE host=?"
            args = (host,)
        q += " ORDER BY started_at DESC LIMIT ?"
        rows = self._db.execute(q, (*args, limit)).fetchall()
        return [ScanResult.model_validate_json(r[0]) for r in rows]

    def previous(self, scan: ScanResult) -> ScanResult | None:
        row = self._db.execute(
            "SELECT body FROM scans WHERE host=? AND started_at<? AND status='done' ORDER BY started_at DESC LIMIT 1",
            (scan.target.host, scan.started_at.isoformat()),
        ).fetchone()
        return ScanResult.model_validate_json(row[0]) if row else None

    def delete(self, scan_id: str) -> bool:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM scans WHERE id=?", (scan_id,)).rowcount > 0

    def assets(self, history: int = 20) -> list[dict]:
        """One entry per host: its latest completed scan plus a risk history for sparklines."""
        hosts = [r[0] for r in self._db.execute("SELECT DISTINCT host FROM scans WHERE status='done'")]
        out = []
        for host in hosts:
            rows = self._db.execute(
                "SELECT id, started_at, risk FROM scans WHERE host=? AND status='done' ORDER BY started_at DESC LIMIT ?",
                (host, history),
            ).fetchall()
            latest = self.get(rows[0][0])
            if latest is None:
                continue
            out.append({
                "host": host,
                "latest": latest,
                "history": [{"id": i, "at": a, "risk": r} for i, a, r in reversed(rows)],
            })
        return sorted(out, key=lambda a: a["latest"].risk_score, reverse=True)

    def done_since(self, since: datetime) -> list[tuple[str, str, int]]:
        return self._db.execute(
            "SELECT host, started_at, risk FROM scans WHERE status='done' AND started_at>=? ORDER BY started_at",
            (since.isoformat(),),
        ).fetchall()

    def count_scans(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    # ---- schedules ----------------------------------------------------------
    def add_schedule(self, target: str, interval_hours: float, options: dict, created_by: str | None = None) -> dict:
        sid = new_id()
        nxt = utcnow()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO schedules(id, target, interval_hours, options, next_run, created_by) VALUES (?,?,?,?,?,?)",
                (sid, target, interval_hours, json.dumps(options), nxt.isoformat(), created_by),
            )
        return self.schedule(sid)  # type: ignore[return-value]

    def schedule(self, sid: str) -> dict | None:
        row = self._db.execute("SELECT * FROM schedules WHERE id=?", (sid,)).fetchone()
        return self._sched_row(row) if row else None

    def schedules(self) -> list[dict]:
        return [self._sched_row(r) for r in self._db.execute("SELECT * FROM schedules ORDER BY target")]

    @staticmethod
    def _sched_row(r: tuple) -> dict:
        return {"id": r[0], "target": r[1], "interval_hours": r[2], "options": json.loads(r[3]),
                "next_run": r[4], "last_scan_id": r[5], "enabled": bool(r[6]),
                "created_by": r[7] if len(r) > 7 else None}

    def due_schedules(self) -> list[dict]:
        now = utcnow().isoformat()
        return [self._sched_row(r) for r in self._db.execute(
            "SELECT * FROM schedules WHERE enabled=1 AND next_run<=?", (now,))]

    def mark_schedule_run(self, sid: str, scan_id: str, interval_hours: float) -> None:
        nxt = utcnow() + timedelta(hours=interval_hours)
        with self._lock, self._db:
            self._db.execute("UPDATE schedules SET last_scan_id=?, next_run=? WHERE id=?", (scan_id, nxt.isoformat(), sid))

    def set_schedule_enabled(self, sid: str, enabled: bool) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE schedules SET enabled=? WHERE id=?", (int(enabled), sid))

    def delete_schedule(self, sid: str) -> bool:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM schedules WHERE id=?", (sid,)).rowcount > 0

    # ---- users --------------------------------------------------------------
    @staticmethod
    def _user(r: tuple | None) -> dict | None:
        if not r:
            return None
        return {"id": r[0], "username": r[1], "role": r[2], "active": bool(r[3]),
                "created_at": r[4], "last_login": r[5]}

    def count_users(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def create_user(self, username: str, password_hash: str, role: str, active: bool = True,
                    only_if_empty: bool = False) -> dict | None:
        """Insert a user. Returns None if the username is taken, or (with only_if_empty) if users exist."""
        uid = new_id()
        with self._lock, self._db:
            if only_if_empty and self._db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                return None
            try:
                self._db.execute(
                    "INSERT INTO users(id, username, password, role, active, created_at) VALUES (?,?,?,?,?,?)",
                    (uid, username, password_hash, role, int(active), utcnow().isoformat()),
                )
            except sqlite3.IntegrityError:
                return None
        return self.user(uid)

    def user(self, uid: str) -> dict | None:
        return self._user(self._db.execute(f"SELECT {USER_COLS} FROM users WHERE id=?", (uid,)).fetchone())

    def user_with_password(self, username: str) -> tuple[dict, str] | None:
        row = self._db.execute(f"SELECT {USER_COLS}, password FROM users WHERE username=?", (username,)).fetchone()
        return (self._user(row[:6]), row[6]) if row else None  # type: ignore[return-value]

    def password_hash(self, uid: str) -> str | None:
        row = self._db.execute("SELECT password FROM users WHERE id=?", (uid,)).fetchone()
        return row[0] if row else None

    def users(self) -> list[dict]:
        rows = self._db.execute(f"SELECT {USER_COLS} FROM users ORDER BY active, created_at").fetchall()
        return [self._user(r) for r in rows]  # type: ignore[misc]

    def update_user(self, uid: str, *, role: str | None = None, active: bool | None = None,
                    password_hash: str | None = None) -> dict | None:
        sets, args = [], []
        for col, val in (("role", role), ("active", None if active is None else int(active)), ("password", password_hash)):
            if val is not None:
                sets.append(f"{col}=?")
                args.append(val)
        if sets:
            with self._lock, self._db:
                self._db.execute(f"UPDATE users SET {', '.join(sets)} WHERE id=?", (*args, uid))
        return self.user(uid)

    def delete_user(self, uid: str) -> bool:
        with self._lock, self._db:
            self._db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            self._db.execute("DELETE FROM api_tokens WHERE user_id=?", (uid,))
            return self._db.execute("DELETE FROM users WHERE id=?", (uid,)).rowcount > 0

    def count_active_admins(self) -> int:
        return self._db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]

    def touch_login(self, uid: str) -> None:
        with self._lock, self._db:
            self._db.execute("UPDATE users SET last_login=? WHERE id=?", (utcnow().isoformat(), uid))

    # ---- sessions -----------------------------------------------------------
    def create_session(self, uid: str, token_hash: str, ttl_seconds: int) -> None:
        now = utcnow()
        with self._lock, self._db:
            self._db.execute("DELETE FROM sessions WHERE expires_at<?", (now.isoformat(),))
            self._db.execute("INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?,?,?,?)",
                             (token_hash, uid, now.isoformat(), (now + timedelta(seconds=ttl_seconds)).isoformat()))

    def session_user(self, token_hash: str) -> dict | None:
        """The active user that owns a live session, or None."""
        row = self._db.execute(
            f"SELECT {', '.join('u.' + c.strip() for c in USER_COLS.split(','))} FROM sessions s "
            "JOIN users u ON u.id = s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1",
            (token_hash, utcnow().isoformat()),
        ).fetchone()
        return self._user(row)

    def delete_session(self, token_hash: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def delete_sessions(self, uid: str, keep: str | None = None) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM sessions WHERE user_id=? AND token_hash IS NOT ?", (uid, keep))

    # ---- personal API tokens ------------------------------------------------
    TOKEN_COLS = "id, name, prefix, created_at, last_used"

    @staticmethod
    def _token(r: tuple) -> dict:
        return {"id": r[0], "name": r[1], "prefix": r[2], "created_at": r[3], "last_used": r[4]}

    def create_api_token(self, uid: str, name: str, token_hash: str, prefix: str) -> dict:
        tid = new_id()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO api_tokens(id, user_id, name, token_hash, prefix, created_at) VALUES (?,?,?,?,?,?)",
                (tid, uid, name, token_hash, prefix, utcnow().isoformat()),
            )
        row = self._db.execute(f"SELECT {self.TOKEN_COLS} FROM api_tokens WHERE id=?", (tid,)).fetchone()
        return self._token(row)

    def api_tokens(self, uid: str) -> list[dict]:
        rows = self._db.execute(f"SELECT {self.TOKEN_COLS} FROM api_tokens WHERE user_id=? ORDER BY created_at DESC",
                                (uid,)).fetchall()
        return [self._token(r) for r in rows]

    def api_token_user(self, token_hash: str) -> dict | None:
        """The active user that owns an API token, or None. Records the token's last use."""
        row = self._db.execute(
            f"SELECT t.id, {', '.join('u.' + c.strip() for c in USER_COLS.split(','))} FROM api_tokens t "
            "JOIN users u ON u.id = t.user_id WHERE t.token_hash=? AND u.active=1",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        with self._lock, self._db:
            self._db.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (utcnow().isoformat(), row[0]))
        return self._user(row[1:])

    def delete_api_token(self, uid: str, tid: str) -> bool:
        with self._lock, self._db:
            return self._db.execute("DELETE FROM api_tokens WHERE id=? AND user_id=?", (tid, uid)).rowcount > 0

    def delete_api_tokens(self, uid: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM api_tokens WHERE user_id=?", (uid,))

    def delete_setting(self, key: str) -> None:
        with self._lock, self._db:
            self._db.execute("DELETE FROM settings WHERE key=?", (key,))

    # ---- settings & audit -----------------------------------------------------
    def setting(self, key: str, default: str) -> str:
        row = self._db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO settings(key, value) VALUES (?,?) "
                             "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def audit(self, actor: str, action: str, detail: str = "") -> None:
        with self._lock, self._db:
            self._db.execute("INSERT INTO audit(at, actor, action, detail) VALUES (?,?,?,?)",
                             (utcnow().isoformat(), actor, action, detail))

    def audit_log(self, limit: int = 200) -> list[dict]:
        rows = self._db.execute("SELECT at, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return [{"at": a, "actor": u, "action": act, "detail": d} for a, u, act, d in rows]

    # ---- planner learning -------------------------------------------------
    def stats(self) -> dict[tuple[str, str], tuple[int, int]]:
        rows = self._db.execute("SELECT role, check_id, runs, hits FROM plan_stats").fetchall()
        return {(r, c): (n, h) for r, c, n, h in rows}

    def record_outcomes(self, scan: ScanResult) -> None:
        """Feed check outcomes back into the planner (the 'refine future scans' loop)."""
        if not scan.plan:
            return
        roles = [r.id for r in scan.plan.roles] or ["*"]
        hit_checks = {f.check_id for f in scan.findings}
        with self._lock, self._db:
            for pc in scan.plan.checks:
                hit = int(pc.check_id in hit_checks)
                for role in roles:
                    self._db.execute(
                        "INSERT INTO plan_stats(role, check_id, runs, hits) VALUES (?,?,1,?) "
                        "ON CONFLICT(role, check_id) DO UPDATE SET runs=runs+1, hits=hits+excluded.hits",
                        (role, pc.check_id, hit),
                    )


def diff(old: ScanResult | None, new: ScanResult) -> dict:
    if old is None:
        return {"baseline": True}
    old_ports = {s.port for s in old.services}
    new_ports = {s.port for s in new.services}
    old_f = {f.fingerprint: f for f in old.findings}
    new_f = {f.fingerprint: f for f in new.findings}
    return {
        "baseline": False,
        "previous_scan": old.id,
        "opened_ports": sorted(new_ports - old_ports),
        "closed_ports": sorted(old_ports - new_ports),
        "new_findings": [new_f[k].title for k in new_f.keys() - old_f.keys()],
        "resolved_findings": [old_f[k].title for k in old_f.keys() - new_f.keys()],
        "risk_delta": new.risk_score - old.risk_score,
    }
