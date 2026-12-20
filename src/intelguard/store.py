"""SQLite persistence: scan history, planner statistics and scan-to-scan diffs."""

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
"""


class Store:
    def __init__(self, path: Path | str | None = None):
        self.path = str(path or intelguard_home() / "intelguard.db")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.executescript(SCHEMA)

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
    def add_schedule(self, target: str, interval_hours: float, options: dict) -> dict:
        sid = new_id()
        nxt = utcnow()
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO schedules(id, target, interval_hours, options, next_run) VALUES (?,?,?,?,?)",
                (sid, target, interval_hours, json.dumps(options), nxt.isoformat()),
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
                "next_run": r[4], "last_scan_id": r[5], "enabled": bool(r[6])}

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
