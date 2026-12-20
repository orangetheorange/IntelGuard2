"""Accounts: password hashing, input rules, roles and login throttling.

Passwords are hashed with scrypt from the standard library (no extra dependency).
Session tokens are random and only their SHA-256 is stored, so a leaked database
does not leak live sessions.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections import defaultdict, deque

ROLES = ("admin", "analyst", "viewer")
ROLE_HELP = {
    "admin": "Everything, plus managing users and instance settings",
    "analyst": "Run scans, monitoring and file triage; read everything",
    "viewer": "Read-only access to results",
}
REGISTRATION_MODES = ("open", "approval", "closed")

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,31}$")
MIN_PASSWORD = 10
MAX_PASSWORD = 256
SESSION_TTL = 60 * 60 * 24 * 14  # 14 days

_N, _R, _P, _DKLEN = 2**14, 8, 1, 32


class AccountError(ValueError):
    """A user-facing validation error."""


def normalize_username(name: str) -> str:
    name = name.strip().lower()
    if not USERNAME_RE.match(name):
        raise AccountError("Usernames are 3–32 characters: letters, digits, '.', '_' or '-', starting with a letter or digit.")
    return name


def check_password(password: str, username: str = "") -> None:
    if len(password) < MIN_PASSWORD:
        raise AccountError(f"Passwords need at least {MIN_PASSWORD} characters.")
    if len(password) > MAX_PASSWORD:
        raise AccountError(f"Passwords can be at most {MAX_PASSWORD} characters.")
    if username and username.lower() in password.lower():
        raise AccountError("The password must not contain the username.")
    if len(set(password)) < 4:
        raise AccountError("That password is too repetitive.")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p),
                            dklen=len(digest) // 2)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), digest)


# A real hash to compare against when the username does not exist, so response
# time does not reveal which usernames are registered.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Throttle:
    """Sliding-window limiter for failed logins, keyed by client address and by username."""

    def __init__(self, limit: int = 5, window: float = 15 * 60):
        self.limit = limit
        self.window = window
        self._fails: dict[str, deque[float]] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._fails[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, *keys: str) -> float:
        """Seconds until the next attempt is allowed (0 if allowed now)."""
        now = time.monotonic()
        wait = 0.0
        for k in keys:
            q = self._prune(k, now)
            if len(q) >= self.limit:
                wait = max(wait, self.window - (now - q[0]))
        return wait

    def fail(self, *keys: str) -> None:
        now = time.monotonic()
        for k in keys:
            self._prune(k, now).append(now)

    def reset(self, *keys: str) -> None:
        for k in keys:
            self._fails.pop(k, None)
