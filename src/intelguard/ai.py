"""Claude integration switch.

AI reports are on by default but stay dormant until an Anthropic API key is provided, either as
ANTHROPIC_API_KEY / ANTHROPIC_AUTH_TOKEN in the environment or saved by an administrator on the
Settings page. Nothing is sent to Anthropic before then, and a CLI sign-in profile on the host is
deliberately not picked up: the instance only uses a key someone handed to it.
INTELGUARD_NO_AI=1 turns the feature off entirely.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from .store import Store

DEFAULT_MODEL = "claude-opus-5-5"
SETTING_KEY = "anthropic_api_key"

State = Literal["active", "needs_key", "sdk_missing", "off"]
Source = Literal["environment", "settings"]


@dataclass(frozen=True)
class AIConfig:
    state: State
    source: Source | None = None
    key: str | None = None
    auth_token: bool = False

    @property
    def hint(self) -> str | None:
        return f"…{self.key[-4:]}" if self.key and len(self.key) > 8 else None


def model() -> str:
    return os.environ.get("INTELGUARD_MODEL", DEFAULT_MODEL)


def sdk_installed() -> bool:
    try:
        import anthropic  # noqa: F401
    except ImportError:
        return False
    return True


def _stored_key(store: Store | None) -> str | None:
    if store is not None:
        return store.setting(SETTING_KEY, "") or None
    from .store import Store

    own = Store()
    try:
        return own.setting(SETTING_KEY, "") or None
    finally:
        own.close()


def resolve(store: Store | None = None) -> AIConfig:
    """Where the Anthropic credential comes from, if anywhere."""
    if os.environ.get("INTELGUARD_NO_AI"):
        return AIConfig("off")
    if not sdk_installed():
        return AIConfig("sdk_missing")
    if key := os.environ.get("ANTHROPIC_API_KEY"):
        return AIConfig("active", "environment", key)
    if token := os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return AIConfig("active", "environment", token, auth_token=True)
    if key := _stored_key(store):
        return AIConfig("active", "settings", key)
    return AIConfig("needs_key")


def client(store: Store | None = None):
    """An Anthropic client built from the configured key, or None while AI is dormant."""
    cfg = resolve(store)
    if cfg.state != "active" or not cfg.key:
        return None
    import anthropic

    if cfg.auth_token:
        return anthropic.Anthropic(auth_token=cfg.key, api_key=None)
    return anthropic.Anthropic(api_key=cfg.key)


def status(store: Store | None = None) -> dict:
    cfg = resolve(store)
    return {"state": cfg.state, "source": cfg.source, "key_hint": cfg.hint, "model": model(),
            "sdk_installed": cfg.state != "sdk_missing"}


def verify_key(key: str) -> Literal["ok", "rejected", "unreachable"]:
    """Check a key with a free models.list call before saving it."""
    import anthropic

    try:
        anthropic.Anthropic(api_key=key, max_retries=1, timeout=15).models.list(limit=1)
    except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
        return "rejected"
    except anthropic.APIConnectionError:
        return "unreachable"
    except anthropic.APIStatusError:
        return "unreachable"
    return "ok"
