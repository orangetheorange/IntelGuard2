"""Check plug-in interface and registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar

import httpx

from ..models import Finding, Service, Target

HTTP_NAMES = {"http", "https", "http-proxy", "https-alt", "kibana", "elasticsearch", "kubelet"}


@dataclass
class CheckContext:
    target: Target
    host: str
    services: list[Service]
    http: httpx.AsyncClient
    active: bool = False
    timeout: float = 5.0
    notes: dict[str, object] = field(default_factory=dict)

    def base_url(self, svc: Service) -> str:
        scheme = "https" if svc.tls or svc.name in {"https", "https-alt"} else "http"
        default = 443 if scheme == "https" else 80
        port = "" if svc.port == default else f":{svc.port}"
        return f"{scheme}://{self.host}{port}"


class Check:
    id: ClassVar[str]
    title: ClassVar[str]
    summary: ClassVar[str] = ""
    service_names: ClassVar[frozenset[str]] = frozenset()
    ports: ClassVar[frozenset[int]] = frozenset()
    roles: ClassVar[frozenset[str]] = frozenset()  # host roles that raise this check's priority
    base_priority: ClassVar[float] = 0.5
    active: ClassVar[bool] = False  # sends attack-like payloads: needs --active
    nse: ClassVar[tuple[str, ...]] = ()  # equivalent Nmap NSE scripts (for the exported command)

    def nse_for(self, services: list[Service]) -> tuple[str, ...]:
        return self.nse

    def matches(self, svc: Service) -> bool:
        return svc.name in self.service_names or svc.port in self.ports

    def targets(self, services: list[Service]) -> list[Service]:
        return [s for s in services if self.matches(s)]

    async def run(self, ctx: CheckContext, services: list[Service]) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError


REGISTRY: dict[str, Check] = {}


def register(cls: type[Check]) -> type[Check]:
    if cls.id in REGISTRY:
        raise ValueError(f"duplicate check id {cls.id}")
    REGISTRY[cls.id] = cls()
    return cls


def all_checks() -> dict[str, Check]:
    from . import cve, http, services, sqli, tls  # noqa: F401  (import for registration side effects)

    return REGISTRY
