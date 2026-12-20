"""Core data model shared by every IntelGuard2 subsystem."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid.uuid4().hex[:12]


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {"info": 0, "low": 1, "medium": 3, "high": 6, "critical": 10}[self.value]

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class TargetKind(StrEnum):
    IP = "ip"
    CIDR = "cidr"
    DOMAIN = "domain"
    URL = "url"


class Target(BaseModel):
    raw: str
    kind: TargetKind
    host: str
    url: str | None = None
    port: int | None = None
    is_private: bool = False


class Service(BaseModel):
    port: int
    protocol: str = "tcp"
    name: str = "unknown"
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    tls: bool = False
    extra: dict[str, Any] = Field(default_factory=dict)

    @property
    def label(self) -> str:
        bits = [self.product or self.name]
        if self.version:
            bits.append(self.version)
        return " ".join(bits)


class HostRole(BaseModel):
    """A role inferred from the *combination* of exposed services (IntelGuard's core idea)."""

    id: str
    name: str
    confidence: float
    evidence: list[str] = Field(default_factory=list)


class PlannedCheck(BaseModel):
    check_id: str
    title: str
    priority: float
    reasons: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)
    active: bool = False


class ScanPlan(BaseModel):
    roles: list[HostRole] = Field(default_factory=list)
    checks: list[PlannedCheck] = Field(default_factory=list)
    skipped: list[PlannedCheck] = Field(default_factory=list)
    nmap_command: str | None = None


class Finding(BaseModel):
    id: str = Field(default_factory=new_id)
    check_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    port: int | None = None
    evidence: str | None = None
    cwe: str | None = None
    attack: list[str] = Field(default_factory=list, description="MITRE ATT&CK technique IDs")
    cves: list[str] = Field(default_factory=list)
    kev: bool = False
    epss: float | None = None
    references: list[str] = Field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        """Stable identity used to diff findings across scans."""
        return f"{self.check_id}:{self.port}:{','.join(sorted(self.cves))}"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class Narrative(BaseModel):
    executive_summary: str
    risk_rating: str
    attack_narrative: str
    prioritized_actions: list[dict[str, Any]] = Field(default_factory=list)
    generated_by: str = "intelguard-template"


class ScanResult(BaseModel):
    id: str = Field(default_factory=new_id)
    target: Target
    status: ScanStatus = ScanStatus.QUEUED
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    reachable: bool | None = None
    services: list[Service] = Field(default_factory=list)
    plan: ScanPlan | None = None
    findings: list[Finding] = Field(default_factory=list)
    narrative: Narrative | None = None
    risk_score: int = 0
    error: str | None = None
    options: dict[str, Any] = Field(default_factory=dict)
    created_by: str | None = None

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


class Indicator(BaseModel):
    id: str
    title: str
    weight: float = Field(ge=0, le=1)
    detail: str
    attack: list[str] = Field(default_factory=list)


class BinaryReport(BaseModel):
    filename: str
    size: int
    md5: str
    sha1: str
    sha256: str
    file_type: str
    imphash: str | None = None
    entropy: float
    sections: list[dict[str, Any]] = Field(default_factory=list)
    imports: dict[str, list[str]] = Field(default_factory=dict)
    signed: bool | None = None
    indicators: list[Indicator] = Field(default_factory=list)
    score: int = 0
    verdict: str = "clean"
    yara_matches: list[str] = Field(default_factory=list)
    strings_of_interest: list[str] = Field(default_factory=list)
