"""Risk scoring and the executive narrative.

IntelGuard loaded a 7B DeepSeek model locally (16 GB+ RAM) and asked it for
free text. IntelGuard2 asks Claude for a *schema-constrained* narrative grounded only
in the structured findings, and falls back to a deterministic template when no
API credentials are configured, when the call fails, or when the model declines.
"""

from __future__ import annotations

import json
import logging
import os

from ..models import Narrative, ScanResult, Severity

log = logging.getLogger(__name__)

DEFAULT_MODEL = "claude-opus-5-5"
_WEIGHT = {Severity.CRITICAL: 0.5, Severity.HIGH: 0.3, Severity.MEDIUM: 0.12, Severity.LOW: 0.04, Severity.INFO: 0.0}


def risk_score(scan: ScanResult) -> int:
    miss = 1.0
    for f in scan.findings:
        w = _WEIGHT[f.severity]
        if f.kev:
            w = min(0.8, w + 0.25)
        miss *= 1 - w
    return round(100 * (1 - miss))


def risk_rating(score: int) -> str:
    return "critical" if score >= 80 else "high" if score >= 55 else "elevated" if score >= 25 else "low"


def template_narrative(scan: ScanResult) -> Narrative:
    counts = scan.severity_counts()
    ordered = sorted(scan.findings, key=lambda f: (f.kev, f.severity.rank, f.epss or 0), reverse=True)
    roles = ", ".join(r.name.lower() for r in (scan.plan.roles if scan.plan else [])[:3]) or "an unclassified host"
    rating = risk_rating(scan.risk_score)
    if not scan.findings:
        summary = (f"{scan.target.host} exposes {len(scan.services)} service(s) and no checks produced findings. "
                   "Keep software patched and re-scan after changes.")
    else:
        summary = (f"{scan.target.host} looks like {roles} and exposes {len(scan.services)} service(s). "
                   f"IntelGuard2 found {len(scan.findings)} issue(s): {counts['critical']} critical, {counts['high']} high, "
                   f"{counts['medium']} medium. Overall risk is {rating} ({scan.risk_score}/100).")
        if any(f.kev for f in scan.findings):
            summary += " At least one vulnerability is on CISA's Known Exploited list, so patch it first."
    narrative_bits = [f"The most likely entry point is “{f.title}” on port {f.port}." if f.port else
                      f"The most likely entry point is “{f.title}”." for f in ordered[:1]]
    if len(ordered) > 1:
        narrative_bits.append("An attacker would then chain it with " + " and ".join(f"“{f.title}”" for f in ordered[1:3])
                              + " to widen access.")
    actions = []
    seen: set[str] = set()
    for f in ordered:
        if f.remediation in seen or f.severity is Severity.INFO:
            continue
        seen.add(f.remediation)
        actions.append({
            "title": f.title, "rationale": f.remediation, "finding_ids": [f.id],
            "effort": "low" if f.check_id.startswith("http.") else "medium",
        })
        if len(actions) == 7:
            break
    return Narrative(
        executive_summary=summary, risk_rating=rating,
        attack_narrative=" ".join(narrative_bits) or "No viable attack path was identified from the exposed surface.",
        prioritized_actions=actions, generated_by="intelguard-template",
    )


NARRATIVE_SCHEMA = {
    "type": "object",
    "properties": {
        "executive_summary": {"type": "string"},
        "risk_rating": {"type": "string", "enum": ["low", "elevated", "high", "critical"]},
        "attack_narrative": {"type": "string"},
        "prioritized_actions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "rationale": {"type": "string"},
                    "finding_ids": {"type": "array", "items": {"type": "string"}},
                    "effort": {"type": "string", "enum": ["low", "medium", "high"]},
                },
                "required": ["title", "rationale", "finding_ids", "effort"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["executive_summary", "risk_rating", "attack_narrative", "prioritized_actions"],
    "additionalProperties": False,
}

SYSTEM_PROMPT = """You are the reporting engine of IntelGuard2, a defensive exposure-assessment tool used by blue teams \
on systems they own or are authorized to test. You turn structured scan results into a concise report for an IT \
owner who must decide what to fix first.

Ground every statement in the supplied JSON; never invent services, versions, CVEs or findings. Prioritize by real-world \
exploitability: CISA KEV membership first, then EPSS, then severity, then ease of fixing. Write remediation as concrete \
configuration or patch steps. Keep the executive summary under 120 words, the attack narrative under 150 words, and give \
at most 7 prioritized actions, each referencing the finding ids it resolves. Write for defenders: no exploit code."""


def _payload(scan: ScanResult) -> str:
    return json.dumps({
        "target": scan.target.host,
        "risk_score": scan.risk_score,
        "roles": [r.model_dump() for r in (scan.plan.roles if scan.plan else [])],
        "services": [{"port": s.port, "service": s.name, "product": s.product, "version": s.version} for s in scan.services],
        "findings": [
            {"id": f.id, "title": f.title, "severity": f.severity.value, "port": f.port, "kev": f.kev, "epss": f.epss,
             "cves": f.cves[:5], "cwe": f.cwe, "attack": f.attack, "evidence": (f.evidence or "")[:300],
             "remediation": f.remediation}
            for f in scan.findings
        ],
    }, indent=1)


def ai_narrative(scan: ScanResult, model: str | None = None) -> Narrative | None:
    """Ask Claude for a narrative. Returns None (caller falls back) on any failure."""
    try:
        import anthropic
    except ImportError:
        return None
    if os.environ.get("INTELGUARD_NO_AI"):
        return None
    try:
        client = anthropic.Anthropic()
        response = client.beta.messages.create(
            model=model or os.environ.get("INTELGUARD_MODEL", DEFAULT_MODEL),
            max_tokens=16000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            thinking={"type": "adaptive"},
            output_config={"effort": "medium", "format": {"type": "json_schema", "schema": NARRATIVE_SCHEMA}},
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": "Scan results:\n```json\n" + _payload(scan) + "\n```"}],
        )
    except anthropic.AuthenticationError:
        log.info("no Anthropic credentials; using template narrative")
        return None
    except anthropic.APIConnectionError as exc:
        log.warning("Claude unreachable (%s); using template narrative", exc)
        return None
    except anthropic.APIStatusError as exc:
        log.warning("Claude API error %s; using template narrative", exc.status_code)
        return None
    except anthropic.AnthropicError as exc:  # e.g. no credentials configured at all
        log.info("Claude unavailable (%s); using template narrative", exc)
        return None

    if response.stop_reason in ("refusal", "max_tokens"):
        log.warning("Claude stopped with %s; using template narrative", response.stop_reason)
        return None
    text = next((b.text for b in response.content if b.type == "text"), None)
    if not text:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    return Narrative(**data, generated_by=response.model)


def build_narrative(scan: ScanResult, use_ai: bool = True) -> Narrative:
    if use_ai and (n := ai_narrative(scan)):
        return n
    return template_narrative(scan)
