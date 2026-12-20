"""The adaptive scan planner (InterGuardNet's successor).

IntelGuard trained a seq2seq transformer to emit an Nmap command string, found
it unstable, and fell back to a lookup table. IntelGuard2's planner is a hybrid that
keeps the good parts of both:

* **Rules** decide what is *applicable* (a check only runs against services it
  understands), so the plan is always valid, never hallucinated.
* **Role inference** turns the port combination into weighted host roles,
  which raise the priority of checks relevant to those roles.
* **Online learning** keeps a Beta-Bernoulli posterior per (role, check): how
  often did this check find something on hosts like this? Priorities shift
  toward checks that pay off, which is IntelGuard's "refine future scan
  strategies" goal, made measurable and explainable.

Every planned check carries human-readable reasons.
"""

from __future__ import annotations

from collections.abc import Mapping

from ..checks import all_checks
from ..models import HostRole, PlannedCheck, ScanPlan, Service
from .profiles import infer_roles

Stats = Mapping[tuple[str, str], tuple[int, int]]  # (role, check_id) -> (runs, hits)

ROLE_BOOST = 0.3
PRIOR_STRENGTH = 5.0  # observations before learned evidence outweighs the prior


def _learned(stats: Stats, role_ids: list[str], check_id: str) -> tuple[float, int, int] | None:
    runs = hits = 0
    for rid in role_ids or ["*"]:
        r, h = stats.get((rid, check_id), (0, 0))
        runs += r
        hits += h
    if runs == 0:
        return None
    return (hits + 1) / (runs + 2), runs, hits


def build_plan(
    services: list[Service],
    *,
    active: bool = False,
    stats: Stats | None = None,
    max_checks: int | None = None,
    only: set[str] | None = None,
    host: str = "<target>",
) -> ScanPlan:
    stats = stats or {}
    roles: list[HostRole] = infer_roles(services)
    role_conf = {r.id: r.confidence for r in roles}
    planned: list[PlannedCheck] = []
    skipped: list[PlannedCheck] = []

    for check in all_checks().values():
        if only and check.id not in only:
            continue
        matched = check.targets(services)
        relevant_roles = [rid for rid in check.roles if rid in role_conf]
        reasons: list[str] = []

        prior = check.base_priority
        if relevant_roles:
            best = max(relevant_roles, key=role_conf.__getitem__)
            prior = min(1.0, prior + ROLE_BOOST * role_conf[best])
            reasons.append(f"host looks like a {best} system ({role_conf[best]:.0%} confidence)")

        priority = prior
        if learned := _learned(stats, relevant_roles or list(role_conf), check.id):
            mean, runs, hits = learned
            w = runs / (runs + PRIOR_STRENGTH)
            priority = (1 - w) * prior + w * mean
            reasons.append(f"found issues on {hits}/{runs} similar hosts before")

        pc = PlannedCheck(
            check_id=check.id, title=check.title, priority=round(priority, 3),
            ports=[s.port for s in matched], active=check.active, reasons=reasons,
        )
        if not matched:
            pc.reasons = ["no applicable service exposed"]
            skipped.append(pc)
            continue
        pc.reasons.insert(0, f"applies to {len(matched)} service(s): " + ", ".join(f"{s.port}/{s.name}" for s in matched[:6]))
        if check.active and not active:
            pc.reasons.append("skipped: sends attack-like payloads, enable active mode to run")
            skipped.append(pc)
            continue
        planned.append(pc)

    planned.sort(key=lambda c: c.priority, reverse=True)
    if max_checks is not None and len(planned) > max_checks:
        for pc in planned[max_checks:]:
            pc.reasons.append(f"skipped: outside the check budget of {max_checks}")
        skipped.extend(planned[max_checks:])
        planned = planned[:max_checks]

    return ScanPlan(roles=roles, checks=planned, skipped=skipped, nmap_command=nmap_equivalent(services, planned, host))


def nmap_equivalent(services: list[Service], planned: list[PlannedCheck], host: str) -> str:
    """Render the plan as a reproducible Nmap command, the artefact IntelGuard produced."""
    if not services:
        return f"nmap -sV {host}"
    registry = all_checks()
    scripts: list[str] = []
    by_port = {s.port: s for s in services}
    for pc in planned:
        check = registry[pc.check_id]
        for s in check.nse_for([by_port[p] for p in pc.ports if p in by_port]):
            if s not in scripts:
                scripts.append(s)
    ports = ",".join(str(s.port) for s in sorted(services, key=lambda s: s.port))
    script_arg = f" --script {','.join(scripts)}" if scripts else ""
    return f"nmap -sV -p {ports}{script_arg} {host}"
