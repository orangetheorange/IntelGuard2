"""`intelguard` command-line interface."""

from __future__ import annotations

import asyncio
import contextlib
import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .binary import analyze_file
from .checks import all_checks
from .engine import run_scan, run_sweep
from .models import ScanResult, Service, Severity
from .planner import build_plan
from .report import RENDERERS
from .store import Store, diff
from .targets import ScopeError, TargetError, TargetKind, load_scope, parse_target

app = typer.Typer(help="IntelGuard2: adaptive, explainable exposure assessment for blue teams.", no_args_is_help=True)
console = Console()
SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}


def _summary(scan: ScanResult, store: Store) -> None:
    if scan.error:
        console.print(f"[red]Scan failed:[/] {scan.error}")
        return
    if scan.plan and scan.plan.roles:
        console.print("Host profile: " + ", ".join(f"[bold]{r.name}[/] ({r.confidence:.0%})" for r in scan.plan.roles))
    t = Table(title=f"Findings for {scan.target.host}", show_lines=False)
    for col in ("Severity", "Port", "Finding", "Intel"):
        t.add_column(col)
    for f in sorted(scan.findings, key=lambda f: (f.kev, f.severity.rank, f.epss or 0), reverse=True):
        intel = " ".join(x for x in ["KEV" if f.kev else "", f"EPSS {f.epss:.2f}" if f.epss else ""] if x)
        t.add_row(f"[{SEV_STYLE[f.severity.value]}]{f.severity.value}[/]", str(f.port or ""), f.title, intel)
    console.print(t if scan.findings else "[green]No findings.[/]")
    if scan.narrative:
        console.print(Panel(scan.narrative.executive_summary,
                            title=f"Risk {scan.risk_score}/100 · {scan.narrative.risk_rating}",
                            subtitle=scan.narrative.generated_by))
    d = diff(store.previous(scan), scan)
    if not d.get("baseline"):
        console.print(f"Since last scan: risk {d['risk_delta']:+d}, {len(d['new_findings'])} new, "
                      f"{len(d['resolved_findings'])} resolved, ports opened {d['opened_ports'] or '-'}")


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="IP, CIDR (<= /24), domain or http(s) URL")],
    ports: Annotated[str, typer.Option(help="'top', 'all', or a list like 22,80,8000-8100")] = "top",
    active: Annotated[bool, typer.Option(help="Enable checks that send attack-like payloads (SQLi detection)")] = False,
    authorized: Annotated[bool, typer.Option(help="Assert you are authorized to scan this public target")] = False,
    scope: Annotated[Path | None, typer.Option(help="Scope file: one host/CIDR/*.domain per line")] = None,
    nmap: Annotated[bool, typer.Option(help="Use Nmap for discovery if installed")] = False,
    intel: Annotated[bool, typer.Option(help="Enrich versions with NVD/KEV/EPSS")] = True,
    ai: Annotated[bool, typer.Option(help="Use Claude for the narrative (falls back to a template)")] = True,
    max_checks: Annotated[int | None, typer.Option(help="Check budget for the planner")] = None,
    output: Annotated[Path | None, typer.Option("-o", "--output", help="Write report; format from extension (.md .html .json .sarif)")] = None,
) -> None:
    """Discover, plan and assess a target."""
    try:
        t = parse_target(target)
    except TargetError as exc:
        raise typer.BadParameter(str(exc)) from exc
    store = Store()
    scope_list = load_scope(scope) if scope else None

    async def emit(ev: dict) -> None:
        kind = ev["type"]
        if kind == "stage":
            console.print(f"[dim]›[/] {ev['stage']}")
        elif kind == "service":
            s = Service(**ev["service"])
            console.print(f"  [green]open[/] {s.port:>5}/{s.name:<14} {s.label if s.product else ''}")
        elif kind == "plan":
            for pc in ev["plan"]["checks"]:
                console.print(f"  [cyan]{pc['priority']:.2f}[/] {pc['check_id']:<26} [dim]{'; '.join(pc['reasons'][1:]) or pc['reasons'][0]}[/]")
        elif kind == "finding":
            f = ev["finding"]
            console.print(f"  [{SEV_STYLE[f['severity']]}]{f['severity']:>8}[/] {f['title']}")

    kwargs = dict(ports=ports, active=active, authorized=authorized, scope=scope_list, use_nmap=nmap,
                  use_intel=intel, use_ai=ai, max_checks=max_checks, store=store, emit=emit)
    try:
        if t.kind is TargetKind.CIDR:
            results = asyncio.run(run_sweep(t, **kwargs))
        else:
            results = [asyncio.run(run_scan(t, **kwargs))]
    except ScopeError as exc:
        console.print(f"[red]Refusing to scan:[/] {exc}")
        raise typer.Exit(2) from exc

    for r in results:
        _summary(r, store)
        if output:
            ext = output.suffix.lstrip(".") or "md"
            renderer = RENDERERS.get(ext)
            if not renderer:
                raise typer.BadParameter(f"unknown report format .{ext}")
            path = output if len(results) == 1 else output.with_name(f"{output.stem}-{r.target.host}{output.suffix}")
            path.write_text(renderer(r, diff(store.previous(r), r)))
            console.print(f"Report written to [bold]{path}[/]")
    worst = max((f.severity.rank for r in results for f in r.findings), default=0)
    raise typer.Exit(1 if worst >= Severity.HIGH.rank else 0)


@app.command()
def plan(services: Annotated[str, typer.Argument(help="Comma list of port[/name], e.g. 22,80/http,3306")]) -> None:
    """Show what the planner would run for a given set of exposed services (no network traffic)."""
    svcs = []
    from .recon.fingerprint import PORT_NAMES

    for item in services.split(","):
        port, _, name = item.strip().partition("/")
        svcs.append(Service(port=int(port), name=name or PORT_NAMES.get(int(port), "unknown"), tls=int(port) in {443, 8443}))
    p = build_plan(svcs, stats=Store().stats())
    for r in p.roles:
        console.print(f"[bold]{r.name}[/] {r.confidence:.0%}  [dim]{', '.join(r.evidence)}[/]")
    t = Table("Priority", "Check", "Reasons")
    for pc in p.checks:
        t.add_row(f"{pc.priority:.2f}", pc.check_id, "\n".join(pc.reasons))
    console.print(t)
    console.print(f"[dim]nmap equivalent:[/] {p.nmap_command}")


@app.command()
def binary(
    path: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    yara: Annotated[Path | None, typer.Option(help="YARA rule file or directory (needs intelguard[yara])")] = None,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Static triage of an executable (PE fully supported)."""
    rep = analyze_file(path, yara)
    if as_json:
        console.print_json(rep.model_dump_json())
        return
    color = {"clean": "green", "low-risk": "cyan", "suspicious": "yellow", "malicious-likely": "red"}[rep.verdict]
    console.print(Panel(f"{rep.file_type} · {rep.size:,} bytes · entropy {rep.entropy}\nsha256 {rep.sha256}",
                        title=f"[{color}]{rep.verdict} ({rep.score}/100)[/]", subtitle=rep.filename))
    t = Table("Weight", "Indicator", "Detail", "ATT&CK")
    for i in rep.indicators:
        t.add_row(f"{i.weight:.2f}", i.title, i.detail, ", ".join(i.attack))
    console.print(t if rep.indicators else "[green]No indicators.[/]")


@app.command()
def history(limit: int = 20, host: str | None = None) -> None:
    """List previous scans."""
    t = Table("ID", "Target", "When", "Status", "Risk", "Findings")
    for s in Store().list(limit, host):
        t.add_row(s.id, s.target.host, f"{s.started_at:%Y-%m-%d %H:%M}", s.status.value, str(s.risk_score), str(len(s.findings)))
    console.print(t)


@app.command()
def report(scan_id: str, fmt: Annotated[str, typer.Option("--format", "-f")] = "md") -> None:
    """Re-render a stored scan as md, html, json or sarif."""
    store = Store()
    s = store.get(scan_id)
    if not s:
        raise typer.BadParameter(f"no scan {scan_id}")
    typer.echo(RENDERERS[fmt](s, diff(store.previous(s), s)))


@app.command()
def checks() -> None:
    """List available checks."""
    t = Table("ID", "Title", "Mode", "Summary")
    for c in all_checks().values():
        t.add_row(c.id, c.title, "[red]active[/]" if c.active else "safe", c.summary)
    console.print(t)


@app.command()
def learning() -> None:
    """Show what the planner has learned from past scans."""
    stats = Store().stats()
    t = Table("Role", "Check", "Runs", "Hits", "Hit rate")
    for (role, cid), (runs, hits) in sorted(stats.items(), key=lambda kv: -kv[1][1] / max(kv[1][0], 1)):
        t.add_row(role, cid, str(runs), str(hits), f"{hits / runs:.0%}")
    console.print(t if stats else "Nothing learned yet: run some scans.")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    """Start the web dashboard."""
    import uvicorn

    console.print(f"IntelGuard2 dashboard on [bold]http://{host}:{port}[/]")
    uvicorn.run("intelguard.server.app:app", host=host, port=port, log_level="warning", proxy_headers=True)


@app.command()
def mcp(
    url: Annotated[str, typer.Option(envvar="INTELGUARD_URL", help="Address of the IntelGuard2 service")] = "http://127.0.0.1:8765",
) -> None:
    """Run the MCP server (stdio) so an AI assistant can drive scans on an IntelGuard2 instance.

    Authenticate with a personal API token from the Account page, in INTELGUARD_API_TOKEN.
    """
    try:
        from .mcp_server import create_server
    except ImportError:
        typer.echo("The MCP extra is not installed: pip install 'intelguard2[mcp]'", err=True)
        raise typer.Exit(1) from None
    import os

    if not os.environ.get("INTELGUARD_API_TOKEN"):
        typer.echo("warning: INTELGUARD_API_TOKEN is not set; every call will be rejected", err=True)
    create_server(base_url=url).run("stdio")


@app.command()
def lab() -> None:
    """Start a deliberately vulnerable lab on 127.0.0.1 (HTTP 8080, Redis 6379, FTP 2121) for demos."""
    from . import lab as lab_mod

    console.print("[yellow]Vulnerable lab listening on 127.0.0.1[/]: http :8080 · redis :6379 · ftp :2121")
    console.print("Try: [bold]intelguard scan 'http://127.0.0.1:8080/item?id=1' --active[/]   (Ctrl-C to stop)")
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(lab_mod.serve_forever())


user_app = typer.Typer(help="Manage web accounts from the server's shell (e.g. to recover a lost admin password).",
                       no_args_is_help=True)
app.add_typer(user_app, name="user")


def _new_password(username: str) -> str:
    from .auth import AccountError, check_password

    while True:
        pw = typer.prompt("New password", hide_input=True, confirmation_prompt=True)
        try:
            check_password(pw, username)
            return pw
        except AccountError as exc:
            console.print(f"[red]{exc}[/]")


@user_app.command("list")
def user_list() -> None:
    """List accounts."""
    users = Store().users()
    t = Table("Username", "Role", "Status", "Last sign-in")
    for u in users:
        status = "active" if u["active"] else ("pending" if not u["last_login"] else "disabled")
        t.add_row(u["username"], u["role"], status, (u["last_login"] or "never")[:16].replace("T", " "))
    console.print(t if users else "No accounts yet: open the web app to create the administrator.")


@user_app.command("reset-password")
def user_reset_password(username: str) -> None:
    """Set a new password for USERNAME, re-enable the account and sign out all its sessions."""
    from .auth import hash_password

    store = Store()
    found = store.user_with_password(username.strip().lower())
    if not found:
        console.print(f"[red]No account named {username!r}.[/] Existing: {', '.join(u['username'] for u in store.users()) or 'none'}")
        raise typer.Exit(1)
    user = found[0]
    pw = _new_password(user["username"])
    store.update_user(user["id"], password_hash=hash_password(pw), active=True)
    store.delete_sessions(user["id"])
    store.audit("cli", "user_updated", f"{user['username']}: password reset from the command line")
    console.print(f"[green]Password for {user['username']} ({user['role']}) updated.[/] All of its sessions were signed out.")


@user_app.command("create")
def user_create(username: str, role: Annotated[str, typer.Option(help="admin, analyst or viewer")] = "admin") -> None:
    """Create an account (useful for headless setup)."""
    from .auth import ROLES, AccountError, hash_password, normalize_username

    if role not in ROLES:
        raise typer.BadParameter(f"role must be one of {', '.join(ROLES)}")
    try:
        name = normalize_username(username)
    except AccountError as exc:
        raise typer.BadParameter(str(exc)) from exc
    pw = _new_password(name)
    store = Store()
    if not store.create_user(name, hash_password(pw), role):
        console.print(f"[red]{name} already exists.[/] Use `intelguard user reset-password {name}`.")
        raise typer.Exit(1)
    store.audit("cli", "user_created", f"{name} as {role}")
    console.print(f"[green]Created {name} ({role}).[/]")


@app.command()
def version() -> None:
    typer.echo(json.dumps({"intelguard": __version__}))


if __name__ == "__main__":
    app()
