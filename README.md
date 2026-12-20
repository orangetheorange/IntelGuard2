<p align="center"><img src="web/public/logo.svg" width="72" alt="IntelGuard2 logo"></p>

<h1 align="center">IntelGuard2</h1>

<p align="center"><b>Adaptive, explainable exposure assessment for blue teams.</b><br>
A self-hosted web service that finds what you expose, works out what matters, and tells you what to fix first.</p>

<p align="center">
<a href="https://github.com/orangetheorange/IntelGuard2/actions"><img src="https://github.com/orangetheorange/IntelGuard2/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
<img src="https://img.shields.io/badge/license-MIT-green" alt="MIT">
</p>

---

IntelGuard2 is a ground-up rebuild of the original **IntelGuard** (2024), which won **Silver at the CAN AI Challenge 2025** (Team Medjays). It keeps the original's central idea, *let the combination of open ports drive what gets tested and learn from every scan*, and rebuilds everything around it: a real web app, a planner that explains itself, live threat intelligence, and reports a security lead can act on.

> **Use it only on systems you own or are explicitly authorized to test.** IntelGuard2 refuses public targets unless you confirm authorization or provide a scope file.

## What it does

| | |
|---|---|
| **Discover** | Async TCP connect scan (no root, no Nmap needed) with banner grabbing and service fingerprinting. Uses Nmap automatically if it is installed. |
| **Understand** | Infers host roles (web server, database, domain controller, IoT…) from port combinations, using a noisy-OR over weighted signatures. |
| **Plan** | A hybrid planner picks and orders 18 checks: rules decide what *can* run, roles and **learned hit rates** decide what runs *first*. Every decision comes with a written reason. |
| **Test** | Safe checks for HTTP headers, cookies, exposed `.git`/`.env`, TLS, anonymous FTP, unauthenticated Redis/MongoDB/Elasticsearch/Memcached/Docker/Kubelet/VNC, weak SSH algorithms, risky exposure, and opt-in error/boolean SQL injection detection. |
| **Enrich** | Maps banners to CPEs, then pulls CVEs from **NVD**, actively exploited flags from **CISA KEV** and exploit likelihood from **FIRST EPSS** (cached on disk). |
| **Explain** | Risk score 0–100, an attack-path narrative and a prioritized fix list. AI reports are on by default and stay dormant until an Anthropic API key is added; until then a deterministic template writes them. |
| **Automate with AI** | A built-in **MCP server** (`intelguard mcp`) lets Claude and other AI assistants run scans, wait for results, read findings and reports, compare scans and set up monitoring, with the permissions of the person whose token they use. |
| **Monitor** | Scheduled re-scans with diffs (new ports, new CVEs, fixed issues), a risk trend and asset inventory. |
| **Team accounts** | Sign-up with admin approval (or open/closed registration), admin / analyst / viewer roles, an audit log of sign-ins and changes. |
| **Triage files** | Static, explainable PE analysis (packers, W+X sections, injection APIs, suspicious strings, optional YARA), every indicator mapped to MITRE ATT&CK. Files are never executed. |
| **Report** | HTML, Markdown, JSON and **SARIF** (for GitHub code scanning and other SIEM/ASPM tools). |

## What changed since the original

| | IntelGuard (2024) | IntelGuard2 |
|---|---|---|
| Interface | Desktop Tkinter window | Self-hosted web app (React SPA + FastAPI), live progress over SSE, works for a whole team |
| Scanning | `nmap` subprocess + regex on text output | Built-in async scanner, Nmap XML when available |
| "AI" scan planning | Seq2seq model generating Nmap commands, unstable, replaced by a lookup table | Hybrid planner: rules + role inference + Bayesian (Beta-Bernoulli) learning per role × check, explainable |
| Learning from scans | Planned ("refine future scan strategies") | Every finding updates the planner; inspect it on the *Planner brain* page |
| Vulnerability data | None | NVD CVEs, CISA KEV, FIRST EPSS |
| Web testing | Bundled sqlmap | Built-in, safe-by-default checks; SQLi detection is opt-in |
| Malware analysis | Regression on ChatGPT-generated synthetic data | Indicator-based, explainable scoring mapped to ATT&CK, optional YARA |
| Reports | Local 7B model text | Claude (structured output) with a template fallback; HTML/MD/JSON/SARIF |
| Over time | Single run | Scan history, diffs, schedules, risk trend |
| Users | Single local user | Accounts with registration, roles, approval queue and audit log |
| Safety | None | Scope enforcement, scrypt-hashed passwords, login throttling, non-root container, refuses unauthorized public targets |
| Quality | Manual | 51 tests, ruff, strict TypeScript, CI on Python 3.11–3.13, Docker smoke test |

## Quick start

### Docker (recommended)

```bash
git clone https://github.com/orangetheorange/IntelGuard2 && cd IntelGuard2
docker compose up -d --build
```

Open <http://localhost:8765>. The first visitor creates the **administrator account**, so do this before exposing the port to anyone else. Data is kept in the `intelguard-data` volume.

## Accounts and roles

| Role | Can |
|---|---|
| **Admin** | Everything, plus managing users, approving sign-ups and choosing who may register |
| **Analyst** | Run scans, set up monitoring, triage files, read everything |
| **Viewer** | Read results only |

Registration has three modes, set on the **Users** page:

- **Approval** (default): anyone can sign up, and an admin approves each account and picks its role.
- **Open**: sign-ups get in straight away with the default role (viewer unless you change it).
- **Closed**: only admins create accounts.

Passwords are hashed with scrypt, and sessions are random tokens stored only as hashes. Repeated failed sign-ins are throttled. Every sign-in, sign-up, user change, scan and monitoring change goes to the audit log. For scripts, CI and AI assistants, each person creates **personal API tokens** on the Account page and sends `Authorization: Bearer igt_…`. A token acts with its owner's role, is logged under their name, stops working if the account is disabled, and cannot change passwords or mint more tokens.

**Forgot a password or set a bad one?** Signed-in users change theirs under **Your account**. From the server's shell you can reset any account (this also re-enables it and signs out its sessions):

```bash
intelguard user list
intelguard user reset-password <username>
docker compose exec intelguard intelguard user reset-password <username>   # Docker
```

### From source

```bash
pip install -e ".[ai]"            # Python 3.11+
cd web && npm ci && npm run build && cd ..
intelguard serve                        # http://127.0.0.1:8765
```

### Try it safely: the built-in lab

IntelGuard2 ships a deliberately vulnerable lab that listens on **127.0.0.1 only** (an old Apache-style web app with SQL injection and leaked `.env`/`.git`, an unauthenticated Redis look-alike and an anonymous FTP look-alike):

```bash
intelguard lab
```

Then in another terminal, or from **New scan** in the web UI with *Active tests* on:

```bash
intelguard scan 'http://127.0.0.1:8080/item?id=1' --active
```

Expect about two dozen findings, including CISA KEV matches such as CVE-2021-41773 (Apache 2.4.49) and CVE-2022-0543 (Redis).

## How the planner decides

```mermaid
flowchart LR
  A[Open ports + banners] --> B[Fingerprint services]
  B --> C[Infer host roles<br/>noisy-OR signatures]
  B --> D{Rules:<br/>can this check apply?}
  C --> E[Priority = base × role boost<br/>× learned hit rate]
  D --> E
  F[(Beta-Bernoulli stats<br/>per role × check)] --> E
  E --> G[Run checks, budgeted]
  G --> H[Findings + CVE/KEV/EPSS]
  H --> F
  H --> I[Risk score · narrative · fix list]
```

1. **Applicability.** A check only runs against services it understands, so scans stay safe and fast.
2. **Roles.** A host with 88, 389 and 445 open is scored as a likely domain controller, and checks relevant to that role move up.
3. **Learning.** Each (role, check) pair keeps a Beta posterior of how often it finds something. Checks that pay off on hosts like this one get scheduled earlier.
4. **Explanation.** Every planned *and* skipped check lists its reasons, and IntelGuard2 shows the equivalent Nmap command for reproducibility.

## Architecture

```mermaid
flowchart TB
  UI[React 19 + Vite + Tailwind SPA] -- REST + SSE --> API[FastAPI]
  CLI[Typer CLI] --> ENG
  API --> ENG[Scan engine]
  API --> SCHED[Scheduler]
  SCHED --> ENG
  ENG --> RECON[Async scanner / Nmap]
  ENG --> PLAN[Planner]
  ENG --> CHECKS[18 checks]
  ENG --> INTEL[NVD · KEV · EPSS]
  ENG --> NARR[Claude / template narrative]
  ENG --> DB[(SQLite: scans, schedules, planner stats)]
```

```
src/intelguard/
  recon/      async port scan, banner fingerprinting, Nmap XML
  planner/    role inference and adaptive check planning
  checks/     http, tls, services, sqli, cve
  intel/      CPE mapping, NVD/KEV/EPSS client and cache
  binary/     static PE triage
  report/     risk scoring, narrative, HTML/MD/SARIF renderers
  server/     FastAPI app (serves the built SPA)
  engine.py   scan pipeline with live events
web/          React frontend
```

## AI

### Claude-written reports

AI reports are switched on out of the box but send nothing anywhere until a key is provided. An administrator can paste an Anthropic API key on **Settings ▸ AI reports** (it is verified with Anthropic, stored in the instance database and never shown again), or set `ANTHROPIC_API_KEY` on the server. From then on Claude writes each scan's executive summary, attack narrative and fix-first plan, grounded only in the structured findings. Without a key, or if a call fails, the template takes over, so scans never depend on it.

### Let an AI assistant drive scans (MCP)

`intelguard mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server. It runs on the assistant's machine and talks to your IntelGuard2 instance over its API, so scans it starts appear live in the web app, follow your scope rules and land in the audit log.

1. On the Account page, create an API token. The page shows the exact setup for Claude Code and Claude Desktop.
2. On the assistant's machine: `pip install 'intelguard2[mcp]'`
3. Add the server, for example in Claude Code:

```bash
claude mcp add intelguard --env INTELGUARD_URL=https://intelguard.example.internal --env INTELGUARD_API_TOKEN=igt_… -- intelguard mcp
```

Tools: `run_scan`, `start_scan`, `wait_for_scan`, `get_scan`, `get_finding`, `list_scans`, `list_assets`, `compare_scans`, `get_report` (Markdown, JSON, SARIF), `list_checks`, `list_monitoring`, `add_monitoring`, `set_monitoring_enabled` and `instance_status`. Public targets still need an explicit `authorized` flag and active (payload-sending) checks an explicit `active` flag; the server's instructions tell the assistant to set them only when you've confirmed. A viewer's token can read results but not start scans.

## Configuration

All settings are environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `INTELGUARD_TOKEN` | unset | Optional instance-wide API token with admin rights. Prefer personal tokens from the Account page. |
| `INTELGUARD_HOME` | `~/.intelguard` | Database and intel cache directory (`/data` in Docker). |
| `ANTHROPIC_API_KEY` | unset | Activates Claude-written reports (or add the key on the Settings page). Takes precedence over a key saved there. |
| `INTELGUARD_MODEL` | `claude-opus-5-5` | Claude model used for reports. |
| `INTELGUARD_NO_AI` | unset | Set to `1` to turn AI reports off entirely. |
| `NVD_API_KEY` | unset | Higher NVD rate limits (optional; results are cached for 24 h). |
| `INTELGUARD_SECURE_COOKIE` | unset | Set to `1` when serving over HTTPS behind a reverse proxy. |

Without an Anthropic key IntelGuard2 still works fully; reports use the built-in template. For the MCP server, `INTELGUARD_URL` and `INTELGUARD_API_TOKEN` are read on the assistant's machine.

## CLI

```text
intelguard scan TARGET [--ports top|1-1024|22,80] [--active] [--no-intel] [--nmap] [--scope FILE] [--authorized] [-o report.html]
intelguard plan 22,80/http,3306        # show what the planner would run, and why
intelguard binary FILE                 # static file triage
intelguard history | report ID -f sarif | checks | learning
intelguard serve [--host 0.0.0.0] [--port 8765]
intelguard lab                         # local vulnerable lab
intelguard mcp                         # MCP server for AI assistants (needs INTELGUARD_API_TOKEN)
intelguard user list | create NAME --role analyst | reset-password NAME
```

Targets can be an IP, a hostname, a URL or a CIDR range (up to /24).

## Development

```bash
pip install -e ".[dev]"
ruff check src tests && pytest
cd web && npm ci && npm run dev    # Vite dev server proxies /api to :8765
```

## Credits

IntelGuard2 continues the original **IntelGuard** by Team Medjays (Y. Mok and O. Yu), Silver, CAN AI Challenge 2025. Threat intelligence comes from the NIST National Vulnerability Database, CISA's Known Exploited Vulnerabilities catalog and FIRST's EPSS.

## License

MIT. See [LICENSE](LICENSE). Responsible use: see [SECURITY.md](SECURITY.md).
