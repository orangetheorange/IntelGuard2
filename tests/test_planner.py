from intelguard.models import Service
from intelguard.planner import build_plan, infer_roles


def svc(port, name, **kw):
    return Service(port=port, name=name, **kw)


def test_web_server_role_from_port_combination():
    roles = infer_roles([svc(80, "http"), svc(443, "https", tls=True), svc(8080, "http-proxy")])
    assert roles[0].id == "web"
    assert roles[0].confidence > 0.9


def test_domain_controller_needs_kerberos_or_ldap():
    assert "directory" not in {r.id for r in infer_roles([svc(53, "dns"), svc(445, "smb")])}
    dc = infer_roles([svc(88, "kerberos"), svc(389, "ldap"), svc(445, "smb"), svc(3268, "ldap-gc")])
    assert dc[0].id == "directory"


def test_plan_only_includes_applicable_checks():
    plan = build_plan([svc(22, "ssh")])
    ids = {c.check_id for c in plan.checks}
    assert "ssh.weak-algorithms" in ids
    assert not any(i.startswith("http.") for i in ids)
    assert all(c.reasons for c in plan.checks)


def test_active_checks_need_active_mode():
    services = [svc(80, "http")]
    assert "web.sqli" not in {c.check_id for c in build_plan(services).checks}
    assert "web.sqli" in {c.check_id for c in build_plan(services, active=True).checks}


def test_learning_shifts_priority():
    services = [svc(80, "http"), svc(443, "https", tls=True)]
    base = {c.check_id: c.priority for c in build_plan(services).checks}
    # cookie-flags never hit on 40 web hosts; version-disclosure always did
    stats = {("web", "http.cookie-flags"): (40, 0), ("web", "http.version-disclosure"): (40, 40)}
    learned = {c.check_id: c.priority for c in build_plan(services, stats=stats).checks}
    assert learned["http.cookie-flags"] < base["http.cookie-flags"]
    assert learned["http.version-disclosure"] > base["http.version-disclosure"]
    reasons = next(c for c in build_plan(services, stats=stats).checks if c.check_id == "http.version-disclosure").reasons
    assert any("40/40" in r for r in reasons)


def test_budget_and_nmap_command():
    services = [svc(22, "ssh"), svc(80, "http"), svc(445, "smb")]
    plan = build_plan(services, max_checks=2, host="10.0.0.9")
    assert len(plan.checks) == 2
    assert any("budget" in r for c in plan.skipped for r in c.reasons)
    assert plan.nmap_command.startswith("nmap -sV -p 22,80,445")
    assert plan.nmap_command.endswith("10.0.0.9")
