import pytest
from fastapi.testclient import TestClient

from intelguard.auth import (
    AccountError,
    Throttle,
    check_password,
    hash_password,
    normalize_username,
    verify_password,
)

PW = "correct horse battery"


def test_password_hashing_roundtrip():
    h = hash_password(PW)
    assert h.startswith("scrypt$") and PW not in h
    assert verify_password(PW, h)
    assert not verify_password("wrong password!", h)
    assert not verify_password(PW, "garbage")
    assert hash_password(PW) != h  # salted


def test_input_rules():
    assert normalize_username("  Alice.B ") == "alice.b"
    for bad in ["ab", "-alice", "a" * 40, "al ice", "al/ice"]:
        with pytest.raises(AccountError):
            normalize_username(bad)
    for bad in ["short", "aaaaaaaaaaaa", "alice-is-great-123"]:
        with pytest.raises(AccountError):
            check_password(bad, "alice")
    check_password(PW, "alice")


def test_throttle():
    t = Throttle(limit=2, window=60)
    assert not t.blocked("k")
    t.fail("k")
    t.fail("k")
    assert t.blocked("k") > 0
    t.reset("k")
    assert not t.blocked("k")


@pytest.fixture
def app_client(monkeypatch):
    monkeypatch.delenv("INTELGUARD_TOKEN", raising=False)
    from intelguard.server import app as app_mod

    app_mod.LOGIN_THROTTLE.reset()
    app_mod.LOGIN_THROTTLE._fails.clear()
    app_mod.SIGNUP_THROTTLE._fails.clear()
    with TestClient(app_mod.app) as c:
        yield c


def new_client(app_client):
    """A second browser: same app, separate cookie jar."""
    return TestClient(app_client.app)


def setup_admin(c):
    r = c.post("/api/auth/setup", json={"username": "admin", "password": PW})
    assert r.status_code == 200, r.text
    return r.json()["user"]


def test_first_run_setup_creates_admin_once(app_client):
    c = app_client
    st = c.get("/api/auth/status").json()
    assert st["setup_required"] and st["user"] is None
    assert c.get("/api/scans").status_code == 401
    assert c.post("/api/auth/register", json={"username": "eve", "password": PW}).status_code == 409
    assert c.post("/api/auth/setup", json={"username": "admin", "password": "weak"}).status_code == 422
    user = setup_admin(c)
    assert user["role"] == "admin"
    st = c.get("/api/auth/status").json()
    assert not st["setup_required"] and st["user"]["username"] == "admin"
    assert c.get("/api/scans").status_code == 200
    other = new_client(c)
    assert other.post("/api/auth/setup", json={"username": "mallory", "password": PW}).status_code == 409


def test_login_logout_and_errors(app_client):
    c = app_client
    setup_admin(c)
    assert c.post("/api/auth/logout").json()["ok"]
    assert c.get("/api/scans").status_code == 401
    assert c.post("/api/auth/login", json={"username": "admin", "password": "nope nope nope"}).status_code == 401
    assert c.post("/api/auth/login", json={"username": "nobody", "password": PW}).status_code == 401
    r = c.post("/api/auth/login", json={"username": "ADMIN", "password": PW})
    assert r.status_code == 200 and r.json()["user"]["last_login"]
    assert c.get("/api/scans").status_code == 200
    actions = [a["action"] for a in c.get("/api/audit").json()]
    assert {"setup", "login", "login_failed"} <= set(actions)


def test_login_rate_limit(app_client):
    c = app_client
    setup_admin(c)
    other = new_client(c)
    for _ in range(5):
        assert other.post("/api/auth/login", json={"username": "admin", "password": "wrong password"}).status_code == 401
    r = other.post("/api/auth/login", json={"username": "admin", "password": PW})
    assert r.status_code == 429


def test_registration_with_approval(app_client):
    c = app_client
    setup_admin(c)
    assert c.get("/api/instance").json()["registration"] == "approval"
    eve = new_client(c)
    r = eve.post("/api/auth/register", json={"username": "eve", "password": PW})
    assert r.status_code == 200 and r.json()["pending"] is True
    assert eve.post("/api/auth/register", json={"username": "eve", "password": PW}).status_code == 409
    r = eve.post("/api/auth/login", json={"username": "eve", "password": PW})
    assert r.status_code == 403 and "approve" in r.json()["detail"]
    users = c.get("/api/users").json()["users"]
    pending = next(u for u in users if u["username"] == "eve")
    assert pending["active"] is False and pending["role"] == "viewer"
    assert c.patch(f"/api/users/{pending['id']}", json={"active": True, "role": "analyst"}).json()["role"] == "analyst"
    assert eve.post("/api/auth/login", json={"username": "eve", "password": PW}).status_code == 200
    assert eve.get("/api/auth/status").json()["user"]["role"] == "analyst"


def test_open_and_closed_registration(app_client):
    c = app_client
    setup_admin(c)
    assert c.put("/api/instance", json={"registration": "open"}).json()["registration"] == "open"
    bob = new_client(c)
    r = bob.post("/api/auth/register", json={"username": "bob", "password": PW})
    assert r.status_code == 200 and r.json()["user"]["role"] == "viewer"
    assert bob.get("/api/scans").status_code == 200  # signed in straight away
    c.put("/api/instance", json={"registration": "closed"})
    r = new_client(c).post("/api/auth/register", json={"username": "carol", "password": PW})
    assert r.status_code == 403


def test_roles_are_enforced(app_client):
    c = app_client
    setup_admin(c)
    c.post("/api/users", json={"username": "vera", "password": PW, "role": "viewer"})
    c.post("/api/users", json={"username": "andy", "password": PW, "role": "analyst"})
    viewer, analyst = new_client(c), new_client(c)
    viewer.post("/api/auth/login", json={"username": "vera", "password": PW})
    analyst.post("/api/auth/login", json={"username": "andy", "password": PW})

    assert viewer.get("/api/scans").status_code == 200
    assert viewer.post("/api/scans", json={"target": "127.0.0.1"}).status_code == 403
    assert viewer.post("/api/schedules", json={"target": "127.0.0.1", "interval_hours": 24}).status_code == 403
    assert viewer.get("/api/users").status_code == 403

    assert analyst.post("/api/schedules", json={"target": "127.0.0.1", "interval_hours": 24}).status_code == 201
    assert analyst.get("/api/schedules").json()[0]["created_by"] == "andy"
    assert analyst.get("/api/users").status_code == 403
    assert analyst.put("/api/instance", json={"registration": "open"}).status_code == 403
    assert analyst.post("/api/users", json={"username": "x" * 5, "password": PW}).status_code == 403


def test_admin_safeguards(app_client):
    c = app_client
    me = setup_admin(c)
    assert c.patch(f"/api/users/{me['id']}", json={"role": "viewer"}).status_code == 409
    assert c.patch(f"/api/users/{me['id']}", json={"active": False}).status_code == 409
    assert c.delete(f"/api/users/{me['id']}").status_code == 409
    assert c.post("/api/users", json={"username": "admin", "password": PW}).status_code == 409
    second = c.post("/api/users", json={"username": "root2", "password": PW, "role": "admin"}).json()
    assert c.patch(f"/api/users/{me['id']}", json={"role": "analyst"}).status_code == 200
    assert c.get("/api/users").status_code == 403  # no longer an admin
    other = new_client(c)
    other.post("/api/auth/login", json={"username": "root2", "password": PW})
    assert other.delete(f"/api/users/{second['id']}").status_code == 409


def test_disabling_or_resetting_signs_user_out(app_client):
    c = app_client
    setup_admin(c)
    u = c.post("/api/users", json={"username": "andy", "password": PW, "role": "analyst"}).json()
    andy = new_client(c)
    andy.post("/api/auth/login", json={"username": "andy", "password": PW})
    assert andy.get("/api/scans").status_code == 200
    c.patch(f"/api/users/{u['id']}", json={"active": False})
    assert andy.get("/api/scans").status_code == 401
    c.patch(f"/api/users/{u['id']}", json={"active": True, "password": "a brand new passphrase"})
    assert andy.post("/api/auth/login", json={"username": "andy", "password": PW}).status_code == 401
    assert andy.post("/api/auth/login", json={"username": "andy", "password": "a brand new passphrase"}).status_code == 200


def test_change_own_password(app_client):
    c = app_client
    setup_admin(c)
    second_browser = new_client(c)
    second_browser.post("/api/auth/login", json={"username": "admin", "password": PW})
    assert c.post("/api/auth/password", json={"current": "wrong one!", "new": "another long phrase"}).status_code == 403
    assert c.post("/api/auth/password", json={"current": PW, "new": "short"}).status_code == 422
    assert c.post("/api/auth/password", json={"current": PW, "new": "another long phrase"}).json()["ok"]
    assert c.get("/api/scans").status_code == 200  # this session survives
    assert second_browser.get("/api/scans").status_code == 401  # others are signed out


def test_cross_site_writes_refused(app_client):
    c = app_client
    setup_admin(c)
    r = c.post("/api/schedules", json={"target": "127.0.0.1", "interval_hours": 24},
               headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    r = c.post("/api/schedules", json={"target": "127.0.0.1", "interval_hours": 24},
               headers={"Origin": "http://testserver"})
    assert r.status_code == 201


def test_cli_user_commands(app_client):
    from typer.testing import CliRunner

    from intelguard.cli import app as cli

    c = app_client
    setup_admin(c)
    runner = CliRunner()
    r = runner.invoke(cli, ["user", "list"])
    assert r.exit_code == 0 and "admin" in r.output
    assert runner.invoke(cli, ["user", "reset-password", "nobody"]).exit_code == 1
    # a weak password is rejected and re-prompted, then a good one is accepted
    r = runner.invoke(cli, ["user", "reset-password", "admin"], input="short\nshort\nfresh long passphrase\nfresh long passphrase\n")
    assert r.exit_code == 0, r.output
    assert "at least 10" in r.output and "updated" in r.output
    assert c.get("/api/scans").status_code == 401  # old session signed out
    assert c.post("/api/auth/login", json={"username": "admin", "password": PW}).status_code == 401
    assert c.post("/api/auth/login", json={"username": "admin", "password": "fresh long passphrase"}).status_code == 200
    r = runner.invoke(cli, ["user", "create", "ops", "--role", "analyst"], input="night shift passphrase\nnight shift passphrase\n")
    assert r.exit_code == 0 and "Created ops" in r.output
