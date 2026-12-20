import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

ADMIN = {"username": "admin", "password": "correct horse battery"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("INTELGUARD_TOKEN", raising=False)
    from intelguard.server.app import app

    with TestClient(app) as c:
        assert c.post("/api/auth/setup", json=ADMIN).status_code == 200
        yield c


# ---------------------------------------------------------------- personal API tokens
def test_api_token_lifecycle(client):
    r = client.post("/api/auth/tokens", json={"name": "Claude Desktop"})
    assert r.status_code == 201
    secret = r.json()["token"]
    assert secret.startswith("igt_") and r.json()["prefix"] == secret[:12]
    listed = client.get("/api/auth/tokens").json()
    assert len(listed) == 1 and "token" not in listed[0]

    bearer = {"Authorization": f"Bearer {secret}"}
    anon = TestClient(client.app)
    assert anon.get("/api/scans").status_code == 401
    assert anon.get("/api/scans", headers=bearer).status_code == 200
    assert client.get("/api/auth/tokens").json()[0]["last_used"]
    # a token cannot mint more tokens or change the password
    assert anon.post("/api/auth/tokens", json={"name": "x"}, headers=bearer).status_code == 403
    assert anon.post("/api/auth/password", json={"current": "a", "new": "b"}, headers=bearer).status_code == 403

    assert client.delete(f"/api/auth/tokens/{listed[0]['id']}").json()["ok"]
    assert anon.get("/api/scans", headers=bearer).status_code == 401


def test_viewer_token_is_read_only(client):
    client.put("/api/instance", json={"registration": "open", "default_role": "viewer"})
    viewer = TestClient(client.app)
    assert viewer.post("/api/auth/register", json={"username": "vera", "password": "another long passphrase"}).status_code == 200
    secret = viewer.post("/api/auth/tokens", json={"name": "bot"}).json()["token"]
    bot = TestClient(client.app, headers={"Authorization": f"Bearer {secret}"})
    assert bot.get("/api/scans").status_code == 200
    assert bot.post("/api/scans", json={"target": "127.0.0.1"}).status_code == 403


def test_tokens_die_with_their_user(client):
    client.put("/api/instance", json={"registration": "open", "default_role": "analyst"})
    other = TestClient(client.app)
    uid = other.post("/api/auth/register", json={"username": "otto", "password": "yet another passphrase"}).json()["user"]["id"]
    secret = other.post("/api/auth/tokens", json={"name": "bot"}).json()["token"]
    assert client.patch(f"/api/users/{uid}", json={"active": False}).status_code == 200
    assert TestClient(client.app).get("/api/scans", headers={"Authorization": f"Bearer {secret}"}).status_code == 401


# ---------------------------------------------------------------- AI switch
def test_ai_dormant_until_key(monkeypatch, intelguard_home):
    from intelguard import ai
    from intelguard.store import Store

    monkeypatch.delenv("INTELGUARD_NO_AI", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    intelguard_home.mkdir(parents=True, exist_ok=True)
    store = Store()
    assert ai.resolve(store).state == "needs_key"
    assert ai.client(store) is None

    store.set_setting(ai.SETTING_KEY, "sk-ant-test-0000000000000000wxyz")
    cfg = ai.resolve(store)
    assert cfg.state == "active" and cfg.source == "settings" and cfg.hint == "…wxyz"

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-env-00000000000000000abcd")
    assert ai.resolve(store).source == "environment"

    monkeypatch.setenv("INTELGUARD_NO_AI", "1")
    assert ai.resolve(store).state == "off"


def test_ai_key_endpoints(client, monkeypatch):
    from intelguard import ai

    monkeypatch.delenv("INTELGUARD_NO_AI", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    assert client.get("/api/system").json()["ai"]["state"] == "needs_key"

    monkeypatch.setattr(ai, "verify_key", lambda key: "rejected")
    assert client.put("/api/instance/ai", json={"api_key": "sk-ant-bad-000000000000000000"}).status_code == 422

    monkeypatch.setattr(ai, "verify_key", lambda key: "ok")
    r = client.put("/api/instance/ai", json={"api_key": "sk-ant-good-00000000000000001234"})
    assert r.status_code == 200 and r.json()["ai"] == {**r.json()["ai"], "state": "active", "key_hint": "…1234"}
    system = client.get("/api/system").json()
    assert "sk-ant" not in json.dumps(system)  # the key itself is never sent back
    assert client.delete("/api/instance/ai").json()["ai"]["state"] == "needs_key"


# ---------------------------------------------------------------- MCP server
class Bridge(httpx.AsyncBaseTransport):
    """Lets the async MCP client call the FastAPI app that TestClient is running."""

    def __init__(self, client: TestClient):
        self.client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        r = await asyncio.to_thread(self.client.request, request.method, request.url.raw_path.decode(),
                                    headers=dict(request.headers), content=body)
        return httpx.Response(r.status_code, headers=r.headers, content=r.content)


def _mcp(client: TestClient, token: str | None):
    """An MCP server wired to the running app. The client's cookies are cleared so that only the
    bearer token authenticates (the client must stay open: scans run on its event loop)."""
    from intelguard.mcp_server import create_server

    client.cookies.clear()
    return create_server("http://testserver", token, transport=Bridge(client))


def _structured(result):
    assert not result.is_error, result.content
    return result.structured_content


async def test_mcp_lists_tools(client):
    from mcp.client import Client

    async with Client(_mcp(client, "igt_nope")) as mcp:
        names = {t.name for t in (await mcp.list_tools()).tools}
    assert {"run_scan", "start_scan", "wait_for_scan", "get_scan", "get_finding", "compare_scans",
            "get_report", "add_monitoring", "instance_status"} <= names


async def test_mcp_rejects_bad_token(client):
    from mcp.client import Client

    async with Client(_mcp(client, "igt_nope")) as mcp:
        r = await mcp.call_tool("instance_status", {})
    assert r.is_error and "rejected the API token" in r.content[0].text


async def test_mcp_scan_flow_against_lab(client, lab):
    from mcp.client import Client

    token = client.post("/api/auth/tokens", json={"name": "mcp"}).json()["token"]
    ports = ",".join(map(str, lab.values()))
    async with Client(_mcp(client, token)) as mcp:
        status = _structured(await mcp.call_tool("instance_status", {}))
        assert status["ai_reports"] == "off"

        public = await mcp.call_tool("start_scan", {"target": "8.8.8.8"})
        assert public.is_error and "403" in public.content[0].text

        digest = _structured(await mcp.call_tool("run_scan", {"target": "127.0.0.1", "ports": ports,
                                                              "threat_intel": False, "timeout_seconds": 60}))
        assert digest["status"] == "done" and digest["findings"]
        assert digest["findings"][0]["severity"] in ("critical", "high")

        finding = _structured(await mcp.call_tool("get_finding", {"scan_id": digest["id"],
                                                                  "finding_id": digest["findings"][0]["id"]}))
        assert finding["remediation"]

        report = await mcp.call_tool("get_report", {"scan_id": digest["id"], "format": "md"})
        assert "127.0.0.1" in report.content[0].text

        scans = await mcp.call_tool("list_scans", {})
        assert not scans.is_error

    audit = client.get("/api/audit", headers={"Authorization": f"Bearer {token}"}).json()
    assert any(a["action"] == "scan_started" and a["actor"] == "admin" for a in audit)
