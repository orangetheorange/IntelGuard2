import asyncio
import time

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("INTELGUARD_TOKEN", raising=False)
    from intelguard.server.app import app

    with TestClient(app) as c:
        r = c.post("/api/auth/setup", json={"username": "admin", "password": "correct horse battery"})
        assert r.status_code == 200
        yield c


def test_health_and_system(client):
    assert client.get("/api/health").json()["ok"]
    sysinfo = client.get("/api/system").json()
    assert sysinfo["checks"] >= 15 and sysinfo["auth"]["users"] == 1


def test_public_scan_requires_authorization(client):
    r = client.post("/api/scans", json={"target": "8.8.8.8"})
    assert r.status_code == 403
    assert client.post("/api/scans", json={"target": "garbage!!"}).status_code == 422


def test_scan_lifecycle_against_lab(client):
    from intelguard import lab
    from tests.conftest import free_port

    ports = {"http": free_port(), "redis": free_port(), "ftp": free_port()}
    loop = asyncio.new_event_loop()
    servers = loop.run_until_complete(lab.start(ports))
    import threading

    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    try:
        r = client.post("/api/scans", json={"target": "127.0.0.1", "ports": ",".join(map(str, ports.values())),
                                            "intel": False, "ai": False})
        assert r.status_code == 202
        sid = r.json()["id"]
        with client.stream("GET", f"/api/scans/{sid}/events") as stream:
            kinds = []
            for line in stream.iter_lines():
                if line.startswith("data: "):
                    import json

                    kinds.append(json.loads(line[6:])["type"])
                    if kinds[-1] == "done":
                        break
        assert "service" in kinds and "plan" in kinds and kinds[-1] == "done"
        deadline = time.time() + 5
        while client.get(f"/api/scans/{sid}").json()["scan"]["status"] != "done" and time.time() < deadline:
            time.sleep(0.1)
        body = client.get(f"/api/scans/{sid}").json()
        assert body["scan"]["status"] == "done"
        assert any(f["check_id"] == "redis.no-auth" for f in body["scan"]["findings"])
        assert body["scan"]["created_by"] == "admin"
        assert client.get("/api/scans").json()[0]["created_by"] == "admin"

        assets = client.get("/api/assets").json()
        assert assets[0]["host"] == "127.0.0.1"
        ov = client.get("/api/overview").json()
        assert ov["assets"] == 1 and ov["severity"]["critical"] >= 1

        assert client.get(f"/api/scans/{sid}/report.html").status_code == 200
        assert client.get(f"/api/scans/{sid}/report.sarif").json()["version"] == "2.1.0"
        cmp = client.get(f"/api/compare?a={sid}&b={sid}").json()
        assert cmp["risk_delta"] == 0 and not cmp["new_findings"]
        assert client.get("/api/learning").json()
    finally:
        for s in servers:
            s.close()
        loop.call_soon_threadsafe(loop.stop)


def test_schedules_crud(client):
    r = client.post("/api/schedules", json={"target": "127.0.0.1", "interval_hours": 24, "ai": False, "intel": False})
    assert r.status_code == 201
    sid = r.json()["id"]
    assert client.patch(f"/api/schedules/{sid}", json={"enabled": False}).json()["enabled"] is False
    assert client.delete(f"/api/schedules/{sid}").json()["ok"]
    assert client.post("/api/schedules", json={"target": "8.8.8.8", "interval_hours": 24}).status_code == 403


def test_binary_upload(client):
    from tests.test_binary import CODE, build_pe

    r = client.post("/api/binary", files={"file": ("a.exe", build_pe([(b".text", CODE, b"\xc3" * 64)]))})
    assert r.status_code == 200 and r.json()["file_type"].startswith("PE32")


def test_api_token_for_automation(monkeypatch):
    monkeypatch.setenv("INTELGUARD_TOKEN", "s3cret-automation-token")
    from intelguard.server.app import app

    with TestClient(app) as c:
        assert c.get("/api/scans").status_code == 401
        assert c.get("/api/health").status_code == 200
        assert c.get("/api/scans", headers={"Authorization": "Bearer nope"}).status_code == 401
        assert c.get("/api/scans", headers={"Authorization": "Bearer s3cret-automation-token"}).status_code == 200
