import os
import socket

import pytest

os.environ.setdefault("VIGIL_NO_AI", "1")


@pytest.fixture(autouse=True)
def vigil_home(tmp_path, monkeypatch):
    monkeypatch.setenv("VIGIL_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def lab():
    from vigil import lab as lab_mod

    ports = {"http": free_port(), "redis": free_port(), "ftp": free_port()}
    servers = await lab_mod.start(ports)
    yield ports
    for s in servers:
        s.close()
