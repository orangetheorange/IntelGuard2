"""A deliberately vulnerable lab that listens on 127.0.0.1 only.

`intelguard lab` starts it so you can demo and test IntelGuard2 without touching anyone
else's systems. Every service here is fake and harmless:

* HTTP (8080): old Apache banner, no security headers, insecure cookie,
  exposed `.env` and `.git/HEAD`, and a SQL-injectable `/item?id=` endpoint
  backed by an in-memory SQLite database
* Redis look-alike (6379): answers PING with no AUTH
* FTP look-alike (2121): accepts anonymous login
"""

from __future__ import annotations

import asyncio
import contextlib
import sqlite3
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORTS = {"http": 8080, "redis": 6379, "ftp": 2121}

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.executescript(
    "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT);"
    "INSERT INTO items(name) VALUES ('widget'), ('gadget'), ('doohickey');"
)


def _http_response(status: str, body: str, extra: dict[str, str] | None = None) -> bytes:
    headers = {
        "Server": "Apache/2.4.49 (Unix)",
        "X-Powered-By": "PHP/7.2.1",
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": str(len(body.encode())),
        "Connection": "close",
        **(extra or {}),
    }
    head = f"HTTP/1.1 {status}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
    return head.encode() + body.encode()


def _route(method: str, target: str) -> bytes:
    url = urlparse(target)
    if url.path == "/":
        return _http_response("200 OK", "<h1>Acme intranet</h1><a href='/item?id=1'>item</a>",
                              {"Set-Cookie": "session=abc123; Path=/"})
    if url.path == "/.env":
        return _http_response("200 OK", "APP_ENV=production\nDB_PASSWORD=hunter2\nAWS_SECRET_ACCESS_KEY=fake\n")
    if url.path == "/.git/HEAD":
        return _http_response("200 OK", "ref: refs/heads/main\n")
    if url.path == "/item":
        item_id = parse_qs(url.query).get("id", ["1"])[0]
        try:
            # Intentionally vulnerable: string-concatenated SQL.
            rows = _db.execute(f"SELECT name FROM items WHERE id = {item_id}").fetchall()  # noqa: S608
        except sqlite3.Error as exc:
            return _http_response("500 Internal Server Error", f"<pre>sqlite3.OperationalError: {exc}</pre>")
        body = "<ul>" + "".join(f"<li>{r[0]}</li>" for r in rows) + "</ul>" if rows else "<p>No such item</p>"
        return _http_response("200 OK", f"<h1>Item</h1>{body}<footer>Acme</footer>")
    return _http_response("404 Not Found", "<h1>Not found</h1>")


async def _http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        method, target, *_ = request.split(b"\r\n", 1)[0].decode(errors="replace").split(" ")
        resp = _route(method, target)
        if method == "HEAD":
            resp = resp.split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
        writer.write(resp)
        await writer.drain()
    except (TimeoutError, asyncio.IncompleteReadError, ValueError, ConnectionError):
        pass
    finally:
        writer.close()


async def _redis(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while line := await asyncio.wait_for(reader.readline(), 10):
            cmd = line.strip().upper()
            if cmd.startswith(b"PING"):
                writer.write(b"+PONG\r\n")
            elif cmd.startswith(b"INFO"):
                info = b"# Server\r\nredis_version:5.0.7\r\n"
                writer.write(b"$%d\r\n%s\r\n" % (len(info), info))
            else:
                writer.write(b"-ERR unknown command\r\n")
            await writer.drain()
    except (TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()


async def _ftp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        writer.write(b"220 (vsFTPd 2.3.4)\r\n")
        await writer.drain()
        while line := await asyncio.wait_for(reader.readline(), 10):
            cmd = line.strip().upper()
            if cmd.startswith(b"USER"):
                writer.write(b"331 Please specify the password.\r\n")
            elif cmd.startswith(b"PASS"):
                writer.write(b"230 Login successful.\r\n")
            elif cmd.startswith(b"QUIT"):
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"502 Command not implemented.\r\n")
            await writer.drain()
    except (TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()


async def start(ports: dict[str, int] | None = None) -> list[asyncio.Server]:
    p = {**PORTS, **(ports or {})}
    return [
        await asyncio.start_server(_http, HOST, p["http"]),
        await asyncio.start_server(_redis, HOST, p["redis"]),
        await asyncio.start_server(_ftp, HOST, p["ftp"]),
    ]


async def serve_forever(ports: dict[str, int] | None = None) -> None:
    servers = await start(ports)
    try:
        await asyncio.gather(*(s.serve_forever() for s in servers))
    finally:
        for s in servers:
            s.close()
            with contextlib.suppress(Exception):
                await s.wait_closed()
