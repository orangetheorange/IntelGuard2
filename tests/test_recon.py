import struct

import pytest

from intelguard.checks.services import parse_kexinit
from intelguard.recon.fingerprint import identify
from intelguard.recon.nmap import parse_xml
from intelguard.recon.portscan import parse_ports, scan_host


@pytest.mark.parametrize(
    ("port", "banner", "name", "product", "version"),
    [
        (22, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", "ssh", "OpenSSH", "8.9p1"),
        (21, b"220 (vsFTPd 3.0.5)\r\n", "ftp", "vsftpd", "3.0.5"),
        (80, b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.62 (Debian)\r\n\r\n", "http", "Apache httpd", "2.4.62"),
        (8080, b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n\r\n", "http", "nginx", "1.25.3"),
        (80, b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n", "http", "Microsoft IIS", "10.0"),
        (80, b"HTTP/1.1 200 OK\r\nServer: Kestrel/9.0\r\n\r\n", "http", "Kestrel", "9.0"),
        (25, b"220 mail.example.com ESMTP Postfix\r\n", "smtp", "Postfix", None),
        (5900, b"RFB 003.008\n", "vnc", "VNC", "003.008"),
    ],
)
def test_identify(port, banner, name, product, version):
    s = identify(port, banner)
    assert (s.name, s.product, s.version) == (name, product, version)


def test_identify_mysql_handshake():
    payload = b"\x0a8.0.36-0ubuntu0.22.04.1\x00" + b"\x00" * 20
    pkt = struct.pack("<I", len(payload))[:3] + b"\x00" + payload
    s = identify(3306, pkt)
    assert (s.name, s.product, s.version) == ("mysql", "MySQL", "8.0.36-0ubuntu0.22.04.1")


def test_identify_https_naming():
    assert identify(443, b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n", tls=True).name == "https"


def test_parse_ports():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert 443 in parse_ports("top")
    with pytest.raises(ValueError):
        parse_ports("70000")


def test_nmap_xml():
    xml = """<nmaprun><host><ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1"><cpe>cpe:/a:openbsd:openssh:9.6p1</cpe></service></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="http" product="nginx" tunnel="ssl"/></port>
      <port protocol="tcp" portid="25"><state state="closed"/></port>
    </ports><os><osmatch name="Linux 5.x"/></os></host></nmaprun>"""
    services, os_name = parse_xml(xml)
    assert [s.port for s in services] == [22, 443]
    assert services[1].tls and services[0].extra["cpe"]
    assert os_name == "Linux 5.x"


def _kexinit(lists: list[str]) -> bytes:
    payload = bytes([20]) + b"\x00" * 16
    for item in lists:
        payload += struct.pack(">I", len(item)) + item.encode()
    payload += b"\x00" + b"\x00\x00\x00\x00"
    pad = 4
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad


def test_parse_kexinit():
    data = b"SSH-2.0-OpenSSH_7.4\r\n" + _kexinit([
        "diffie-hellman-group1-sha1,curve25519-sha256", "ssh-rsa", "aes128-cbc,aes256-ctr", "aes256-ctr",
        "hmac-md5", "hmac-sha2-256", "none", "none", "", "",
    ])
    algos = parse_kexinit(data)
    assert "diffie-hellman-group1-sha1" in algos["kex"]
    assert algos["cipher"] == ["aes128-cbc", "aes256-ctr"]
    assert algos["mac"] == ["hmac-md5"]


async def test_scan_lab(lab):
    found = []

    async def on_service(svc):
        found.append(svc.port)

    services = await scan_host("127.0.0.1", list(lab.values()), on_service=on_service)
    by_port = {s.port: s for s in services}
    assert set(by_port) == set(lab.values())
    assert by_port[lab["http"]].product == "Apache httpd"
    assert by_port[lab["http"]].version == "2.4.49"
    assert by_port[lab["ftp"]].product == "vsftpd"
    assert by_port[lab["redis"]].name == "redis"
    assert sorted(found) == sorted(lab.values())
