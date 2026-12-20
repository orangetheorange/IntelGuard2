"""Turn raw banners into (service, product, version) triples."""

from __future__ import annotations

import re

from ..models import Service

# Default service names by port, used when a banner gives nothing away.
PORT_NAMES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 88: "kerberos",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 502: "modbus", 554: "rtsp", 587: "submission",
    631: "ipp", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks",
    1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2121: "ftp", 2375: "docker", 2376: "docker-tls",
    3000: "http", 3268: "ldap-gc", 3306: "mysql", 3389: "rdp", 5000: "http", 5432: "postgresql",
    5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "winrm", 5986: "winrm-tls", 6379: "redis",
    6443: "kubernetes-api", 8000: "http", 8080: "http-proxy", 8443: "https-alt", 8888: "http",
    9000: "http", 9090: "http", 9100: "jetdirect", 9200: "elasticsearch", 10250: "kubelet",
    11211: "memcached", 27017: "mongodb", 47808: "bacnet", 102: "s7comm", 161: "snmp",
}

TLS_PORTS = {443, 465, 636, 993, 995, 2376, 5986, 6443, 8443, 10250}
HTTP_PORTS = {80, 443, 3000, 5000, 5601, 8000, 8080, 8443, 8888, 9000, 9090, 9200, 10250}

# (regex, service, product, version-group)
_BANNER_RULES: list[tuple[re.Pattern[str], str, str, int | None]] = [
    (re.compile(r"SSH-[\d.]+-OpenSSH_([\w.]+)", re.I), "ssh", "OpenSSH", 1),
    (re.compile(r"SSH-[\d.]+-dropbear_([\w.]+)", re.I), "ssh", "Dropbear", 1),
    (re.compile(r"SSH-[\d.]+-([\w.-]+)", re.I), "ssh", "SSH", 1),
    (re.compile(r"vsFTPd ([\d.]+)", re.I), "ftp", "vsftpd", 1),
    (re.compile(r"ProFTPD ([\d.]+\w*)", re.I), "ftp", "ProFTPD", 1),
    (re.compile(r"FileZilla Server ([\d.]+)", re.I), "ftp", "FileZilla Server", 1),
    (re.compile(r"Pure-FTPd", re.I), "ftp", "Pure-FTPd", None),
    (re.compile(r"^220.*FTP", re.I), "ftp", "FTP", None),
    (re.compile(r"ESMTP Postfix", re.I), "smtp", "Postfix", None),
    (re.compile(r"Exim ([\d.]+)", re.I), "smtp", "Exim", 1),
    (re.compile(r"Microsoft ESMTP MAIL Service", re.I), "smtp", "Microsoft Exchange", None),
    (re.compile(r"^220 .*SMTP", re.I), "smtp", "SMTP", None),
    (re.compile(r"Dovecot", re.I), "imap", "Dovecot", None),
    (re.compile(r"Server:\s*Apache/([\d.]+)", re.I), "http", "Apache httpd", 1),
    (re.compile(r"Server:\s*Apache", re.I), "http", "Apache httpd", None),
    (re.compile(r"Server:\s*nginx/([\d.]+)", re.I), "http", "nginx", 1),
    (re.compile(r"Server:\s*nginx", re.I), "http", "nginx", None),
    (re.compile(r"Server:\s*Microsoft-IIS/([\d.]+)", re.I), "http", "Microsoft IIS", 1),
    (re.compile(r"Server:\s*lighttpd/([\d.]+)", re.I), "http", "lighttpd", 1),
    (re.compile(r"Server:\s*LiteSpeed", re.I), "http", "LiteSpeed", None),
    (re.compile(r"Server:\s*Caddy", re.I), "http", "Caddy", None),
    (re.compile(r"Server:\s*gunicorn/?([\d.]*)", re.I), "http", "gunicorn", 1),
    (re.compile(r"Server:\s*Werkzeug/([\d.]+)", re.I), "http", "Werkzeug", 1),
    (re.compile(r"Server:\s*Jetty\(([\d.\w-]+)\)", re.I), "http", "Jetty", 1),
    (re.compile(r"Apache-Coyote|Apache Tomcat/?([\d.]*)", re.I), "http", "Apache Tomcat", 1),
    (re.compile(r"Server:\s*([^\r\n]+)", re.I), "http", "", 1),
    (re.compile(r"^HTTP/\d", re.I), "http", "HTTP", None),
    (re.compile(r"\+OK.*POP3", re.I), "pop3", "POP3", None),
    (re.compile(r"\* OK.*IMAP", re.I), "imap", "IMAP", None),
    (re.compile(r"RFB (\d{3}\.\d{3})", re.I), "vnc", "VNC", 1),
    (re.compile(r"redis_version:([\d.]+)", re.I), "redis", "Redis", 1),
    (re.compile(r"-NOAUTH|-ERR.*redis|^-ERR unknown command", re.I), "redis", "Redis", None),
]

_MYSQL_RE = re.compile(rb"^.{4}\x0a([\d.]+[\w.-]*)\x00", re.S)


def identify(port: int, banner: bytes | None, tls: bool = False) -> Service:
    svc = Service(port=port, name=PORT_NAMES.get(port, "unknown"), tls=tls or port in TLS_PORTS)
    if not banner:
        return svc

    if m := _MYSQL_RE.match(banner):
        svc.name, svc.product, svc.version = "mysql", "MySQL", m.group(1).decode(errors="replace")
        if "MariaDB" in svc.version:
            svc.product = "MariaDB"
        svc.banner = f"MySQL handshake {svc.version}"
        return svc

    text = banner.decode("utf-8", errors="replace")
    svc.banner = text.strip()[:400]
    for rx, name, product, group in _BANNER_RULES:
        m = rx.search(text)
        if not m:
            continue
        svc.name = "https" if (name == "http" and svc.tls) else name
        if product:
            svc.product = product
        elif group is not None:
            # Generic "Server:" header: product/version split on "/".
            raw = m.group(group).strip()
            prod, _, ver = raw.partition("/")
            svc.product = prod.strip() or None
            svc.version = ver.split()[0] if ver else None
            return svc
        if group is not None and m.lastindex and m.group(group):
            svc.version = m.group(group)
        return svc
    return svc
