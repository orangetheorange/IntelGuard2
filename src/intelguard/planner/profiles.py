"""Infer what a host *is* from the combination of services it exposes.

This is the idea at the heart of IntelGuard ("port 80 + 443 + 8080 is likely a
web server"), rebuilt as a transparent scoring model: each role has signature
services with weights, and the confidence is a noisy-OR over the matches, so
more matching evidence means more confidence and every point can be explained.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..models import HostRole, Service


@dataclass(frozen=True)
class RoleSignature:
    id: str
    name: str
    ports: dict[int, float]
    names: dict[str, float]
    requires_any: frozenset[int] | None = None


SIGNATURES: list[RoleSignature] = [
    RoleSignature("web", "Web server", {80: .55, 443: .6, 8080: .45, 8443: .45, 8000: .35, 8888: .3, 3000: .3, 5000: .3},
                  {"http": .5, "https": .55, "http-proxy": .4}),
    RoleSignature("database", "Database server", {3306: .8, 5432: .8, 1433: .8, 1521: .8, 27017: .8, 6379: .7, 9200: .6, 11211: .5},
                  {"mysql": .8, "postgresql": .8, "mssql": .8, "mongodb": .8, "redis": .7, "elasticsearch": .6}),
    RoleSignature("directory", "Domain controller / directory", {88: .7, 389: .6, 636: .5, 3268: .8, 53: .25, 445: .2},
                  {"kerberos": .7, "ldap": .6}, requires_any=frozenset({88, 389, 3268})),
    RoleSignature("windows", "Windows host", {135: .6, 139: .4, 445: .5, 3389: .6, 5985: .6, 5986: .6},
                  {"msrpc": .6, "smb": .5, "rdp": .6, "winrm": .6}),
    RoleSignature("mail", "Mail server", {25: .6, 465: .5, 587: .6, 110: .4, 143: .4, 993: .5, 995: .5},
                  {"smtp": .6, "imap": .5, "pop3": .4}),
    RoleSignature("file-server", "File server", {21: .5, 139: .3, 445: .4, 2049: .7, 873: .6},
                  {"ftp": .5, "nfs": .7, "rsync": .6}),
    RoleSignature("remote-admin", "Remote administration", {22: .5, 23: .7, 3389: .5, 5900: .6, 5985: .4},
                  {"ssh": .5, "telnet": .7, "vnc": .6}),
    RoleSignature("container", "Container / orchestration node", {2375: .9, 2376: .8, 6443: .85, 10250: .85},
                  {"docker": .9, "kubernetes-api": .85, "kubelet": .85}),
    RoleSignature("ics", "Industrial control system", {502: .9, 102: .9, 47808: .85, 20000: .7},
                  {"modbus": .9, "s7comm": .9, "bacnet": .85}),
    RoleSignature("iot", "IoT / embedded device", {1883: .6, 554: .6, 23: .3, 5683: .6},
                  {"mqtt": .6, "rtsp": .6}),
    RoleSignature("printer", "Printer", {631: .6, 9100: .8}, {"ipp": .6, "jetdirect": .8}),
]


def infer_roles(services: list[Service], min_confidence: float = 0.35) -> list[HostRole]:
    ports = {s.port for s in services}
    roles: list[HostRole] = []
    for sig in SIGNATURES:
        if sig.requires_any and not (ports & sig.requires_any):
            continue
        miss = 1.0
        evidence: list[str] = []
        for svc in services:
            w = max(sig.ports.get(svc.port, 0.0), sig.names.get(svc.name, 0.0))
            if w:
                miss *= 1 - w
                evidence.append(f"{svc.port}/{svc.name}")
        conf = round(1 - miss, 3)
        if conf >= min_confidence:
            roles.append(HostRole(id=sig.id, name=sig.name, confidence=conf, evidence=evidence))
    return sorted(roles, key=lambda r: r.confidence, reverse=True)
