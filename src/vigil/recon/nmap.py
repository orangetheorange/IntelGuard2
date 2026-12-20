"""Optional Nmap backend: parses `-oX -` XML instead of scraping text output."""

from __future__ import annotations

import asyncio
import shutil
import xml.etree.ElementTree as ET

from ..models import Service


def available() -> bool:
    return shutil.which("nmap") is not None


def parse_xml(xml: str) -> tuple[list[Service], str | None]:
    root = ET.fromstring(xml)
    services: list[Service] = []
    os_name: str | None = None
    for host in root.iter("host"):
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc_el = port.find("service")
            s = Service(port=int(port.get("portid", 0)), protocol=port.get("protocol", "tcp"))
            if svc_el is not None:
                s.name = svc_el.get("name", "unknown")
                s.product = svc_el.get("product")
                s.version = svc_el.get("version")
                s.tls = svc_el.get("tunnel") == "ssl"
                if extra := svc_el.get("extrainfo"):
                    s.extra["extrainfo"] = extra
                cpes = [c.text for c in svc_el.findall("cpe") if c.text]
                if cpes:
                    s.extra["cpe"] = cpes
            services.append(s)
        match = host.find("os/osmatch")
        if match is not None:
            os_name = match.get("name")
    return services, os_name


async def scan(host: str, ports: str = "--top-ports=1000") -> tuple[list[Service], str | None]:
    if not available():
        raise RuntimeError("nmap is not installed")
    args = ["nmap", "-sV", "-Pn", "-oX", "-"]
    args += ports.split() if ports.startswith("-") else ["-p", ports]
    args.append(host)
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    out, err = await proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(err.decode(errors="replace").strip() or "nmap failed")
    return parse_xml(out.decode(errors="replace"))
