"""Parse nmap XML into structured hosts/services/findings.

nmap is told to write XML (-oX -) so we never scrape human output. Script results
(e.g. smb-os-discovery, http-title) become findings.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_text: str) -> dict:
    """Return {'hosts': [{ip, ports:[{port,proto,state,name,product,version}], scripts:[...]}]}."""
    hosts = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {"hosts": []}

    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = host.find("address")
        ip = addr.get("addr") if addr is not None else None
        if not ip:
            continue
        ports = []
        for p in host.findall("./ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            scripts = [
                {"id": s.get("id", ""), "output": (s.get("output") or "").strip()}
                for s in p.findall("script")
            ]
            ports.append({
                "port": int(p.get("portid")),
                "proto": p.get("protocol", "tcp"),
                "name": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
                "scripts": scripts,
            })
        hosts.append({"ip": ip, "ports": ports})
    return {"hosts": hosts}
