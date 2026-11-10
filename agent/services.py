"""Service families — one place that decides what kind of service a port is.

nmap mislabels things (Juice Shop on :3000 shows up as "ppp"), so the family is decided
from the port AND the name. Playbooks, the knowledge-base filter and the evidence layer
all key off this, so a web tool can never be pointed at SSH again.
"""

from __future__ import annotations

WEB_PORTS = {80, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090}
TLS_PORTS = {443, 8443}

_BY_PORT = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 111: "rpc", 139: "smb",
    445: "smb", 2049: "nfs", 3306: "mysql", 5432: "postgres", 1433: "mssql", 3389: "rdp",
    5985: "winrm", 389: "ldap", 161: "snmp", 6379: "redis", 27017: "mongodb",
}
_BY_NAME = {
    "ftp": "ftp", "ssh": "ssh", "telnet": "telnet", "smtp": "smtp", "domain": "dns",
    "rpcbind": "rpc", "netbios-ssn": "smb", "microsoft-ds": "smb", "smb": "smb",
    "nfs": "nfs", "mysql": "mysql", "postgresql": "postgres", "ms-sql-s": "mssql",
    "ms-wbt-server": "rdp", "ldap": "ldap", "snmp": "snmp", "redis": "redis",
}

# Which typed tools make sense for which family (used to reject junk KB suggestions).
FAMILY_TOOLS = {
    "web": {"http_fingerprint", "http_dirs", "nikto", "nuclei_scan", "http_get", "nmap_nse"},
    "smb": {"smb_enum", "smb_shares", "smb_ls", "nmap_nse", "cred_spray"},
    "dns": {"dns_axfr", "nmap_nse"},
    "ftp": {"nmap_nse", "cred_spray"},
    "nfs": {"nfs_exports", "nmap_nse"},
    "rpc": {"nfs_exports", "nmap_nse"},
}


def family(svc: dict) -> str:
    """web / smb / ftp / ssh / dns / … / other for a service row."""
    name = (svc.get("name") or "").lower()
    port = svc.get("port")
    if port in WEB_PORTS or "http" in name:
        return "web"
    if name in _BY_NAME:
        return _BY_NAME[name]
    return _BY_PORT.get(port, "other")


def is_tls(svc: dict) -> bool:
    name = (svc.get("name") or "").lower()
    return svc.get("port") in TLS_PORTS or "https" in name or "ssl" in name


def tool_fits(tool: str, svc: dict) -> bool:
    """True if a typed tool is a sensible thing to run against this service."""
    allowed = FAMILY_TOOLS.get(family(svc))
    return tool in allowed if allowed is not None else tool == "nmap_nse"
