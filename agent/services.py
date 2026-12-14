"""Service families — one place that decides what kind of service a port is.

nmap mislabels things (Juice Shop on :3000 shows up as "ppp"), so the family is decided
from the port AND the name. Playbooks, the knowledge-base filter and the evidence layer
all key off this, so a web tool can never be pointed at SSH again.
"""

from __future__ import annotations

WEB_PORTS = {80, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090}
TLS_PORTS = {443, 8443}

_BY_PORT = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 110: "pop3", 111: "rpc",
    139: "smb", 143: "imap", 161: "snmp", 389: "ldap", 445: "smb", 465: "smtp", 587: "smtp",
    636: "ldap", 993: "imap", 995: "pop3", 1433: "mssql", 2049: "nfs", 3306: "mysql",
    3389: "rdp", 5432: "postgres", 5900: "vnc", 5985: "winrm", 6379: "redis", 27017: "mongodb",
}
_BY_NAME = {
    "ftp": "ftp", "ssh": "ssh", "telnet": "telnet", "smtp": "smtp", "domain": "dns",
    "rpcbind": "rpc", "netbios-ssn": "smb", "microsoft-ds": "smb", "smb": "smb",
    "nfs": "nfs", "mysql": "mysql", "postgresql": "postgres", "ms-sql-s": "mssql",
    "ms-wbt-server": "rdp", "ldap": "ldap", "snmp": "snmp", "redis": "redis",
    "pop3": "pop3", "imap": "imap", "vnc": "vnc", "mongodb": "mongodb", "submission": "smtp",
}

# Which typed tools make sense for which family (used to reject junk KB suggestions).
# nmap_nse fits every family (its scripts are the per-service checklist); cred_spray fits any
# service with authentication.
_ALL = {"nmap_nse"}
FAMILY_TOOLS = {
    "web": {"http_fingerprint", "http_dirs", "nikto", "nuclei_scan", "http_get", "nmap_nse"},
    "smb": {"smb_enum", "smb_shares", "smb_ls", "nmap_nse", "cred_spray"},
    "dns": {"dns_axfr", "nmap_nse"},
    "ftp": {"nmap_nse", "cred_spray"},
    "nfs": {"nfs_exports", "nmap_nse"},
    "rpc": {"nfs_exports", "nmap_nse"},
    "ssh": {"nmap_nse", "cred_spray"}, "telnet": {"nmap_nse", "cred_spray"},
    "smtp": _ALL, "snmp": _ALL, "ldap": _ALL, "pop3": _ALL, "imap": _ALL, "vnc": _ALL,
    "mysql": {"nmap_nse", "cred_spray"}, "mssql": {"nmap_nse", "cred_spray"},
    "postgres": {"nmap_nse", "cred_spray"}, "rdp": {"nmap_nse", "cred_spray"},
    "winrm": {"nmap_nse", "cred_spray"}, "redis": _ALL, "mongodb": _ALL,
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
