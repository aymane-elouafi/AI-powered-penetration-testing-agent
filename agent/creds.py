"""Credential knowledge + reuse. The classic way easy/medium boxes fall: find a working
credential (default or discovered) and try it EVERYWHERE. We test small, curated sets of
known/default credentials against a service (not a wordlist brute-force), and every
credential that works is reused against the other services on the target.

Authorized labs only — scope-locked by the sandbox, and a cred that works often is a shell.
"""

from __future__ import annotations

# Service name / nmap label -> the netexec (nxc) protocol to test it with.
PROTO = {
    "ssh": "ssh",
    "microsoft-ds": "smb", "netbios-ssn": "smb", "smb": "smb",
    "ftp": "ftp",
    "mysql": "mysql",
    "ms-sql-s": "mssql", "ms-sql": "mssql",
    "postgresql": "postgres",
    "winrm": "winrm",
    "ms-wbt-server": "rdp", "rdp": "rdp",
    "ldap": "ldap",
}

# Small, high-signal default/common credential pairs per protocol (user, password).
# Non-empty passwords only; kept short so this is credential *testing*, not brute-forcing.
DEFAULTS = {
    "ssh": [("root", "root"), ("root", "toor"), ("admin", "admin"), ("msfadmin", "msfadmin"),
            ("user", "user"), ("ubuntu", "ubuntu"), ("pi", "raspberry"), ("vagrant", "vagrant")],
    "smb": [("administrator", "password"), ("admin", "admin"), ("guest", "guest")],
    "ftp": [("ftp", "ftp"), ("admin", "admin"), ("user", "user"), ("msfadmin", "msfadmin")],
    "mysql": [("root", "root"), ("root", "toor"), ("root", "password")],
    "mssql": [("sa", "sa"), ("sa", "password")],
    "postgres": [("postgres", "postgres")],
    "winrm": [("administrator", "password"), ("admin", "admin")],
    "rdp": [("administrator", "password"), ("admin", "admin")],
}


def proto_for(name: str, port: int | None = None) -> str | None:
    name = (name or "").lower()
    if name in PROTO:
        return PROTO[name]
    by_port = {22: "ssh", 21: "ftp", 445: "smb", 139: "smb", 3306: "mysql",
               1433: "mssql", 5432: "postgres", 5985: "winrm", 3389: "rdp", 389: "ldap"}
    return by_port.get(port)


def candidates(proto: str, found: list[tuple[str, str]],
               found_users: list[str] | None = None) -> list[tuple[str, str]]:
    """Credentials to try against a service: this protocol's defaults, PLUS every credential
    already found on the target (reuse across services), PLUS harvested usernames tried with
    their own name, the default passwords and any found passwords (the classic chaining that
    cracks easy/medium boxes). Deduped, metachar-free, capped."""
    import re
    found = list(found or [])
    found_users = found_users or []
    pairs = list(DEFAULTS.get(proto, [])) + found
    pw_pool = list({p for _, p in DEFAULTS.get(proto, [])} | {p for _, p in found})
    for u in found_users:
        pairs.append((u, u))                       # username == password (very common)
        pairs.extend((u, pw) for pw in pw_pool)    # harvested user × known passwords
    out, seen = [], set()
    for u, p in pairs:
        u, p = str(u), str(p)
        if not u or (u, p) in seen:
            continue
        if re.search(r"[;|&$`><\n\\ ,]", u + p):   # shell/CSV-unsafe -> skip (sandbox would block)
            continue
        seen.add((u, p))
        out.append((u, p))
    return out[:60]
