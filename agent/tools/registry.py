"""The tool catalogue — the complete set of actions the planner may choose from.

A tool is typed: fixed parameters, a builder that turns them into an argv (never a
shell string), a tier for the approval gate, and an `apply` that turns raw output
into state-map entries and findings. The planner picks a tool name + params; it can
never invent a command. Adding a capability means adding a Tool here, nothing else.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
from dataclasses import dataclass
from typing import Callable

from ..parsers.nmap import parse_nmap_xml
from ..sandbox import SandboxError
from ..scope import extract_ips


@dataclass
class ToolContext:
    """Everything an apply() needs to record what it found."""
    store: object
    run_id: int
    host_id: int | None
    service_id: int | None
    scope: object = None   # set so discovery can skip out-of-scope/excluded hosts


@dataclass
class Tool:
    name: str
    tier: str                       # low | medium | high | exploit
    description: str                # shown to the planner
    params: dict                    # {name: {type, desc, required}}
    build: Callable[[dict], list[str]]
    apply: Callable[[str, ToolContext], list[dict]]  # returns findings for the report/log

    def schema_line(self) -> str:
        ps = ", ".join(
            f"{k}:{v['type']}{'' if v.get('required') else '?'}" for k, v in self.params.items()
        )
        return f"- {self.name}({ps}) [{self.tier}] — {self.description}"


# --------------------------------------------------------------------------
# apply() helpers
# --------------------------------------------------------------------------

def _apply_nmap(output: str, ctx: ToolContext) -> list[dict]:
    parsed = parse_nmap_xml(output)
    findings = []
    for h in parsed["hosts"]:
        if ctx.scope is not None and not ctx.scope.contains(h["ip"]):
            continue   # excluded hosts (e.g. the gateway) don't enter the state map
        host_id = ctx.store.upsert_host(ctx.run_id, h["ip"])
        for p in h["ports"]:
            sid = ctx.store.upsert_service(
                host_id, p["port"], p["proto"], p["name"], p["product"], p["version"]
            )
            verstr = " ".join(x for x in (p["product"], p["version"]) if x)
            if verstr:
                findings.append({
                    "host_id": host_id, "service_id": sid, "kind": "service",
                    "title": f"{h['ip']}:{p['port']} {p['name']} {verstr}".strip(),
                    "detail": verstr, "severity": "info",
                })
            for s in p["scripts"]:
                if s["output"]:
                    findings.append({
                        "host_id": host_id, "service_id": sid, "kind": "nse",
                        "title": f"{s['id']} on {h['ip']}:{p['port']}",
                        "detail": s["output"][:1000], "severity": "info",
                    })
    return findings


def _apply_whatweb(output: str, ctx: ToolContext) -> list[dict]:
    # whatweb's plain output: "http://h:p [200 OK] Name[detail], Name[detail], ..."
    # (its --log-json=- mode crashes on stdout, so we parse the brief line instead).
    tags = re.findall(r"([A-Z][A-Za-z0-9_-]+)\[([^\]]*)\]", output)
    if not tags:
        return []
    tech = []
    for name, detail in tags:
        tech.append(f"{name}[{detail}]" if detail else name)
    seen = sorted(set(t.split("[")[0] for t in tech))
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-tech",
        "title": f"Web technologies: {', '.join(seen[:12])}",
        "detail": ", ".join(tech[:30])[:1200], "severity": "info",
    }]


_ANSI = re.compile(r"\x1b\[[0-9;]*m")
# ffuf text line: "<word>   [Status: 200, Size: 1234, Words: 5, Lines: 6, Duration: 7ms]"
_FFUF_LINE = re.compile(r"^(\S+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+)", re.M)

# Paths worth calling out beyond "found" — common sensitive/interesting names.
_INTERESTING = ("admin", "console", "ftp", ".git", "backup", "config", "phpinfo",
                "debug", "api", "upload", "login", "dashboard", "actuator", "swagger")


def _apply_ffuf(output: str, ctx: ToolContext) -> list[dict]:
    clean = _ANSI.sub("", output)
    hits = [(m.group(1), m.group(2), m.group(3)) for m in _FFUF_LINE.finditer(clean)]
    if not hits:
        return []
    lines = [f"{st}  /{path}  ({sz}b)" for path, st, sz in hits]
    findings = [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-path",
        "title": f"{len(hits)} path(s) discovered",
        "detail": "\n".join(lines[:80]), "severity": "low",
    }]
    notable = [p for p, _, _ in hits if any(k in p.lower() for k in _INTERESTING)]
    if notable:
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-path-notable",
            "title": f"Potentially sensitive paths: {', '.join('/' + p for p in notable[:10])}",
            "detail": "These names often expose admin panels, debug consoles or source. Review manually.",
            "severity": "medium", "confidence": "likely",
        })
    return findings


def _apply_smb(output: str, ctx: ToolContext) -> list[dict]:
    findings = []
    shares = re.findall(r"^\s*([A-Za-z0-9$._-]+)\s+Disk", output, re.M)
    if shares:
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "smb-share",
            "title": f"SMB shares: {', '.join(sorted(set(shares))[:20])}",
            "detail": output[:1500], "severity": "low",
        })
    if re.search(r"allow(ed)? (session|login)|null session|without credentials", output, re.I):
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "smb-null",
            "title": "SMB allows an unauthenticated (null) session",
            "detail": "Anonymous enumeration succeeded.", "severity": "medium",
            "confidence": "likely",
        })
    users = re.findall(r"user:\[([^\]]+)\]", output)
    if users:
        for u in set(users):        # harvest for credential reuse against other services
            if ctx.store is not None:
                ctx.store.add_username(ctx.run_id, u, "smb")
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "smb-users",
            "title": f"{len(set(users))} domain/local users enumerated",
            "detail": ", ".join(sorted(set(users))[:50]), "severity": "medium",
        })
    return findings


def _apply_searchsploit(output: str, ctx: ToolContext) -> list[dict]:
    try:
        rec = json.loads(output)
    except json.JSONDecodeError:
        return []
    exploits = rec.get("RESULTS_EXPLOIT", [])
    if not exploits:
        return []
    refs = [{"type": "edb", "id": e.get("EDB-ID", ""), "url": e.get("URL", ""),
             "title": e.get("Title", "")} for e in exploits[:25]]
    titles = "\n".join(f"- {e.get('Title','')} (EDB-{e.get('EDB-ID','')})" for e in exploits[:25])
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "exploit-ref",
        "title": f"{len(exploits)} public exploit(s) match this product/version",
        "detail": titles, "severity": "high", "confidence": "unconfirmed", "refs": refs,
    }]


def _apply_dns_axfr(output: str, ctx: ToolContext) -> list[dict]:
    if "Transfer failed" in output or "failed" in output.lower() or "connection refused" in output.lower():
        return []
    records = re.findall(r"^\S+\s+\d+\s+IN\s+\S+\s+.+$", output, re.M)
    if len(records) > 2:
        return [{
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "dns-axfr",
            "title": "DNS zone transfer (AXFR) allowed",
            "detail": "\n".join(records[:60]), "severity": "high", "confidence": "confirmed",
        }]
    return []


# --------------------------------------------------------------------------
# the tools
# --------------------------------------------------------------------------

def _build_shell(a: dict) -> list[str]:
    """Split a restricted-shell command string into argv. No shell is ever involved —
    the string is tokenised here and each token is checked by the sandbox before it runs."""
    try:
        argv = shlex.split(a["command"])
    except ValueError as e:
        raise SandboxError(f"could not parse command: {e}")
    if not argv:
        raise SandboxError("empty command")
    return argv


def _apply_shell(output: str, ctx: ToolContext) -> list[dict]:
    # Output of an ad-hoc command is unstructured; record a compact, readable finding
    # and leave the full output in the artifact file for the operator.
    text = output.strip()
    if not text:
        return []
    head = "\n".join(text.splitlines()[:25])
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "command-output",
        "title": "Restricted-shell command output",
        "detail": head[:1500], "severity": "info",
    }]


# A shell/session opened and ran our proof commands → code execution confirmed.
_RCE_PROOF = re.compile(r"uid=\d+|Linux \S+ \d|Microsoft Windows \[", re.I)
_MSF_SESSION = re.compile(r"session (\d+) opened|Command shell session|Meterpreter session", re.I)


# A CTF/lab flag: a 32-hex md5 line, or an HTB{...}/flag{...} token.
_FLAG = re.compile(r"\b[a-f0-9]{32}\b|(?:htb|flag|FLAG)\{[^}]+\}")


def _apply_msf(output: str, ctx: ToolContext) -> list[dict]:
    confirmed = bool(_RCE_PROOF.search(output))
    session = bool(_MSF_SESSION.search(output))
    proof = [ln.strip() for ln in output.splitlines()
             if _RCE_PROOF.search(ln) or ln.strip().startswith("uid=")][:6]
    findings: list[dict] = []
    if confirmed or session:
        root = "uid=0(root)" in output or "root)" in "".join(proof)
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "exploit-confirmed",
            "title": ("EXPLOIT CONFIRMED — ROOT code execution" if root else
                      "EXPLOIT CONFIRMED — code execution achieved") if confirmed
                     else "Exploit opened a session (verify manually)",
            "detail": ("Proof of code execution:\n" + "\n".join(proof)) if proof
                      else "A session/shell was opened by the exploit module.",
            "severity": "critical", "confidence": "confirmed" if confirmed else "likely",
        })
        # Post-exploitation loot (from the ===SUDO===/===FLAGS===/===SUID=== section).
        flags = [f for f in sorted(set(_FLAG.findall(output))) if f]
        if flags:
            findings.append({
                "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "flag",
                "title": f"FLAG captured: {flags[0]}",
                "detail": "\n".join(flags[:10]), "severity": "critical", "confidence": "confirmed",
            })
        privesc = _between(output, "===SUDO===", "===FLAGS===").strip()
        suid = _between(output, "===SUID===", None).strip()
        hints = []
        if privesc and "may not run sudo" not in privesc.lower():
            hints.append("sudo -l:\n" + privesc[:500])
        if suid:
            hints.append("SUID binaries:\n" + suid[:600])
        if hints:
            findings.append({
                "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "privesc-path",
                "title": "Privilege-escalation leads on the shell",
                "detail": "\n\n".join(hints), "severity": "high", "confidence": "likely",
            })
        return findings
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "exploit-attempt",
        "title": "Exploit attempted — no session (target may be patched/not vulnerable)",
        "detail": "\n".join(output.splitlines()[-15:])[:1200], "severity": "info",
    }]


def _between(text: str, start: str, end: str | None) -> str:
    i = text.find(start)
    if i < 0:
        return ""
    i += len(start)
    j = text.find(end, i) if end else len(text)
    return text[i:j if j >= 0 else len(text)]


# Metasploit `search` output row: "<n>  exploit/path  <date>  <rank>  <check>  <desc>"
_MSF_MOD = re.compile(r"(exploit/[^\s]+)\s+\S*\s*(excellent|great|good|normal|average|low|manual)\b", re.I)
_MSF_RANK = {"excellent": 0, "great": 1, "good": 2, "normal": 3, "average": 4, "low": 5, "manual": 6}


def _apply_msf_search(output: str, ctx: ToolContext) -> list[dict]:
    # The query is echoed as "QUERY: <keywords>" so we can keep only RELEVANT modules —
    # a 'samba' search must not surface a Citrix module that merely mentions samba.
    qm = re.search(r"QUERY:\s*(.+)", output)
    kws = [w.lower() for w in (qm.group(1).split() if qm else []) if len(w) > 2]
    seen, mods = set(), []
    for m in _MSF_MOD.finditer(output):
        path, rank = m.group(1), m.group(2).lower()
        if path in seen:
            continue
        if kws and not any(k in path.lower() for k in kws):   # module path must match the query
            continue
        seen.add(path)
        mods.append((path, rank))
    # Rank is NOT fit: which module actually matches the target's version is decided by the
    # planner (agent/hypotheses.py) once it has read the module info. This finding only
    # records that candidates exist.
    good = sorted(mods, key=lambda p: _MSF_RANK.get(p[1], 9))
    if not good:
        return []
    top = good[:12]
    refs = [{"type": "msf", "id": p, "rank": r} for p, r in top]
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "exploit-candidate",
        "title": f"{len(good)} Metasploit module(s) match '{' '.join(kws)}' — checking which fits the version",
        "detail": "\n".join(f"{r:>9}  {p}" for p, r in top),
        "severity": "info", "confidence": "unconfirmed", "refs": refs,
    }]


def _apply_msf_info(output: str, ctx: ToolContext) -> list[dict]:
    return []      # consumed by the planner (version fit); nothing to report on its own


def _apply_http_get(output: str, ctx: ToolContext) -> list[dict]:
    m = re.search(r"HTTP/\S+ (\d{3})", output)
    if not m or m.group(1).startswith(("4", "5")):
        return []
    findings = []
    if re.search(r"Index of /", output):
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-dirlist",
            "title": "Directory listing enabled", "detail": output[:1200],
            "severity": "low", "confidence": "confirmed",
        })
    if re.search(r"""type=["']password""", output, re.I):
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-login",
            "title": "Login form found", "detail": output[:800], "severity": "info",
        })
    return findings


def _apply_nfs(output: str, ctx: ToolContext) -> list[dict]:
    exports = re.findall(r"^(/\S*)\s+(\S+)", output, re.M)
    if not exports:
        return []
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "nfs-export",
        "title": f"NFS exports: {', '.join(p for p, _ in exports[:8])}",
        "detail": output[:1000], "severity": "medium", "confidence": "confirmed",
    }]


def _apply_smb_ls(output: str, ctx: ToolContext) -> list[dict]:
    files = re.findall(r"^\s{2}(\S.*?)\s+[ADHNRS]*\s+\d+\s+\w{3} \w{3}", output, re.M)
    files = [f for f in files if f not in (".", "..")]
    if not files:
        return []
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "smb-files",
        "title": f"Readable SMB share with {len(files)} entr{'y' if len(files) == 1 else 'ies'}",
        "detail": output[:1500], "severity": "medium", "confidence": "confirmed",
    }]


# nuclei -silent line: "[template-id] [protocol] [severity] url [extra]"
_NUCLEI = re.compile(r"\[([^\]]+)\]\s+\[[^\]]+\]\s+\[(critical|high|medium|low|info|unknown)\]\s+(\S+)", re.I)
_NUCLEI_SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
               "info": "info", "unknown": "info"}


def _apply_nuclei(output: str, ctx: ToolContext) -> list[dict]:
    hits = []
    worst = "info"
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for m in _NUCLEI.finditer(output):
        tid, sev, url = m.group(1), m.group(2).lower(), m.group(3)
        hits.append((tid, sev, url))
        if order.get(sev, 4) < order.get(worst, 4):
            worst = sev
    if not hits:
        return []
    lines = [f"[{sev}] {tid}  {url}" for tid, sev, url in hits[:60]]
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-vuln",
        "title": f"nuclei flagged {len(hits)} issue(s) (worst: {worst})",
        "detail": "\n".join(lines), "severity": _NUCLEI_SEV.get(worst, "low"),
        "confidence": "likely",
    }]


# netexec success line: "SSH  10.0.0.5  22  host  [+] user:pass" (optionally domain\user, (Pwn3d!))
_CRED_HIT = re.compile(r"^(\w+)\s+\S+\s+\d+\s+\S+\s+\[\+\]\s+(?:[^:\s\\]+\\)?([^:\s]+):(\S*)", re.M)


def _apply_cred_spray(output: str, ctx: ToolContext) -> list[dict]:
    seen, hits = set(), []
    for m in _CRED_HIT.finditer(output):
        key = (m.group(1).lower(), m.group(2), m.group(3))
        if key not in seen:
            seen.add(key)
            hits.append(key)
    if not hits:
        return []
    for proto, user, pw in hits:
        if ctx.store is not None:
            ctx.store.add_cred(ctx.run_id, ctx.host_id, ctx.service_id, proto, user, pw, "cred-spray")
    admin = "Pwn3d" in output
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "credential",
        "title": f"Valid credential{'s' if len(hits) > 1 else ''}: {hits[0][1]}:{hits[0][2]}"
                 + (" (admin — Pwn3d!)" if admin else ""),
        "detail": "\n".join(f"{p}  {u}:{pw}" for p, u, pw in hits),
        "severity": "critical" if admin else "high", "confidence": "confirmed",
    }]


def _apply_nikto(output: str, ctx: ToolContext) -> list[dict]:
    hits = [ln.strip().lstrip("+ ").strip() for ln in output.splitlines()
            if ln.strip().startswith("+") and "Target" not in ln and "Start Time" not in ln]
    hits = [h for h in hits if h][:40]
    if not hits:
        return []
    # The lines that matter (a remotely exploitable component) must not drown in the
    # header-hygiene noise — report them on their own, at the severity they deserve.
    serious = [h for h in hits if re.search(
        r"remote (?:shell|code|command|buffer)|buffer overflow|code execution|backdoor", h, re.I)]
    findings = [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "web-vuln",
        "title": f"Nikto flagged {len(hits)} web issue(s)",
        "detail": "\n".join(hits)[:1500], "severity": "low",
    }]
    for h in serious[:4]:
        findings.append({
            "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "vuln-lead",
            "title": re.sub(r"^\[\d+\]\s*", "", h)[:150],
            "detail": h, "severity": "high", "confidence": "likely",
        })
    return findings


def _apply_smb_shares(output: str, ctx: ToolContext) -> list[dict]:
    shares = re.findall(r"^\s*([A-Za-z0-9$._-]+)\s+Disk", output, re.M)
    if not shares:
        return []
    return [{
        "host_id": ctx.host_id, "service_id": ctx.service_id, "kind": "smb-share",
        "title": f"SMB shares (anonymous): {', '.join(sorted(set(shares))[:20])}",
        "detail": output[:1200], "severity": "low", "confidence": "likely",
    }]


TOOLS: dict[str, Tool] = {}


def _reg(t: Tool) -> None:
    TOOLS[t.name] = t


_reg(Tool(
    name="host_discovery", tier="low",
    description="Ping-sweep a CIDR range to find which hosts are up, before scanning each.",
    params={"target": {"type": "cidr", "desc": "network range, e.g. 10.10.10.0/24", "required": True}},
    build=lambda a: ["nmap", "-sn", "-oX", "-", a["target"]],
    apply=_apply_nmap,   # same XML parser; hosts appear with no open ports
))

_reg(Tool(
    name="nmap_scan", tier="low",
    description="Scan a host: open ports, service/version detection and default safe scripts.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "ports": {"type": "str", "desc": "e.g. '22,80,445' or 'top1000' or 'all'", "required": False},
        # assume_up: keep -Pn (skip host discovery, treat host as up). Default True for
        # explicit /32 targets on routed nets that may drop ping. The planner sets it
        # False for ping-sweep-discovered hosts so nmap re-probes and skips a dead/phantom
        # host fast instead of burning the full --host-timeout on it. See planner section 1b.
        "assume_up": {"type": "bool", "desc": "keep -Pn / treat host as up", "required": False},
    },
    # Two-phase scan (see kali/recon-nmap.sh): find open ports fast, then -sV -sC only
    # on those. A single -sV -sC sweep across top-1000 can exceed nmap's --host-timeout
    # on a service-rich host, and nmap then discards ALL of that host's results; the
    # split avoids that and is faster. The wrapper also bounds a filtered/phantom host.
    build=lambda a: ["recon-nmap", a["target"], str(a.get("ports", "top1000"))],
    apply=_apply_nmap,
))

_reg(Tool(
    name="http_fingerprint", tier="low",
    description="Identify the web server, framework and technologies of an HTTP(S) service.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "web port", "required": True},
        "tls": {"type": "bool", "desc": "true for https", "required": False},
    },
    build=lambda a: [
        "whatweb", "-a", "3", "--color=never", "--no-errors",
        f"{'https' if a.get('tls') else 'http'}://{a['target']}:{a['port']}",
    ],
    apply=_apply_whatweb,
))

_reg(Tool(
    name="http_dirs", tier="medium",
    description="Brute-force common directories/files on a web service to find hidden content.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "web port", "required": True},
        "tls": {"type": "bool", "desc": "true for https", "required": False},
        "wordlist": {"type": "str", "desc": "path in container; default common.txt", "required": False},
        "ext": {"type": "str", "desc": "extensions to append, e.g. '.php,.txt,.bak'", "required": False},
    },
    build=lambda a: [
        "ffuf", "-ac", "-noninteractive",
        "-mc", "200,204,301,302,307,308,401,403,405",
        "-w", a.get("wordlist", "/usr/share/dirb/wordlists/common.txt"),
        *(["-e", str(a["ext"])] if a.get("ext") else []),
        "-u", f"{'https' if a.get('tls') else 'http'}://{a['target']}:{a['port']}/FUZZ",
    ],
    apply=_apply_ffuf,
))


def _build_http_get(a: dict) -> list[str]:
    path = str(a.get("path") or "/")
    if not path.startswith("/"):
        path = "/" + path
    argv = ["curl", "-s", "-k", "-i", "-m", "15", "--max-filesize", "400000",
            "-A", "Mozilla/5.0 (recon-agent)"]
    if a.get("legacy_tls"):     # ancient servers only speak SSLv3/TLS1.0 with weak ciphers
        argv += ["--tls-max", "1.0", "--ciphers", "DEFAULT@SECLEVEL=0"]
    return argv + [f"{'https' if a.get('tls') else 'http'}://{a['target']}:{a['port']}{path}"]


_reg(Tool(
    name="http_get", tier="low",
    description="Fetch one URL path from a web service and read it: status, headers, title, "
                "links, forms. Use it to LOOK at a page a scan discovered (e.g. /test.php, "
                "/robots.txt, /admin/).",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "web port", "required": True},
        "path": {"type": "str", "desc": "path starting with /", "required": True},
        "tls": {"type": "bool", "desc": "true for https", "required": False},
        "legacy_tls": {"type": "bool", "desc": "allow TLS1.0/weak ciphers for old servers", "required": False},
    },
    build=_build_http_get,
    apply=_apply_http_get,
))

_reg(Tool(
    name="smb_ls", tier="low",
    description="List the files in one SMB share with a null session (or look inside a share "
                "smb_shares found).",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "share": {"type": "str", "desc": "share name, e.g. 'tmp' or 'backups'", "required": True},
    },
    build=lambda a: ["smbclient", "-N", "--option=client min protocol=NT1",
                     f"//{a['target']}/{a['share']}", "-c", "ls"],
    apply=_apply_smb_ls,
))

_reg(Tool(
    name="nfs_exports", tier="low",
    description="List the NFS exports a host offers (showmount -e).",
    params={"target": {"type": "ip", "desc": "host IP", "required": True}},
    build=lambda a: ["showmount", "-e", a["target"]],
    apply=_apply_nfs,
))

_reg(Tool(
    name="msf_info", tier="low",
    description="Read the details of Metasploit modules (affected versions, platform, targets) "
                "to check which one really fits the target. Read-only; touches no target.",
    params={"modules": {"type": "str", "desc": "comma-separated module paths", "required": True}},
    build=lambda a: ["msf-info", *[m for m in str(a["modules"]).split(",") if m.strip()][:8]],
    apply=_apply_msf_info,
))

_reg(Tool(
    name="smb_enum", tier="low",
    description="Enumerate SMB: shares, users, OS info, and whether null sessions are allowed.",
    params={"target": {"type": "ip", "desc": "host IP", "required": True}},
    build=lambda a: ["enum4linux-ng", "-A", a["target"]],
    apply=_apply_smb,
))

_reg(Tool(
    name="dns_axfr", tier="low",
    description="Attempt a DNS zone transfer (AXFR) against a DNS server for a domain.",
    params={
        "target": {"type": "ip", "desc": "DNS server IP", "required": True},
        "domain": {"type": "str", "desc": "zone to request", "required": True},
    },
    build=lambda a: ["dig", "axfr", a["domain"], f"@{a['target']}"],
    apply=_apply_dns_axfr,
))

_reg(Tool(
    name="searchsploit", tier="low",
    description="Search the local Exploit-DB for public exploits matching a product and version. "
                "Offline; touches no target. Use after a version is known.",
    params={"query": {"type": "str", "desc": "e.g. 'vsftpd 2.3.4' or 'Samba 3.0.20'", "required": True}},
    build=lambda a: ["searchsploit", "--json", *a["query"].split()],
    apply=_apply_searchsploit,
))

_reg(Tool(
    name="run_command", tier="shell",
    description="Run one ad-hoc command using an allowed recon binary, for a case the "
                "typed tools don't cover (e.g. a specific NSE script, an smbclient action, "
                "curling a discovered path). ALWAYS requires operator approval; no shell, no "
                "pipes/redirects; the binary must be on the allow-list and every IP in scope.",
    params={"command": {"type": "str", "desc": "full command line, e.g. "
                        "'nmap -p445 --script smb-vuln-ms17-010 10.10.10.5'", "required": True}},
    build=_build_shell,
    apply=_apply_shell,
))

_reg(Tool(
    name="nmap_nse", tier="low",
    description="Run targeted nmap NSE scripts against a port (e.g. vuln detection, "
                "ftp-anon, smb-vuln*, http-enum) for deeper footprinting.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "port", "required": True},
        "scripts": {"type": "str", "desc": "NSE script spec, e.g. 'smb-vuln*,smb-os-discovery'",
                    "required": True},
    },
    build=lambda a: ["nmap", "-Pn", "-sV", "--script", a["scripts"],
                     "-p", str(a["port"]), "-oX", "-", a["target"]],
    apply=_apply_nmap,
))

_reg(Tool(
    name="nikto", tier="medium",
    description="Nikto web vulnerability scan — outdated software, dangerous files, "
                "misconfigurations on an HTTP(S) service.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "web port", "required": True},
        "tls": {"type": "bool", "desc": "true for https", "required": False},
    },
    build=lambda a: ["nikto", "-host",
                     f"{'https' if a.get('tls') else 'http'}://{a['target']}:{a['port']}",
                     "-nointeractive", "-maxtime", "120s", "-Tuning", "x6"],
    apply=_apply_nikto,
))

_reg(Tool(
    name="nuclei_scan", tier="medium",
    description="Run nuclei's vulnerability templates against a web service — known CVEs, "
                "exposed panels/files, misconfigurations, default credentials.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "web port", "required": True},
        "tls": {"type": "bool", "desc": "true for https", "required": False},
    },
    build=lambda a: ["nuclei-scan",
                     f"{'https' if a.get('tls') else 'http'}://{a['target']}:{a['port']}"],
    apply=_apply_nuclei,
))

_reg(Tool(
    name="cred_spray", tier="medium",
    description="Test a small set of default/known credentials against an auth service "
                "(SSH/SMB/FTP/MySQL/...) with netexec. Known-pair testing, not a wordlist "
                "brute-force. A working credential is often a shell.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "port": {"type": "int", "desc": "service port", "required": False},
        "proto": {"type": "str", "desc": "nxc protocol (ssh/smb/ftp/mysql/...)", "required": True},
        "users": {"type": "str", "desc": "comma-separated usernames", "required": True},
        "passwords": {"type": "str", "desc": "comma-separated passwords", "required": True},
    },
    build=lambda a: ["cred-spray", a["proto"], a["target"], a["users"], a["passwords"]],
    apply=_apply_cred_spray,
))

_reg(Tool(
    name="smb_shares", tier="low",
    description="List SMB shares offered to an anonymous (null) session.",
    params={"target": {"type": "ip", "desc": "host IP", "required": True}},
    build=lambda a: ["smbclient", "-N", "-L", f"//{a['target']}/"],
    apply=_apply_smb_shares,
))

_reg(Tool(
    name="msf_exploit", tier="exploit",
    description="Validate a known vulnerability by running its Metasploit module against the "
                "target and proving code execution (runs id/uname on any session). ALWAYS "
                "needs operator approval; only for authorized lab targets.",
    params={
        "target": {"type": "ip", "desc": "host IP", "required": True},
        "module": {"type": "str", "desc": "Metasploit module path", "required": True},
        "payload": {"type": "str", "desc": "payload (bind preferred)", "required": False},
        "lport": {"type": "int", "desc": "bind/callback port", "required": False},
        "tidx": {"type": "int", "desc": "exploit target index (when the module offers several)",
                 "required": False},
    },
    build=lambda a: ["msf-run", a["target"], a["module"], a.get("payload", ""),
                     str(a.get("lport", 4444)), *([str(a["tidx"])] if a.get("tidx") not in (None, "") else [])],
    apply=_apply_msf,
))

_reg(Tool(
    name="msf_search", tier="low",
    description="Search Metasploit's exploit modules for a service's product, to discover a "
                "matching exploit on any box. Read-only — queries the local module DB, no target.",
    params={"query": {"type": "str", "desc": "product keyword, e.g. 'samba' or 'proftpd'", "required": True}},
    build=lambda a: ["msf-search", *str(a["query"]).split()],
    apply=_apply_msf_search,
))


def catalogue_text(scope) -> str:
    """The tool list shown to the planner, with an (auto)/(needs approval) tag per tier."""
    lines = []
    for t in TOOLS.values():
        gate = "auto" if scope.auto_allowed(t.tier) else "needs approval"
        lines.append(f"{t.schema_line()}  <{gate}>")
    return "\n".join(lines)


def seclists_available() -> bool:
    return shutil.which("ffuf") is not None
