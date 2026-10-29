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
    build=lambda a: [
        "nmap", *(["-Pn"] if a.get("assume_up", True) else []),
        # --max-retries 1: don't retransmit probes many times.
        # --host-timeout: operator-named /32 targets (assume_up) get the full budget;
        # ping-sweep-discovered hosts get a tighter cap, since those are where a stale
        # bridge/ARP "phantom" shows up and would otherwise burn the whole timeout on
        # filtered ports. A responsive host finishes in a few seconds either way.
        "-sV", "-sC", "-T4", "--max-retries", "1",
        "--host-timeout", "120s" if a.get("assume_up", True) else "40s", "-oX", "-",
        *(["-p-"] if a.get("ports") == "all"
          else [] if a.get("ports", "top1000") == "top1000"
          else ["-p", str(a["ports"])]),
        a["target"],
    ],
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
    },
    build=lambda a: [
        "ffuf", "-ac", "-noninteractive",
        "-mc", "200,204,301,302,307,308,401,403,405",
        "-w", a.get("wordlist", "/usr/share/dirb/wordlists/common.txt"),
        "-u", f"{'https' if a.get('tls') else 'http'}://{a['target']}:{a['port']}/FUZZ",
    ],
    apply=_apply_ffuf,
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


def catalogue_text(scope) -> str:
    """The tool list shown to the planner, with an (auto)/(needs approval) tag per tier."""
    lines = []
    for t in TOOLS.values():
        gate = "auto" if scope.auto_allowed(t.tier) else "needs approval"
        lines.append(f"{t.schema_line()}  <{gate}>")
    return "\n".join(lines)


def seclists_available() -> bool:
    return shutil.which("ffuf") is not None
