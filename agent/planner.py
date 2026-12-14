"""Decides the next action.

Core flow is DETERMINISTIC on purpose — discovery, per-service enumeration and
exploit lookup happen by rule, not by the model's judgement, because a small local
model misses obvious things. The LLM is an *advisor*: once the rule-based queue is
empty it may suggest ONE more action, which is then validated against the tool
catalogue and the scope before it can run. The model never executes anything.
"""

from __future__ import annotations

import ipaddress
import json
import re

from . import creds, evidence, hypotheses, playbooks, services
from .exploits import match_exploit
from .sandbox import ALLOWED_BINARIES, SandboxError, validate_argv
from .scope import ScopeError, extract_ips
from .tools.registry import TOOLS, catalogue_text

_UNSET = object()  # sentinel: the research module has not been import-probed yet

# Common web ports — nmap often mislabels app servers (e.g. Juice Shop on 3000 as
# "ppp"), so we detect web services by PORT as well as by nmap's service name.
WEB_PORTS = {80, 443, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090}
TLS_PORTS = {443, 8443}
SMB_PORTS = {139, 445}
DNS_PORTS = {53}
FTP_PORTS = {21}


# ---------------------------------------------------------------------------
# METHODOLOGY — the per-service footprinting checklist. The thesis of this project:
# a specialised agent that runs the COMPLETE checklist for every service, every time, beats
# a generalist that enumerates lazily. Synthesised from PTES (recon), the OWASP Web Security
# Testing Guide (web), and HackTricks' per-port "pentesting" pages (the de-facto enumeration
# reference). Keyed by service family (agent/services.py) so nmap's mislabels don't hide a
# service. Each entry is (tool, args); the planner fills target/port. The exploit search,
# credential spray and web-research steps are added on top by the frontier — this is the
# "don't miss anything" baseline. See docs/METHODOLOGY.md.
# ---------------------------------------------------------------------------
_METHODOLOGY = {
    "smb": [("smb_enum", {}),
            ("nmap_nse", {"scripts": "smb-protocols,smb-security-mode,smb-os-discovery,"
                          "smb-enum-shares,smb-enum-users,smb-enum-domains,smb-enum-sessions,"
                          "smb2-security-mode,smb-vuln-*"})],
    "ftp": [("nmap_nse", {"scripts": "ftp-anon,ftp-syst,ftp-bounce,ftp-vsftpd-backdoor,ftp-proftpd-backdoor"})],
    "ssh": [("nmap_nse", {"scripts": "ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,sshv1"})],
    "telnet": [("nmap_nse", {"scripts": "telnet-encryption,telnet-ntlm-info,banner"})],
    "smtp": [("nmap_nse", {"scripts": "smtp-commands,smtp-open-relay,smtp-enum-users,smtp-ntlm-info"})],
    "dns": [("dns_axfr", {}),
            ("nmap_nse", {"scripts": "dns-nsid,dns-recursion,dns-service-discovery,dns-cache-snoop"})],
    "pop3": [("nmap_nse", {"scripts": "pop3-capabilities,pop3-ntlm-info"})],
    "imap": [("nmap_nse", {"scripts": "imap-capabilities,imap-ntlm-info"})],
    "snmp": [("nmap_nse", {"scripts": "snmp-info,snmp-sysdescr,snmp-interfaces,snmp-processes,snmp-netstat"})],
    "rpc": [("nfs_exports", {}),
            ("nmap_nse", {"scripts": "rpcinfo,nfs-showmount,nfs-ls,nfs-statfs"})],
    "nfs": [("nfs_exports", {}),
            ("nmap_nse", {"scripts": "nfs-showmount,nfs-ls,nfs-statfs"})],
    "ldap": [("nmap_nse", {"scripts": "ldap-rootdse,ldap-search"})],
    "mysql": [("nmap_nse", {"scripts": "mysql-info,mysql-empty-password,mysql-users,mysql-databases,mysql-variables"})],
    "mssql": [("nmap_nse", {"scripts": "ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password"})],
    "postgres": [("nmap_nse", {"scripts": "pgsql-brute"})],
    "rdp": [("nmap_nse", {"scripts": "rdp-ntlm-info,rdp-enum-encryption"})],
    "winrm": [("nmap_nse", {"scripts": "http-ntlm-info,http-title"})],
    "redis": [("nmap_nse", {"scripts": "redis-info"})],
    "mongodb": [("nmap_nse", {"scripts": "mongodb-info,mongodb-databases"})],
    "vnc": [("nmap_nse", {"scripts": "vnc-info,vnc-title,realvnc-auth-bypass"})],
}


def _web_plan(svc: dict) -> list[tuple[str, dict]]:
    tls = services.is_tls(svc)
    return [("http_fingerprint", {"tls": tls}),
            ("http_dirs", {"tls": tls, "ext": ".php,.txt,.html,.bak,.zip,.old,.conf,.cgi"}),
            ("nmap_nse", {"scripts": "http-enum,http-headers,http-title,http-methods,http-robots.txt,"
                          "http-webdav-scan,http-git,http-config-backup,http-shellshock,http-cookie-flags,"
                          "http-security-headers"}),
            ("nikto", {"tls": tls}), ("nuclei_scan", {"tls": tls})]


def enum_plan(svc: dict) -> list[tuple[str, dict]]:
    """The full footprinting checklist for a service — every standard enumeration step for its
    family, so the agent never misses an obvious route. Web gets its own builder (TLS + a wide
    dirbust); everything else comes from _METHODOLOGY. More steps are layered on by the
    knowledge base and web research (Planner._kb_tools)."""
    fam = services.family(svc)
    if fam == "web":
        return _web_plan(svc)
    return list(_METHODOLOGY.get(fam, []))


# Attack-tree promise weights — how much to prioritise each kind of action. A likely
# shell outranks more recon, so the agent pursues the path to code execution first.
_P_EXPLOIT = 1.0          # a service with a known/discovered exploit module (the goal)
_P_EXPLOIT_SEARCH = 0.78  # a vuln-keyword service to search Metasploit for
_P_CREDS = 0.7            # test default/known creds on an auth service (a cred ~ a shell)
_P_ENUM = {"web": 0.6, "smb": 0.6, "dns": 0.5, "ftp": 0.5, "other": 0.35}
_P_FOLLOWUP = 0.55       # chase a discovered lead (read a page, list a share)
_P_SPLOIT = 0.4

_WORD = re.compile(r"[A-Za-z]{3,}")

# Product keywords that have remote exploit modules in Metasploit — used to search MSF
# when the curated map has no match, so the agent discovers exploits on any box.
_VULN_KW = ("mod_ssl", "proftpd", "vsftpd", "unrealircd", "samba", "exim", "tomcat",
            "jboss", "drupal", "joomla", "webmin", "distcc", "rmiregistry", "rmi",
            "tnftp", "wu-ftpd", "elasticsearch", "jenkins", "struts", "shellshock")


def sploit_query(svc: dict) -> str | None:
    """A clean Exploit-DB query, or None. Skips services with no real product name
    (e.g. rpcbind whose only 'version' is a number) so we don't search for '1'."""
    product = (svc.get("product") or "").split("(")[0].strip()
    if not _WORD.search(product):
        return None
    return f"{product} {(svc.get('version') or '').strip()}".strip()


def msf_keyword(svc: dict) -> str | None:
    """A Metasploit search keyword for a service, or None (only for products with
    known remote exploit modules, to keep the search focused)."""
    text = f"{svc.get('product', '')} {svc.get('name', '')}".lower()
    for kw in _VULN_KW:
        if kw in text:
            return kw
    return None


def single_hosts(scope) -> list[str]:
    """/32 targets, scanned directly without a discovery sweep."""
    return [str(n.network_address) for n in scope.targets
            if n.num_addresses == 1 and scope.contains(str(n.network_address))]


def ranges(scope) -> list[str]:
    """Multi-host networks, which get a ping sweep first."""
    return [str(n) for n in scope.targets if n.num_addresses > 1]


class Planner:
    def __init__(self, scope, store, run_id, llm=None, on_event=None, strong=None):
        self.scope = scope
        self.store = store
        self.run_id = run_id
        self.llm = llm                     # worker brain (fast/local)
        self.strong = strong or llm        # strategist brain for the hard calls; = worker if solo
        self.on_event = on_event or (lambda kind, data: None)   # to stream the LLM's reasoning
        self._done: set[str] = set()      # signatures of actions already proposed
        self._llm_moves = 0               # bounded count of LLM-driven next-moves
        self._kb_cache: dict[int, list] = {}   # service_id -> [(tool, knowledge_id), ...]
        self._research_cls = _UNSET            # cached result of the lazy Research import
        self._exploit_decided: set[int] = set()   # service_ids the LLM/rules already chose for
        self._proposed: set[str] = set()       # canonical sigs of actions already proposed (global dedup)
        self._cred_state: dict[int, tuple] = {}   # service_id -> (spray rounds, cred/user count then)

    def _seen(self, sig: str) -> bool:
        if sig in self._done:
            return True
        self._done.add(sig)
        return False

    def _host_ip(self, host_id) -> str | None:
        if host_id is None:
            return None
        r = self.store.db.execute("SELECT ip FROM hosts WHERE id=?", (host_id,)).fetchone()
        return r["ip"] if r else None

    def _seen_peek(self, sig: str) -> bool:
        return sig in self._done   # check without marking (for frontier scoring)

    def _memory_brief(self, state: dict) -> str:
        """The agent's working memory — the real EVIDENCE gathered so far, for the LLM to
        reason over: services, typed facts (versions, vuln hints, paths, users, shares),
        credentials, and the digests of the last few tool runs. Built from facts, not titles,
        so the model sees what the tools actually printed."""
        facts = self.store.facts(self.run_id)
        byport: dict = {}
        for f in facts:
            byport.setdefault(f["port"], []).append(f)
        lines = ["SERVICES & EVIDENCE:"]
        for h in state["hosts"]:
            for s in h["services"]:
                lines.append(f"  {h['ip']}:{s['port']} {s['name']} {s['product']} {s['version']}".rstrip())
                for f in byport.get(s["port"], []):
                    if f["kind"] in ("version", "title", "os"):
                        continue
                    tag = {"vuln_hint": "VULN", "path": "path", "user": "user", "share": "share",
                           "anon": "ANON", "form": "form", "tech": "tech"}.get(f["kind"], f["kind"])
                    lines.append(f"      [{tag}] {f['value']}"[:160])
        notable = [f for f in state["findings"]
                   if f["severity"] in ("critical", "high") and f["kind"] != "service"]
        if notable:
            lines.append("NOTABLE FINDINGS:")
            for f in notable[:12]:
                lines.append(f"  [{f['severity']}] {f['title']}"[:160])
        found = self.store.found_creds(self.run_id)
        if found:
            lines.append("CREDENTIALS FOUND: " + ", ".join(f"{u}:{p}" for u, p in found[:12]))
        users = self.store.found_usernames(self.run_id)
        if users:
            lines.append("USERNAMES HARVESTED: " + ", ".join(users[:20]))
        hyps = self.store.hypotheses(self.run_id)
        if hyps:
            lines.append("EXPLOIT HYPOTHESES (and how they went):")
            for hyp in hyps[:10]:
                fail = f" — {hyp['last_failure']}" if hyp.get("last_failure") else ""
                lines.append(f"  [{hyp['status']}] {hyp['ref']} (score {hyp['score']}, {hyp['attempts']} tried){fail}"[:160])
        notes = [f for f in state["findings"] if f["kind"] == "research-note"]
        if notes:
            lines.append("RESEARCH NOTES (from the web):")
            for f in notes[:3]:
                lines.append(f"  {f['title']}: " + " ".join((f['detail'] or '').split())[:200])
        digests = self.store.recent_digests(self.run_id, 3)
        if digests:
            lines.append("RECENT TOOL OUTPUT (digest):")
            for d in digests:
                lines.append(f"  $ {d['command'] or d['tool']}  [{d['status']}]")
                for ln in (d["digest"] or "").splitlines()[:8]:
                    lines.append(f"    {ln}"[:160])
        return "\n".join(lines)

    # ---- attack-tree frontier: scored candidate actions for one service ----

    def _service_frontier(self, host: dict, svc: dict, state: dict) -> list[tuple[float, object]]:
        """Available actions for a service, each with a promise score. realize() generates
        the action (or None if it turns out to be already done)."""
        items: list[tuple[float, object]] = []

        # Exploit path — the goal. The unified exploit driver (_exploit_decision) decides the
        # right step itself: search for modules, read their info, or fire the best-fitting one.
        # A CURATED exact-version match may be pursued immediately (highest confidence);
        # otherwise we wait until the service is identified/enumerated, so the agent never
        # fires a blind exploit at step 3 before it knows the version (the run-21 mistake).
        if self.scope.raw.get("exploit", True):
            curated = match_exploit(svc.get("product", ""), svc.get("version", ""), svc.get("port"))
            enum_done = self._is_enumerated(svc)
            ready = bool(curated) or (enum_done and self._has_candidate(svc, state))
            if curated or (enum_done and (msf_keyword(svc) or self._svc_components(svc))):
                promise = _P_EXPLOIT if ready else _P_EXPLOIT_SEARCH
                items.append((promise, lambda h=host, s=svc: self._exploit_decision(h, s, state)))

        # Enumeration — fill out the service while higher-value paths aren't available.
        if not svc["enumerated"]:
            items.append((self._enum_promise(svc), lambda h=host, s=svc: self._next_enum(h, s)))

        # Credential testing on an auth service — default creds + every cred/username found
        # so far. Re-runs once when NEW credentials appear (reuse across services). Waits until
        # the service is enumerated (like the exploit path) so it doesn't fire at step 2 before
        # we've even learned what's there — and so a user name harvested during enumeration is
        # already in hand for the first spray.
        # Spray once the service itself is enumerated (not the whole host — one service that
        # can't finish enumerating must not block all credential testing). Usernames harvested
        # later by SMB/LDAP re-open the spray via the rounds<2 / new-username logic below.
        proto = creds.proto_for(svc.get("name"), svc.get("port"))
        if proto and self._is_enumerated(svc):
            rounds, last_n = self._cred_state.get(svc["id"], (0, -1))
            now_n = len(self.store.found_creds(self.run_id)) + len(self.store.found_usernames(self.run_id))
            if rounds == 0 or (now_n > last_n and rounds < 2):
                items.append((_P_CREDS, lambda h=host, s=svc, pr=proto: self._mk_cred_spray(h, s, pr)))

        # Public-exploit lookup — one search per component, version-specific ("apache 1.3.20",
        # not nmap's "Apache httpd 1.3.20" which matched nothing). Needs the service enumerated
        # so the component versions are known.
        if self._is_enumerated(svc):
            for key, ver in self._svc_components(svc):
                if not ver and key in hypotheses.BROAD:
                    continue   # a bare 'apache' with no version floods; skip until versioned
                if not self._seen_peek(f"sploit:{key} {ver}".strip()):
                    items.append((_P_SPLOIT, lambda h=host, s=svc, k=key, v=ver: self._mk_edb_search(h, s, k, v)))

        # Follow-ups — chase the leads the evidence turned up (look at a discovered page, list
        # a share). This is the deterministic half of "work like a pentester": act on what you
        # found, without waiting on the slow LLM.
        items += self._followups(host, svc)

        return items

    # Interesting path names worth fetching first (admin surfaces, source, config, uploads).
    _HOT_PATH = re.compile(r"admin|login|config|phpinfo|\.git|backup|upload|dashboard|console|"
                           r"test|cgi|setup|install|db|sql|robots|\.bak|\.txt|\.php|secret|private", re.I)

    def _followups(self, host: dict, svc: dict) -> list[tuple[float, object]]:
        """Turn discovered facts into next actions: fetch an interesting web path, list an SMB
        share. Bounded per service so a big wordlist hit doesn't flood the queue."""
        items: list[tuple[float, object]] = []
        fam = services.family(svc)
        if fam == "web":
            seen_paths, n = set(), 0
            for f in self.store.facts(self.run_id, "path"):
                if f["port"] != svc["port"]:
                    continue
                path = f["value"]
                if path in seen_paths or not self._HOT_PATH.search(path):
                    continue
                seen_paths.add(path)
                if self._seen_peek(f"get:{svc['port']}:{path}"):
                    continue
                n += 1
                if n > 6:
                    break
                tls = services.is_tls(svc)
                items.append((_P_FOLLOWUP, lambda h=host, s=svc, p=path, t=tls: self._mk_http_get(h, s, p, t)))
        elif fam == "smb":
            for f in self.store.facts(self.run_id, "share"):
                share = f["key"]
                if share.upper() in ("IPC$", "PRINT$", "ADMIN$") or self._seen_peek(f"smbls:{share}"):
                    continue
                items.append((_P_FOLLOWUP, lambda h=host, sh=share: self._mk_smb_ls(h, sh)))
        elif fam in ("nfs", "rpc") and not self._seen_peek(f"nfs:{host['ip']}"):
            # rpcbind/NFS: list the exported shares (showmount) — never run otherwise.
            items.append((_P_FOLLOWUP, lambda h=host: self._mk_nfs(h)))
        return items

    def _mk_nfs(self, host: dict) -> dict | None:
        if self._seen(f"nfs:{host['ip']}"):
            return None
        return self._mk("nfs_exports", {"target": host["ip"]}, f"List NFS exports on {host['ip']}.")

    def _mk_http_get(self, host: dict, svc: dict, path: str, tls: bool) -> dict | None:
        if self._seen(f"get:{svc['port']}:{path}"):
            return None
        return self._mk("http_get", {"target": host["ip"], "port": svc["port"], "path": path, "tls": tls},
                        f"Fetch {path} on {host['ip']}:{svc['port']} — a discovered page worth reading.")

    def _mk_smb_ls(self, host: dict, share: str) -> dict | None:
        if self._seen(f"smbls:{share}"):
            return None
        return self._mk("smb_ls", {"target": host["ip"], "share": share},
                        f"List the '{share}' SMB share on {host['ip']}.")

    def _mk_cred_spray(self, host: dict, svc: dict, proto: str) -> dict | None:
        found = self.store.found_creds(self.run_id)
        harvested = self.store.found_usernames(self.run_id)
        rounds = self._cred_state.get(svc["id"], (0, -1))[0]
        self._cred_state[svc["id"]] = (rounds + 1, len(found) + len(harvested))
        cands = creds.candidates(proto, found, harvested)
        if not cands:
            return None
        users = sorted({u for u, _ in cands})[:12]
        passwords = sorted({p for _, p in cands})[:12]
        tag = " (reusing found creds/usernames)" if rounds else ""
        return self._mk("cred_spray",
                        {"target": host["ip"], "port": svc["port"], "proto": proto,
                         "users": ",".join(users), "passwords": ",".join(passwords)},
                        f"Test {len(users)}×{len(passwords)} creds on "
                        f"{proto} {host['ip']}:{svc['port']}{tag}.")

    def _has_candidate(self, svc: dict, state: dict) -> bool:
        if match_exploit(svc["product"], svc["version"], svc["port"]):
            return True
        return any(f["kind"] == "exploit-candidate" and f["service_id"] == svc["id"]
                   for f in state["findings"])

    def _enum_promise(self, svc: dict) -> float:
        name = (svc.get("name") or "").lower()
        port = svc.get("port")
        if port in WEB_PORTS or "http" in name:
            return _P_ENUM["web"]
        if port in SMB_PORTS or name in ("microsoft-ds", "netbios-ssn", "smb"):
            return _P_ENUM["smb"]
        if port in DNS_PORTS or name == "domain":
            return _P_ENUM["dns"]
        if port in FTP_PORTS or name == "ftp":
            return _P_ENUM["ftp"]
        return _P_ENUM["other"]

    def _next_enum(self, host: dict, svc: dict) -> dict | None:
        """The next not-yet-run enumeration tool for a service (rule-based + KB-learned)."""
        banner = f"{svc.get('product', '')} {svc.get('version', '')}".strip()
        for tool_name, extra, kid in self._enum_steps(svc):
            if tool_name not in TOOLS:   # SAFETY: ignore any suggested tool we don't own
                continue
            sig = f"enum:{svc['id']}:{tool_name}"
            if self._seen(sig):          # marks it seen so we don't loop
                continue
            # Skip the slow web scanners on a second port that serves the SAME banner
            # (Apache on 80 and 443): nikto/nuclei would just repeat ~3 minutes of work.
            if tool_name in ("nikto", "nuclei_scan") and banner \
                    and self._seen(f"heavyweb:{tool_name}:{banner}"):
                continue
            args = self._enum_args(tool_name, host["ip"], svc, extra)
            if args is None:             # can't fill a required param -> skip (already marked)
                continue
            kind = "web" if tool_name.startswith("http") else svc["name"]
            tag = "KB-suggested: " if kid is not None else ""
            action = self._mk(tool_name, args,
                              f"{tag}Enumerate {kind} on {host['ip']}:{svc['port']}.",
                              source="kb" if kid is not None else "rule")
            if kid is not None:
                action["knowledge_id"] = kid
            return action
        return None

    def _mk_edb_search(self, host: dict, svc: dict, key: str, ver: str) -> dict | None:
        tag = f"{key} {ver}".strip()
        if self._seen(f"sploit:{tag}"):
            return None
        query = hypotheses.search_queries(key, ver)[0]   # most specific form first
        # target/port carry the service context so observe() can tie a found exploit to it
        # (searchsploit is offline — no IP reaches the argv).
        return self._mk("searchsploit",
                        {"query": query, "key": key, "version": ver,
                         "target": host["ip"], "port": svc["port"]},
                        f"Check Exploit-DB for {tag}.")

    def _store_edb(self, action: dict, output: str) -> None:
        """Turn a searchsploit result into named leads: each row that fits the target version
        (hypotheses.score_edb) becomes a 'manual' hypothesis shown in the Exploits board and
        the report. These are operator leads, not auto-run."""
        try:
            rows = json.loads(output).get("RESULTS_EXPLOIT", [])
        except (json.JSONDecodeError, TypeError, AttributeError):
            return
        key, ver = action["args"].get("key", ""), action["args"].get("version", "")
        hid, sid = self.store.resolve_context(self.run_id, action["args"].get("target", ""),
                                              action["args"].get("port"))
        for r in rows:
            scored = hypotheses.score_edb(r, key, ver)
            if not scored:
                continue
            score, why = scored
            self.store.upsert_hypothesis(
                self.run_id, hid, sid, "edb", f"EDB-{r.get('EDB-ID', '')}",
                r.get("Title", "")[:120], why, score, status="manual",
                meta={"url": r.get("URL", ""), "type": r.get("Type", ""),
                      "platform": r.get("Platform", "")})

    def next_action(self) -> dict | None:
        """Return the next action dict, or None when there is nothing left to do."""
        state = self.store.state_summary(self.run_id)
        known_ips = {h["ip"] for h in state["hosts"]}

        # 1a. Ping-sweep each range once to find live hosts.
        for cidr in ranges(self.scope):
            if not self._seen(f"discover:{cidr}"):
                return self._mk("host_discovery", {"target": cidr},
                                f"Find live hosts in {cidr} before scanning each.")

        # 1b. Scan every in-scope host we have not scanned yet (single /32s + discovered hosts).
        #
        # Phantom-host trade-off (assume_up -> whether nmap_scan keeps -Pn):
        #   * Explicit /32 targets the operator listed: assume_up=True (keep -Pn). On a
        #     routed net (e.g. HTB) the host may silently drop ICMP/ping probes yet still
        #     be real, so we must not let nmap's host-discovery declare it dead.
        #   * Hosts found by the range ping-sweep: assume_up=False (drop -Pn). On a local
        #     L2 segment a stale Docker/ARP bridge entry can answer the sweep for an
        #     address with nothing behind it; with -Pn that phantom gets a full port scan
        #     and burns the whole --host-timeout (~100s). Dropping -Pn lets nmap re-probe
        #     and skip a truly-dead host in a second or two.
        explicit = set(single_hosts(self.scope))
        scan_targets = explicit | {h["ip"] for h in state["hosts"]}
        for ip in sorted(scan_targets):
            if self.scope.contains(ip) and not self._seen(f"scan:{ip}") \
                    and not any(h["ip"] == ip and h["services"] for h in state["hosts"]):
                return self._mk("nmap_scan", {"target": ip, "assume_up": ip in explicit},
                                f"Scan {ip} for open ports and versions.")

        # 2-3. ATTACK-TREE FRONTIER. Instead of a fixed checklist, score every available
        #      action by how promising it is (a likely shell >> more enumeration) and pursue
        #      the best path first. A service with an exploit outranks deep-enumerating a
        #      dead one; new evidence (a discovered module) re-prioritises automatically.
        frontier: list[tuple[float, object]] = []
        for host in state["hosts"]:
            if not self.scope.contains(host["ip"]):
                continue
            for svc in host["services"]:
                frontier += self._service_frontier(host, svc, state)
        frontier.sort(key=lambda it: -it[0])      # best-first
        for _promise, realize in frontier:
            action = realize()
            if action is None:                    # realize() may return None if already done
                continue
            canon = self._canon(action)           # GLOBAL dedup: never run the same thing twice
            if canon in self._proposed:
                continue
            self._proposed.add(canon)
            return action

        # Frontier exhausted -> hand the wheel to the LLM pentester brain: reason over the
        # FULL picture and chase the next lead. Scope-locked + globally deduped + bounded. On a
        # duplicate we retry ONCE, but only after telling the model what it repeated — a second
        # identical prompt just burns ~2800 tokens for the same rejected answer (run 25 did
        # exactly that twice).
        reason = ""
        for _ in range(2):
            action = self._llm_next_move(state, reason)
            if action is None:
                break
            canon = self._canon(action)
            if canon not in self._proposed:
                self._proposed.add(canon)
                return action
            reason = (f"You already proposed {action['tool']} {action.get('args')}. "
                      f"That is done — pick a DIFFERENT next action.")

        self._mark_enumerated(state)
        return None

    @staticmethod
    def _canon(action: dict) -> str:
        """A canonical signature for an action, so the same real step is never proposed twice
        regardless of which code path generated it."""
        a = action.get("args", {})
        return "|".join(str(x) for x in (
            action["tool"], a.get("target", action.get("target", "")), a.get("port", ""),
            a.get("query", ""), a.get("module", ""), a.get("proto", ""), a.get("scripts", ""),
            a.get("users", ""), a.get("command", ""),
            # payload + target index: the retry ladder re-runs the SAME module with a
            # different payload/target, which must not look like a duplicate step.
            a.get("payload", ""), a.get("tidx", ""),
        ))

    def _is_enumerated(self, svc) -> bool:
        """Has this service's enumeration been exhausted? Computed LIVE from the steps already
        proposed, not just the DB flag — the DB flag is only written at the end of a run, so
        gating the exploit path on it alone meant the exploit never fired mid-run (every service
        looked un-enumerated until there was nothing left to do, and the engine then stopped)."""
        if svc["enumerated"]:
            return True
        steps = self._enum_steps(svc)
        if not steps:
            return True
        return all(f"enum:{svc['id']}:{t}" in self._done for t, _, _ in steps)

    def _mark_enumerated(self, state) -> None:
        for host in state["hosts"]:
            for svc in host["services"]:
                if not svc["enumerated"] and self._is_enumerated(svc):
                    self.store.mark_enumerated(svc["id"])

    # ---- enumeration steps: rule-based + learned knowledge base ----

    def _enum_steps(self, svc) -> list[tuple[str, dict, int | None]]:
        """All enumeration steps for a service: rule-based (knowledge_id None) then
        KB/research-learned (knowledge_id set). Cached per service so research fires once."""
        steps: list[tuple[str, dict, int | None]] = [(t, extra, None) for t, extra in enum_plan(svc)]
        steps += [(tool, {}, kid) for tool, kid in self._kb_tools(svc)]
        return steps

    def _kb_tools(self, svc) -> list[tuple[str, int]]:
        """Consult the knowledge base for a service; on a miss, optionally research and
        persist. Returns only (tool, knowledge_id) pairs whose tool we actually own —
        the free-text `technique` is never turned into a command."""
        sid = svc["id"]
        if sid in self._kb_cache:
            return self._kb_cache[sid]
        name = (svc.get("name") or "").lower()
        version = svc.get("version") or ""
        entries = self.store.knowledge_for(name, version)
        if not entries and self._research_ok():
            entries = self._research_and_store(name, version)
        # SAFETY + SANITY: keep only tools we own AND that fit this service family, so a
        # learned "http_dirs" never runs against SSH or rpcbind (the old junk-step bug).
        out = [(e["suggested_tool"], e["id"]) for e in entries
               if e["suggested_tool"] in TOOLS and services.tool_fits(e["suggested_tool"], svc)]
        self._kb_cache[sid] = out
        return out

    def _enum_args(self, tool_name: str, host_ip: str, svc, extra: dict) -> dict | None:
        """Build args for an enumeration tool (rule-based or KB-suggested) from the
        service context. Returns None if a required param can't be filled safely."""
        if not self.scope.contains(host_ip):   # validate target against scope, like every step
            return None
        t = TOOLS[tool_name]
        name = (svc.get("name") or "").lower()
        args = {"target": host_ip, **extra}
        if "port" in t.params:
            args["port"] = svc["port"]
        if "tls" in t.params and "tls" not in args:
            args["tls"] = svc["port"] in TLS_PORTS or "https" in name or "ssl" in name
        if "domain" in t.params and "domain" not in args:
            args["domain"] = "local"   # best-effort; refined by findings/LLM
        for pname, spec in t.params.items():
            if spec.get("required") and pname not in args:
                return None
        return args

    def _research_ok(self) -> bool:
        return (self.scope.research_enabled
                and not self.scope.research_offline_only
                and self._research_module() is not None)

    def _research_module(self):
        """Lazily and defensively import Research — it is built in a parallel module and
        may not exist yet; if the import fails the planner simply skips research."""
        if self._research_cls is _UNSET:
            try:
                from agent.research import Research
            except Exception:
                Research = None
            self._research_cls = Research
        return self._research_cls

    def _research_and_store(self, name: str, version: str) -> list:
        """Call the research module with service/version ONLY (never a target IP), persist
        each result as an unverified KB entry, then return the stored entries."""
        Research = self._research_module()
        if Research is None:
            return []
        try:
            results = Research(self.scope).techniques(name, version)
        except Exception:
            return []
        for r in results or []:
            self.store.add_knowledge(
                name, version, r.get("technique", ""), r.get("suggested_tool"),
                r.get("sources") or [], status="unverified",
            )
        return self.store.knowledge_for(name, version)

    def _exploit_notes(self, product: str, version: str) -> str:
        """Web notes on exploiting a service, for the LLM to reason over (or '' if off)."""
        if not self._research_ok():
            return ""
        Research = self._research_module()
        try:
            return Research(self.scope).exploit_notes(product, version) if Research else ""
        except Exception:
            return ""

    def _research_note(self, host: dict, svc: dict) -> None:
        """RAG: consult the internet about this service — retrieve + rank web knowledge on how
        to exploit <product> <version> and keep it as a note the strategist reasons over. Runs
        for EVERY identified service with a version (the internet is the biggest brain; use it
        on everything, not only when we're already stuck). Once per component; bounded, enabled-
        gated, a safe no-op when research is off or unreachable."""
        comps = self._svc_components(svc)
        if not comps:
            return
        key, ver = comps[0]
        if not ver or self._seen(f"research:{key}:{ver}") or not self._research_ok():
            return   # need a version to research usefully; once per component
        self.on_event("thought", {"msg": f"Consulting the web about {key} {ver}…"})
        notes = self._exploit_notes(svc.get("product", ""), ver)
        if notes:
            hid, sid = self.store.resolve_context(self.run_id, host["ip"], svc["port"])
            self.store.add_finding(self.run_id, hid, sid, "research-note",
                                   f"Web research: {key} {ver}".strip(),
                                   notes[:1500], "info", "unconfirmed")
            self.on_event("thought", {"msg": f"Web notes on {key} {ver} stored for the strategist."})

    # ---- exploit reasoning: search -> read module info -> fit to version -> try, with a ladder ----

    _EXPLOIT_BUDGET = 4   # distinct exploit attempts per service before moving on

    def _svc_components(self, svc: dict) -> list[tuple[str, str]]:
        """(product, version) pairs for a service, from the evidence facts on its port plus
        nmap's own banner — the things we can look an exploit up by."""
        out, seen = [], set()
        svc_text = f"{svc.get('product', '')} {svc.get('name', '')}".lower()
        for f in self.store.facts(self.run_id, "version"):
            # version facts on this port, PLUS host-level ones (port 0 — e.g. enum4linux, which
            # has no port arg) whose component names this service, so a Samba version harvested
            # from enum4linux still reaches the Samba service for fit scoring.
            if f["port"] == svc["port"] or (f["port"] in (0, None) and f["key"].lower() in svc_text):
                pair = (f["key"], f["value"])
                if pair not in seen:
                    seen.add(pair)
                    out.append(pair)
        for key, ver in evidence.components(f"{svc.get('product', '')} {svc.get('version', '')}"):
            if (key, ver) not in seen:
                seen.add((key, ver))
                out.append((key, ver))
        if not out:
            pk = evidence.product_key(f"{svc.get('product', '')} {svc.get('name', '')}") or msf_keyword(svc)
            if pk:
                out.append((pk, svc.get("version", "") or ""))
        return out

    def _svc_os(self, svc: dict) -> str | None:
        for f in self.store.facts(self.run_id, "os"):
            if f["value"] in ("linux", "windows"):
                return f["value"]
        for f in self.store.facts(self.run_id, "os"):
            v = f["value"].lower()
            if "window" in v:
                return "windows"
            if any(k in v for k in ("linux", "unix", "red", "debian", "ubuntu")):
                return "linux"
        return None

    def _candidate_modules(self, svc: dict, state: dict) -> dict:
        """module -> {rank, source, payload, lport} from the curated map + msf_search results."""
        cands: dict[str, dict] = {}
        e = match_exploit(svc.get("product", ""), svc.get("version", ""), svc.get("port"))
        if e:
            cands[e["module"]] = {"rank": "curated", "source": "curated", "payload": e.get("payload", ""),
                                  "lport": e["lport"]}
        for f in state["findings"]:
            if f["kind"] == "exploit-candidate" and f["service_id"] == svc["id"]:
                for r in json.loads(f["refs"] or "[]"):
                    cands.setdefault(r["id"], {"rank": r.get("rank", "?"), "source": "msf-search",
                                               "payload": "", "lport": 4455})
        return cands

    def _exploit_decision(self, host: dict, svc: dict, state: dict) -> dict | None:
        """Drive one service toward a shell like a pentester: search for exploit modules,
        READ their info, score each against the target's actual version (agent/hypotheses.py),
        try the best-fitting one, and on failure climb a payload/target/module ladder instead
        of giving up after one shot. Every attempt is approval-gated."""
        sid = svc["id"]
        host_id = self.store.resolve_context(self.run_id, host["ip"], None)[0]
        # Once any exploit on this host has opened a shell, we own the box — stop proposing
        # more. (The confirmed HYPOTHESIS is the reliable signal: the exploit-confirmed finding
        # has no service_id because msf_exploit carries no port, so matching on it missed and
        # the agent kept firing more modules after it already had root.)
        if any(h["status"] == "confirmed" and h["host_id"] == host_id
               for h in self.store.hypotheses(self.run_id)):
            return None

        # RAG: consult the internet about this service first — so the strategist always has
        # fresh web knowledge about it, whether or not a local module exists.
        self._research_note(host, svc)

        components = self._svc_components(svc)
        os_name = self._svc_os(svc)
        cands = self._candidate_modules(svc, state)
        has_curated = any(m["source"] == "curated" for m in cands.values())

        # 1. DISCOVERY — only when we have no usable module yet. A curated exact-version match
        #    is trusted directly, so we skip searching for it.
        if not has_curated and self.scope.raw.get("exploit_search", True):
            for key, _ver in components:
                if key in hypotheses.BROAD:
                    continue
                if not self._seen_peek(f"msfsearch:{key}"):
                    self._seen(f"msfsearch:{key}")
                    # target/port are NOT in the argv (msf-search is read-only) but tie the
                    # resulting candidate finding to THIS service, so _candidate_modules can
                    # find it again. Dropping them was why discovered modules never got used.
                    return self._mk("msf_search", {"query": key, "target": host["ip"], "port": svc["port"]},
                                    f"Search Metasploit for exploits matching {key} on {host['ip']}:{svc['port']}.")
            cands = self._candidate_modules(svc, state)
        if not cands:
            self._research_note(host, svc)   # no local module — look it up online (the mod_ssl road)
            return None

        # 2. READ MODULE INFO — judge version fit for DISCOVERED modules (curated needs none).
        info_facts = {}
        for f in self.store.facts(self.run_id, "exploit_info"):
            try:
                info_facts[f["key"]] = json.loads(f["detail"] or "{}")
            except (json.JSONDecodeError, TypeError):
                info_facts[f["key"]] = {}   # a malformed fact must never crash the run
        need = [m for m, c in cands.items()
                if m.startswith("exploit/") and m not in info_facts and c["source"] != "curated"]
        if need and not self._seen_peek(f"msfinfo:{sid}:{len(info_facts)}"):
            self._seen(f"msfinfo:{sid}:{len(info_facts)}")
            return self._mk("msf_info", {"modules": ",".join(sorted(need)[:8])},
                            f"Read module details to see which exploit fits {svc['name']} on {host['ip']}:{svc['port']}.")

        # 3. SCORE every candidate against the real version, and store the ranked hypotheses.
        # A module+payload that worked on this exact fingerprint before (across runs) is tried
        # first with its remembered payload — the agent gets faster and more reliable each run.
        fp_key, fp_ver = components[0] if components else ("", "")
        recalled = self.store.recalled_exploit(fp_key, fp_ver)
        scored = []
        for mod, meta in cands.items():
            if not hypotheses.platform_ok(mod, os_name):
                continue
            info = info_facts.get(mod)
            best = (0.0, None, "")
            for key, ver in components or [(evidence.product_key(mod) or "", "")]:
                s = hypotheses.score_module({"module": mod, "rank": meta["rank"], "title": mod},
                                            key, ver, info)
                if s[0] > best[0]:
                    best = s
            if meta["source"] == "curated":
                best = (max(best[0], 0.98), best[1] if best[1] is not None else 1.0, "curated exact-version match")
            if recalled and mod == recalled["module"]:
                best = (max(best[0], 0.99), best[1] or 1.0, "worked on this fingerprint in a previous run")
                meta = {**meta, "payload": recalled["payload"] or meta.get("payload", "")}
            scored.append((best[0], best[1], mod, best[2], meta))
        scored.sort(key=lambda x: -x[0])
        if not scored:
            return None
        for score, fit, mod, why, meta in scored:
            hid = self.store.upsert_hypothesis(
                self.run_id, host_id, sid, "curated" if meta["source"] == "curated" else "msf",
                mod, f"{mod} vs {svc['name']} {svc.get('version', '')}".strip(), why, round(score, 3),
                meta={"rank": meta["rank"], "fit": fit, "lport": meta.get("lport", 4444),
                      "payload_hint": meta.get("payload", ""), "info": info_facts.get(mod, {}),
                      "fp": [fp_key, fp_ver]})
            scored[scored.index((score, fit, mod, why, meta))] = (score, fit, mod, why, {**meta, "hid": hid})

        # 4. PICK the best hypothesis that still has ladder left, and propose its next attempt.
        for score, fit, mod, why, meta in scored:
            if fit == 0.0 and meta["source"] != "curated":
                continue   # version explicitly outside this exploit — skip it
            hyp = next((h for h in self.store.hypotheses(self.run_id) if h["ref"] == mod and h["service_id"] == sid), None)
            if hyp is None or hyp["status"] in ("failed", "rejected", "confirmed"):
                continue
            action = self._exploit_attempt(host, svc, hyp, os_name)
            if action is not None:
                return action
        return None

    def _exploit_attempt(self, host: dict, svc: dict, hyp: dict, os_name: str | None) -> dict | None:
        """Build the next exploit attempt for a hypothesis, climbing a ladder of payloads and
        exploit targets across calls. Returns None when the ladder for this module is spent."""
        info = hyp["meta"].get("info") or {}
        # The sandbox container firewalls INPUT to policy DROP, so a reverse-shell callback from
        # the target is blocked and never lands — a BIND shell (we connect OUT to the target,
        # which the firewall allows for in-scope IPs) is what actually works here, which is why
        # the curated exploits all use bind. Prefer bind by default; only use reverse if the
        # scope opts in (e.g. a VPN/routed engagement where the callback can reach us).
        reverse_ok = bool(self.scope.raw.get("reverse_ok", False))
        payloads = [hyp["meta"].get("payload_hint")] if hyp["meta"].get("payload_hint") else []
        payloads += [p for p in hypotheses.payload_ladder(info.get("platform", ""), info.get("arch", ""),
                                                          reverse_ok, hyp["ref"]) if p not in payloads]
        ntargets = max(1, len(info.get("targets", []) or [1]))
        ladder = [(p, t) for p in (payloads or [""]) for t in range(ntargets)][: self._EXPLOIT_BUDGET]

        tried = set(tuple(x) for x in hyp["meta"].get("tried", []))
        for payload, tidx in ladder:
            if (payload, tidx) in tried:
                continue
            lport = int(hyp["meta"].get("lport", 4444)) + len(tried)
            # Mark it testing so the frontier keeps picking this hypothesis; the attempt
            # itself (tried/attempts/failure) is recorded by observe() AFTER it runs.
            self.store.update_hypothesis(hyp["id"], status="testing")
            args = {"target": host["ip"], "module": hyp["ref"], "payload": payload, "lport": lport}
            if ntargets > 1:
                args["tidx"] = tidx
            why = (f"{hyp['evidence']}. Try {hyp['ref']}"
                   + (f" ({payload})" if payload else "")
                   + (f" target {tidx}" if ntargets > 1 else "")
                   + f" on {host['ip']}:{svc['port']} (approval required).")
            self.on_event("thought", {"msg": f"Exploit plan: {hyp['ref']} — {hyp['evidence']} "
                                             f"(fit {hyp['meta'].get('fit')}, score {hyp['score']})"})
            action = self._mk("msf_exploit", args, why, source="hypothesis")
            action["hyp_id"] = hyp["id"]      # so observe() can record the outcome
            return action
        self.store.update_hypothesis(hyp["id"], status="failed", last_failure="ladder exhausted")
        return None

    def observe(self, action: dict, result: dict) -> None:
        """Called by the engine after a step runs — the feedback loop. For an exploit, record
        which payload/target was tried and classify the outcome (confirmed / failed / keep
        climbing) so the next pass advances the ladder instead of repeating or giving up."""
        if action.get("tool") == "searchsploit":
            self._store_edb(action, result.get("output", ""))
            return
        if action.get("tool") != "msf_exploit" or action.get("hyp_id") is None:
            return
        hyp = next((h for h in self.store.hypotheses(self.run_id) if h["id"] == action["hyp_id"]), None)
        if hyp is None:
            return
        payload, tidx = action["args"].get("payload", ""), action["args"].get("tidx", 0)
        tried = [list(x) for x in {tuple(t) for t in hyp["meta"].get("tried", [])} | {(payload, tidx)}]
        cls = "timeout" if result.get("status") == "timeout" else hypotheses.classify_failure(result.get("output", ""))
        status = {"ok": "confirmed"}.get(cls)
        if cls in ("not_vulnerable", "bad_module"):
            status = "failed"     # this module is wrong; stop climbing it
        fields = {"meta": {**hyp["meta"], "tried": tried},
                  "attempts": (hyp["attempts"] or 0) + 1, "last_failure": "" if cls == "ok" else cls}
        if status:
            fields["status"] = status
        self.store.update_hypothesis(hyp["id"], **fields)
        # Learn across runs: remember this module+payload as a winner (confirmed) or a dead end
        # (module proven wrong) for this fingerprint, so the next run tries winners first.
        fp = hyp["meta"].get("fp") or ["", ""]
        if cls == "ok":
            self.store.remember_exploit(fp[0], fp[1], hyp["ref"], payload, tidx, worked=True)
        elif status == "failed":
            self.store.remember_exploit(fp[0], fp[1], hyp["ref"], payload, tidx, worked=False)
        # Internet brain: when an exploit isn't landing, go read the web for another way in —
        # the note lands in the strategist's reasoning brief, so it can change approach.
        if cls not in ("ok",) and status == "failed":
            self._research_failure(hyp, cls)

    def _research_failure(self, hyp: dict, cls: str) -> None:
        """Search the web for how to exploit this service after a module failed, so the
        strategist has a fresh idea to try next. Once per module; no-op if research is off."""
        if not self._research_ok() or self._seen(f"researchfail:{hyp['ref']}"):
            return
        srow = self.store.db.execute(
            "SELECT s.product p, s.version v, s.port port, h.ip ip FROM services s "
            "JOIN hosts h ON h.id = s.host_id WHERE s.id=?", (hyp.get("service_id"),)).fetchone()
        if not srow or not (srow["p"] or srow["v"]):
            return
        self.on_event("thought", {"msg": f"{hyp['ref']} didn't land ({cls}) — searching the web "
                                         f"for another way into {srow['p']} {srow['v']}…"})
        notes = self._exploit_notes(srow["p"], srow["v"])
        if notes:
            hid, sid = self.store.resolve_context(self.run_id, srow["ip"], srow["port"])
            self.store.add_finding(self.run_id, hid, sid, "research-note",
                                   f"Web research after {hyp['ref']} failed",
                                   notes[:1500], "info", "unconfirmed")
            self.on_event("thought", {"msg": "Found web notes — the strategist will weigh them next."})

    def _llm_next_move(self, state, reason: str = "") -> dict | None:
        """The pentester brain. Once the mechanical frontier is exhausted, the LLM looks at
        EVERYTHING known — services, findings, creds, usernames, what's already been done —
        and decides the single next move a human pentester would make: chase a lead, read an
        exposed file, follow a web path, reuse a found credential, enumerate deeper, or go for
        an exploit. It may pick any typed tool, or run_command for anything they don't cover.
        Every move is scope-locked + deduped; run_command (medium/low) and msf_exploit always
        go through operator approval. Bounded so a weak model can't loop forever — a capable
        remote brain (openrouter/omniroute) gets a longer leash since its moves are worth more
        and it rarely loops; the local 9B stays short because extra moves cost time, not insight."""
        # The STRATEGIST makes this call — the hard "what now / what's wrong / what's untested"
        # reasoning. In a hybrid run that's the strong remote model; solo, it's the worker.
        brain = self.strong
        budget = 30 if getattr(brain, "remote", False) else 12
        if brain is None or self._llm_moves >= budget:
            return None
        self._llm_moves += 1
        done = sorted(self._proposed)[-40:]
        sys = (
            "You are an expert penetration tester on an AUTHORIZED lab engagement, working "
            "toward a shell. The deterministic steps are done; now REASON over everything "
            "known and decide the next move a human would make. Ask yourself, in order:\n"
            "  1. Does anything here contradict something else, or look wrong? (a version that "
            "doesn't match, an exploit that 'failed' for a fixable reason like the wrong "
            "payload, a service mislabelled.)\n"
            "  2. What has NOT been tested that the evidence suggests? (a harvested username "
            "reused on another service, a discovered path not fetched, a found credential not "
            "tried elsewhere, a research note not acted on.)\n"
            "  3. Given that, the SINGLE most useful next action.\n"
            "Pick from the tool list OR a run_command with one allowed binary (for anything the "
            "typed tools don't cover — curl a path, smbclient a share, show a mount). "
            "No pipes, redirects or shell operators; only in-scope IPs. Do NOT repeat anything "
            "under ALREADY DONE. Do not invent tools or targets.\n"
            "Reply with JSON only: {\"tool\":name,\"args\":{...},\"rationale\":\"one sentence "
            "naming what you noticed\"} or {\"stop\":true} when nothing useful is left."
        )
        user = (
            f"{self._memory_brief(state)}\n\n"
            f"TOOLS:\n{catalogue_text(self.scope)}\n\n"
            f"run_command allowed binaries: {', '.join(sorted(ALLOWED_BINARIES))}\n\n"
            f"ALREADY DONE (do not repeat):\n" + ("\n".join(f"  {d}" for d in done) or "  (nothing)") +
            (f"\n\nNOTE: {reason}" if reason else "") +
            "\n\nWhat is the single best next action? JSON only."
        )
        who = "strategist" if (self.strong is not self.llm and getattr(brain, "remote", False)) else "pentester"
        self.on_event("thought", {"msg": f"Thinking about the next move like a {who}…"})
        try:
            obj = brain.chat_json([{"role": "system", "content": sys},
                                   {"role": "user", "content": user}], max_tokens=800,
                                  timeout=120, purpose="next-move")
        except Exception:
            return None
        if not obj or obj.get("stop"):
            return None
        action = self._validate_suggestion(obj)
        if action:
            self.on_event("thought", {"msg": "Next move: " + action.get("rationale", action["tool"])[:200]})
        return action

    def _validate_suggestion(self, obj) -> dict | None:
        tool = obj.get("tool")
        args = obj.get("args") or {}
        if tool not in TOOLS or not isinstance(args, dict):
            return None
        t = TOOLS[tool]
        for pname, spec in t.params.items():
            if spec.get("required") and pname not in args:
                return None
        # Restricted shell: run the full sandbox gate on the proposed command now, so a
        # command with a disallowed binary, a shell metacharacter, or an out-of-scope IP
        # is dropped before it ever becomes a pending approval.
        if tool == "run_command":
            try:
                argv = t.build(args)
                validate_argv(self.scope, argv)
            except (SandboxError, ScopeError, KeyError, TypeError):
                return None
            # Exploitation must go through the typed, approval-gated path, never a raw
            # command — otherwise an LLM run_command 'msf-run …' would skip the exploit tier.
            if argv and argv[0].rsplit("/", 1)[-1] in ("msf-run",):
                return None
            ips = [ip for a in argv for ip in extract_ips(a)]
            if not ips:          # an ad-hoc command must name an in-scope target
                return None
            sig = f"llm:run_command:{args.get('command','')}"
            if self._seen(sig):
                return None
            action = self._mk(tool, args, (obj.get("rationale") or "LLM-suggested command")[:200],
                              source="llm")
            action["target"] = ips[0]
            return action
        target = str(args.get("target", ""))
        if "target" in t.params and not self.scope.contains(target):
            return None
        # Keep only args this tool actually declares — a weak model often adds junk params
        # (e.g. nmap_scan with a 'scripts' key) that would reach build() and break it.
        args = {k: v for k, v in args.items() if k in t.params}
        sig = f"llm:{tool}:{sorted(args.items())}"
        if self._seen(sig):
            return None
        return self._mk(tool, args, (obj.get("rationale") or "LLM-suggested step")[:200], source="llm")

    def _mk(self, tool, args, rationale, source="rule") -> dict:
        t = TOOLS[tool]
        return {
            "tool": tool, "args": args, "tier": t.tier,
            "target": str(args.get("target", args.get("query", ""))),
            "rationale": rationale, "source": source, "phase": playbooks.phase_of(tool),
        }
