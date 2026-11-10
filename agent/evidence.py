"""Evidence layer: turn raw tool output into FACTS the agent can reason over.

Before this existed the agent reduced output to counts ("Nikto flagged 30 issues") and
forgot the rest — so it never learned that enum4linux printed "Samba 2.2.1a" or that nikto
said mod_ssl was remotely exploitable. Every action's output now goes through `extract()`:

  facts  — typed, deduplicated, attributed to a port:
           version / vuln_hint / path / user / share / os / anon / tech / form / title
  digest — the handful of output lines that actually matter, kept with the action so the
           LLM (and the operator) read real evidence instead of a title.

Extraction is deterministic (regex), on purpose: a small local model is a poor summariser
and loses exactly the details that decide which exploit fits.
"""

from __future__ import annotations

import json
import re

from .parsers.nmap import parse_nmap_xml

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_V = r"(\d+(?:\.\d+)+[a-z]?\d*(?:p\d+|rc\d+)?)"     # 2.2.1a, 2.9p2, 0.9.6b, 3.0.25rc3

# Component banners: (key, regex with the version in group 1). Order matters only for
# readability; every pattern is tried on every text.
_COMPONENTS = [
    ("samba", rf"Samba (?:smbd )?{_V}"),
    ("mod_ssl", rf"mod_ssl/{_V}"),
    ("openssl", rf"OpenSSL/{_V}"),
    ("apache", rf"Apache(?: httpd)?[/ ]{_V}"),
    ("openssh", rf"OpenSSH[_ ]{_V}"),
    ("php", rf"PHP/{_V}"),
    ("vsftpd", rf"vsftpd {_V}"),
    ("proftpd", rf"ProFTPD {_V}"),
    ("pure-ftpd", rf"Pure-FTPd {_V}"),
    ("nginx", rf"nginx[/ ]{_V}"),
    ("iis", rf"(?:Microsoft-)?IIS(?: httpd)?[/ ]{_V}"),
    ("tomcat", rf"Tomcat(?:/Coyote JSP engine)?[/ ]{_V}"),
    ("jetty", rf"Jetty[(/ ]{_V}"),
    ("mysql", rf"MySQL {_V}"),
    ("postgresql", rf"PostgreSQL(?: DB)? {_V}"),
    ("wordpress", rf"WordPress[ \[]{_V}"),
    ("drupal", rf"Drupal[ \[]{_V}"),
    ("joomla", rf"Joomla!?[ \[]{_V}"),
    ("jenkins", rf"Jenkins[ \[/]{_V}"),
    ("webmin", rf"(?:MiniServ|Webmin(?: httpd)?)[/ ]{_V}"),
    ("exim", rf"Exim (?:smtpd )?{_V}"),
    ("postfix", rf"Postfix {_V}"),
    ("sendmail", rf"Sendmail {_V}"),
    ("dovecot", rf"Dovecot {_V}"),
    ("unrealircd", rf"Unreal(?:IRCd)?[- ]?{_V}"),
    ("distcc", rf"distccd? v?{_V}"),
    ("werkzeug", rf"Werkzeug(?: httpd)?[/ ]{_V}"),
    ("phpmyadmin", rf"phpMyAdmin[ /\[]{_V}"),
    ("bind", rf"(?:ISC )?BIND {_V}"),
    ("webalizer", rf"Webalizer(?: Version)? {_V}"),
    ("express", rf"Express[/ ]{_V}"),
    ("elasticsearch", rf"Elasticsearch(?: REST API)? {_V}"),
    ("redis", rf"Redis(?: key-value store)? {_V}"),
    ("openbsd-ftpd", rf"OpenBSD ftpd {_V}"),
    ("cups", rf"CUPS[/ ]{_V}"),
    ("squid", rf"Squid(?: http proxy)?[/ ]{_V}"),
]
_COMPONENTS = [(k, re.compile(p, re.I)) for k, p in _COMPONENTS]

# Products nmap names without a version we can still key a search on.
_PRODUCT_KEYS = ("samba", "proftpd", "vsftpd", "unrealircd", "distcc", "tomcat", "jboss",
                 "drupal", "joomla", "wordpress", "webmin", "jenkins", "exim", "rmiregistry",
                 "elasticsearch", "struts", "phpmyadmin", "weblogic", "coldfusion", "nostromo")

_HINT = re.compile(
    r"vulnerab|buffer overflow|remote (?:code|command) exec|\bRCE\b|backdoor|CVE-\d{4}-\d+|"
    r"remote shell|arbitrary (?:file|code|command)|sql injection|directory traversal|"
    r"default (?:password|credential)|anonymous (?:ftp )?login allowed|State: (?:LIKELY )?VULNERABLE|"
    r"directory (?:listing|indexing)|phpinfo\(\)|world.writ|password (?:in|found)|"
    r"allows? (?:anonymous|unauthenticated)", re.I)
_HINT_NOISE = re.compile(
    r"not vulnerable|NOT VULNERABLE|x-frame-options|x-content-type|x-xss|anti-clickjacking|"
    r"ETag|strict-transport|content-security-policy|Could not negotiate|output=\"false", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d+", re.I)

_OS = [("linux", re.compile(r"\bLinux\b|Red-?Hat|Debian|Ubuntu|CentOS|Fedora|\bUnix\b", re.I)),
       ("windows", re.compile(r"\bWindows\b|Microsoft-IIS|Win32|Win64", re.I))]

_FFUF_LINE = re.compile(r"^(\S+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+)", re.M)
_BINARY_EXT = re.compile(r"\.(png|jpe?g|gif|ico|css|js|woff2?|ttf|svg|mp4|pdf|zip|gz)$", re.I)


def _fact(kind, key, value, port=None, conf=0.7, detail="") -> dict:
    return {"kind": kind, "key": str(key)[:60], "value": str(value)[:240],
            "port": port, "conf": conf, "detail": str(detail)[:300]}


def components(text: str) -> list[tuple[str, str]]:
    """(component, version) pairs named in a banner / output, deduplicated, in order."""
    out, seen = [], set()
    for key, rx in _COMPONENTS:
        for m in rx.finditer(text or ""):
            pair = (key, m.group(1).rstrip("."))
            if pair not in seen:
                seen.add(pair)
                out.append(pair)
    return out


def product_key(text: str) -> str | None:
    """A searchable product keyword in a banner that carries no version."""
    low = (text or "").lower()
    return next((k for k in _PRODUCT_KEYS if k in low), None)


def _versions(text, port, conf=0.8) -> list[dict]:
    return [_fact("version", k, v, port, conf) for k, v in components(text)]


def _os(text, port=None) -> list[dict]:
    return [_fact("os", name, name, port, 0.6) for name, rx in _OS if rx.search(text or "")][:1]


def _hints(text, port, source) -> list[dict]:
    out, seen = [], set()
    for raw in (text or "").splitlines():
        ln = " ".join(_ANSI.sub("", raw).split())
        if len(ln) < 12 or not _HINT.search(ln) or _HINT_NOISE.search(ln):
            continue
        ln = re.sub(r"^[+\-|*\s]+(?:\[\d+\]\s*)?", "", ln)[:230]
        if ln.lower() in seen:
            continue
        seen.add(ln.lower())
        cve = _CVE.search(ln)
        comp = components(ln)
        key = cve.group(0).upper() if cve else (comp[0][0] if comp else source)
        strong = bool(re.search(r"remote (?:shell|code|command)|buffer overflow|backdoor|"
                                r"State: VULNERABLE|\bRCE\b", ln, re.I))
        out.append(_fact("vuln_hint", key, ln, port, 0.6 if strong else 0.4, source))
    return out[:20]


def _digest(lines: list[str], limit=25) -> str:
    out, seen = [], set()
    for ln in lines:
        ln = " ".join(_ANSI.sub("", ln).split())[:200]
        if ln and ln not in seen:
            seen.add(ln)
            out.append(ln)
        if len(out) >= limit:
            break
    return "\n".join(out)


_SALIENT = re.compile(
    r"\[\+\]|vulnerab|version|login|password|allowed|denied|success|session \d+ opened|"
    r"uid=\d+|Status: (?:200|30\d|401|403)|CVE-|error|failed|refused|timed? ?out|"
    r"no session|not found|Disallow|<title>|Server:|X-Powered-By|Set-Cookie|Location:", re.I)


def _salient(text: str, limit=25) -> str:
    lines = [ln for ln in (text or "").splitlines() if _SALIENT.search(ln)
             and not re.match(r"\s*:: Progress", _ANSI.sub("", ln))]
    return _digest(lines or (text or "").splitlines()[-12:], limit)


# ---------------------------------------------------------------- per-tool extractors

def _x_nmap(args, out):
    facts, lines = [], []
    for h in parse_nmap_xml(out)["hosts"]:
        for p in h["ports"]:
            port = p["port"]
            banner = f"{p['product']} {p['version']}".strip()
            lines.append(f"{port}/{p['proto']} {p['name']} {banner}".strip())
            facts += _versions(banner, port, 0.8)
            facts += _os(banner, port)
            for s in p["scripts"]:
                body = s["output"]
                if not body:
                    continue
                first = " ".join(body.split())[:160]
                lines.append(f"  {s['id']}: {first}")
                facts += _versions(body, port, 0.7)
                facts += _hints("\n".join(f"{s['id']}: {x}" for x in body.splitlines()), port, s["id"])
                if s["id"] == "http-enum":
                    for m in re.finditer(r"^\s*(/\S*?):\s*(.*)$", body, re.M):
                        facts.append(_fact("path", m.group(1), m.group(1), port, 0.8, m.group(2)))
                if s["id"] == "ftp-anon" and "allowed" in body.lower():
                    facts.append(_fact("anon", "ftp", "anonymous FTP login allowed", port, 0.9))
                if s["id"] == "http-title":
                    facts.append(_fact("title", "http", first, port, 0.8))
                if s["id"] in ("nfs-showmount", "rpcinfo") and "nfs" in body.lower():
                    facts.append(_fact("tech", "nfs", "NFS exported/registered", port, 0.7))
                for u in re.findall(r"(?:^|\s)([A-Za-z0-9._-]+)\\([A-Za-z0-9._$-]+) \(RID", body):
                    facts.append(_fact("user", u[1], u[1], port, 0.8, "smb-enum-users"))
    return facts, _digest(lines, 40)


def _x_whatweb(args, out):
    port = args.get("port")
    facts = _versions(out, port, 0.8) + _os(out, port)
    for name, detail in re.findall(r"([A-Z][A-Za-z0-9_-]+)\[([^\]]*)\]", out):
        if name in ("Country", "IP", "HTTPServer", "Title", "Email"):
            if name == "Title":
                facts.append(_fact("title", "http", detail, port, 0.8))
            continue
        facts.append(_fact("tech", name.lower(), f"{name} {detail}".strip(), port, 0.7))
    return facts, _digest([out.strip()[:600]])


def _x_ffuf(args, out):
    port = args.get("port")
    # ffuf redraws its progress line with carriage returns; saved to a file the progress and
    # result lines mash together (":: Progress …mrtg  [Status: 301…"). Split on \r AND \n and
    # take the LAST token before "[Status:" so we get 'mrtg', not '::mrtg' or ':: Progress'.
    clean = _ANSI.sub("", out).replace("\r", "\n")
    facts, rows, seen = [], [], set()
    for m in re.finditer(r"(\S+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+)", clean):
        path = m.group(1).split("::")[-1].lstrip(":").strip()
        if not path or path.startswith(".ht") or path in seen or path.startswith("Progress"):
            continue
        seen.add(path)
        p = path if path.startswith("/") else "/" + path
        facts.append(_fact("path", p, p, port, 0.8, f"HTTP {m.group(2)}, {m.group(3)} bytes"))
        rows.append(f"{p}  [{m.group(2)}]  {m.group(3)}b")
    return facts[:60], _digest(rows, 30)


def _x_nikto(args, out):
    port = args.get("port")
    facts = _versions(out, port, 0.8) + _hints(out, port, "nikto") + _os(out, port)
    for m in re.finditer(r"^\+ (?:\[\d+\] )?(/[^\s:]+):\s*(.*)$", out, re.M):
        if m.group(1) != "/":
            facts.append(_fact("path", m.group(1), m.group(1), port, 0.7, m.group(2)[:160]))
    lines = [ln for ln in out.splitlines() if ln.startswith("+") and not _HINT_NOISE.search(ln)
             and "Target" not in ln and "Start Time" not in ln and "End Time" not in ln]
    return facts, _digest(lines, 25)


def _x_nuclei(args, out):
    port = args.get("port")
    facts = []
    for m in re.finditer(r"\[([^\]]+)\]\s+\[[^\]]+\]\s+\[(critical|high|medium)\]\s+(\S+)(.*)", out, re.I):
        facts.append(_fact("vuln_hint", m.group(1), f"nuclei [{m.group(2)}] {m.group(1)} {m.group(3)}",
                           port, 0.7 if m.group(2).lower() != "medium" else 0.5, "nuclei"))
    return facts + _versions(out, port, 0.7), _digest(out.splitlines(), 25)


def _x_smb(args, out):
    clean = _ANSI.sub("", out)
    port = args.get("port")
    facts = _versions(clean, port, 0.9) + _os(clean, port)
    m = re.search(r"^OS:\s*(.+)$", clean, re.M)
    if m:
        facts.append(_fact("os", "banner", m.group(1).strip(), port, 0.8))
    m = re.search(r"domain/workgroup name:\s*(\S+)", clean)
    if m:
        facts.append(_fact("tech", "workgroup", m.group(1), port, 0.8))
    if re.search(r"allows authentication via username '' and password ''|Anonymous login successful|"
                 r"null session", clean, re.I):
        facts.append(_fact("anon", "smb", "SMB null session allowed", port, 0.9))
    for u in set(re.findall(r"username:\s*(\S+)", clean) + re.findall(r"user:\[([^\]]+)\]", clean)):
        if u not in ("''", "''\"") and not u.startswith("'"):
            facts.append(_fact("user", u, u, port, 0.8, "smb"))
    for name, typ, comment in re.findall(r"^\s*([A-Za-z0-9$._-]+)\s+(Disk|IPC|Printer)\s*(.*)$", clean, re.M):
        facts.append(_fact("share", name, name, port, 0.9, f"{typ} {comment.strip()}"))
    lines = [ln for ln in clean.splitlines() if ln.startswith("[+]") or
             re.match(r"\s*(OS|Native LAN manager|Server type string|\S+\s+(Disk|IPC))", ln)]
    return facts, _digest(lines, 30)


def _x_http_get(args, out):
    port = args.get("port")
    head, _, body = out.partition("\r\n\r\n")
    if not body:
        head, _, body = out.partition("\n\n")
    facts = _versions(head, port, 0.85) + _hints(body[:6000], port, "page")
    path = args.get("path", "/")
    status = re.search(r"HTTP/\S+ (\d{3})", head)
    lines = [f"GET {path} -> {status.group(1) if status else '?'}"]
    lines += [ln for ln in head.splitlines() if re.match(r"(Server|X-Powered-By|Set-Cookie|Location|WWW-Authenticate):", ln, re.I)]
    t = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if t:
        lines.append("title: " + " ".join(t.group(1).split())[:120])
        facts.append(_fact("title", path, " ".join(t.group(1).split())[:120], port, 0.8))
    facts += _versions(body[:8000], port, 0.6)
    for m in re.finditer(r"^(?:Disallow|Allow):\s*(/\S*)", body, re.M | re.I):     # robots.txt
        if m.group(1) != "/":
            facts.append(_fact("path", m.group(1), m.group(1), port, 0.7, "robots.txt"))
    for href in re.findall(r"""(?:href|src|action)=["']([^"'#?]+)""", body[:20000], re.I)[:80]:
        if href.startswith(("http://", "https://", "//", "mailto:", "javascript:")) or _BINARY_EXT.search(href):
            continue
        p = href if href.startswith("/") else "/" + href.lstrip("./")
        facts.append(_fact("path", p, p, port, 0.6, f"linked from {path}"))
    for form in re.findall(r"<form[^>]*>.*?</form>", body[:40000], re.I | re.S)[:5]:
        action = re.search(r"""action=["']([^"']*)""", form, re.I)
        names = re.findall(r"""<input[^>]*name=["']([^"']+)""", form, re.I)
        is_login = bool(re.search(r"""type=["']password""", form, re.I))
        facts.append(_fact("form", (action.group(1) if action else path) or path,
                           ",".join(names)[:200], port, 0.8, "login form" if is_login else "form"))
        lines.append(f"form action={action.group(1) if action else path} inputs={','.join(names)[:120]}"
                     + (" (LOGIN)" if is_login else ""))
    if re.search(r"Index of /", body):
        facts.append(_fact("vuln_hint", "dirlist", f"Directory listing enabled at {path}", port, 0.5, "page"))
        lines.append("directory listing enabled")
    text = re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", body, flags=re.I | re.S))
    text = " ".join(text.split())
    if text:
        lines.append("text: " + text[:400])
    return facts, _digest(lines, 30)


def _x_searchsploit(args, out):
    try:
        rows = json.loads(out).get("RESULTS_EXPLOIT", [])
    except (json.JSONDecodeError, AttributeError):
        rows = []
    return [], _digest([f"EDB-{r.get('EDB-ID')} [{r.get('Type', '')}/{r.get('Platform', '')}] {r.get('Title', '')}"
                        for r in rows] or ["no public exploits matched"], 25)


def _x_msf_search(args, out):
    rows = [ln for ln in out.splitlines() if re.search(r"\bexploit/\S+", ln) and "target:" not in ln]
    return [], _digest(rows or ["no modules matched"], 30)


def _x_msf_info(args, out):
    """Parse `info` blocks into one fact per module carrying its affected-version text,
    platform, arch and targets — so the planner can score which module fits the target."""
    import json as _json
    from . import hypotheses
    facts, lines = [], []
    for mod, info in hypotheses.parse_msf_info(out).items():
        info = {**info, "description": (info.get("description") or "")[:400]}
        # Build the fact directly (NOT via _fact, which caps detail at 300 chars and would
        # truncate this JSON mid-string, making it unparseable and crashing the planner).
        facts.append({"kind": "exploit_info", "key": mod[:120], "value": info.get("name", mod)[:240],
                      "port": None, "conf": 1.0, "detail": _json.dumps(info)})
        lines.append(f"{mod}: {info.get('name', '')} [{info.get('platform', '')}/{info.get('arch', '')}]")
        if info.get("description"):
            lines.append("  " + info["description"][:160])
    return facts, _digest(lines or ["no module info"], 30)


def _x_generic(args, out):
    port = args.get("port")
    clean = _ANSI.sub("", out)
    return (_versions(clean, port, 0.6) + _hints(clean, port, "output") + _os(clean, port),
            _salient(clean))


def _x_nfs(args, out):
    port = args.get("port")
    facts = [_fact("share", m.group(1), m.group(1), port, 0.9, f"NFS export to {m.group(2)}")
             for m in re.finditer(r"^(/\S*)\s+(\S+)", out, re.M)]
    return facts, _digest(out.splitlines(), 15)


_EXTRACTORS = {
    "nmap_scan": _x_nmap, "nmap_nse": _x_nmap, "host_discovery": _x_nmap,
    "http_fingerprint": _x_whatweb, "http_dirs": _x_ffuf, "nikto": _x_nikto,
    "nuclei_scan": _x_nuclei, "smb_enum": _x_smb, "smb_shares": _x_smb, "smb_ls": _x_generic,
    "http_get": _x_http_get, "searchsploit": _x_searchsploit, "msf_search": _x_msf_search,
    "msf_info": _x_msf_info, "nfs_exports": _x_nfs,
}


def extract(tool: str, args: dict, output: str) -> tuple[list[dict], str]:
    """(facts, digest) for one tool run. Never raises — a bad parse yields a plain digest."""
    try:
        facts, digest = _EXTRACTORS.get(tool, _x_generic)(args or {}, output or "")
    except Exception:  # noqa: BLE001 — evidence extraction must never break a run
        facts, digest = [], _salient(output or "")
    seen, uniq = set(), []
    for f in facts:
        k = (f["kind"], f["key"].lower(), f["value"].lower(), f["port"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq, digest or _salient(output or "")
