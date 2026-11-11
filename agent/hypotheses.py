"""Exploit reasoning: does this exploit actually FIT what we found, and what went wrong?

The old agent took the first 'excellent' Metasploit module whose path matched a keyword —
so against Samba 2.2.1a it fired usermap_script (a 3.0.20 bug), failed once, and gave up.
A pentester reads the module info, checks the affected versions against the target, tries
the best fit first, and when it fails works out why and tries the next thing. This module
is that judgement, as plain deterministic functions:

  version_fit()      — is the target version inside the range a module/exploit title claims?
  parse_msf_search() — every relevant module from `search`, with its title
  parse_msf_info()   — platform / arch / targets / description from `info`
  score_module()     — fit first, Metasploit rank second
  payload_ladder()   — payloads worth trying for a platform/arch, most reliable first
  classify_failure() — why an attempt did not produce a session
"""

from __future__ import annotations

import re

_V = r"\d+(?:\.\d+)+[a-z]?\d*(?:p\d+|rc\d+)?"
_RANKW = {"excellent": 1.0, "great": 0.9, "good": 0.8, "normal": 0.6, "average": 0.5,
          "low": 0.3, "manual": 0.2, "curated": 1.0}

# Component keys whose Metasploit search is too broad to be useful on its own; for these
# we rely on the version-specific Exploit-DB search instead.
BROAD = {"apache", "openssl", "php", "nginx", "iis", "mysql", "openssh", "python", "postgresql",
         "bind", "express", "jetty", "postfix", "sendmail", "dovecot"}


def vtuple(v: str) -> tuple:
    """'2.2.1a' -> ((0,2),(0,2),(0,1),(1,'a')) — numbers before letters, comparable."""
    return tuple((0, int(t)) if t.isdigit() else (1, t) for t in re.findall(r"\d+|[a-z]+", (v or "").lower()))


def _cmp(a: str, b: str) -> int:
    ta, tb = vtuple(a), vtuple(b)
    return (ta > tb) - (ta < tb)


def _windows(text: str, key: str, width: int = 90) -> list[str]:
    """The text right after each mention of the component — where its versions are stated."""
    low = text.lower()
    k = key.lower().replace("_", "[ _-]?")
    return [text[m.end():m.end() + width] for m in re.finditer(k, low)]


def version_fit(text: str, key: str, version: str) -> float | None:
    """1.0 = target version is inside a stated two-sided range; 0.85 = satisfies a one-sided
    bound or exact/prefix mention; 0.0 = versions are stated and the target is outside all of
    them; None = the text states no version for this component (can't tell)."""
    if not version or not text:
        return None
    text = " ".join(text.split())
    wins = _windows(text, key)
    scopes = wins or [text]
    best, stated = None, False

    def hit(score):
        nonlocal best
        best = max(best or 0.0, score)

    for w in scopes:
        used: list[tuple[int, int]] = []
        for m in re.finditer(rf"({_V})\s*(?:-|–|to|through|thru|<=?|until)\s*({_V})", w, re.I):
            stated = True
            used.append(m.span())
            if _cmp(m.group(1), version) <= 0 and _cmp(version, m.group(2)) <= 0:
                hit(1.0)
        for m in re.finditer(rf"(\d+(?:\.\d+)*)\.x", w, re.I):
            stated = True
            used.append(m.span())
            if version.startswith(m.group(1) + ".") or version == m.group(1):
                hit(1.0)
        for m in re.finditer(rf"(?:<=?|before|prior to|below|up to|older than|earlier than)\s*({_V})", w, re.I):
            if any(a <= m.start(1) < b for a, b in used):
                continue
            stated = True
            used.append(m.span())
            if _cmp(version, m.group(1)) <= 0:
                hit(0.85)
        for m in re.finditer(rf"({_V})\s+(?:and|or)\s+(?:lower|earlier|below|prior|older)", w, re.I):
            if any(a <= m.start(1) < b for a, b in used):
                continue
            stated = True
            used.append(m.span())
            if _cmp(version, m.group(1)) <= 0:
                hit(0.85)
        if wins:        # bare mentions only count right next to the component name
            for m in re.finditer(_V, w):
                if any(a <= m.start() < b for a, b in used):
                    continue
                stated = True
                mv = m.group(0)
                if (_cmp(mv, version) == 0 or version.startswith(mv + ".")
                        or re.fullmatch(re.escape(mv) + r"[a-z]\d*", version)):
                    hit(0.85)
    if best:
        return best
    return 0.0 if stated else None


# ---------------------------------------------------------------- Metasploit parsing

_SEARCH_ROW = re.compile(
    r"^\s*\d+\s+(exploit/\S+)\s+(\d{4}-\d{2}-\d{2})?\s*(excellent|great|good|normal|average|low|manual)\s+"
    r"(Yes|No)\s+(.*)$", re.I | re.M)


def _mentions(key: str, text: str) -> bool:
    k = re.escape(key.lower())
    return bool(re.search(rf"(?<![a-z]){k}(?![a-z])", text.lower()))


def parse_msf_search(output: str, key: str | None = None) -> list[dict]:
    """Every exploit module in a `search` result that is really about `key`."""
    if key is None:
        m = re.search(r"QUERY:\s*(.+)", output or "")
        key = m.group(1).split()[0] if m else ""
    mods, seen = [], set()
    for m in _SEARCH_ROW.finditer(output or ""):
        path, date, rank, check, title = m.group(1), m.group(2) or "", m.group(3).lower(), m.group(4), m.group(5).strip()
        if path in seen:
            continue
        if key and not (_mentions(key, path.replace("/", " ")) or _mentions(key, title)):
            continue
        seen.add(path)
        mods.append({"module": path, "date": date, "rank": rank, "check": check == "Yes", "title": title})
    return mods


def parse_msf_info(output: str) -> dict[str, dict]:
    """{module path: {name, platform, arch, rank, targets, description}} from `info` blocks."""
    out: dict[str, dict] = {}
    blocks = re.split(r"(?m)^(?=\s*Name: )", output or "")
    for b in blocks:
        mod = re.search(r"^\s*Module:\s*(\S+)", b, re.M)
        if not mod:
            continue

        def field(name):
            # [ \t]* (not \s*) so an empty field like "Arch: \n" doesn't swallow the next line.
            m = re.search(rf"^[ \t]*{name}:[ \t]*(\S.*)$", b, re.M)
            return m.group(1).strip() if m else ""

        desc = re.search(r"^Description:\s*\n(.*?)(?=^\S|\Z)", b, re.M | re.S)
        tgt = re.search(r"^Available targets:\s*\n(.*?)(?=^\S|\Z)", b, re.M | re.S)
        targets = []
        if tgt:
            for ln in tgt.group(1).splitlines():
                m = re.match(r"\s*(?:=>)?\s*(\d+)\s+(.+)$", ln)
                if m:
                    targets.append(m.group(2).strip())
        out[mod.group(1)] = {
            "name": field("Name"), "platform": field("Platform").lower(), "arch": field("Arch").lower(),
            "rank": field("Rank").lower(), "targets": targets[:12],
            "description": " ".join(desc.group(1).split())[:900] if desc else "",
        }
    return out


_PLATFORM_OK = {"linux": {"linux", "unix", "multi"}, "windows": {"windows", "multi"}}


def platform_ok(module: str, os_name: str | None) -> bool:
    """False when the module is clearly for another OS than the target's."""
    parts = module.split("/")
    plat = parts[1] if len(parts) > 2 else ""
    allowed = _PLATFORM_OK.get((os_name or "").lower())
    if not allowed or not plat:
        return True
    known = {"linux", "unix", "multi", "windows", "osx", "solaris", "freebsd", "bsdi", "netware",
             "irix", "hpux", "aix", "android", "apple_ios", "openbsd", "bsd", "mainframe"}
    return plat in allowed or plat not in known


def score_module(mod: dict, key: str, version: str, info: dict | None = None) -> tuple[float, float | None, str]:
    """(score, fit, evidence sentence). Fit dominates; Metasploit's rank breaks ties."""
    text = mod.get("title", "")
    if info:
        text = f"{info.get('name', '')}. {' ; '.join(info.get('targets', []))}. {info.get('description', '')}"
    fit = version_fit(text, key, version)
    rw = _RANKW.get(mod.get("rank", ""), 0.5)
    if fit is None:
        why = (f"no affected-version statement for {key}" + ("" if version else " and target version unknown"))
        return round(0.40 + 0.2 * rw, 3), None, why
    if fit <= 0:
        return 0.02, 0.0, f"{key} {version} is outside the versions this exploit affects"
    return round(0.80 + 0.12 * fit + 0.08 * rw, 3), fit, f"{key} {version} is inside the affected versions"


def payload_ladder(platform: str, arch: str, reverse_ok: bool, module: str = "") -> list[str]:
    """Payloads worth trying, most reliable first. Plain command shells beat staged
    meterpreter on old lab boxes; bind works across NAT, reverse needs a route back."""
    platform, arch = (platform or "").lower(), (arch or "").lower()
    plat = module.split("/")[1] if module.count("/") >= 2 else ""

    def order(rev, bind):
        return [rev, bind] if reverse_ok else [bind, rev]

    if "cmd" in arch:
        return ["cmd/unix/bind_perl", "cmd/unix/reverse_netcat", "cmd/unix/bind_netcat"] if not reverse_ok \
            else ["cmd/unix/bind_perl", "cmd/unix/reverse_netcat", "cmd/unix/reverse"]
    if "java" in arch or "java" in platform:
        return ["java/meterpreter/bind_tcp", "java/shell_reverse_tcp"]
    if "php" in arch or "php" in platform:
        return order("php/reverse_perl", "php/bind_perl")
    if "windows" in platform or plat == "windows":
        return order("windows/shell_reverse_tcp", "windows/shell_bind_tcp") if "x64" not in arch \
            else order("windows/x64/shell_reverse_tcp", "windows/x64/shell_bind_tcp")
    if "linux" in platform or plat == "linux":
        return order("linux/x64/shell_reverse_tcp", "linux/x64/shell_bind_tcp") if arch == "x64" \
            else order("linux/x86/shell_reverse_tcp", "linux/x86/shell_bind_tcp")
    if plat in ("unix", "multi") or "unix" in platform:
        return ["cmd/unix/bind_perl", "cmd/unix/reverse_netcat"]
    return [""]


def classify_failure(output: str) -> str:
    """ok / bad_payload / unreachable / not_vulnerable / bad_module / no_session / unknown."""
    o = output or ""
    if re.search(r"session \d+ opened|Command shell session|Meterpreter session|uid=\d+", o, re.I):
        return "ok"
    if re.search(r"not a compatible payload|Invalid payload|is not a valid payload|payload.*not.*compatible", o, re.I):
        return "bad_payload"
    if re.search(r"Failed to load module|Unknown command: run|No module selected", o, re.I):
        return "bad_module"
    if re.search(r"ConnectionRefused|Connection refused|HostUnreachable|ConnectionTimeout|"
                 r"connection timed out|Rex::.*Timeout", o, re.I):
        return "unreachable"
    if re.search(r"not vulnerable|not exploitable|does not appear to be vulnerable|target is not", o, re.I):
        return "not_vulnerable"
    if re.search(r"no session was created", o, re.I):
        return "no_session"
    return "unknown"


_LOW_VALUE = re.compile(r"denial of service|\bdos\b|username enumeration|information disclosure|"
                        r"\bxss\b|cross.site|local privilege|\(poc\)", re.I)


def score_edb(row: dict, key: str, version: str) -> tuple[float, str] | None:
    """Score one searchsploit row as a manual lead, or None if it is not worth surfacing."""
    title = row.get("Title", "")
    typ = (row.get("Type") or "").lower()
    if typ not in ("remote", "webapps") or _LOW_VALUE.search(title):
        return None
    fit = version_fit(title, key, version)
    if fit:
        return round(0.55 + 0.2 * fit, 3), f"{key} {version} is inside the versions named in the exploit title"
    # These are MANUAL leads an operator reviews, so missing one costs more than an extra.
    # An exploit title naming the component and the target's major.minor (e.g. "mod_ssl 2.8.7"
    # for a 2.8.4 target — "and below" is implied but not written) is worth surfacing low.
    if version and _mentions(key, title):
        mm = ".".join(re.findall(r"\d+", version)[:2])
        if mm and re.search(rf"{re.escape(key)}[^\d]*{re.escape(mm)}\.", title, re.I):
            return 0.45, f"exploit names {key} {mm}.x; target is {version} (verify the exact range)"
    return None


def search_queries(key: str, version: str) -> list[str]:
    """Exploit-DB query forms, most specific first: 'samba 2.2.1a', 'samba 2.2', 'samba'."""
    key = key.replace("_", " ") if key != "mod_ssl" else key
    out = []
    if version:
        out.append(f"{key} {version}")
        nums = re.findall(r"\d+", version)
        if len(nums) >= 2:
            short = ".".join(nums[:2])
            if short != version:
                out.append(f"{key} {short}")
    else:
        out.append(key)
    return out
