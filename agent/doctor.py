"""Command doctor: when a tool errors, fix the command and try again.

The agent kept writing commands that failed on the box in front of it — nikto against an old
mod_ssl handshake, smbclient refusing the SMBv1 server, curl rejecting a legacy cipher. A
human notices the error and adjusts. This module does the same deterministically: it reads
the failed command + its output and returns a repaired argv (or None). The planner proposes
the repair as the next step, bounded so it can't loop.

Everything here still goes through the sandbox (allowlist + scope + no metacharacters); a
repair only tweaks flags/args, it never changes the target or the binary.
"""

from __future__ import annotations

import re

# (binary, error-pattern, how-to-fix). `fix(argv)` returns a NEW argv or None.
_RULES: list[tuple[str, re.Pattern, object]] = []


def _rule(binary, pattern):
    def deco(fn):
        _RULES.append((binary, re.compile(pattern, re.I), fn))
        return fn
    return deco


def _has(argv, *opts):
    return any(o in argv for o in opts)


@_rule("smbclient", r"protocol negotiation failed|NT_STATUS_CONNECTION_(RESET|DISCONNECTED)|"
                    r"SMB1 disabled|Server (?:does not support|requires)")
def _smb_legacy(argv, out):
    # Old Samba speaks only SMB1; force the minimum protocol down.
    if _has(argv, "--option=client min protocol=NT1"):
        return None
    i = 1
    return argv[:i] + ["--option=client min protocol=NT1"] + argv[i:]


@_rule("nikto", r"Unable to connect|ERROR: Connection|SSL negotiation|handshake")
def _nikto_ssl(argv, out):
    # Connect failed on a plain-HTTP guess against an HTTPS port (or vice-versa): flip scheme.
    for i, a in enumerate(argv):
        if a.startswith("http://"):
            return argv[:i] + [a.replace("http://", "https://", 1)] + argv[i + 1:]
        if a.startswith("https://") and ":80" in a:
            return argv[:i] + [a.replace("https://", "http://", 1)] + argv[i + 1:]
    return None


@_rule("curl", r"SSL_ERROR|sslv3 alert|handshake failure|no cipher|unsafe legacy|"
               r"wrong version number|alert handshake")
def _curl_legacy(argv, out):
    if _has(argv, "--ciphers"):
        return None
    i = 1
    return argv[:i] + ["--tls-max", "1.0", "--ciphers", "DEFAULT@SECLEVEL=0"] + argv[i:]


@_rule("curl", r"Failed to connect.*443|Connection refused")
def _curl_scheme(argv, out):
    for i, a in enumerate(argv):
        if a.startswith("https://") and ":80" in a:
            return argv[:i] + [a.replace("https://", "http://", 1)] + argv[i + 1:]
        if a.startswith("http://") and ":443" in a:
            return argv[:i] + [a.replace("http://", "https://", 1)] + argv[i + 1:]
    return None


@_rule("ffuf", r"unexpected EOF|tls: |handshake|x509|certificate")
def _ffuf_scheme(argv, out):
    for i, a in enumerate(argv):
        if a.startswith("http://") and "FUZZ" in a:
            return argv[:i] + [a.replace("http://", "https://", 1)] + argv[i + 1:]
    return None


# Concrete failure signatures in a tool's output. Deliberately NOT "empty output" — several
# tools (cred_spray, searchsploit) are legitimately empty when they find nothing, and marking
# those failed would send the engine chasing a non-problem.
_FAILED = re.compile(
    r"usage:|unknown (?:option|command|argument)|invalid (?:option|argument)|unrecognized argument|"
    r"command not found|no such file|unable to connect|connection refused|"
    r"could not (?:resolve|connect)|name or service not known|syntax error|"
    r"\bfatal\b|panic:|Traceback \(most recent", re.I)


def looks_failed(output: str, elapsed: float = 0) -> bool:
    """True when a step that exited 0 actually failed (a usage/syntax message, or it could not
    reach the target). Used so the engine records it as failed and tries a repair, instead of
    filing a broken run as a clean 'done' (runs 22–25 did exactly that)."""
    return bool(_FAILED.search(output or ""))


def repair(argv: list[str], output: str) -> list[str] | None:
    """A repaired argv for a failed command, or None if we have no known fix. The binary is
    matched on its basename so a wrapper path still routes to its rule."""
    if not argv:
        return None
    binary = argv[0].rsplit("/", 1)[-1]
    for b, pat, fn in _RULES:
        if b == binary and pat.search(output or ""):
            fixed = fn(argv, output or "")
            if fixed and fixed != argv:
                return fixed
    return None


# Short per-tool usage cards, handed to the LLM when it must repair a command we have no
# deterministic rule for (kept tiny — a weak model drowns in long help text).
USAGE = {
    "nmap": "nmap -Pn -sV --script <scripts> -p <port> -oX - <ip>",
    "smbclient": "smbclient -N -L //<ip>/  | smbclient -N //<ip>/<share> -c 'ls'  "
                 "(add --option='client min protocol=NT1' for old servers)",
    "curl": "curl -s -k -i -m 15 <url>  (add --tls-max 1.0 --ciphers DEFAULT@SECLEVEL=0 for legacy TLS)",
    "enum4linux-ng": "enum4linux-ng -A <ip>",
    "showmount": "showmount -e <ip>",
    "dig": "dig axfr <zone> @<ip>",
    "nikto": "nikto -host <url> -nointeractive -maxtime 120s",
    "ffuf": "ffuf -w <wordlist> -u <url>/FUZZ -mc 200,301,302,401,403",
}


def usage_card(binary: str) -> str:
    return USAGE.get(binary.rsplit("/", 1)[-1], "")
