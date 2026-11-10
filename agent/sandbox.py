"""Runs tool commands inside the Kali container — the one place commands execute.

Guarantees, in order, for every command:
  1. the binary is on the allowlist (no arbitrary programs),
  2. every IP mentioned in the arguments is in scope,
  3. no shell metacharacters (commands run argv-style, never through a shell),
  4. a hard timeout and captured output written to a per-run artifact file.

The container itself has no route to anything but in-scope IPs (see kali/firewall.sh),
so this is the second lock, not the only one.
"""

from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path
from typing import Callable

from . import config
from .scope import Scope, ScopeError, extract_ips

# Programs the agent is ever allowed to invoke. Anything else is refused here.
ALLOWED_BINARIES = {
    "nmap", "recon-nmap", "ffuf", "gobuster", "whatweb", "nikto",
    "smbclient", "enum4linux-ng", "nbtscan", "rpcclient",
    "nxc", "netexec", "crackmapexec",
    "dig", "host", "nslookup", "snmpwalk", "onesixtyone",
    "curl", "showmount", "ldapsearch", "searchsploit",
    "msf-run",      # wrapper that runs ONE vetted Metasploit module (see kali/msf-run.sh)
    "msf-search",   # read-only search of Metasploit's exploit modules (see kali/msf-search.sh)
    "msf-info",     # read-only `info` on specific modules — affected versions/platform (kali/msf-info.sh)
    "nuclei", "nuclei-scan",   # broad web/network vulnerability templates
    "cred-spray",   # test small sets of default/known credentials (see kali/cred-spray.sh)
}

# Characters that must never appear in an argument — they only matter to a shell,
# and we never use a shell, so their presence means something is trying to inject.
_SHELL_META = set(";|&$`><\n\\")


class SandboxError(Exception):
    pass


def validate_argv(scope: Scope, argv: list[str]) -> None:
    """The command safety gate, usable without a Sandbox instance.

    Raises SandboxError or ScopeError unless `argv` is safe to run: a non-empty
    command whose program is on the allowlist, with no shell metacharacters and
    every IP it mentions in scope. The restricted-shell tool and the planner both
    call this to pre-check a command before it is ever proposed or executed.
    """
    if not argv:
        raise SandboxError("empty command")
    binary = Path(argv[0]).name
    if binary not in ALLOWED_BINARIES:
        raise SandboxError(f"binary {binary!r} is not on the allowlist")
    for arg in argv:
        if any(c in _SHELL_META for c in arg):
            raise SandboxError(f"argument {arg!r} contains shell metacharacters")
    # Any IP that appears anywhere in the command must be in scope.
    for arg in argv:
        for ip in extract_ips(arg):
            if not scope.contains(ip):
                raise ScopeError(f"command targets {ip!r}, which is out of scope")


class Sandbox:
    def __init__(self, scope: Scope, run_id: int):
        self.scope = scope
        self.run_id = run_id
        self.run_dir = config.RUNS_DIR / str(run_id)
        self.run_dir.mkdir(parents=True, exist_ok=True)

    def _validate(self, argv: list[str]) -> None:
        validate_argv(self.scope, argv)

    def run(self, argv: list[str], action_id: int, timeout: int | None = None,
            on_output: "Callable[[str], None] | None" = None) -> dict:
        """Validate then execute `argv` inside the container, streaming output line by line.

        `on_output(line)` is called for each line as it arrives, so the UI can show the
        tool running live. The full output is still written to the artifact file and
        returned. Returns status + artifact path + output + elapsed.
        """
        self._validate(argv)
        timeout = timeout or config.TOOL_TIMEOUT_S
        artifact = self.run_dir / f"action-{action_id}-{Path(argv[0]).name}.txt"

        docker_cmd = [
            "docker", "exec", config.KALI_CONTAINER,
            "timeout", "--signal=KILL", str(timeout), *argv,
        ]
        started = time.time()
        lines: list[str] = []
        timed_out = {"v": False}
        proc = subprocess.Popen(
            docker_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )

        def _kill():
            timed_out["v"] = True
            try:
                proc.kill()
            except Exception:
                pass

        guard = threading.Timer(timeout + 15, _kill)  # outer guard if `timeout` itself wedges
        guard.start()
        try:
            for line in proc.stdout:            # blocks until each line (or EOF)
                lines.append(line)
                if on_output is not None:
                    on_output(line.rstrip("\n"))
            proc.wait()
        finally:
            guard.cancel()

        out = "".join(lines)
        rc = proc.returncode
        status = ("timeout" if timed_out["v"] or rc == 137
                  else "done" if rc == 0 else "error")
        artifact.write_text(out)
        return {
            "status": status,
            "artifact": str(artifact),
            "output": out,
            "elapsed": round(time.time() - started, 1),
        }
