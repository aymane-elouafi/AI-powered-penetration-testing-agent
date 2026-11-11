"""End-to-end Engine test — the one the 79 unit tests never were.

Every other planner test seeds the state by hand, which skips exactly the plumbing that
broke in runs 22–25 (the exploit never firing, the retry never retrying, cred_spray running
before enumeration). This drives the REAL Engine.run() loop with a fake sandbox that replays
run 25's recorded tool outputs, and a synthetic exploit result (reverse → no session, bind →
root shell) so the retry ladder is exercised. No Docker, no Metasploit, no network.
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import agent.engine as engine_mod  # noqa: E402
from agent.engine import Engine  # noqa: E402
from agent.scope import Scope  # noqa: E402
from agent.store import Store  # noqa: E402

FX = Path(__file__).resolve().parent / "fixtures" / "run25"

NO_SESSION = ("[msf-run] module=... payload=reverse\n"
              "[*] Started reverse TCP handler\n"
              "[-] Exploit completed, but no session was created.\n")
ROOT_SHELL = ("[msf-run] module=... payload=bind\n"
              "[*] Command shell session 1 opened (10.0.0.1 -> 172.16.148.152:4460)\n"
              "uid=0(root) gid=0(root)\n"
              "Linux kioptrix.level1 2.4.7-10 i686\n"
              "===SUDO===\n===FLAGS===\n===SUID===\n")


class FakeSandbox:
    """Returns recorded/synthetic output per binary; everything exits 0, like the real tools.
    The FIRST exploit attempt gets no session, the second lands a root shell — so the retry
    ladder has to actually climb a rung, which is the thing run 25 never did."""
    def __init__(self, scope, run_id):
        self.run_dir = Path(tempfile.mkdtemp())
        self.exploit_calls = 0

    def run(self, argv, action_id, timeout=None, on_output=None):
        out = self._output(argv[0].rsplit("/", 1)[-1], " ".join(argv), argv)
        if on_output:
            for ln in out.splitlines():
                on_output(ln)
        return {"status": "done", "artifact": "", "output": out, "elapsed": 1}

    def _output(self, binary, cmd, argv):
        if binary == "recon-nmap":
            return (FX / "recon-nmap.txt").read_text()
        if binary == "enum4linux-ng":
            return (FX / "enum4linux-ng.txt").read_text()
        if binary == "msf-search":
            return (FX / "msf-search-samba.txt").read_text() if "samba" in cmd \
                else "QUERY: " + " ".join(argv[1:]) + "\n[-] No results from search\n"
        if binary == "msf-info":
            return (FX / "msf-info.txt").read_text()
        if binary == "msf-run":
            self.exploit_calls += 1
            return ROOT_SHELL if self.exploit_calls >= 2 else NO_SESSION
        return ""   # whatweb/ffuf/nikto/nuclei/cred-spray/searchsploit/curl/nmap — benign


def _run(tmp_path):
    scope_yaml = ("engagement: t\nauthorized_by: t\ntargets: [172.16.148.152/32]\n"
                  "host_network: true\nautonomy: medium\nresearch: {enabled: false}\n"
                  "limits: {max_steps: 45, max_minutes: 30}\n")
    p = tmp_path / "s.yaml"
    p.write_text(scope_yaml)
    scope = Scope.load(p)
    store = Store(tmp_path / "db.sqlite")
    orig = engine_mod.Sandbox
    engine_mod.Sandbox = FakeSandbox
    try:
        eng = Engine(scope, store, llm=None)
        run_id = eng.run(approve_cb=lambda a: True, manage_container=False)
    finally:
        engine_mod.Sandbox = orig
    acts = [dict(a) for a in store.db.execute(
        "SELECT * FROM actions WHERE run_id=? ORDER BY step", (run_id,))]
    status = store.db.execute("SELECT status FROM runs WHERE id=?", (run_id,)).fetchone()[0]
    hyps = store.hypotheses(run_id)
    store.close()
    return status, acts, hyps


def test_engine_reaches_and_lands_the_exploit(tmp_path):
    status, acts, hyps = _run(tmp_path)
    tools = [a["tool"] for a in acts]
    assert status == "done", status

    exploits = [a for a in acts if a["tool"] == "msf_exploit"]
    assert exploits, f"no exploit was ever proposed; tools: {tools}"
    import json
    modules = {json.loads(a["args"])["module"] for a in exploits}
    assert "exploit/linux/samba/trans2open" in modules, modules

    # the retry ladder: a first (reverse) attempt that got no session, then a second attempt
    # with a DIFFERENT payload — this is what run 25 never did.
    payloads = [json.loads(a["args"]).get("payload", "") for a in exploits
                if json.loads(a["args"])["module"] == "exploit/linux/samba/trans2open"]
    assert len(payloads) >= 2, f"ladder did not retry; payloads tried: {payloads}"
    assert len(set(payloads)) >= 2, f"retried with the SAME payload: {payloads}"

    # a bind attempt lands a root shell -> confirmed hypothesis + exploit-confirmed finding
    assert any(h["status"] == "confirmed" for h in hyps), [h["status"] for h in hyps]


def test_credentials_are_tested_after_enumeration(tmp_path):
    _status, acts, _h = _run(tmp_path)
    tools = [a["tool"] for a in acts]
    assert "cred_spray" in tools and "smb_enum" in tools, tools
    assert tools.index("smb_enum") < tools.index("cred_spray"), \
        f"cred_spray ran before enumeration: {tools}"


if __name__ == "__main__":
    import traceback
    tmp = Path(tempfile.mkdtemp())
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn(Path(tempfile.mkdtemp()))
            print(f"  PASS {fn.__name__}"); passed += 1
        except Exception:
            print(f"  FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
