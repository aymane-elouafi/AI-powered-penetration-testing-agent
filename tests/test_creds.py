"""Credential store + reuse tests — no Docker, no network."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import creds  # noqa: E402
from agent.scope import Scope  # noqa: E402
from agent.store import Store  # noqa: E402
from agent.planner import Planner  # noqa: E402
from agent.tools.registry import _apply_cred_spray, ToolContext  # noqa: E402

SCOPE = "engagement: t\nauthorized_by: t\ntargets: [10.10.10.0/24]\nautonomy: high\nresearch: {enabled: false}\n"


def _scope(tmp):
    p = tmp / "s.yaml"; p.write_text(SCOPE); return Scope.load(p)


def test_proto_mapping():
    assert creds.proto_for("netbios-ssn", 139) == "smb"
    assert creds.proto_for("ssh", 22) == "ssh"
    assert creds.proto_for("", 3306) == "mysql"        # by port
    assert creds.proto_for("telnet", 23) is None       # not an nxc proto we test


def test_candidates_reuse_and_safety():
    found = [("bob", "secret1"), ("evil", "a;rm -rf")]   # second has a shell metachar
    c = creds.candidates("ssh", found)
    assert ("bob", "secret1") in c                      # reused across services
    assert all(";" not in u + p for u, p in c)          # metachar pair dropped


def test_apply_cred_spray_parses_and_stores():
    class _S:
        def __init__(self): self.added = []
        def add_cred(self, *a): self.added.append(a)
    s = _S()
    ctx = ToolContext(store=s, run_id=1, host_id=1, service_id=1)
    out = ("SSH   10.10.10.5  22   t   [-] root:wrong\n"
           "SSH   10.10.10.5  22   t   [+] msfadmin:msfadmin\n"
           "SMB   10.10.10.5  445  H   [+] WORKGROUP\\admin:password (Pwn3d!)")
    f = _apply_cred_spray(out, ctx)[0]
    assert f["kind"] == "credential" and f["severity"] == "critical"   # Pwn3d -> critical
    assert len(s.added) == 2                                            # both valid creds stored


def test_planner_proposes_cred_spray_for_ssh(tmp_path):
    store = Store(tmp_path / "db.sqlite")
    scope = _scope(tmp_path)
    run_id = store.start_run(scope)
    hid = store.upsert_host(run_id, "10.10.10.5")
    store.upsert_service(hid, 22, "tcp", "ssh", "OpenSSH", "7.2")   # no exploit -> cred path wins
    p = Planner(scope, store, run_id, llm=None)
    p._seen("discover:10.10.10.0/24"); p._seen("scan:10.10.10.5")
    acts = [p.next_action() for _ in range(6)]
    store.close()
    cred = next((a for a in acts if a and a["tool"] == "cred_spray"), None)
    assert cred is not None and cred["args"]["proto"] == "ssh"


if __name__ == "__main__":
    import tempfile, traceback
    tmp = Path(tempfile.mkdtemp())
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn(tmp) if fn.__code__.co_argcount else fn()
            print(f"  PASS {fn.__name__}"); passed += 1
        except Exception:
            print(f"  FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
