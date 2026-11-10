"""Knowledge-base wiring tests. No network, no Docker, no real LLM.

Covers: a stored KB technique's tool is preferred during enumeration and threads its
knowledge_id; the research path stores *unverified* entries (via a monkeypatched fake
Research module, so nothing is imported or fetched); a suggested_tool that is not in
TOOLS is ignored; and the phantom-host fix drops -Pn only for discovered hosts.
"""

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.scope import Scope  # noqa: E402
from agent.store import Store  # noqa: E402
from agent.planner import Planner  # noqa: E402
from agent.tools.registry import TOOLS  # noqa: E402

SCOPE_YAML = """
engagement: kbtest
authorized_by: tester
targets: [10.10.10.5/32]
autonomy: low
research:
  enabled: true
  offline_only: false
"""


def _scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE_YAML)
    return Scope.load(p)


def _store(tmp_path):
    return Store(tmp_path / "kb.sqlite")


def _seed_host_service(store, run_id, ip="10.10.10.5", port=21, name="ftp", version=""):
    """Put one already-scanned host+service in the state map so the planner goes
    straight to enumeration (section 2) and never tries to scan."""
    host_id = store.upsert_host(run_id, ip)
    return store.upsert_service(host_id, port, "tcp", name=name, version=version)


def _drain(planner, limit=50):
    """Collect every action the planner proposes until it is done."""
    actions = []
    while len(actions) < limit:
        a = planner.next_action()
        if a is None:
            break
        actions.append(a)
    return actions


def _no_research(monkeypatch):
    """Make the lazy `from agent.research import Research` resolve to None."""
    monkeypatch.setitem(sys.modules, "agent.research", types.SimpleNamespace(Research=None))


def test_kb_tool_is_preferred_and_threads_id(tmp_path, monkeypatch):
    _no_research(monkeypatch)
    store = _store(tmp_path)
    run_id = store.start_run(_scope(tmp_path))
    # Seed an SMB service and learn smb_shares — a tool that FITS the family but isn't in the
    # default rule plan, so the KB-threaded instance is the one that runs. (The planner now
    # rejects KB tools that don't match the service family — no http on ssh, etc.)
    _seed_host_service(store, run_id, name="netbios-ssn", port=139)
    kid = store.add_knowledge("netbios-ssn", "", "list shares", "smb_shares", ["http://ex"],
                              status="unverified")

    planner = Planner(_scope(tmp_path), store, run_id)
    actions = _drain(planner)

    kb = [a for a in actions if a["tool"] == "smb_shares"]
    assert kb, "KB-suggested tool was not planned"
    assert kb[0]["knowledge_id"] == kid, "knowledge_id was not threaded onto the action"
    assert kb[0]["source"] == "kb"
    assert kb[0]["args"]["target"] == "10.10.10.5"


def test_research_path_stores_unverified(tmp_path, monkeypatch):
    # Empty KB + research on -> planner should consult a (fake) Research module and
    # persist what it returns as unverified entries, then use them.
    captured = {}

    class FakeResearch:
        def __init__(self, scope):
            captured["scope"] = scope

        def techniques(self, service, version=""):
            captured["args"] = (service, version)
            return [{"technique": "list shares", "suggested_tool": "smb_shares",
                     "sources": ["http://doc"]}]

    monkeypatch.setitem(sys.modules, "agent.research", types.SimpleNamespace(Research=FakeResearch))

    store = _store(tmp_path)
    run_id = store.start_run(_scope(tmp_path))
    _seed_host_service(store, run_id, name="netbios-ssn", port=139)
    assert store.knowledge_for("netbios-ssn") == []   # nothing learned yet

    planner = Planner(_scope(tmp_path), store, run_id)
    actions = _drain(planner)

    rows = store.knowledge_for("netbios-ssn")
    assert rows, "research result was not persisted"
    assert rows[0]["status"] == "unverified"
    assert rows[0]["suggested_tool"] == "smb_shares"
    assert captured["args"] == ("netbios-ssn", "")     # service/version only, no target IP
    assert any(a["tool"] == "smb_shares" and a.get("knowledge_id") for a in actions)


def test_research_skipped_when_offline_only(tmp_path, monkeypatch):
    called = {"n": 0}

    class FakeResearch:
        def __init__(self, scope):
            called["n"] += 1

        def techniques(self, service, version=""):
            called["n"] += 1
            return []

    monkeypatch.setitem(sys.modules, "agent.research", types.SimpleNamespace(Research=FakeResearch))

    scope = _scope(tmp_path)
    scope.research_offline_only = True        # offline-only -> research must not run
    store = _store(tmp_path)
    run_id = store.start_run(scope)
    _seed_host_service(store, run_id, name="ftp")

    Planner(scope, store, run_id).next_action()
    assert called["n"] == 0, "research ran despite research_offline_only"


def test_unknown_suggested_tool_is_ignored(tmp_path, monkeypatch):
    _no_research(monkeypatch)
    store = _store(tmp_path)
    run_id = store.start_run(_scope(tmp_path))
    _seed_host_service(store, run_id, name="ftp")
    store.add_knowledge("ftp", "", "run my cool exploit", "metasploit_pwn_everything",
                        ["http://ex"], status="unverified")

    planner = Planner(_scope(tmp_path), store, run_id)
    actions = _drain(planner)   # must not raise

    assert all(a["tool"] in TOOLS for a in actions)
    assert not any(a["tool"] == "metasploit_pwn_everything" for a in actions)


def test_outcome_feedback_verifies_entry(tmp_path):
    # record_outcome threading is exercised end-to-end via the Store contract the
    # engine relies on: two wins -> verified; repeated misses -> demoted.
    store = _store(tmp_path)
    kid = store.add_knowledge("smb", "", "null session", "smb_enum", [], status="unverified")
    store.record_outcome(kid, worked=True)
    store.record_outcome(kid, worked=True)
    assert store.knowledge_for("smb")[0]["status"] == "verified"

    kid2 = store.add_knowledge("http", "", "x", "http_dirs", [], status="unverified")
    for _ in range(4):
        store.record_outcome(kid2, worked=False)
    assert store.knowledge_for("http") == []   # demoted entries are filtered out


def test_nmap_scan_uses_two_phase_wrapper(tmp_path):
    # nmap_scan now runs the two-phase wrapper (fast port-find, then -sV -sC on open
    # ports). The wrapper (kali/recon-nmap.sh) bounds a dead/phantom host itself, so the
    # agent's argv is just the wrapper + target + port spec.
    argv = TOOLS["nmap_scan"].build({"target": "10.10.10.5"})
    assert argv[0] == "recon-nmap" and argv[1] == "10.10.10.5" and argv[2] == "top1000"
    assert TOOLS["nmap_scan"].build({"target": "10.10.10.5", "ports": "all"})[2] == "all"


# ---- tiny pytest-free runner (mirrors tests/test_core.py) ----

class _MonkeyPatch:
    def __init__(self):
        self._undo = []

    def setitem(self, dct, key, value):
        had = key in dct
        old = dct.get(key)
        self._undo.append(lambda: dct.__setitem__(key, old) if had else dct.pop(key, None))
        dct[key] = value

    def undo(self):
        for fn in reversed(self._undo):
            fn()


if __name__ == "__main__":
    import inspect
    import tempfile
    import traceback

    tmp_root = Path(tempfile.mkdtemp())
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    passed = 0
    for i, fn in enumerate(fns):
        params = inspect.signature(fn).parameters
        kwargs = {}
        mp = None
        if "tmp_path" in params:
            d = tmp_root / f"t{i}"
            d.mkdir(parents=True, exist_ok=True)
            kwargs["tmp_path"] = d
        if "monkeypatch" in params:
            mp = _MonkeyPatch()
            kwargs["monkeypatch"] = mp
        try:
            fn(**kwargs)
            print(f"  PASS {fn.__name__}")
            passed += 1
        except Exception:
            print(f"  FAIL {fn.__name__}")
            traceback.print_exc()
        finally:
            if mp is not None:
                mp.undo()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
