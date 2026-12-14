"""Phase 4 — provider profiles and the remote-data gate. No network: we don't call a model,
we check which profile is chosen and that a remote one is refused unless the scope allows it.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import config, llm as llm_mod  # noqa: E402
from agent.scope import Scope  # noqa: E402


def _scope(tmp_path, body):
    p = tmp_path / "s.yaml"
    p.write_text("engagement: t\nauthorized_by: t\ntargets: [10.10.10.0/24]\nautonomy: medium\n" + body)
    return Scope.load(p)


def test_local_profile_sets_reasoning_control():
    lo = llm_mod.LLM(profile="local")
    assert lo.remote is False
    assert lo.extra.get("reasoning_effort") == "none"   # the fix for empty-content reasoning models


def test_remote_profile_is_remote():
    orp = llm_mod.LLM(profile="openrouter")
    assert orp.remote is True
    assert orp.base_url.startswith("https://openrouter.ai")


def test_scope_allow_remote_defaults_off(tmp_path):
    s = _scope(tmp_path, "")
    assert s.allow_remote_llm is False
    s2 = _scope(tmp_path, "llm: {allow_remote: true}\n")
    assert s2.allow_remote_llm is True


def test_build_llm_blocks_remote_without_permission(tmp_path, monkeypatch):
    # Force the default profile to a remote one, then confirm build_llm refuses it and falls
    # back to local when the scope hasn't opted in. We stub availability so no network is hit.
    monkeypatch.setitem(config.LLM_PROFILES, "openrouter",
                        {**config.LLM_PROFILES["openrouter"], "api_key": "x"})
    monkeypatch.setattr(config, "LLM_PROFILE", "openrouter")
    monkeypatch.setattr(llm_mod.LLM, "available", lambda self: True)

    s = _scope(tmp_path, "")                       # allow_remote off
    built, note = llm_mod.build_llm(s)
    assert built is not None and built.remote is False and built.profile == "local"
    assert "blocked" in note.lower()


def test_build_llm_allows_remote_when_permitted(tmp_path, monkeypatch):
    monkeypatch.setitem(config.LLM_PROFILES, "openrouter",
                        {**config.LLM_PROFILES["openrouter"], "api_key": "x"})
    monkeypatch.setattr(config, "LLM_PROFILE", "openrouter")
    monkeypatch.setattr(llm_mod.LLM, "available", lambda self: True)

    s = _scope(tmp_path, "llm: {allow_remote: true}\n")
    built, note = llm_mod.build_llm(s)
    assert built is not None and built.remote is True and built.profile == "openrouter"


def test_hybrid_builds_worker_and_strategist(tmp_path, monkeypatch):
    # fix: hybrid = fast local worker + strong remote strategist, both built.
    monkeypatch.setitem(config.LLM_PROFILES, "openrouter",
                        {**config.LLM_PROFILES["openrouter"], "api_key": "x", "model": "claude-strong"})
    monkeypatch.setattr(llm_mod.LLM, "available", lambda self: True)
    s = _scope(tmp_path, "llm: {profile: local, hybrid: true, allow_remote: true}\n")
    worker, strong, note = llm_mod.build_brains(s)
    assert worker is not None and worker.remote is False          # local worker
    assert strong is not None and strong.model == "claude-strong"  # remote strategist
    assert "hybrid" in note


def test_hybrid_without_permission_has_no_strategist(tmp_path, monkeypatch):
    monkeypatch.setitem(config.LLM_PROFILES, "openrouter",
                        {**config.LLM_PROFILES["openrouter"], "api_key": "x", "model": "claude-strong"})
    monkeypatch.setattr(llm_mod.LLM, "available", lambda self: True)
    s = _scope(tmp_path, "llm: {profile: local, hybrid: true}\n")   # allow_remote off
    worker, strong, note = llm_mod.build_brains(s)
    assert strong is None and "blocked" in note


def test_trace_hook_fires():
    captured = {}
    lo = llm_mod.LLM(profile="local")
    lo.on_call = lambda info: captured.update(info)
    lo._trace("next-move", 1.2, {"prompt_tokens": 10, "completion_tokens": 5}, ok=True)
    assert captured["purpose"] == "next-move" and captured["completion_tokens"] == 5


if __name__ == "__main__":
    import tempfile, traceback, types
    tmp = Path(tempfile.mkdtemp())

    class _MP:   # tiny monkeypatch stand-in for the __main__ runner
        def __init__(self): self._undo = []
        def setattr(self, obj, name, val):
            old = getattr(obj, name); self._undo.append((obj, name, old)); setattr(obj, name, val)
        def setitem(self, d, k, v):
            old = d.get(k); self._undo.append((d, k, old, True)); d[k] = v
        def undo(self):
            for u in reversed(self._undo):
                if len(u) == 3:
                    setattr(u[0], u[1], u[2])
                else:
                    u[0][u[1]] = u[2]
            self._undo.clear()

    fns = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for name, fn in fns:
        mp = _MP()
        try:
            argc = fn.__code__.co_argcount
            kw = {}
            if "tmp_path" in fn.__code__.co_varnames[:argc]:
                kw["tmp_path"] = Path(tempfile.mkdtemp())
            if "monkeypatch" in fn.__code__.co_varnames[:argc]:
                kw["monkeypatch"] = mp
            fn(**kw)
            print(f"  PASS {name}"); passed += 1
        except Exception:
            print(f"  FAIL {name}"); traceback.print_exc()
        finally:
            mp.undo()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
