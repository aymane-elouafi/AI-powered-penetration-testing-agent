"""Restricted-shell tier tests — no Docker, no LLM, no network."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.scope import Scope, ScopeError  # noqa: E402
from agent.sandbox import validate_argv, SandboxError  # noqa: E402
from agent.tools.registry import TOOLS  # noqa: E402
from agent.planner import Planner  # noqa: E402

SCOPE_YAML = """
engagement: test
authorized_by: tester
targets: [10.10.10.0/24]
autonomy: high
"""


def _scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE_YAML)
    return Scope.load(p)


def test_shell_tier_always_needs_approval(tmp_path):
    s = _scope(tmp_path)                       # autonomy HIGH
    assert s.auto_allowed("low")
    assert s.auto_allowed("high")
    assert not s.auto_allowed("shell")         # never auto, even at high
    s.autonomy = "low"
    assert not s.auto_allowed("shell")


def test_run_command_builds_argv():
    argv = TOOLS["run_command"].build({"command": "smbclient -N -L //10.10.10.5"})
    assert argv == ["smbclient", "-N", "-L", "//10.10.10.5"]


def test_run_command_bad_shlex_raises():
    try:
        TOOLS["run_command"].build({"command": 'nmap "unterminated'}); assert False
    except SandboxError:
        pass


def test_validate_blocks_disallowed_binary(tmp_path):
    s = _scope(tmp_path)
    try:
        validate_argv(s, ["bash", "-c", "id"]); assert False
    except SandboxError:
        pass


def test_validate_blocks_metachars(tmp_path):
    s = _scope(tmp_path)
    try:
        validate_argv(s, ["nmap", "10.10.10.5", "|", "nc"]); assert False
    except SandboxError:
        pass


def test_validate_blocks_out_of_scope(tmp_path):
    s = _scope(tmp_path)
    try:
        validate_argv(s, ["curl", "http://8.8.8.8/"]); assert False
    except ScopeError:
        pass


def test_validate_allows_good_command(tmp_path):
    s = _scope(tmp_path)
    validate_argv(s, ["nmap", "-p445", "--script", "smb-vuln-ms17-010", "10.10.10.5"])


def _planner(tmp_path):
    return Planner(_scope(tmp_path), store=None, run_id=1, llm=object())


def test_llm_shell_suggestion_accepted(tmp_path):
    p = _planner(tmp_path)
    act = p._validate_suggestion({
        "tool": "run_command",
        "args": {"command": "nmap -p445 --script smb-vuln-ms17-010 10.10.10.5"},
        "rationale": "check MS17-010",
    })
    assert act is not None
    assert act["tier"] == "shell" and act["target"] == "10.10.10.5" and act["source"] == "llm"


def test_llm_shell_suggestion_rejects_bad_binary(tmp_path):
    p = _planner(tmp_path)
    assert p._validate_suggestion(
        {"tool": "run_command", "args": {"command": "bash -c id"}}) is None


def test_llm_shell_suggestion_rejects_out_of_scope(tmp_path):
    p = _planner(tmp_path)
    assert p._validate_suggestion(
        {"tool": "run_command", "args": {"command": "curl http://1.2.3.4/"}}) is None


def test_llm_shell_suggestion_rejects_no_target(tmp_path):
    p = _planner(tmp_path)
    # a command with no in-scope IP is refused (an ad-hoc command must name a target)
    assert p._validate_suggestion(
        {"tool": "run_command", "args": {"command": "nmap --version"}}) is None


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
