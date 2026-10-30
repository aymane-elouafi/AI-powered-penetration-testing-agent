"""Logic tests that need neither Docker nor the LLM."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.scope import Scope, ScopeError, extract_ips  # noqa: E402
from agent.parsers.nmap import parse_nmap_xml  # noqa: E402
from agent.sandbox import Sandbox, SandboxError  # noqa: E402
from agent.tools.registry import TOOLS  # noqa: E402

SCOPE_YAML = """
engagement: test
authorized_by: tester
targets: [10.10.10.0/24, 127.0.0.1/32]
exclude: [10.10.10.1/32]
autonomy: low
"""

SAMPLE_XML = """<?xml version="1.0"?><nmaprun>
<host><address addr="10.10.10.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="2.3.4"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Apache httpd" version="2.2.8"/>
<script id="http-title" output="Test Site"/></port>
<port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
</ports></host></nmaprun>"""


def _scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE_YAML)
    return Scope.load(p)


def test_scope_membership(tmp_path):
    s = _scope(tmp_path)
    assert s.contains("10.10.10.5")
    assert s.contains("127.0.0.1")
    assert not s.contains("10.10.10.1")      # excluded
    assert not s.contains("8.8.8.8")          # out of range
    assert not s.contains("evil.com")         # not an IP
    try:
        s.check("8.8.8.8"); assert False
    except ScopeError:
        pass


def test_autonomy_gate(tmp_path):
    s = _scope(tmp_path)                       # autonomy low
    assert s.auto_allowed("low")
    assert not s.auto_allowed("medium")
    assert not s.auto_allowed("exploit")       # never
    s.autonomy = "high"
    assert s.auto_allowed("medium")
    assert not s.auto_allowed("exploit")       # still never


def test_extract_ips():
    assert extract_ips("scan 10.0.0.5 and 10.0.0.6") == {"10.0.0.5", "10.0.0.6"}


def test_nmap_parser():
    hosts = parse_nmap_xml(SAMPLE_XML)["hosts"]
    assert len(hosts) == 1
    ports = {p["port"]: p for p in hosts[0]["ports"]}
    assert set(ports) == {21, 80}              # closed port dropped
    assert ports[21]["product"] == "vsftpd" and ports[21]["version"] == "2.3.4"
    assert ports[80]["scripts"][0]["id"] == "http-title"


def test_sandbox_blocks_bad_binary(tmp_path):
    s = _scope(tmp_path)
    sb = Sandbox(s, run_id=999)
    try:
        sb._validate(["rm", "-rf", "/"]); assert False
    except SandboxError:
        pass


def test_sandbox_blocks_out_of_scope_ip(tmp_path):
    s = _scope(tmp_path)
    sb = Sandbox(s, run_id=999)
    try:
        sb._validate(["nmap", "8.8.8.8"]); assert False
    except ScopeError:
        pass


def test_sandbox_blocks_shell_metachars(tmp_path):
    s = _scope(tmp_path)
    sb = Sandbox(s, run_id=999)
    try:
        sb._validate(["nmap", "10.10.10.5;id"]); assert False
    except SandboxError:
        pass


def test_tool_builders():
    argv = TOOLS["nmap_scan"].build({"target": "10.10.10.5", "ports": "80,443"})
    assert argv[0] == "recon-nmap" and "10.10.10.5" in argv and "80,443" in argv
    argv = TOOLS["searchsploit"].build({"query": "vsftpd 2.3.4"})
    assert argv == ["searchsploit", "--json", "vsftpd", "2.3.4"]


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
