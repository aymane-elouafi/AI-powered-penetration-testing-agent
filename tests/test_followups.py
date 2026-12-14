"""Phase 3 — the agent chases leads and fixes broken commands.

No Docker, no network: the planner reads facts straight from the store and the doctor repairs
argv deterministically.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import doctor, playbooks  # noqa: E402
from agent.scope import Scope  # noqa: E402
from agent.store import Store  # noqa: E402
from agent.planner import Planner  # noqa: E402

SCOPE_YAML = """
engagement: t
authorized_by: t
targets: [10.10.10.0/24]
autonomy: high
research: {enabled: false}
"""


def _scope(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text(SCOPE_YAML)
    return Scope.load(p)


def _planner(tmp_path):
    store = Store(tmp_path / "db.sqlite")
    scope = _scope(tmp_path)
    run_id = store.start_run(scope)
    hid = store.upsert_host(run_id, "10.10.10.5")
    p = Planner(scope, store, run_id, llm=None)
    p._seen("discover:10.10.10.0/24")
    p._seen("scan:10.10.10.5")
    return store, run_id, hid, p


def _drain(planner, limit=60):
    acts = []
    for _ in range(limit):
        a = planner.next_action()
        if a is None:
            break
        acts.append(a)
    return acts


def test_discovered_web_path_gets_fetched(tmp_path):
    store, run_id, hid, p = _planner(tmp_path)
    sid = store.upsert_service(hid, 80, "tcp", "http", "Apache httpd", "1.3.20")
    store.mark_enumerated(sid)
    store.add_fact(run_id, hid, {"kind": "path", "key": "/admin.php", "value": "/admin.php",
                                 "port": 80, "conf": 0.8})
    store.add_fact(run_id, hid, {"kind": "path", "key": "/images/", "value": "/images/",
                                 "port": 80, "conf": 0.8})
    acts = _drain(p)
    store.close()
    gets = [a for a in acts if a["tool"] == "http_get"]
    fetched = {a["args"]["path"] for a in gets}
    assert "/admin.php" in fetched          # interesting path chased
    assert "/images/" not in fetched        # boring path skipped
    assert all(a["phase"] == "follow-up" for a in gets)


def test_same_banner_web_ports_scanned_once(tmp_path):
    # fix 10c: Apache on 80 and 443 (same banner) must not both run nikto + nuclei.
    store, run_id, hid, p = _planner(tmp_path)
    store.upsert_service(hid, 80, "tcp", "http", "Apache httpd", "1.3.20")
    store.upsert_service(hid, 443, "tcp", "https", "Apache httpd", "1.3.20")
    acts = _drain(p)
    store.close()
    assert sum(a["tool"] == "nikto" for a in acts) == 1, [a["tool"] for a in acts]
    assert sum(a["tool"] == "nuclei_scan" for a in acts) == 1


def test_discovered_share_gets_listed(tmp_path):
    store, run_id, hid, p = _planner(tmp_path)
    sid = store.upsert_service(hid, 139, "tcp", "netbios-ssn", "Samba smbd", "2.2.1a")
    store.mark_enumerated(sid)
    store.add_fact(run_id, hid, {"kind": "share", "key": "tmp", "value": "tmp", "port": 139, "conf": 0.9})
    store.add_fact(run_id, hid, {"kind": "share", "key": "IPC$", "value": "IPC$", "port": 139, "conf": 0.9})
    acts = _drain(p)
    store.close()
    ls = [a for a in acts if a["tool"] == "smb_ls"]
    shares = {a["args"]["share"] for a in ls}
    assert "tmp" in shares and "IPC$" not in shares


def test_doctor_fixes_smb1_server():
    argv = ["smbclient", "-N", "-L", "//10.10.10.5/"]
    fixed = doctor.repair(argv, "protocol negotiation failed: NT_STATUS_CONNECTION_RESET")
    assert fixed and "--option=client min protocol=NT1" in fixed
    # idempotent: an already-fixed command is not re-fixed
    assert doctor.repair(fixed, "protocol negotiation failed") is None


def test_doctor_fixes_legacy_tls_curl():
    argv = ["curl", "-s", "-i", "https://10.10.10.5:443/"]
    fixed = doctor.repair(argv, "curl: (35) error:0A000152:SSL routines::unsafe legacy renegotiation")
    assert fixed and "--ciphers" in fixed


def test_doctor_flips_scheme_for_nikto():
    argv = ["nikto", "-host", "http://10.10.10.5:443", "-nointeractive"]
    fixed = doctor.repair(argv, "ERROR: Unable to connect to host")
    assert fixed and any(a.startswith("https://") for a in fixed)


def test_doctor_returns_none_when_no_rule():
    assert doctor.repair(["nmap", "-sV", "10.10.10.5"], "Note: Host seems down") is None


def test_looks_failed_catches_exit0_failures():
    # the run-25 cases: nikto connect fail, and syntax/usage errors — all exited 0
    assert doctor.looks_failed("+ [FAIL] Unable to connect to 172.16.148.152:443.")
    assert doctor.looks_failed("ffuf: unknown option -badflag")
    assert doctor.looks_failed("curl: (6) Could not resolve host: x")
    # NOT failures: a tool that legitimately found nothing must stay 'done'
    assert not doctor.looks_failed("")                       # cred_spray / searchsploit empty
    assert not doctor.looks_failed("No results from search")
    assert not doctor.looks_failed("[+] user:pass")


def test_methodology_covers_many_services(tmp_path):
    # The core thesis: a thorough per-service checklist, not a lazy few tools. Every common
    # service family gets its standard enumeration (don't miss a route).
    from agent.planner import enum_plan
    def scripts(fam_svc):
        plan = enum_plan(fam_svc)
        return " ".join(a.get("scripts", "") for _, a in plan if _ == "nmap_nse")
    assert "ssh-auth-methods" in scripts({"name": "ssh", "port": 22})
    assert "smtp-enum-users" in scripts({"name": "smtp", "port": 25})
    assert "snmp-info" in scripts({"name": "snmp", "port": 161})
    assert "ms-sql-info" in scripts({"name": "ms-sql-s", "port": 1433})
    assert "rdp-ntlm-info" in scripts({"name": "ms-wbt-server", "port": 3389})
    assert "redis-info" in scripts({"name": "redis", "port": 6379})
    # web gets fingerprint + wide dirbust + nikto + nuclei + http NSE
    web = [t for t, _ in enum_plan({"name": "http", "port": 80})]
    assert {"http_fingerprint", "http_dirs", "nikto", "nuclei_scan", "nmap_nse"} <= set(web)
    # an SSH host actually proposes the ssh enumeration through the planner
    store, run_id, hid, p = _planner(tmp_path)
    store.upsert_service(hid, 22, "tcp", "ssh", "OpenSSH", "7.2")
    acts = _drain(p)
    store.close()
    assert any(a["tool"] == "nmap_nse" and "ssh" in a["args"].get("scripts", "") for a in acts)


def test_phase_labels():
    assert playbooks.phase_of("nmap_scan") == "identify"
    assert playbooks.phase_of("smb_enum") == "enumerate"
    assert playbooks.phase_of("msf_exploit") == "exploit"
    assert playbooks.phase_of("http_get") == "follow-up"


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
