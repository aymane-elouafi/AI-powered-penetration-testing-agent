"""Replay tests — feed REAL saved tool output through the evidence + hypothesis layers.

Run 21 (Kioptrix L1) is the run the agent fumbled: it never learned the Samba version, lost
the mod_ssl remote-shell hint, and fired the wrong exploit. These tests pin that the new code
extracts the evidence the old code threw away, and ranks the RIGHT exploit first — no VM,
no Metasploit, no network. The fixtures live in data/runs/21/.
"""

import glob
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import evidence, hypotheses  # noqa: E402

RUN = Path(__file__).resolve().parent.parent / "data" / "runs" / "21"


def _read(pattern: str) -> str:
    hits = sorted(glob.glob(str(RUN / pattern)))
    return Path(hits[0]).read_text() if hits else ""


def _kinds(facts, kind):
    return [f for f in facts if f["kind"] == kind]


def test_samba_version_is_recovered_from_enum4linux():
    facts, _ = evidence.extract("smb_enum", {"port": 139}, _read("*enum4linux-ng.txt"))
    vers = {(f["key"], f["value"]) for f in _kinds(facts, "version")}
    assert ("samba", "2.2.1a") in vers          # the old agent never learned this
    assert any(f["kind"] == "anon" for f in facts)   # null session noticed


def test_banner_is_split_into_components():
    facts, _ = evidence.extract("nmap_scan", {}, _read("*recon-nmap.txt"))
    vers = {(f["key"], f["value"]) for f in _kinds(facts, "version")}
    assert ("apache", "1.3.20") in vers
    assert ("mod_ssl", "2.8.4") in vers
    assert ("openssl", "0.9.6b") in vers
    assert ("openssh", "2.9p2") in vers


def test_nikto_surfaces_remote_shell_hint_and_paths():
    facts, _ = evidence.extract("nikto", {"port": 80}, Path(RUN / "action-242-nikto.txt").read_text())
    hints = " ".join(f["value"].lower() for f in _kinds(facts, "vuln_hint"))
    assert "mod_ssl" in hints and "remote" in hints       # the real way in, previously lost
    paths = {f["key"] for f in _kinds(facts, "path")}
    assert "/test.php" in paths


def test_ffuf_progress_noise_does_not_corrupt_paths():
    facts, _ = evidence.extract("http_dirs", {"port": 80}, Path(RUN / "action-240-ffuf.txt").read_text())
    paths = {f["key"] for f in _kinds(facts, "path")}
    assert "/manual" in paths and "/usage" in paths
    assert not any("::" in p or "Progress" in p for p in paths)   # carriage-return mash cleaned


def test_version_fit_picks_trans2open_over_usermap_for_samba_221a():
    # The crux of run 21: against Samba 2.2.1a the agent must prefer the 2.2.x overflow,
    # not usermap_script (a 3.0.20 bug). version_fit decides this from the module titles.
    usermap = {"module": "exploit/multi/samba/usermap_script", "rank": "excellent",
               "title": 'Samba "username map script" Command Execution'}
    trans2 = {"module": "exploit/linux/samba/trans2open", "rank": "great",
              "title": "Samba trans2open Overflow (Linux x86)"}
    info = {
        "exploit/multi/samba/usermap_script": {"name": "Samba usermap_script",
            "description": "This module exploits a command execution vulnerability in Samba "
                           "versions 3.0.20 through 3.0.25rc3.", "targets": ["Automatic"]},
        "exploit/linux/samba/trans2open": {"name": "Samba trans2open Overflow",
            "description": "This module exploits a buffer overflow in Samba versions 2.2.0 to 2.2.8.",
            "targets": ["Samba 2.2.x"]},
    }
    s_user = hypotheses.score_module(usermap, "samba", "2.2.1a", info[usermap["module"]])
    s_tran = hypotheses.score_module(trans2, "samba", "2.2.1a", info[trans2["module"]])
    assert s_tran[0] > s_user[0], (s_tran, s_user)
    assert s_tran[1] and s_tran[1] >= 0.85          # trans2open fits the version
    assert s_user[1] == 0.0                          # usermap explicitly does not


def test_version_fit_ranges_and_bounds():
    vf = hypotheses.version_fit
    assert vf("versions 3.0.20 through 3.0.25rc3", "samba", "3.0.24") == 1.0
    assert vf("versions 2.2.0 to 2.2.8", "samba", "2.2.1a") == 1.0
    assert vf("mod_ssl 2.8.7 and lower", "mod_ssl", "2.8.4") == 0.85
    assert vf("before 1.3.27", "apache", "1.3.20") == 0.85
    assert vf("versions 3.0.20 through 3.0.25", "samba", "2.2.1a") == 0.0   # outside
    assert vf("no version here", "samba", "2.2.1a") is None                 # can't tell


def test_payload_ladder_prefers_command_shell_on_unix():
    lad = hypotheses.payload_ladder("unix", "cmd", reverse_ok=False, module="exploit/multi/samba/usermap_script")
    assert lad[0].startswith("cmd/unix/")
    lad2 = hypotheses.payload_ladder("linux", "x86", reverse_ok=True, module="exploit/linux/samba/trans2open")
    assert any("linux/x86/shell" in p for p in lad2)


def test_classify_failure():
    cf = hypotheses.classify_failure
    assert cf("[*] Command shell session 1 opened\nuid=0(root)") == "ok"
    assert cf("Exploit completed, but no session was created.") == "no_session"
    assert cf("[-] Connection refused") == "unreachable"
    assert cf("[-] The target is not vulnerable.") == "not_vulnerable"


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS {fn.__name__}"); passed += 1
        except Exception:
            print(f"  FAIL {fn.__name__}"); traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
