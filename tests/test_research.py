"""Research-module tests — no network, no Docker, no LLM.

Run directly: `python tests/test_research.py`. The search/fetch/embed calls are
replaced with deterministic stand-ins so the query-safety gate and the ranking +
technique-extraction logic exercise fully offline.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np  # noqa: E402

from agent.research import ALLOWED_TOOLS, Research  # noqa: E402
from agent.scope import extract_ips  # noqa: E402


class FakeScope:
    """Just the two flags Research reads."""

    def __init__(self, enabled=True, offline_only=False):
        self.research_enabled = enabled
        self.research_offline_only = offline_only


# A couple of fake pages whose text mentions real techniques, so _match_technique fires.
FAKE_PAGES = {
    "https://book.hacktricks.xyz/smb": (
        "SMB enumeration: try a null session with smbclient and enum4linux to list shares. "
        "The IPC$ share often allows anonymous access and leaks usernames."
    ),
    "https://example.com/dns": (
        "If the nameserver allows it you can perform a DNS zone transfer (AXFR) with dnsrecon "
        "to dump every record in the zone at once."
    ),
    "https://example.com/web": (
        "Fingerprint the web stack with whatweb to read server headers, then run a directory "
        "brute force with gobuster and a wordlist to find hidden content."
    ),
}


def _fake_search(query):
    # The query is what the module would send to SearXNG — assert it is clean here too.
    assert not extract_ips(query), f"search query leaked an IP: {query!r}"
    return [
        {"title": "SMB", "url": "https://book.hacktricks.xyz/smb", "snippet": "smb null session"},
        {"title": "DNS", "url": "https://example.com/dns", "snippet": "zone transfer axfr"},
        {"title": "Web", "url": "https://example.com/web", "snippet": "whatweb gobuster"},
    ]


def _fake_fetch(url):
    return FAKE_PAGES.get(url, "")


def _fake_embed(texts):
    # Deterministic, offline embeddings: bag-of-chars hashed into a small vector. Enough
    # to make the cosine ranking run; exact relevance doesn't matter for the assertions.
    dim = 24
    vecs = np.zeros((len(texts), dim), dtype=np.float32)
    for i, t in enumerate(texts):
        for ch in t.lower():
            vecs[i, ord(ch) % dim] += 1.0
    return vecs / (np.linalg.norm(vecs, axis=1, keepdims=True) + 1e-9)


def _wire(r):
    """Replace the network primitives on a Research instance with the fakes."""
    r._search = _fake_search
    r._fetch_text = _fake_fetch
    r._embed = _fake_embed
    return r


# ---------------------------------------------------------------------------


def test_query_never_contains_ip():
    """A stray IP in the service/version string must be stripped out of the query."""
    r = Research(FakeScope())
    q = r._build_query("Apache httpd 2.2.8 10.10.10.5", "running on 192.168.1.20")
    assert not extract_ips(q), f"built query still has an IP: {q!r}"
    assert "10.10.10.5" not in q and "192.168.1.20" not in q
    assert "apache" in q.lower() and "enumeration" in q.lower()


def test_query_refused_when_ip_present():
    """The guard must refuse to issue a search whose query still carries an IP."""
    r = Research(FakeScope())
    raised = False
    try:
        r._assert_no_ip("samba 10.0.0.1 enumeration")
    except ValueError:
        raised = True
    assert raised, "a query containing an IP should be refused"


def test_offline_only_returns_empty_no_network():
    """offline_only -> [] and the network primitives are never touched."""
    r = Research(FakeScope(offline_only=True))

    def _boom(*a, **k):
        raise AssertionError("network called while offline_only")

    r._search = r._fetch_text = r._embed = _boom
    assert r.techniques("Samba", "3.0.20") == []


def test_disabled_returns_empty():
    r = Research(FakeScope(enabled=False))
    assert r.techniques("Samba", "3.0.20") == []


def test_techniques_shape_and_mapping():
    """With search/fetch/embed faked, ranking + technique extraction runs and maps to tools."""
    r = _wire(Research(FakeScope()))
    out = r.techniques("Samba", "3.0.20")
    assert isinstance(out, list) and out, "expected some techniques from the fake pages"
    assert len(out) <= 5
    labels = {d["technique"] for d in out}
    tools = {d["suggested_tool"] for d in out}
    # The fake pages describe SMB, DNS zone transfer, fingerprinting and dir brute force.
    assert "smb_enum" in tools
    assert "dns_axfr" in tools
    for d in out:
        assert set(d) == {"technique", "suggested_tool", "sources"}
        assert isinstance(d["technique"], str) and d["technique"]
        assert d["suggested_tool"] is None or d["suggested_tool"] in ALLOWED_TOOLS
        assert isinstance(d["sources"], list) and all(u.startswith("http") for u in d["sources"])
    assert labels  # non-empty


def test_never_raises_on_broken_network():
    """Any failure inside the pipeline yields [] rather than an exception."""
    r = Research(FakeScope())

    def _boom(*a, **k):
        raise RuntimeError("searxng down")

    r._search = _boom
    assert r.techniques("Samba", "3.0.20") == []


def test_suggested_tools_only_from_allowlist():
    r = _wire(Research(FakeScope()))
    for d in r.techniques("nginx", "1.18.0"):
        assert d["suggested_tool"] is None or d["suggested_tool"] in ALLOWED_TOOLS


if __name__ == "__main__":
    import traceback

    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS {fn.__name__}")
            passed += 1
        except Exception:
            print(f"  FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)
