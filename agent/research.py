"""Web research for the knowledge base — look up ENUMERATION TECHNIQUES, not targets.

The small local model doesn't have to *know* how to enumerate a service; it reads
about it. Given a service and version (e.g. "Samba", "3.0.20") this searches the
web through Joy's private SearXNG instance, reads the best pages, ranks passages
with a local embedding model, and distils them into a few short technique strings,
each mapped (when obvious) to one of recon-agent's own tools.

Three things make this module safe to feed from an engagement:

  * Search queries carry ONLY the product/version plus generic words. Any IP that
    sneaks into the service/version string is stripped, and a query that still
    contains one is refused — a target identifier must never leave the host via a
    web search. See `_build_query` / `extract_ips`.
  * Page text is UNTRUSTED. It is never turned into a command and never executed.
    Techniques are matched against a FIXED vocabulary here and mapped only to the
    hardcoded allow-list of tool names below. This module imports no registry, no
    sandbox, and runs nothing.
  * `offline_only` means no network at all; `research_enabled = False` means no
    research. Either returns []. Every path is wrapped — `techniques()` never raises.
"""

from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request

from . import config
from .scope import extract_ips

# The ONLY tool names this module may suggest. Hardcoded on purpose: we never import
# the tool registry, so untrusted page text can never name a tool outside this set.
# Research may only suggest PER-SERVICE enumeration tools — never nmap_scan or
# host_discovery, which re-do the full scan and waste minutes. (The planner already
# scans and discovers deterministically.)
ALLOWED_TOOLS = (
    "http_fingerprint",
    "http_dirs",
    "smb_enum",
    "smb_shares",
    "dns_axfr",
    "nikto",
)

# Keyword → (technique label, tool). Each label comes from OUR vocabulary, not from
# the page, so a passage can only *select* a technique, never dictate its wording or
# a command. First rule whose keywords appear in a passage wins for that passage.
TECHNIQUE_RULES: list[tuple[tuple[str, ...], str, str | None]] = [
    (("zone transfer", "axfr", "dns zone", "dnsrecon", "transfer the zone"),
     "DNS zone transfer (AXFR) to dump records", "dns_axfr"),
    (("null session", "smbclient", "enum4linux", "rpcclient", "smb share", "share enum",
      "smbmap", "net view", "ipc$"),
     "SMB share / null-session enumeration", "smb_enum"),
    (("directory brute", "dir brute", "directory busting", "content discovery", "gobuster",
      "dirbuster", "dirb ", "ffuf", "feroxbuster", "wordlist"),
     "Web directory and file brute forcing", "http_dirs"),
    (("whatweb", "wappalyzer", "fingerprint", "web technolog", "http header", "server header",
      "banner grab", "banner-grab", "nikto"),
     "HTTP technology / banner fingerprinting", "http_fingerprint"),
    (("searchsploit", "exploit-db", "exploit database", "known exploit", "public exploit",
      "metasploit module", "cve-", "proof of concept", "poc"),
     "Search public exploit databases for the version", "searchsploit"),
    (("nse script", "nmap script", "-sv", "--script", "version detection", "service scan",
      "nmap -"),
     "Nmap service/version detection with NSE scripts", "nmap_scan"),
    (("ping sweep", "host discovery", "live host", "-sn", "arp scan", "arp-scan", "netdiscover"),
     "Network host discovery / ping sweep", "host_discovery"),
    # Generic version-specific vulnerability hunting, mapped to the exploit lookup.
    (("vulnerabilit", "exploit this", "is vulnerable", "security advisor"),
     "Check the version for known vulnerabilities", "searchsploit"),
]

# Infosec references explain enumeration carefully; their passages get a head start.
TRUSTED = ("hacktricks", "book.hacktricks.xyz", "nmap.org", "exploit-db.com",
           "owasp.org", "pentestmonkey", "ired.team", "gtfobins", "0xdf",
           "portswigger.net", "offensive-security", "kali.org")
TRUSTED_BONUS = 0.08

# Slow / low-signal sites for this kind of lookup.
SKIP_DOMAINS = ("youtube.com", "youtu.be", "tiktok.com", "instagram.com", "facebook.com",
                "x.com", "twitter.com", "pinterest.", "linkedin.com", "quora.com")

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.7",
}

PAGES_TO_READ = 5          # top search results we actually fetch
SEARCH_LIMIT = 8           # results we ask SearXNG for
CHUNK_CHARS = 700
CHUNK_OVERLAP = 120
PASSAGES_RANKED = 12       # best passages we inspect for techniques
MAX_TECHNIQUES = 5
FETCH_TIMEOUT_S = 8
SEARCH_TIMEOUT_S = 12
MAX_QUERY_CHARS = 120


class Research:
    """Looks up enumeration techniques for a service/version. Never raises; never runs anything."""

    def __init__(self, scope):
        self.scope = scope
        # Read once; tolerate a scope that is missing either flag.
        self.offline_only = bool(getattr(scope, "research_offline_only", False))
        self.enabled = bool(getattr(scope, "research_enabled", True))

    # ---- public interface (what the planner/knowledge base calls) ----

    def techniques(self, service: str, version: str = "") -> list[dict]:
        """Up to ~5 {"technique", "suggested_tool", "sources"} dicts, or [] on any failure/offline."""
        if not self.enabled or self.offline_only:
            return []
        if not service or not str(service).strip():
            return []
        try:
            return self._research(str(service), str(version or ""))
        except Exception:  # noqa: BLE001 — research must never sink the engagement
            return []

    def exploit_notes(self, product: str, version: str = "", max_chars: int = 1400) -> str:
        """Short web notes on exploiting a service, for the LLM to reason over before it
        picks an exploit. Returns '' when offline/disabled or on any failure; never raises.
        Carries only product/version (never a target IP) in the query."""
        if not self.enabled or self.offline_only:
            return ""
        try:
            raw = re.sub(r"[^\w.\-+ ]", " ", f"{product} {version}").strip()
            query = f"{raw} exploit metasploit"[:MAX_QUERY_CHARS]
            self._assert_no_ip(query)
            results = self._search(query)
            notes = [f"- {r['title']}: {r['snippet'][:180]}" for r in results[:4] if r.get("snippet")]
            return "\n".join(notes)[:max_chars]
        except Exception:  # noqa: BLE001 — research must never sink the engagement
            return ""

    # ---- query building (the safety gate) ----

    def _build_query(self, service: str, version: str) -> str:
        """A safe search query: product + version + generic words, with any IP stripped out.

        A target identifier (IP/host) must never reach a web search, so IPs are
        removed from the raw text before anything else. Hostnames can't be told
        from product names reliably, so we also keep only product-like characters.
        """
        raw = f"{service} {version}".strip()
        for ip in extract_ips(raw):          # strip IPv4 addresses outright
            raw = raw.replace(ip, " ")
        # Keep letters, digits, dot, dash, plus, underscore, space — drop the rest.
        raw = re.sub(r"[^\w.\-+ ]", " ", raw)
        raw = re.sub(r"\s+", " ", raw).strip()
        query = f"{raw} enumeration techniques".strip()
        return query[:MAX_QUERY_CHARS]

    @staticmethod
    def _assert_no_ip(query: str) -> None:
        """Refuse a query that still carries an IP. Belt-and-suspenders after _build_query."""
        if extract_ips(query):
            raise ValueError("refusing to issue a web search that contains an IP address")

    # ---- network primitives (each isolated so a single failure degrades gracefully) ----

    def _search(self, query: str) -> list[dict]:
        """SearXNG JSON search. Returns [{title, url, snippet}, ...]."""
        self._assert_no_ip(query)
        params = urllib.parse.urlencode(
            {"q": query, "format": "json", "categories": "general", "safesearch": 1}
        )
        url = f"{config.SEARXNG_URL.rstrip('/')}/search?{params}"
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        data = json.load(urllib.request.urlopen(req, timeout=SEARCH_TIMEOUT_S))
        out = []
        for r in data.get("results", []):
            u = (r.get("url") or "").strip()
            if not u.startswith("http"):
                continue
            domain = urllib.parse.urlparse(u).netloc.removeprefix("www.")
            if any(s in domain for s in SKIP_DOMAINS):
                continue
            out.append({
                "title": (r.get("title") or "").strip(),
                "url": u,
                "snippet": (r.get("content") or "").strip(),
            })
            if len(out) >= SEARCH_LIMIT:
                break
        return out

    def _fetch_text(self, url: str) -> str:
        """Readable main text of a page via trafilatura. Imported lazily so tests need no network."""
        import trafilatura

        req = urllib.request.Request(url, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
            if "html" not in resp.headers.get("Content-Type", "html"):
                return ""
            raw = resp.read(3_000_000)
        return trafilatura.extract(raw, url=url, include_comments=False,
                                   include_tables=True, favor_precision=True) or ""

    def _embed(self, texts: list[str]):
        """L2-normalised embeddings from the OpenAI-compatible endpoint (LM Studio)."""
        import numpy as np

        body = json.dumps({"model": config.EMBED_MODEL, "input": texts}).encode()
        req = urllib.request.Request(
            config.EMBED_URL, body, {"Content-Type": "application/json"}
        )
        timeout = getattr(config, "EMBED_TIMEOUT_S", 120)
        data = json.load(urllib.request.urlopen(req, timeout=timeout))
        vecs = np.array([d["embedding"] for d in data["data"]], dtype=np.float32)
        return vecs / (np.linalg.norm(vecs, axis=1, keepdims=True) + 1e-9)

    # ---- text helpers ----

    @staticmethod
    def _chunks(text: str) -> list[str]:
        text = re.sub(r"\n{3,}", "\n\n", text or "").strip()
        out, start = [], 0
        while start < len(text):
            end = min(len(text), start + CHUNK_CHARS)
            cut = max(text.rfind("\n", start + CHUNK_CHARS // 2, end),
                      text.rfind(". ", start + CHUNK_CHARS // 2, end))
            if end < len(text) and cut > start:
                end = cut + 1
            out.append(text[start:end].strip())
            if end >= len(text):
                break
            start = max(end - CHUNK_OVERLAP, start + 1)
        return [c for c in out if len(c) > 60]

    @staticmethod
    def _match_technique(passage: str) -> tuple[str, str | None] | None:
        """Map an untrusted passage to a (fixed) technique label + allowed tool, or None."""
        low = passage.lower()
        for keywords, label, tool in TECHNIQUE_RULES:
            if any(k in low for k in keywords):
                # tool is either None or one of ALLOWED_TOOLS — enforced here, not trusted.
                return label, (tool if tool in ALLOWED_TOOLS else None)
        return None

    # ---- the whole thing ----

    def _research(self, service: str, version: str) -> list[dict]:
        import numpy as np

        query = self._build_query(service, version)
        self._assert_no_ip(query)

        sources = self._search(query)
        if not sources:
            return []

        # Trusted references first, then fetch the top few pages.
        sources.sort(key=lambda s: not any(t in s["url"] for t in TRUSTED))
        to_read = sources[:PAGES_TO_READ]

        candidates: list[tuple[int, str]] = []   # (source index, passage text)
        for i, src in enumerate(sources):
            text = ""
            if i < len(to_read):
                try:
                    text = self._fetch_text(src["url"])
                except Exception:  # noqa: BLE001 — one bad page must not sink the rest
                    text = ""
            body = text or src.get("snippet", "")
            for c in self._chunks(body)[:30]:
                candidates.append((i, c))
            if not text and src.get("snippet"):
                candidates.append((i, src["snippet"]))

        if not candidates:
            return []

        # Rank passages against the query with the embedding model, trusted-source bonus added.
        try:
            vecs = self._embed([query] + [c for _, c in candidates])
            scores = vecs[1:] @ vecs[0]
            bonus = np.array(
                [TRUSTED_BONUS if any(t in sources[i]["url"] for t in TRUSTED) else 0.0
                 for i, _ in candidates],
                dtype=np.float32,
            )
            order = list(np.argsort(-(scores + bonus)))
        except Exception:  # noqa: BLE001 — no embeddings: fall back to trusted-first order
            order = sorted(
                range(len(candidates)),
                key=lambda k: not any(t in sources[candidates[k][0]]["url"] for t in TRUSTED),
            )

        # Walk the best passages, collect distinct techniques with the URLs that mention them.
        found: dict[str, dict] = {}          # label -> {technique, suggested_tool, sources:set}
        for k in order[:PASSAGES_RANKED]:
            src_idx, passage = candidates[k]
            match = self._match_technique(passage)
            if not match:
                continue
            label, tool = match
            entry = found.setdefault(
                label, {"technique": label, "suggested_tool": tool, "sources": []}
            )
            url = sources[src_idx]["url"]
            if url not in entry["sources"]:
                entry["sources"].append(url)
            if len(found) >= MAX_TECHNIQUES and label not in found:
                break

        results = list(found.values())[:MAX_TECHNIQUES]
        return results
