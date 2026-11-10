"""Methodology: the phase every action belongs to, and the order phases run in.

A pentester works in phases — identify what's there, enumerate it, map the weaknesses, then
exploit, then loot — and doesn't exploit before enumerating. The scored frontier already
pursues the most promising action; this module labels each action with its phase so the run
reads as a methodology (and the UI can show a timeline), and so within the same promise band
earlier phases go first. It's data, not a new engine.
"""

from __future__ import annotations

PHASES = ["identify", "enumerate", "map-vulns", "exploit", "post", "follow-up"]
_ORDER = {p: i for i, p in enumerate(PHASES)}

# Which phase a tool's action represents.
_TOOL_PHASE = {
    "host_discovery": "identify", "nmap_scan": "identify",
    "http_fingerprint": "identify", "smb_enum": "enumerate", "smb_shares": "enumerate",
    "http_dirs": "enumerate", "nmap_nse": "enumerate", "dns_axfr": "enumerate",
    "nfs_exports": "enumerate", "snmp_walk": "enumerate",
    "http_get": "follow-up", "smb_ls": "follow-up",
    "nikto": "map-vulns", "nuclei_scan": "map-vulns", "searchsploit": "map-vulns",
    "msf_search": "map-vulns", "msf_info": "map-vulns",
    "cred_spray": "exploit", "msf_exploit": "exploit", "run_command": "enumerate",
}


def phase_of(tool: str) -> str:
    return _TOOL_PHASE.get(tool, "enumerate")


def phase_rank(tool: str) -> int:
    return _ORDER.get(phase_of(tool), len(PHASES))
