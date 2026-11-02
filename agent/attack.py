"""MITRE ATT&CK technique tags per tool, and remediation guidance per finding kind.

Lets the report (and UI) say which ATT&CK technique each step maps to and how to fix
each finding — the kind of context the enterprise platforms (Pentera, NodeZero) surface.
"""

from __future__ import annotations

# tool name -> (ATT&CK technique id, technique name)
TOOL_ATTCK: dict[str, tuple[str, str]] = {
    "host_discovery": ("T1018", "Remote System Discovery"),
    "nmap_scan": ("T1046", "Network Service Discovery"),
    "nmap_nse": ("T1046", "Network Service Discovery"),
    "http_fingerprint": ("T1592.002", "Gather Victim Host Information: Software"),
    "http_dirs": ("T1595.003", "Active Scanning: Wordlist Scanning"),
    "nikto": ("T1595.002", "Active Scanning: Vulnerability Scanning"),
    "nuclei_scan": ("T1595.002", "Active Scanning: Vulnerability Scanning"),
    "smb_enum": ("T1135", "Network Share Discovery"),
    "smb_shares": ("T1135", "Network Share Discovery"),
    "dns_axfr": ("T1590.002", "Gather Victim Network Information: DNS"),
    "searchsploit": ("T1588.005", "Obtain Capabilities: Exploits"),
    "msf_search": ("T1588.005", "Obtain Capabilities: Exploits"),
    "cred_spray": ("T1110.001", "Brute Force: Password Guessing"),
    "run_command": ("T1059", "Command and Scripting Interpreter"),
    "msf_exploit": ("T1210", "Exploitation of Remote Services"),
}

# finding kind -> how to remediate it
REMEDIATION: dict[str, str] = {
    "exploit-confirmed": "Remote code execution was proven. Patch or remove the vulnerable service immediately, "
                         "restrict network access to it, and rotate any credentials that may have been exposed.",
    "exploit-attempt": "A matching exploit exists for this service. Treat it as exploitable until patched: "
                       "upgrade to a fixed release and limit exposure.",
    "exploit-ref": "A public exploit exists for this product/version. Upgrade to a patched release or apply the "
                   "vendor fix; restrict who can reach the service until then.",
    "exploit-candidate": "Metasploit ships a working exploit module for this service. Treat it as exploitable: "
                         "patch or upgrade the service and restrict network access to it immediately.",
    "smb-null": "Disable anonymous/null SMB sessions and require authentication; limit share access to named users.",
    "smb-share": "Review share permissions — remove anonymous access and any world-readable/writable shares.",
    "smb-users": "Restrict anonymous user enumeration (RestrictAnonymous); it helps attackers build a target list.",
    "dns-axfr": "Restrict zone transfers (AXFR) to authorized secondary servers only.",
    "web-path": "Remove or protect exposed paths; return 404 for sensitive files and require auth on admin areas.",
    "web-path-notable": "These paths often expose admin panels, debug consoles or source. Remove debug endpoints "
                        "and put admin areas behind authentication.",
    "web-vuln": "Address the flagged web issues: update server software, remove dangerous files, set security headers.",
    "web-tech": "Keep the identified software patched and remove version banners where possible.",
    "service": "Keep this service patched to the latest version; disable it if it isn't needed.",
    "privesc-path": "Remove unnecessary SUID/SGID bits and tighten sudo rules; a local user "
                    "could use these to escalate to root.",
    "flag": "Capture-the-flag proof that full access was achieved — remediate the root-cause "
            "finding that gave the shell.",
    "credential": "A default/weak credential worked. Change it immediately, enforce a strong "
                  "password policy, disable unused accounts, and never reuse passwords across services.",
    "nse": "Review the script output; follow up on anything that reveals versions, users or misconfiguration.",
}


def technique(tool: str) -> tuple[str, str] | None:
    return TOOL_ATTCK.get(tool)


def remediation(kind: str) -> str | None:
    return REMEDIATION.get(kind)
