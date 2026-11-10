"""Scope enforcement — the single source of truth for what the agent may touch.

Every target an action wants to reach is checked here first. This is defence in
depth alongside the container firewall: the firewall physically blocks traffic,
this refuses to even build the command. Nothing in this module trusts the model.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Autonomy tiers, lowest to highest. A tool declares the tier it belongs to; the
# scope decides whether that tier runs automatically or needs human approval.
AUTONOMY_ORDER = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Scope:
    engagement: str
    authorized_by: str
    targets: list[ipaddress._BaseNetwork]
    exclude: list[ipaddress._BaseNetwork]
    max_steps: int
    max_minutes: int
    max_parallel_tools: int
    autonomy: str
    research_enabled: bool
    research_offline_only: bool
    raw: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        data = yaml.safe_load(Path(path).read_text()) or {}
        if not data.get("targets"):
            raise ValueError("scope file has no targets — refusing to run with an empty scope")
        if not data.get("authorized_by"):
            raise ValueError("scope file has no 'authorized_by' — refusing to run without stated authorization")
        limits = data.get("limits", {})
        research = data.get("research", {})
        autonomy = str(data.get("autonomy", "low")).lower()
        if autonomy not in AUTONOMY_ORDER:
            raise ValueError(f"autonomy must be one of {list(AUTONOMY_ORDER)}, got {autonomy!r}")
        return cls(
            engagement=str(data.get("engagement", "unnamed")),
            authorized_by=str(data["authorized_by"]),
            targets=[ipaddress.ip_network(t, strict=False) for t in data["targets"]],
            exclude=[ipaddress.ip_network(t, strict=False) for t in data.get("exclude", [])],
            max_steps=int(limits.get("max_steps", 40)),
            max_minutes=int(limits.get("max_minutes", 30)),
            max_parallel_tools=int(limits.get("max_parallel_tools", 2)),
            autonomy=autonomy,
            research_enabled=bool(research.get("enabled", True)),
            research_offline_only=bool(research.get("offline_only", False)),
            raw=data,
        )

    @property
    def allow_remote_llm(self) -> bool:
        """Whether the agent may send target data to a REMOTE model (OpenRouter/OmniRoute).
        Off by default: the local model keeps everything on the laptop. Turn on per engagement
        with `llm: {allow_remote: true}` in the scope file when you accept that evidence about
        the target leaves the machine."""
        return bool((self.raw.get("llm") or {}).get("allow_remote", False))

    # ---- the checks everything else relies on ----

    def contains(self, target: str) -> bool:
        """True only if `target` (an IP) is inside a target range and not excluded.

        Hostnames are rejected outright: resolving them here could leak the name
        to DNS and the resolved address is not what the firewall was built from.
        Resolve to an in-scope IP upstream and pass the IP.
        """
        try:
            ip = ipaddress.ip_address(target.strip())
        except ValueError:
            return False
        if any(ip in net for net in self.exclude):
            return False
        return any(ip in net for net in self.targets)

    def check(self, target: str) -> None:
        """Raise ScopeError unless the target is allowed. Use before building any command."""
        if not self.contains(target):
            raise ScopeError(f"{target!r} is not in engagement scope {self.engagement!r}")

    def auto_allowed(self, tier: str) -> bool:
        """Whether a tool of this tier may run without asking the human."""
        tier = tier.lower()
        if tier == "exploit":
            return False  # never, regardless of autonomy — always the approval button
        if tier == "shell":
            # Ad-hoc recon commands (the allowlist is recon-only, scope-locked, no
            # metachars) run autonomously at HIGH so the agent can chase leads like a
            # pentester; at medium/low they still go through the approval queue.
            return self.autonomy == "high"
        if tier not in AUTONOMY_ORDER:
            return False
        return AUTONOMY_ORDER[tier] <= AUTONOMY_ORDER[self.autonomy]


class ScopeError(Exception):
    """Raised when something tries to act outside the authorized scope."""


_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def extract_ips(text: str) -> set[str]:
    """Pull IPv4 addresses out of free text (e.g. a tool argument) for scope checks."""
    return set(_IP_RE.findall(text or ""))
