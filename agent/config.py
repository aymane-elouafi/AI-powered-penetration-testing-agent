"""Settings. Override any of these with environment variables (RECON_*)."""

from __future__ import annotations

import os
from pathlib import Path

# Project paths. ROOT is the recon-agent/ folder regardless of where you run from.
ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("RECON_DATA", ROOT / "data"))
REPORTS_DIR = Path(os.environ.get("RECON_REPORTS", ROOT / "reports"))
RUNS_DIR = DATA_DIR / "runs"            # per-run artifacts (raw tool output)
DB_PATH = DATA_DIR / "recon.sqlite"     # state map + knowledge base + audit log

for _d in (DATA_DIR, REPORTS_DIR, RUNS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# The brain, talked to over the OpenAI-compatible API so the model can be swapped freely.
# Named PROFILES let you point the same agent at a local model or a hosted router without
# touching code — pick one with RECON_LLM_PROFILE (or `llm.profile` in the scope file / the UI
# "brain" selector). The local 9B is the quality ceiling; a frontier model via a remote profile
# is the single biggest upgrade, which is why it is one setting away.
#
#   local      LM Studio / Ollama on this laptop (default; nothing leaves the machine)
#   openrouter https://openrouter.ai — set OPENROUTER_API_KEY; model via RECON_OPENROUTER_MODEL
#   omniroute  any OpenAI-compatible gateway — set OMNIROUTE_API_KEY, RECON_OMNIROUTE_URL (the
#              gateway's /v1 base), RECON_OMNIROUTE_MODEL (a model id the gateway routes to)
#
# A remote profile only runs when the scope allows it (llm.allow_remote), because the agent
# sends evidence about the target to the model. Keys come from the environment, never stored.
LLM_PROFILE = os.environ.get("RECON_LLM_PROFILE", "local")
# Hybrid brain: a fast LOCAL worker runs the cheap/frequent LLM work (fixing a broken command),
# while a STRONG remote strategist makes the few hard calls (what to do next, what looks wrong).
# RECON_STRONG_PROFILE names which remote profile is the strategist when hybrid is on.
STRONG_PROFILE = os.environ.get("RECON_STRONG_PROFILE", "openrouter")

LLM_PROFILES = {
    "local": {
        "base_url": os.environ.get("RECON_LLM_URL", "http://127.0.0.1:1234/v1"),
        "model": os.environ.get("RECON_LLM_MODEL", "huihui-qwythos-9b-claude-mythos-5-1m-abliterated"),
        "api_key": os.environ.get("RECON_LLM_KEY", "lm-studio"),  # LM Studio ignores the value
        "remote": False,
        # A reasoning model otherwise burns the whole budget on hidden reasoning and returns
        # empty content; "none" makes it answer directly and fast. Harmless to non-reasoners.
        "extra": {"reasoning_effort": "none"},
    },
    "openrouter": {
        "base_url": os.environ.get("RECON_OPENROUTER_URL", "https://openrouter.ai/api/v1"),
        # per-profile model env, so pointing OpenRouter at a model doesn't change the local one.
        "model": os.environ.get("RECON_OPENROUTER_MODEL",
                                os.environ.get("RECON_LLM_MODEL", "anthropic/claude-sonnet-4.5")),
        "api_key": os.environ.get("OPENROUTER_API_KEY", ""),
        "remote": True,
        "extra": {},
    },
    "omniroute": {
        "base_url": os.environ.get("RECON_OMNIROUTE_URL", "http://127.0.0.1:8080/v1"),
        "model": os.environ.get("RECON_OMNIROUTE_MODEL", os.environ.get("RECON_LLM_MODEL", "")),
        "api_key": os.environ.get("OMNIROUTE_API_KEY", ""),
        "remote": True,
        "extra": {},
    },
}

# Back-compat aliases (older code/tests read these names for the active profile).
_P = LLM_PROFILES.get(LLM_PROFILE, LLM_PROFILES["local"])
LLM_BASE_URL = _P["base_url"]
LLM_MODEL = _P["model"]
LLM_API_KEY = _P["api_key"]
LLM_CONTEXT = int(os.environ.get("RECON_LLM_CTX", "16384"))
LLM_TEMPERATURE = float(os.environ.get("RECON_LLM_TEMP", "0.2"))
LLM_TIMEOUT_S = int(os.environ.get("RECON_LLM_TIMEOUT", "600"))

# The Kali toolbox container. Built by kali/Dockerfile.
KALI_IMAGE = os.environ.get("RECON_KALI_IMAGE", "recon-agent-kali:latest")
KALI_CONTAINER = os.environ.get("RECON_KALI_CONTAINER", "recon-agent-kali")

# Hard ceiling on a single tool invocation, independent of the scope's run budget.
TOOL_TIMEOUT_S = int(os.environ.get("RECON_TOOL_TIMEOUT", "900"))
# Bytes of a tool's stdout we keep in the DB summary; the full output always goes to a file.
MAX_OUTPUT_INLINE = int(os.environ.get("RECON_MAX_INLINE", "4000"))

# Web research (reuses Joy's SearXNG container if it is already running).
# The joy-searxng container publishes its API on host port 8888 (container 8080),
# verified with `docker inspect joy-searxng`; its JSON search API is at /search?format=json.
SEARXNG_URL = os.environ.get("RECON_SEARXNG_URL", "http://127.0.0.1:8888")
# OpenAI-compatible embeddings endpoint. LM Studio serves the nomic embed model here.
EMBED_URL = os.environ.get("RECON_EMBED_URL", "http://127.0.0.1:1234/v1/embeddings")
EMBED_MODEL = os.environ.get("RECON_EMBED_MODEL", "text-embedding-nomic-embed-text-v1.5")
# How long to wait on the embeddings call (first call loads the model, which is slow).
EMBED_TIMEOUT_S = int(os.environ.get("RECON_EMBED_TIMEOUT", "120"))

WEB_HOST = os.environ.get("RECON_WEB_HOST", "127.0.0.1")
WEB_PORT = int(os.environ.get("RECON_WEB_PORT", "8700"))
