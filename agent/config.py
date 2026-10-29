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

# Local LLM, talked to over the OpenAI-compatible API so the model can be swapped.
# LM Studio defaults to :1234; Ollama is :11434. Model-agnostic on purpose.
LLM_BASE_URL = os.environ.get("RECON_LLM_URL", "http://127.0.0.1:1234/v1")
LLM_MODEL = os.environ.get("RECON_LLM_MODEL", "huihui-qwythos-9b-claude-mythos-5-1m-abliterated")
LLM_API_KEY = os.environ.get("RECON_LLM_KEY", "lm-studio")  # LM Studio ignores the value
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
SEARXNG_URL = os.environ.get("RECON_SEARXNG_URL", "http://127.0.0.1:8888")
EMBED_URL = os.environ.get("RECON_EMBED_URL", "http://127.0.0.1:1234/v1/embeddings")
EMBED_MODEL = os.environ.get("RECON_EMBED_MODEL", "text-embedding-nomic-embed-text-v1.5")

WEB_HOST = os.environ.get("RECON_WEB_HOST", "127.0.0.1")
WEB_PORT = int(os.environ.get("RECON_WEB_PORT", "8700"))
