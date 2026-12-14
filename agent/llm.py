"""OpenAI-compatible client — one small class for any provider.

The agent's logic lives in the planner, not here: a model is an advisor whose every choice
is re-validated in code. This client just has to be reliable and swappable. It supports:

  * named PROFILES (local / openrouter / omniroute) resolved from config + the environment,
  * a `remote` flag so the engine can refuse to send target data off-box unless allowed,
  * reasoning control (a local reasoning model otherwise returns empty content),
  * structured output (response_format=json_schema) with a graceful fallback,
  * a couple of retries on transient errors,
  * an on_call hook so the engine can record a trace of every call (model, time, tokens).

Keys come from the environment via config; this module never logs or stores them.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from . import config


class LLM:
    def __init__(self, base_url=None, model=None, api_key=None, profile=None,
                 remote=None, extra=None):
        prof = config.LLM_PROFILES.get(profile or config.LLM_PROFILE, config.LLM_PROFILES["local"])
        self.profile = profile or config.LLM_PROFILE
        self.base_url = (base_url or prof["base_url"]).rstrip("/")
        self.preferred = model or prof["model"]   # what config wants, if it's loaded
        self.model = self.preferred               # what we actually send (resolved below)
        self.api_key = api_key if api_key is not None else prof["api_key"]
        self.remote = prof["remote"] if remote is None else remote
        self.extra = dict(prof.get("extra", {}) if extra is None else extra)
        self._resolved = False
        self.on_call = None        # optional: on_call(info_dict) for per-call tracing

    # ---- HTTP ----

    def _post(self, path: str, payload: dict, timeout: int) -> dict:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)

    def _models(self) -> list[str]:
        req = urllib.request.Request(f"{self.base_url}/models",
                                     headers={"Authorization": f"Bearer {self.api_key}"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            return [m.get("id") for m in json.load(resp).get("data", []) if m.get("id")]

    def available(self) -> bool:
        """True only if the endpoint is reachable AND a usable model is resolved. For a local
        server this means a model is loaded; for a remote one, that a key is set and the
        catalogue lists the model (we keep the configured name if the list can't be read)."""
        if self.remote and not self.api_key:
            return False
        try:
            models = self._models()
        except Exception:
            # A remote provider may not expose /models to us; trust the configured name.
            if self.remote and self.preferred:
                self.model, self._resolved = self.preferred, True
                return True
            return False
        if not models:
            return False
        self.model = self.preferred if self.preferred in models else models[0]
        self._resolved = True
        return True

    # ---- chat ----

    def chat(self, messages, temperature=config.LLM_TEMPERATURE, max_tokens=2048,
             timeout=config.LLM_TIMEOUT_S, schema=None, purpose="", retries=2) -> str:
        if not self._resolved:
            self.available()
        payload = {"model": self.model, "messages": messages,
                   "temperature": temperature, "max_tokens": max_tokens}
        payload.update(self.extra)
        if schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": purpose or "answer", "strict": True, "schema": schema},
            }
        started = time.time()
        last_err = None
        for attempt in range(retries + 1):
            try:
                data = self._post("/chat/completions", payload, timeout)
                msg = data["choices"][0]["message"]
                content = (msg.get("content") or "").strip() or (msg.get("reasoning_content") or "").strip()
                self._trace(purpose, time.time() - started, data.get("usage", {}), ok=True)
                return content
            except urllib.error.HTTPError as e:
                last_err = e
                # A provider that rejects response_format or reasoning_effort: drop them and retry.
                if e.code == 400 and (schema is not None or self.extra):
                    payload.pop("response_format", None)
                    for k in list(self.extra):
                        payload.pop(k, None)
                    schema = None
                    continue
                if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                break
            except Exception as e:  # noqa: BLE001 — transient network/parse errors get a retry
                last_err = e
                if attempt < retries:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                break
        self._trace(purpose, time.time() - started, {}, ok=False, error=str(last_err)[:200])
        return ""

    def chat_json(self, messages, schema=None, **kw) -> dict | None:
        """Chat and parse the first JSON object out of the reply. `schema` asks the provider
        for structured output; None if the reply isn't valid JSON."""
        text = self.chat(messages, schema=schema, **kw)
        return _extract_json(text)

    def _trace(self, purpose, seconds, usage, ok, error="") -> None:
        if self.on_call is None:
            return
        try:
            self.on_call({
                "profile": self.profile, "model": self.model, "purpose": purpose,
                "seconds": round(seconds, 2),
                "prompt_tokens": (usage or {}).get("prompt_tokens", 0),
                "completion_tokens": (usage or {}).get("completion_tokens", 0),
                "ok": ok, "error": error,
            })
        except Exception:  # noqa: BLE001 — tracing must never break a call
            pass


def build_llm(scope=None) -> "tuple[LLM | None, str]":
    """Build the LLM for a run, enforcing the remote-data gate. Returns (llm_or_None, note).
    A remote profile (OpenRouter/OmniRoute) is refused unless the scope sets llm.allow_remote,
    because the agent sends evidence about the target to the model; we fall back to the local
    profile in that case. None means no model is reachable (the agent runs rule-based)."""
    profile = (scope.raw.get("llm", {}) or {}).get("profile") if scope is not None else None
    llm = LLM(profile=profile)
    note = ""
    if llm.remote and not (scope is not None and scope.allow_remote_llm):
        note = (f"remote model profile '{llm.profile}' is blocked (scope llm.allow_remote is off) — "
                f"keeping everything on the local model")
        llm = LLM(profile="local")
    # Point at a concrete misconfiguration instead of a vague "not reachable", so a remote
    # brain that just needs a key or a model name is easy to fix.
    if llm.remote and not llm.api_key:
        return None, (note + "; " if note else "") + \
            f"profile '{llm.profile}' needs an API key (set {llm.profile.upper()}_API_KEY)"
    if llm.remote and not llm.preferred:
        return None, (note + "; " if note else "") + \
            f"profile '{llm.profile}' needs a model (set RECON_{llm.profile.upper()}_MODEL)"
    if not llm.available():
        return None, (note + "; " if note else "") + f"no model reachable on profile '{llm.profile}'"
    return llm, note


def build_brains(scope=None) -> "tuple[LLM | None, LLM | None, str]":
    """Build the run's brain(s): (worker, strategist, note).

    worker      — the selected profile (local by default); runs the cheap, frequent LLM work.
    strategist  — only when the scope asks for a hybrid (llm.hybrid): a STRONG remote model for
                  the hard decisions. None when not hybrid or when it can't be built, and the
                  worker then handles everything (single-brain, exactly as before)."""
    worker, note = build_llm(scope)
    strong = None
    cfg = (scope.raw.get("llm") or {}) if scope is not None else {}
    if cfg.get("hybrid"):
        sp = cfg.get("strong") or config.STRONG_PROFILE
        s = LLM(profile=sp)
        if not (scope is not None and scope.allow_remote_llm):
            note = _join(note, "hybrid strategist blocked (scope llm.allow_remote is off)")
        elif not s.api_key:
            note = _join(note, f"strategist '{sp}' needs an API key (set {sp.upper()}_API_KEY)")
        elif not s.preferred:
            note = _join(note, f"strategist '{sp}' needs a model (set RECON_{sp.upper()}_MODEL)")
        elif s.available():
            strong = s
            note = _join(note, f"hybrid: {worker.model if worker else 'rule-based'} worker + {s.model} strategist")
        else:
            note = _join(note, f"strategist '{sp}' not reachable")
    return worker, strong, note


def _join(a, b):
    return (a + "; " + b) if a else b


def _extract_json(text: str) -> dict | None:
    start = text.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except json.JSONDecodeError:
                        break
        start = text.find("{", start + 1)
    return None
