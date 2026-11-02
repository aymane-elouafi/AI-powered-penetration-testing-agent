"""Thin OpenAI-compatible client. Works against LM Studio or Ollama unchanged.

Kept deliberately small: the agent's logic lives in the planner, not here, because
a 9B local model is not reliable enough to be the decision-maker (see project notes).
"""

from __future__ import annotations

import json
import urllib.request

from . import config


class LLM:
    def __init__(self, base_url=config.LLM_BASE_URL, model=config.LLM_MODEL, api_key=config.LLM_API_KEY):
        self.base_url = base_url.rstrip("/")
        self.preferred = model      # what config wants, if it's loaded
        self.model = model          # what we actually send (resolved to a loaded model)
        self.api_key = api_key
        self._resolved = False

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
        with urllib.request.urlopen(req, timeout=5) as resp:
            return [m.get("id") for m in json.load(resp).get("data", []) if m.get("id")]

    def available(self) -> bool:
        """True only if the server is up AND a model is loaded. Resolves `self.model` to the
        configured model if it's loaded, otherwise to whatever IS loaded — so the agent works
        with any model the user picked, not just the one named in config."""
        try:
            models = self._models()
        except Exception:
            return False
        if not models:
            return False            # server up but no model loaded -> can't chat
        self.model = self.preferred if self.preferred in models else models[0]
        self._resolved = True
        return True

    def chat(self, messages: list[dict], temperature=config.LLM_TEMPERATURE,
             max_tokens=2048, timeout=config.LLM_TIMEOUT_S) -> str:
        if not self._resolved:
            self.available()        # resolve the model name before the first call
        data = self._post("/chat/completions", {
            "model": self.model, "messages": messages,
            "temperature": temperature, "max_tokens": max_tokens,
        }, timeout)
        msg = data["choices"][0]["message"]
        content = (msg.get("content") or "").strip()
        # Reasoning models (e.g. the huihui qwythos build) can return empty content and put
        # everything in reasoning_content; fall back to it so chat_json can still find JSON.
        return content or (msg.get("reasoning_content") or "").strip()

    def chat_json(self, messages: list[dict], **kw) -> dict | None:
        """Chat and parse the first JSON object out of the reply. None if it isn't valid JSON."""
        text = self.chat(messages, **kw)
        return _extract_json(text)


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
