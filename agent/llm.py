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
        self.model = model
        self.api_key = api_key

    def _post(self, path: str, payload: dict, timeout: int) -> dict:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)

    def chat(self, messages: list[dict], temperature=config.LLM_TEMPERATURE,
             max_tokens=2048, timeout=config.LLM_TIMEOUT_S) -> str:
        data = self._post("/chat/completions", {
            "model": self.model, "messages": messages,
            "temperature": temperature, "max_tokens": max_tokens,
        }, timeout)
        return (data["choices"][0]["message"].get("content") or "").strip()

    def chat_json(self, messages: list[dict], **kw) -> dict | None:
        """Chat and parse the first JSON object out of the reply. None if it isn't valid JSON."""
        text = self.chat(messages, **kw)
        return _extract_json(text)

    def available(self) -> bool:
        try:
            req = urllib.request.Request(f"{self.base_url}/models",
                                         headers={"Authorization": f"Bearer {self.api_key}"})
            urllib.request.urlopen(req, timeout=5)
            return True
        except Exception:
            return False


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
