"""The LLM reasoning layer: look at what's known, (optionally) research online, and
choose the approach most likely to work BEFORE anything runs — so the agent follows the
right path instead of wasting time on exploits that won't land.

Every choice is still validated in code (the module must be one the agent actually found)
and still goes through the operator's approval. The LLM advises; it never executes.
"""

from __future__ import annotations

import json

_PICK_SYS = (
    "You are an expert penetration tester on an AUTHORIZED lab engagement. "
    "Given a service and the Metasploit exploit modules available for it, choose the ONE "
    "module most likely to get code execution, and the payload to use — or decline if none "
    "really fits. On older Unix/Linux targets prefer a command-shell bind payload "
    "(cmd/unix/bind_perl): it lands far more reliably than a staged meterpreter across a NAT "
    "boundary. Use the research notes to avoid known dead ends. "
    'Reply with ONLY JSON: {"module":"<exact module from the list>","payload":"<payload or empty>",'
    '"rationale":"<one short sentence>","proceed":true}  OR  {"proceed":false,"rationale":"<why not>"}. '
    "Never invent a module that is not in the list."
)


_PICK_SCHEMA = {
    "type": "object",
    "properties": {
        "proceed": {"type": "boolean"},
        "module": {"type": "string"},
        "payload": {"type": "string"},
        "rationale": {"type": "string"},
    },
    "required": ["proceed", "rationale"],
    "additionalProperties": False,
}


def pick_exploit(llm, svc: dict, candidates: list[dict], notes: str = "") -> dict | None:
    """Ask the LLM which module+payload to try. Returns a validated choice, a declination,
    or None (caller should fall back to the deterministic pick). Never raises."""
    if llm is None or not candidates:
        return None
    valid = {c["module"] for c in candidates}
    cand_text = "\n".join(
        f"- {c['module']}  (rank {c.get('rank', '?')}, via {c.get('source', '?')})" for c in candidates
    )
    user = (
        f"Service: {svc.get('name', '')} {svc.get('product', '')} {svc.get('version', '')} "
        f"on port {svc.get('port', '')}\n"
        f"Metasploit modules found for it:\n{cand_text}\n"
        + (f"\nResearch notes from the web:\n{notes}\n" if notes else "")
        + "\nWhich module and payload are most likely to work here? JSON only."
    )
    try:
        obj = llm.chat_json(
            [{"role": "system", "content": _PICK_SYS}, {"role": "user", "content": user}],
            max_tokens=800, purpose="pick-exploit", schema=_PICK_SCHEMA,
        )
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("proceed") is False:
        return {"proceed": False, "rationale": str(obj.get("rationale", ""))[:200]}
    module = obj.get("module")
    if obj.get("proceed") and module in valid:   # must be a real, found module
        return {"proceed": True, "module": module,
                "payload": str(obj.get("payload", "") or ""),
                "rationale": str(obj.get("rationale", ""))[:200]}
    return None
