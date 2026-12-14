"""Web interface: start runs, watch them live, approve gated steps, read the report.

The engine runs in a background thread per run. Events are pushed to an in-memory
queue that the browser consumes over SSE. Gated steps block the engine thread on a
threading.Event until the operator clicks approve/deny in the UI.
"""

from __future__ import annotations

import ipaddress
import json
import queue
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent import config  # noqa: E402
from agent.engine import Engine  # noqa: E402
from agent.llm import LLM, build_brains  # noqa: E402
from agent.report import write_report, build_html, runs_index, build_graph  # noqa: E402
from agent.scope import Scope  # noqa: E402
from agent.store import Store  # noqa: E402

app = FastAPI(title="recon-agent")
HERE = Path(__file__).resolve().parent


class Pending:
    def __init__(self, action: dict):
        self.action = action
        self.event = threading.Event()
        self.approved = False


class RunSession:
    def __init__(self, run_id_holder):
        # Full event log (not a consumable queue) so a client that navigates away and
        # comes back can RECONNECT and replay the whole run — the scan itself runs in a
        # server thread and never depended on the browser being connected.
        self.history: list[dict] = []
        self._new = threading.Event()
        self.pending: dict[int, Pending] = {}   # keyed by step
        self.run_id = None
        self.done = False
        self.stop = False

    def emit(self, kind: str, data: dict) -> None:
        self.history.append({"kind": kind, "data": data, "t": time.time()})
        self._new.set()
        if kind == "run_start":
            self.run_id = data["run_id"]
        if kind == "run_end":
            self.done = True

    def wait_new(self, timeout: float) -> None:
        self._new.wait(timeout)
        self._new.clear()


SESSIONS: dict[str, RunSession] = {}   # keyed by a session token (one active run per token here)


def _mark_stale_runs_interrupted() -> None:
    """A freshly started server has no live runs, so anything still marked 'running' in
    the DB is a leftover whose engine thread was killed by the last restart/crash. Mark
    those 'interrupted' so the reports list reflects reality (their findings are kept)."""
    try:
        store = Store()
        store.db.execute(
            "UPDATE runs SET status='interrupted', finished=COALESCE(finished, ?) WHERE status='running'",
            (time.time(),),
        )
        store.db.commit()
        store.close()
    except Exception:
        pass


_mark_stale_runs_interrupted()


class StartReq(BaseModel):
    scope_path: str = "config/scope-vm.yaml"
    targets: str = ""        # optional IP/CIDR(s) typed in the UI; override the scope's targets
    mode: str = ""           # infra | web | api — the engagement type
    autonomy: str = ""       # low | medium | high — override the scope's autonomy
    profile: str = ""        # local | openrouter | omniroute — override the model profile


def _run_engine(token: str, req: "StartReq") -> None:
    sess = SESSIONS[token]
    try:
        scope = Scope.load(req.scope_path)
    except Exception as e:
        sess.emit("error", {"msg": f"scope: {e}"})
        sess.emit("run_end", {"run_id": None, "report": None})
        return

    # A target typed in the UI overrides the scope file's targets (and its excludes),
    # so you don't have to edit YAML to point the agent at a new host.
    if req.targets.strip():
        try:
            nets = [ipaddress.ip_network(t, strict=False)
                    for t in req.targets.replace(",", " ").split()]
            if not nets:
                raise ValueError("no valid IP/CIDR given")
            scope.targets = nets
            scope.exclude = []
        except Exception as e:
            sess.emit("error", {"msg": f"target: {e}"})
            sess.emit("run_end", {"run_id": None, "report": None})
            return

    # UI overrides, so you never have to hand-edit YAML for a quick run.
    if req.autonomy in ("low", "medium", "high"):
        scope.autonomy = req.autonomy
    if req.profile in ("local", "openrouter", "omniroute"):
        scope.raw.setdefault("llm", {})["profile"] = req.profile
        # Explicitly picking a remote brain in the UI IS the consent the privacy gate asks for,
        # so target evidence may go to it; the local default still keeps everything on-box.
        if req.profile in ("openrouter", "omniroute"):
            scope.raw["llm"]["allow_remote"] = True
    elif req.profile == "hybrid":
        # Fast local worker + strong remote strategist cooperating. Picking it IS the consent.
        scope.raw.setdefault("llm", {}).update({"profile": "local", "hybrid": True, "allow_remote": True})
    if req.mode in ("infra", "web", "api"):
        scope.raw["mode"] = req.mode

    worker, strong, llm_note = build_brains(scope)
    if llm_note:
        sess.emit("thought", {"msg": llm_note})
    store = Store()

    def approve_cb(action: dict) -> bool:
        step = action.get("_step", 0)
        p = Pending(action)
        sess.pending[step] = p
        sess.emit("approval_needed", {"step": step, **_jsonable(action)})
        p.event.wait()                       # block the engine thread until the UI answers
        sess.pending.pop(step, None)
        return p.approved

    # Tag each action with its step so approvals can be matched in the UI.
    engine = Engine(scope, store, llm=worker, strong=strong, on_event=sess.emit)
    _orig = engine._execute

    def _execute(step, action, *a, **kw):
        action["_step"] = step
        return _orig(step, action, *a, **kw)

    engine._execute = _execute
    try:
        engine.run(approve_cb=approve_cb, should_stop=lambda: sess.stop)
    except Exception as e:
        sess.emit("error", {"msg": str(e)})
    finally:
        store.close()


def _jsonable(action: dict) -> dict:
    return {k: v for k, v in action.items() if not k.startswith("_")}


@app.post("/api/runs")
def start_run(req: StartReq):
    token = str(int(time.time() * 1000))
    SESSIONS[token] = RunSession(token)
    threading.Thread(target=_run_engine, args=(token, req), daemon=True).start()
    return {"token": token}


@app.get("/api/runs/{token}/events")
def stream_events(token: str):
    sess = SESSIONS.get(token)
    if not sess:
        raise HTTPException(404, "no such run")

    def gen():
        # Replay the whole log from the start (so a reconnecting client rebuilds its
        # view), then stream new events as they arrive. Works for the first connect and
        # for every reconnect after navigating away.
        i = 0
        while True:
            while i < len(sess.history):
                ev = sess.history[i]
                i += 1
                yield f"data: {json.dumps(ev)}\n\n"
                if ev["kind"] == "run_end":
                    return
            if sess.done:
                return
            sess.wait_new(timeout=15)
            yield ": keepalive\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


class Decision(BaseModel):
    approved: bool


@app.post("/api/runs/{token}/approve/{step}")
def approve(token: str, step: int, d: Decision):
    sess = SESSIONS.get(token)
    if not sess or step not in sess.pending:
        raise HTTPException(404, "no pending approval for that step")
    p = sess.pending[step]
    p.approved = d.approved
    p.event.set()
    sess.emit("approval_done", {"step": step, "approved": d.approved})  # so a replay removes the card
    return {"ok": True}


@app.post("/api/runs/{token}/stop")
def stop_run(token: str):
    """Ask the run to stop after the current step. Also releases any approval the engine is
    blocked on (as denied), so the thread doesn't hang waiting for a click."""
    sess = SESSIONS.get(token)
    if not sess:
        raise HTTPException(404, "no such run")
    sess.stop = True
    for p in sess.pending.values():
        p.approved = False
        p.event.set()
    sess.emit("thought", {"msg": "stop requested — finishing the current step…"})
    return {"ok": True}


@app.get("/api/runs/active")
def active_run():
    """The most recently started run that is still live on the server, so ANY page load (a
    fresh tab, another device) can attach to a run it didn't start itself — not just the tab
    that has the token in sessionStorage."""
    live = [(tok, s) for tok, s in SESSIONS.items() if s.run_id is not None and not s.done]
    if not live:
        return {"token": None}
    tok, s = max(live, key=lambda kv: kv[0])   # tokens are millisecond timestamps
    return {"token": tok, "run_id": s.run_id}


@app.get("/api/runs/{token}/alive")
def alive(token: str):
    """Does this token's run still exist on the server? Used to reconnect the UI after
    the page was navigated away and reloaded."""
    sess = SESSIONS.get(token)
    return {"exists": sess is not None, "done": bool(sess and sess.done),
            "run_id": sess.run_id if sess else None}


@app.get("/api/runs/{token}/state")
def run_state(token: str):
    sess = SESSIONS.get(token)
    if not sess or sess.run_id is None:
        return {"run_id": None, "hosts": [], "findings": []}
    store = Store()
    state = store.state_summary(sess.run_id)
    store.close()
    return {"run_id": sess.run_id, **state}


@app.get("/api/runs/{token}/knowledge")
def run_knowledge(token: str):
    """Everything the agent has LEARNED — the right pane: typed facts, the exploit-hypothesis
    board, captured credentials/usernames, and the model-call trace."""
    sess = SESSIONS.get(token)
    if not sess or sess.run_id is None:
        return {"facts": [], "hypotheses": [], "creds": [], "usernames": [], "llm": {}}
    store = Store()
    rid = sess.run_id
    facts = [f for f in store.facts(rid) if f["kind"] != "exploit_info"]
    hyps = store.hypotheses(rid)
    creds = store.found_creds(rid)
    users = store.found_usernames(rid)
    calls = store.llm_calls(rid)
    store.close()
    llm = {"calls": len(calls),
           "seconds": round(sum(c["seconds"] or 0 for c in calls), 1),
           "profile": next((c["profile"] for c in reversed(calls)), ""),
           "model": next((c["model"] for c in reversed(calls)), ""),
           "last": [c["purpose"] for c in calls[-5:]]}
    return {"facts": facts, "hypotheses": hyps,
            "creds": [{"u": u, "p": p} for u, p in creds], "usernames": users, "llm": llm}


@app.get("/api/runs/{token}/report", response_class=HTMLResponse)
def run_report(token: str):
    sess = SESSIONS.get(token)
    if not sess or sess.run_id is None:
        raise HTTPException(404, "no report yet")
    store = Store()
    html = build_html(store, sess.run_id)
    store.close()
    return HTMLResponse(html)


@app.get("/report/{run_id}", response_class=HTMLResponse)
def report_by_id(run_id: int):
    store = Store()
    html = build_html(store, run_id)
    store.close()
    return HTMLResponse(html)


@app.get("/api/runs/{token}/graph")
def run_graph(token: str):
    sess = SESSIONS.get(token)
    if not sess or sess.run_id is None:
        return {"nodes": [], "edges": []}
    store = Store()
    g = build_graph(store, sess.run_id)
    store.close()
    return g


@app.get("/api/report/{run_id}/graph")
def report_graph(run_id: int):
    store = Store()
    g = build_graph(store, run_id)
    store.close()
    return g


@app.get("/api/reports")
def list_reports():
    store = Store()
    data = runs_index(store)
    store.close()
    return {"runs": data}


@app.get("/reports", response_class=HTMLResponse)
def reports_page():
    return (HERE / "static" / "reports.html").read_text()


@app.get("/", response_class=HTMLResponse)
def index():
    return (HERE / "static" / "index.html").read_text()


app.mount("/static", StaticFiles(directory=str(HERE / "static")), name="static")
