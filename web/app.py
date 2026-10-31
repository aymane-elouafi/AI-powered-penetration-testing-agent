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
from agent.llm import LLM  # noqa: E402
from agent.report import write_report, build_html, runs_index  # noqa: E402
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
        self.events: queue.Queue = queue.Queue()
        self.pending: dict[int, Pending] = {}   # keyed by step
        self.run_id = None
        self.done = False

    def emit(self, kind: str, data: dict) -> None:
        self.events.put({"kind": kind, "data": data, "t": time.time()})
        if kind == "run_start":
            self.run_id = data["run_id"]
        if kind == "run_end":
            self.done = True


SESSIONS: dict[str, RunSession] = {}   # keyed by a session token (one active run per token here)


class StartReq(BaseModel):
    scope_path: str = "config/scope.yaml"
    targets: str = ""   # optional IP/CIDR(s) typed in the UI; override the scope file's targets


def _run_engine(token: str, scope_path: str, targets: str = "") -> None:
    sess = SESSIONS[token]
    try:
        scope = Scope.load(scope_path)
    except Exception as e:
        sess.emit("error", {"msg": f"scope: {e}"})
        sess.emit("run_end", {"run_id": None, "report": None})
        return

    # A target typed in the UI overrides the scope file's targets (and its excludes),
    # so you don't have to edit YAML to point the agent at a new host.
    if targets.strip():
        try:
            nets = [ipaddress.ip_network(t, strict=False)
                    for t in targets.replace(",", " ").split()]
            if not nets:
                raise ValueError("no valid IP/CIDR given")
            scope.targets = nets
            scope.exclude = []
        except Exception as e:
            sess.emit("error", {"msg": f"target: {e}"})
            sess.emit("run_end", {"run_id": None, "report": None})
            return

    llm = LLM()
    llm = llm if llm.available() else None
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
    engine = Engine(scope, store, llm=llm, on_event=sess.emit)
    _orig = engine._execute

    def _execute(step, action, *a, **kw):
        action["_step"] = step
        return _orig(step, action, *a, **kw)

    engine._execute = _execute
    try:
        engine.run(approve_cb=approve_cb)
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
    threading.Thread(target=_run_engine, args=(token, req.scope_path, req.targets), daemon=True).start()
    return {"token": token}


@app.get("/api/runs/{token}/events")
def stream_events(token: str):
    sess = SESSIONS.get(token)
    if not sess:
        raise HTTPException(404, "no such run")

    def gen():
        while True:
            try:
                ev = sess.events.get(timeout=20)
            except queue.Empty:
                yield ": keepalive\n\n"
                if sess.done:
                    break
                continue
            yield f"data: {json.dumps(ev)}\n\n"
            if ev["kind"] == "run_end":
                break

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
    return {"ok": True}


@app.get("/api/runs/{token}/state")
def run_state(token: str):
    sess = SESSIONS.get(token)
    if not sess or sess.run_id is None:
        return {"run_id": None, "hosts": [], "findings": []}
    store = Store()
    state = store.state_summary(sess.run_id)
    store.close()
    return {"run_id": sess.run_id, **state}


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
