"""The run loop: plan → gate → execute → parse → record, until done or out of budget.

The gate is where autonomy is enforced: tools whose tier the scope permits run
automatically; everything else is handed to `approve_cb`, which the CLI or web UI
answers. Exploitation tools can never be auto-approved (scope.auto_allowed).
"""

from __future__ import annotations

import time
from typing import Callable

from . import attack, container, doctor, evidence
from .llm import LLM
from .planner import Planner
from .report import write_report
from .sandbox import Sandbox, SandboxError
from .scope import ScopeError
from .store import Store
from .tools.registry import TOOLS, ToolContext

# approve_cb(action: dict) -> bool. Default denies anything needing approval (safe default).
ApproveCb = Callable[[dict], bool]


class Engine:
    def __init__(self, scope, store: Store, llm: LLM | None = None,
                 on_event: Callable[[str, dict], None] | None = None, strong: LLM | None = None):
        self.scope = scope
        self.store = store
        self.llm = llm            # worker: cheap/frequent LLM work (command repair)
        self.strong = strong      # strategist: the hard decisions (hybrid); None = worker does all
        self.on_event = on_event or (lambda kind, data: None)

    def run(self, approve_cb: ApproveCb | None = None, manage_container=True, vpn_ovpn=None,
            should_stop: "Callable[[], bool] | None" = None) -> int:
        approve_cb = approve_cb or (lambda action: False)
        should_stop = should_stop or (lambda: False)
        run_id = self.store.start_run(self.scope)
        self.on_event("run_start", {"run_id": run_id, "engagement": self.scope.engagement})
        # Record a trace of every model call (profile, model, time, tokens) for the UI — both
        # brains in a hybrid run.
        for brain in (self.llm, self.strong):
            if brain is not None:
                brain.on_call = lambda info, rid=run_id: self.store.add_llm_call(rid, info)
        if self.strong is not None and self.strong is not self.llm:
            worker = self.llm.model if self.llm is not None else "rule-based"
            self.on_event("thought", {"msg": f"Hybrid brain online — {worker} worker (fast, local) + "
                                             f"{self.strong.model} strategist (the hard calls). Every "
                                             f"choice is still re-checked in code before it runs."})
        elif self.llm is not None:
            where = "local" if not getattr(self.llm, "remote", False) else f"remote:{self.llm.profile}"
            self.on_event("thought", {"msg": f"LLM brain online ({self.llm.model} via {where}) — "
                                             f"I'll reason about the best path, but every choice is "
                                             f"re-checked in code before it runs."})
        else:
            self.on_event("thought", {"msg": "No LLM reachable — running rule-based "
                                             "(start LM Studio's local server on :1234 for the brain)."})

        if manage_container:
            self.on_event("container", {"msg": "starting Kali container with scope firewall"})
            container.ensure(self.scope, vpn_ovpn)

        sandbox = Sandbox(self.scope, run_id)
        planner = Planner(self.scope, self.store, run_id, llm=self.llm, on_event=self.on_event,
                          strong=self.strong)
        deadline = time.time() + self.scope.max_minutes * 60
        step = 0
        status = "error"

        try:
            while step < self.scope.max_steps and time.time() < deadline:
                if should_stop():
                    self.on_event("idle", {"msg": "stopped by operator"})
                    status = "stopped"
                    break
                action = planner.next_action()
                if action is None:
                    self.on_event("idle", {"msg": "nothing left to do"})
                    break
                step += 1
                self._execute(step, action, sandbox, planner, approve_cb)
            if status != "stopped":
                status = "done"
        except KeyboardInterrupt:
            status = "aborted"
        finally:
            self.store.finish_run(run_id, status)
            report = write_report(self.store, run_id)
            if manage_container:
                container.stop()
            self.on_event("run_end", {"run_id": run_id, "report": str(report)})
        return run_id

    def _llm_repair(self, argv, output) -> "list[str] | None":
        """Ask the model once to fix a command that failed, when no deterministic rule matched.
        The reply must keep the same binary and pass the sandbox gate — it is a repair, not a
        new action. None if there is no model or the reply is unusable."""
        import shlex
        from .sandbox import validate_argv
        if self.llm is None:
            return None
        binary = argv[0].rsplit("/", 1)[-1]
        sys = ("You fix a failed recon command. Reply ONLY JSON {\"command\":\"...\"} with the "
               "corrected command. Keep the SAME program (" + binary + ") and the SAME target; "
               "change only flags/arguments. No pipes or shell operators.")
        user = f"Command:\n{' '.join(argv)}\n\nIt failed with:\n{(output or '')[:600]}\n\nCorrected command?"
        try:
            obj = self.llm.chat_json([{"role": "system", "content": sys},
                                      {"role": "user", "content": user}], max_tokens=200, purpose="repair")
        except Exception:  # noqa: BLE001
            return None
        cmd = (obj or {}).get("command", "")
        try:
            fixed = shlex.split(cmd)
        except ValueError:
            return None
        if not fixed or fixed[0].rsplit("/", 1)[-1] != binary:
            return None
        try:
            validate_argv(self.scope, fixed)   # same allowlist + scope + no-metachars gate
        except Exception:  # noqa: BLE001
            return None
        return fixed

    def _execute(self, step, action, sandbox, planner, approve_cb) -> None:
        tool = action["tool"]
        # Gate. (The approval UI/event is raised by the approve_cb itself — the web layer
        # registers the pending approval and emits 'approval_needed'; the CLI prompts. The
        # engine must NOT also emit it, or the web UI shows the card twice.)
        if self.scope.auto_allowed(action["tier"]):
            decision = "auto"
        else:
            decision = "approved" if approve_cb(action) else "denied"

        action_id = self.store.log_action(
            action["run_id"] if "run_id" in action else planner.run_id,
            step, tool, action["args"], action["target"], action["tier"],
            action["rationale"], decision,
        )
        self.on_event("step", {"step": step, "tool": tool, "target": action["target"],
                               "decision": decision, "rationale": action["rationale"],
                               "source": action["source"], "attck": attack.technique(tool),
                               "phase": action.get("phase", "")})
        if decision == "denied":
            self.store.finish_action(action_id, "error", summary="denied by operator")
            return

        # Build the exact command, show it, then run it with output streaming live.
        try:
            argv = TOOLS[tool].build(action["args"])
        except (SandboxError, ScopeError, KeyError, TypeError) as e:
            self.store.finish_action(action_id, "blocked", summary=str(e))
            self.on_event("blocked", {"step": step, "tool": tool, "reason": str(e)})
            return
        command = " ".join(argv)
        self.store.set_command(action_id, command)
        self.on_event("cmd_start", {"step": step, "tool": tool, "command": command})

        emitted = {"n": 0}

        def _on_output(line: str) -> None:
            # Stream output to the UI, capped so one noisy tool can't flood the event log.
            if emitted["n"] < 300:
                self.on_event("cmd_output", {"step": step, "line": line})
            elif emitted["n"] == 300:
                self.on_event("cmd_output", {"step": step, "line": "… output truncated (full output in report)"})
            emitted["n"] += 1

        try:
            result = sandbox.run(argv, action_id, on_output=_on_output)
        except (SandboxError, ScopeError) as e:
            self.store.finish_action(action_id, "blocked", summary=str(e))
            self.on_event("blocked", {"step": step, "tool": tool, "reason": str(e)})
            return

        # Command doctor: a tool that failed — whether it exited non-zero OR exited 0 with a
        # usage/syntax/connect error in its output (which the old code accepted as "done") —
        # gets ONE repair and re-run, like a human noticing the error. A known pattern is fixed
        # deterministically; otherwise the LLM is asked for a corrected command, gated the same.
        def _failed(r):
            return r["status"] in ("error", "timeout") or doctor.looks_failed(r["output"], r["elapsed"])

        if _failed(result):
            fixed = doctor.repair(argv, result["output"]) or self._llm_repair(argv, result["output"])
            if fixed is not None and fixed != argv:
                fixed_cmd = " ".join(fixed)
                self.on_event("thought", {"msg": f"Command failed; retrying with a fix: {fixed_cmd}"})
                self.store.set_command(action_id, fixed_cmd)
                self.on_event("cmd_start", {"step": step, "tool": tool, "command": fixed_cmd})
                try:
                    result = sandbox.run(fixed, action_id, on_output=_on_output)
                    argv = fixed
                except (SandboxError, ScopeError) as e:
                    self.store.finish_action(action_id, "blocked", summary=str(e))
                    self.on_event("blocked", {"step": step, "tool": tool, "reason": str(e)})
                    return
            # Record an exit-0-but-failed step honestly, so it isn't filed as a clean success.
            if _failed(result) and result["status"] == "done":
                result["status"] = "failed"

        # Record raw result, then parse into findings.
        self.store.finish_action(action_id, result["status"], result["artifact"],
                                 result["output"][:2000])
        host_id, service_id = self.store.resolve_context(
            planner.run_id, action["args"].get("target", ""), action["args"].get("port")
        )
        ctx = ToolContext(self.store, planner.run_id, host_id, service_id, scope=self.scope)
        findings = TOOLS[tool].apply(result["output"], ctx)
        for f in findings:
            self.store.add_finding(
                planner.run_id, f.get("host_id"), f.get("service_id"),
                f["kind"], f["title"], f["detail"],
                f.get("severity", "info"), f.get("confidence", "unconfirmed"), f.get("refs"),
            )

        # Evidence layer: turn the raw output into typed facts + a readable digest, so the
        # agent keeps what it learned (a version, a vuln hint, a path) instead of a title.
        facts, digest = evidence.extract(tool, action["args"], result["output"])
        self.store.set_digest(action_id, digest)
        new_facts = []
        for fact in facts:
            if self.store.add_fact(planner.run_id, host_id, fact, action_id):
                new_facts.append(fact)
            # A later tool can upgrade a service we only half-identified (Samba '' -> 2.2.1a).
            if fact["kind"] == "version" and fact.get("port"):
                _hid, sid = self.store.resolve_context(planner.run_id, action["args"].get("target", ""), fact["port"])
                if sid:
                    self.store.refine_service(sid, fact["key"], fact["value"])
            # Any user name found by ANY tool (SMB, NFS, a web page) goes into the username
            # pool, so credential testing reuses it — not just the ones the SMB parser added.
            if fact["kind"] == "user":
                self.store.add_username(planner.run_id, fact["value"], fact.get("detail", "") or "evidence")
        if facts:
            self.on_event("facts", {"step": step, "new": len(new_facts),
                                    "items": [f"{f['kind']}:{f['key']}={f['value']}" for f in new_facts[:8]]})

        # Feedback loop: if this tool came from a KB entry, record whether it paid off
        # (produced at least one finding) so the entry gets verified or eventually demoted.
        kid = action.get("knowledge_id")
        if kid is not None:
            self.store.record_outcome(kid, worked=len(findings) >= 1)
        # Let the planner react to how the step went — classify an exploit outcome, advance
        # the retry ladder, learn a working fingerprint. Never let it break the run.
        try:
            planner.observe(action, result)
        except Exception:  # noqa: BLE001
            pass
        self.on_event("result", {"step": step, "tool": tool, "status": result["status"],
                                 "elapsed": result["elapsed"], "findings": len(findings)})
