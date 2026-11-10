"""Command-line entry point.

    python -m agent.cli run    --scope config/scope.yaml [--yes] [--vpn engagement.ovpn]
    python -m agent.cli report --run 3
    python -m agent.cli doctor
"""

from __future__ import annotations

import argparse
import sys

from . import config, container
from .engine import Engine
from .llm import LLM, build_llm
from .report import write_report
from .scope import Scope
from .store import Store

C = {"d": "\033[2m", "g": "\033[32m", "y": "\033[33m", "r": "\033[31m", "b": "\033[1m", "x": "\033[0m"}


def _print_event(kind: str, data: dict) -> None:
    if kind == "step":
        src = C["d"] + f"[{data['source']}]" + C["x"]
        print(f"{C['b']}#{data['step']}{C['x']} {data['tool']} → {data['target']} "
              f"({data['decision']}) {src}\n   {C['d']}{data['rationale']}{C['x']}")
    elif kind == "thought":
        print(f"   {C['d']}🧠 {data['msg']}{C['x']}")
    elif kind == "cmd_start":
        print(f"   {C['g']}${C['x']} {C['d']}{data['command']}{C['x']}")
    elif kind == "result":
        col = C["g"] if data["status"] == "done" else C["y"]
        print(f"   {col}{data['status']}{C['x']} in {data['elapsed']}s · {data['findings']} finding(s)")
    elif kind == "blocked":
        print(f"   {C['r']}BLOCKED{C['x']}: {data['reason']}")
    elif kind == "container":
        print(f"{C['d']}· {data['msg']}{C['x']}")
    elif kind == "run_end":
        print(f"\n{C['g']}{C['b']}Report:{C['x']} {data['report']}")


def _console_approval(auto_yes: bool):
    def cb(action: dict) -> bool:
        exploit = action.get("tier") == "exploit"
        # --yes auto-approves routine gated steps, but NEVER exploits: running an
        # exploit always needs an explicit human yes (same rule as the web UI).
        if auto_yes and not exploit:
            print(f"   {C['y']}auto-approving (--yes){C['x']} {action['tool']} {action['args']}")
            return True
        tag = f"{C['r']}EXPLOIT — code execution{C['x']}" if exploit else f"{C['y']}APPROVAL NEEDED{C['x']}"
        print(f"\n   {tag}: {action['tool']} {action['args']}")
        print(f"   tier={action['tier']} target={action['target']}")
        print(f"   why: {action['rationale']}")
        try:
            return input("   run this? [y/N] ").strip().lower() == "y"
        except EOFError:          # non-interactive: default to NO
            print("   (no TTY — denied)")
            return False
    return cb


def cmd_run(args) -> int:
    scope = Scope.load(args.scope)
    print(f"{C['b']}Engagement:{C['x']} {scope.engagement} · authorized by {scope.authorized_by}")
    print(f"{C['b']}Scope:{C['x']} {', '.join(str(n) for n in scope.targets)} · autonomy {scope.autonomy}\n")

    llm, llm_note = build_llm(scope)
    if llm_note:
        print(f"{C['y']}note: {llm_note}{C['x']}")
    if llm is None:
        print(f"{C['y']}running rule-based only (no AI reasoning, no report notes).{C['x']}")
    else:
        print(f"{C['b']}brain:{C['x']} {llm.model} via profile '{llm.profile}'")
    print()

    store = Store()
    engine = Engine(scope, store, llm=llm, on_event=_print_event)
    try:
        engine.run(approve_cb=_console_approval(args.yes), vpn_ovpn=args.vpn)
    finally:
        store.close()
    return 0


def cmd_report(args) -> int:
    store = Store()
    path = write_report(store, args.run)
    store.close()
    print(f"wrote {path}")
    return 0


def cmd_doctor(args) -> int:
    ok = True
    print("checking prerequisites…")
    import shutil
    if shutil.which("docker"):
        print(f"  {C['g']}✓{C['x']} docker on PATH")
    else:
        print(f"  {C['r']}✗{C['x']} docker not found"); ok = False
    if container.image_exists():
        print(f"  {C['g']}✓{C['x']} Kali image {config.KALI_IMAGE} built")
    else:
        print(f"  {C['y']}·{C['x']} Kali image not built yet (run: docker build -t {config.KALI_IMAGE} kali/)")
    llm = LLM()
    if llm.available():
        print(f"  {C['g']}✓{C['x']} LLM reachable: {llm.model} via profile '{llm.profile}' ({config.LLM_BASE_URL})")
    else:
        print(f"  {C['y']}·{C['x']} LLM not reachable on profile '{config.LLM_PROFILE}' at {config.LLM_BASE_URL} (optional)")
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="recon-agent")
    sub = p.add_subparsers(dest="cmd", required=True)

    pr = sub.add_parser("run", help="run an engagement")
    pr.add_argument("--scope", required=True)
    pr.add_argument("--yes", action="store_true", help="auto-approve steps that need approval")
    pr.add_argument("--vpn", help="path to an .ovpn file to use inside the container")
    pr.set_defaults(func=cmd_run)

    prp = sub.add_parser("report", help="re-render a run's report")
    prp.add_argument("--run", type=int, required=True)
    prp.set_defaults(func=cmd_report)

    sub.add_parser("doctor", help="check prerequisites").set_defaults(func=cmd_doctor)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
