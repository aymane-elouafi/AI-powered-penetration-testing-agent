"""Render a run's state map and findings into a Markdown report."""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import config

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_BADGE = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}


def build_markdown(store, run_id: int) -> str:
    run = store.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    state = store.state_summary(run_id)
    actions = list(reversed(store.recent_actions(run_id, 500)))

    out = []
    w = out.append
    w(f"# Recon report — {run['engagement']}")
    w("")
    w(f"> Run #{run_id} · authorized by **{run['authorized_by']}** · "
      f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(run['started']))} · autonomy `{run['autonomy']}`")
    w("")
    w("_Scope was enforced in-tool and at the container firewall. No exploitation was performed; "
      "exploit references below are leads for manual, authorized follow-up._")
    w("")

    findings = sorted(state["findings"], key=lambda f: SEV_ORDER.get(f["severity"], 9))
    notable = [f for f in findings if f["severity"] in ("critical", "high", "medium")]

    w("## Summary")
    w("")
    w(f"- Hosts: **{len(state['hosts'])}**")
    w(f"- Open services: **{sum(len(h['services']) for h in state['hosts'])}**")
    w(f"- Findings: **{len(findings)}** "
      f"({sum(1 for f in findings if f['severity']=='high' or f['severity']=='critical')} high/critical, "
      f"{sum(1 for f in findings if f['severity']=='medium')} medium)")
    w("")

    if notable:
        w("## Notable findings")
        w("")
        for f in notable:
            w(f"### {SEV_BADGE.get(f['severity'],'')} {f['title']}")
            w(f"*severity: {f['severity']} · confidence: {f['confidence']}*")
            w("")
            if f["detail"]:
                w("```")
                w(f["detail"][:1500])
                w("```")
            refs = json.loads(f["refs"] or "[]")
            if refs:
                w("Exploit / reference leads:")
                for r in refs:
                    label = r.get("title") or r.get("id") or r.get("url")
                    url = r.get("url") or ""
                    w(f"- {label} {f'(<{url}>)' if url else ''}")
            w("")

    w("## Hosts and services")
    w("")
    for h in state["hosts"]:
        w(f"### {h['ip']}")
        if not h["services"]:
            w("_no open ports found_")
            w("")
            continue
        w("| Port | Service | Product | Version |")
        w("|------|---------|---------|---------|")
        for s in h["services"]:
            w(f"| {s['port']}/{s['proto']} | {s['name']} | {s['product']} | {s['version']} |")
        w("")

    w("## Activity log")
    w("")
    w("| # | Tool | Target | Decision | Status | Rationale |")
    w("|---|------|--------|----------|--------|-----------|")
    for a in actions:
        w(f"| {a['step']} | `{a['tool']}` | {a['target']} | {a['decision']} | {a['status']} | "
          f"{(a['rationale'] or '')[:80]} |")
    w("")
    return "\n".join(out)


def write_report(store, run_id: int) -> Path:
    md = build_markdown(store, run_id)
    path = config.REPORTS_DIR / f"run-{run_id}.md"
    path.write_text(md)
    return path
