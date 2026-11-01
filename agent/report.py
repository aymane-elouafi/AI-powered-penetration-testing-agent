"""Render a run's state map and findings into a Markdown report."""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import attack, config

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
    w("_Scope was enforced in-tool and at the container firewall. Exploit validation, where shown, "
      "ran only against in-scope targets after operator approval. Authorized testing only._")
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
    write_html(store, run_id)   # keep a styled HTML copy alongside the markdown
    return path


# --------------------------------------------------------------------------
# Styled HTML report
# --------------------------------------------------------------------------

import html as _html  # noqa: E402

SEV_COLOR = {"critical": "#f85149", "high": "#f0883e", "medium": "#d29922",
             "low": "#58a6ff", "info": "#8b949e"}

_REPORT_CSS = """
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--dim:#8b949e;--accent:#58a6ff;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif;padding:0 0 60px}
.wrap{max-width:900px;margin:0 auto;padding:0 20px}
header{border-bottom:1px solid var(--border);padding:22px 0;margin-bottom:8px}
h1{font-size:22px;margin:0 0 6px}h2{font-size:15px;text-transform:uppercase;letter-spacing:.06em;
color:var(--dim);margin:28px 0 12px;border-bottom:1px solid var(--border);padding-bottom:6px}
.meta{color:var(--dim);font-size:13px}.note{color:var(--dim);font-size:13px;font-style:italic;margin:10px 0}
.tiles{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}
.tile{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 18px;min-width:120px}
.tile .n{font-size:26px;font-weight:700}.tile .l{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
.finding{background:var(--panel);border:1px solid var(--border);border-left-width:4px;border-radius:8px;
padding:12px 16px;margin:10px 0}
.finding .t{font-weight:650;font-size:15px}.finding .s{font-size:12px;color:var(--dim);margin:2px 0 8px}
.badge{display:inline-block;font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;
border-radius:20px;color:#0d1117;margin-right:8px}
pre{background:#0b0f14;border:1px solid var(--border);border-radius:6px;padding:10px 12px;overflow-x:auto;
font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#c9d1d9;white-space:pre-wrap}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:6px 0}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--border)}
th{color:var(--dim);font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.05em}
td.mono,th+td{font-family:ui-monospace,Menlo,Consolas,monospace}
a{color:var(--accent)}.refs a,.refs div{display:block;font-size:13px;margin:3px 0;color:var(--dim)}.refs a{color:var(--accent)}
.back{display:inline-block;margin:16px 0;color:var(--accent);text-decoration:none}
.empty{color:var(--dim);font-style:italic}
.actstep{background:var(--panel);border:1px solid var(--border);border-radius:8px;margin:7px 0;padding:0 12px}
.actstep summary{cursor:pointer;padding:10px 0;display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13.5px}
.actstep summary::-webkit-details-marker{color:var(--dim)}
.anum{color:var(--dim);font-family:ui-monospace,monospace}
.atool{color:var(--accent);font-weight:600;font-family:ui-monospace,monospace}
.adec{color:var(--dim);font-size:12px}
.astate{margin-left:auto;font-size:12px}.astate.ok{color:#3fb950}.astate.warn{color:var(--med,#d29922)}.astate.bad{color:#f85149}
.arat{color:var(--dim);font-size:12.5px;font-style:italic;margin:0 0 8px}
.acmd{font-family:ui-monospace,monospace;font-size:12.5px;color:#cdd9e5;margin:2px 0 6px;word-break:break-all}
.acmd .prompt{color:#3fb950;font-weight:700;margin-right:5px}
.aout{background:#080b10;border:1px solid var(--border);border-radius:6px;padding:9px 11px;margin:0 0 12px;
font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#9fb0c3;white-space:pre-wrap;word-break:break-word;
max-height:360px;overflow:auto}
.atech{font-family:ui-monospace,monospace;font-size:11px;color:#a371f7;border:1px solid #3a2d52;
border-radius:4px;padding:1px 6px;cursor:help}
.fix{margin-top:10px;padding:9px 12px;background:rgba(63,185,80,.07);border:1px solid rgba(63,185,80,.3);
border-radius:6px;font-size:13px;color:#c9d7c9}.fix b{color:#3fb950}
"""


def _esc(s) -> str:
    return _html.escape(str(s or ""))


def build_html(store, run_id: int) -> str:
    run = store.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    if not run:
        return "<h1>No such run</h1>"
    state = store.state_summary(run_id)
    actions = list(reversed(store.recent_actions(run_id, 500)))
    findings = sorted(state["findings"], key=lambda f: SEV_ORDER.get(f["severity"], 9))
    notable = [f for f in findings if f["severity"] in ("critical", "high", "medium")]
    n_hi = sum(1 for f in findings if f["severity"] in ("high", "critical"))
    n_med = sum(1 for f in findings if f["severity"] == "medium")
    n_svc = sum(len(h["services"]) for h in state["hosts"])

    p = [f"<!doctype html><html lang=en><head><meta charset=utf-8>"
         f"<meta name=viewport content='width=device-width,initial-scale=1'>"
         f"<title>Report — {_esc(run['engagement'])} (run {run_id})</title>"
         f"<style>{_REPORT_CSS}</style></head><body><div class=wrap>"]
    p.append("<a class=back href='/reports'>← all reports</a>")
    p.append(f"<header><h1>{_esc(run['engagement'])}</h1>"
             f"<div class=meta>Run #{run_id} · authorized by <b>{_esc(run['authorized_by'])}</b> · "
             f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(run['started']))} · "
             f"autonomy <code>{_esc(run['autonomy'])}</code> · status {_esc(run['status'])}</div></header>")
    p.append("<div class=note>Scope was enforced in-tool and at the container firewall. Exploit "
             "validation, where shown, ran only against in-scope targets after operator approval. "
             "Authorized testing only.</div>")

    p.append("<div class=tiles>"
             f"<div class=tile><div class=n>{len(state['hosts'])}</div><div class=l>Hosts</div></div>"
             f"<div class=tile><div class=n>{n_svc}</div><div class=l>Services</div></div>"
             f"<div class=tile><div class=n>{len(findings)}</div><div class=l>Findings</div></div>"
             f"<div class=tile><div class=n style='color:{SEV_COLOR['high']}'>{n_hi}</div><div class=l>High/Crit</div></div>"
             f"<div class=tile><div class=n style='color:{SEV_COLOR['medium']}'>{n_med}</div><div class=l>Medium</div></div>"
             "</div>")

    if notable:
        p.append("<h2>Notable findings</h2>")
        for f in notable:
            col = SEV_COLOR.get(f["severity"], "#8b949e")
            p.append(f"<div class=finding style='border-left-color:{col}'>"
                     f"<div class=t><span class=badge style='background:{col}'>{_esc(f['severity'])}</span>"
                     f"{_esc(f['title'])}</div>"
                     f"<div class=s>confidence: {_esc(f['confidence'])}</div>")
            if f["detail"]:
                p.append(f"<pre>{_esc(f['detail'][:1500])}</pre>")
            refs = json.loads(f["refs"] or "[]")
            if refs:
                p.append("<div class=refs>")
                for r in refs:
                    label = _esc(r.get("title") or r.get("id") or r.get("url"))
                    url = str(r.get("url") or "")
                    if url.startswith("http"):
                        p.append(f"<a href='{_esc(url)}' target=_blank rel=noreferrer>{label}</a>")
                    else:
                        p.append(f"<div>{label}</div>")
                p.append("</div>")
            fix = attack.remediation(f["kind"])
            if fix:
                p.append(f"<div class=fix><b>Remediation.</b> {_esc(fix)}</div>")
            p.append("</div>")

    p.append("<h2>Hosts &amp; services</h2>")
    for h in state["hosts"]:
        p.append(f"<h3 style='font-family:ui-monospace,monospace'>{_esc(h['ip'])}</h3>")
        if not h["services"]:
            p.append("<p class=empty>no open ports found</p>"); continue
        p.append("<table><tr><th>Port</th><th>Service</th><th>Product</th><th>Version</th></tr>")
        for s in h["services"]:
            p.append(f"<tr><td class=mono>{s['port']}/{_esc(s['proto'])}</td><td>{_esc(s['name'])}</td>"
                     f"<td>{_esc(s['product'])}</td><td>{_esc(s['version'])}</td></tr>")
        p.append("</table>")

    p.append("<h2>Activity — commands &amp; output</h2>")
    p.append("<p class=note>Every step the agent ran, with the exact command and its output. Click to expand.</p>")
    for a in actions:
        cmd = a["command"] if "command" in a.keys() else ""
        out = _read_artifact(a["artifact"]) if a["artifact"] else ""
        st = _esc(a["status"] or "")
        stcls = "ok" if a["status"] == "done" else "bad" if a["status"] in ("error", "blocked") else "warn"
        tech = attack.technique(a["tool"])
        techtag = f"<span class=atech title='{_esc(tech[1])}'>{tech[0]}</span>" if tech else ""
        p.append(f"<details class=actstep><summary><span class=anum>#{a['step']}</span> "
                 f"<span class=atool>{_esc(a['tool'])}</span> → {_esc(a['target'])} "
                 f"{techtag} <span class=adec>{_esc(a['decision'])}</span> "
                 f"<span class='astate {stcls}'>{st}</span></summary>")
        if a["rationale"]:
            p.append(f"<div class=arat>{_esc(a['rationale'])}</div>")
        if cmd:
            p.append(f"<div class=acmd><span class=prompt>$</span> {_esc(cmd)}</div>")
        if out:
            p.append(f"<pre class=aout>{_esc(out)}</pre>")
        elif not cmd:
            p.append("<div class=arat>(no command run)</div>")
        p.append("</details>")
    p.append("</div></body></html>")
    return "".join(p)


def _read_artifact(path: str, cap: int = 8000) -> str:
    try:
        text = Path(path).read_text(errors="replace")
    except Exception:
        return ""
    return text if len(text) <= cap else text[:cap] + f"\n… ({len(text) - cap} more bytes)"


def write_html(store, run_id: int) -> Path:
    path = config.REPORTS_DIR / f"run-{run_id}.html"
    path.write_text(build_html(store, run_id))
    return path


def build_graph(store, run_id: int) -> dict:
    """Attack-surface graph for a run: host → services → notable findings, as
    Cytoscape nodes/edges. (Info-level findings are omitted to keep it focused.)"""
    db = store.db
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()

    def add(node: dict) -> None:
        if node["data"]["id"] not in seen:
            seen.add(node["data"]["id"])
            nodes.append(node)

    for h in db.execute("SELECT id, ip FROM hosts WHERE run_id=?", (run_id,)):
        add({"data": {"id": f"h{h['id']}", "label": h["ip"], "type": "host"}})

    for s in db.execute(
        "SELECT s.* FROM services s JOIN hosts h ON s.host_id=h.id WHERE h.run_id=?", (run_id,)
    ):
        sid = f"s{s['id']}"
        prod = f"{s['product']} {s['version']}".strip()
        add({"data": {"id": sid, "label": f"{s['port']}/{s['name']}", "type": "service", "info": prod}})
        if f"h{s['host_id']}" in seen:
            edges.append({"data": {"id": f"eh{s['host_id']}-{sid}",
                                   "source": f"h{s['host_id']}", "target": sid}})

    for f in db.execute(
        "SELECT * FROM findings WHERE run_id=? AND severity!='info' ORDER BY id", (run_id,)
    ):
        fid = f"f{f['id']}"
        add({"data": {"id": fid, "label": (f["title"] or "")[:40], "type": "finding",
                      "sev": f["severity"], "kind": f["kind"]}})
        src = (f"s{f['service_id']}" if f["service_id"] and f"s{f['service_id']}" in seen
               else f"h{f['host_id']}" if f["host_id"] and f"h{f['host_id']}" in seen else None)
        if src:
            edges.append({"data": {"id": f"e{src}-{fid}", "source": src, "target": fid}})
    return {"nodes": nodes, "edges": edges}


def runs_index(store) -> list[dict]:
    """Summary of every run, newest first, for the reports history page."""
    rows = store.db.execute("SELECT * FROM runs ORDER BY id DESC").fetchall()
    out = []
    for r in rows:
        counts = store.db.execute(
            "SELECT severity, COUNT(*) c FROM findings WHERE run_id=? GROUP BY severity", (r["id"],)
        ).fetchall()
        by = {c["severity"]: c["c"] for c in counts}
        out.append({
            "id": r["id"], "engagement": r["engagement"], "authorized_by": r["authorized_by"],
            "started": r["started"], "status": r["status"],
            "findings": sum(by.values()),
            "high": by.get("high", 0) + by.get("critical", 0), "medium": by.get("medium", 0),
        })
    return out
