"use strict";
const $ = (s) => document.querySelector(s);
let token = null;

const statusEl = $("#status");
const logEl = $("#log");
const approvalsEl = $("#approvals");
const findingsEl = $("#findings");

function setStatus(s) { statusEl.className = "status " + s; statusEl.textContent = s; }

function log(html, cls = "") {
  const div = document.createElement("div");
  if (cls) div.className = cls;
  div.innerHTML = html;
  logEl.appendChild(div);
  logEl.scrollTop = logEl.scrollHeight;
}

const esc = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

$("#start").onclick = async () => {
  logEl.innerHTML = ""; approvalsEl.innerHTML = ""; findingsEl.innerHTML = "";
  $("#report").disabled = true;
  setStatus("running");
  const scope_path = $("#scope").value.trim();
  const targets = $("#target").value.trim();
  const r = await fetch("/api/runs", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scope_path, targets }),
  });
  token = (await r.json()).token;
  try { sessionStorage.setItem("reconToken", token); } catch (e) {}
  listen();
};

function listen() {
  const es = new EventSource(`/api/runs/${token}/events`);
  es.onmessage = (m) => handle(JSON.parse(m.data));
  es.onerror = () => { es.close(); };
}

function handle(ev) {
  const d = ev.data || {};
  switch (ev.kind) {
    case "run_start":
      log(`<span class="meta">run #${d.run_id} — ${esc(d.engagement)}</span>`); break;
    case "container":
      log(`<span class="meta">· ${esc(d.msg)}</span>`); break;
    case "step":
      log(`<span class="step">#${d.step} <b>${esc(d.tool)}</b> → ${esc(d.target)} `
        + `<span class="src">[${esc(d.source)}]</span> <span class="meta">(${esc(d.decision)})</span></span>`
        + `<div class="why">   ${esc(d.rationale)}</div>`); break;
    case "result": {
      const cls = d.status === "done" ? "ok" : "warn";
      log(`   <span class="${cls}">${esc(d.status)}</span> · ${d.elapsed}s · ${d.findings} finding(s)`);
      refreshFindings(); break;
    }
    case "blocked":
      log(`   <span class="bad">BLOCKED</span>: ${esc(d.reason)}`); break;
    case "approval_needed":
      addApproval(d); break;
    case "approval_done": {
      const c = document.getElementById(`appr-${d.step}`);
      if (c) c.remove();
      if (!approvalsEl.children.length) approvalsEl.innerHTML = '<p class="empty">Gated steps will appear here.</p>';
      break;
    }
    case "idle":
      log(`<span class="meta">${esc(d.msg)}</span>`); break;
    case "error":
      log(`<span class="bad">error: ${esc(d.msg)}</span>`); setStatus("error"); break;
    case "run_end":
      setStatus("done");
      log(`<span class="ok">run finished</span>`);
      $("#report").disabled = false;
      refreshFindings(); break;
  }
}

function addApproval(d) {
  if (approvalsEl.querySelector(".empty")) approvalsEl.innerHTML = "";
  const card = document.createElement("div");
  const danger = d.tier === "exploit";
  card.className = "card pending" + (danger ? " danger" : "");
  card.id = `appr-${d.step}`;
  card.innerHTML =
    (danger ? `<div class="warn-tag">⚠ EXPLOIT — will attempt code execution</div>` : "")
    + `<div>Step #${d.step} · tier <b>${esc(d.tier)}</b> · ${esc(d.target)}</div>`
    + `<div class="cmd">${esc(d.tool)} ${esc(JSON.stringify(d.args))}</div>`
    + `<div class="why">${esc(d.rationale)}</div>`
    + `<div class="row"><button data-ok="1">${danger ? "Approve exploit" : "Approve"}</button>`
    + `<button class="deny" data-ok="0">Deny</button></div>`;
  card.querySelectorAll("button").forEach((b) => {
    b.onclick = async () => {
      await fetch(`/api/runs/${token}/approve/${d.step}`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ approved: b.dataset.ok === "1" }),
      });
      card.remove();
      if (!approvalsEl.children.length) approvalsEl.innerHTML = '<p class="empty">Gated steps will appear here.</p>';
    };
  });
  approvalsEl.appendChild(card);
}

async function refreshFindings() {
  const r = await fetch(`/api/runs/${token}/state`);
  const s = await r.json();
  if (!s.findings || !s.findings.length) return;
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  s.findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  findingsEl.innerHTML = "";
  for (const f of s.findings) {
    const div = document.createElement("div");
    div.className = "finding " + f.severity;
    div.innerHTML = `<div class="t">${esc(f.title)}</div>`
      + `<div class="sev">${esc(f.severity)} · ${esc(f.confidence)}</div>`;
    findingsEl.appendChild(div);
  }
}

$("#report").onclick = () => window.open(`/api/runs/${token}/report`, "_blank");

// Pressing Enter in the target or scope box starts the run (same as clicking Start).
["target", "scope"].forEach((id) =>
  $("#" + id).addEventListener("keydown", (e) => { if (e.key === "Enter") $("#start").click(); }));

// On page load: if a run from this tab is still on the server, reconnect to it and
// replay the whole log — so navigating to Reports and back doesn't lose a running scan.
(async function reconnect() {
  let saved;
  try { saved = sessionStorage.getItem("reconToken"); } catch (e) { return; }
  if (!saved) return;
  try {
    const a = await (await fetch(`/api/runs/${saved}/alive`)).json();
    if (!a.exists) { sessionStorage.removeItem("reconToken"); return; }
    token = saved;
    setStatus(a.done ? "done" : "running");
    if (a.done) $("#report").disabled = false;
    listen();            // replays every event, rebuilding the log, findings and approvals
    refreshFindings();
  } catch (e) { try { sessionStorage.removeItem("reconToken"); } catch (_) {} }
})();
