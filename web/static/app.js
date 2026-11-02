"use strict";
const $ = (s) => document.querySelector(s);
let token = null;

const statusEl = $("#status");
const logEl = $("#log");
const approvalsEl = $("#approvals");
const findingsEl = $("#findings");
const esc = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

const steps = {};  // step number -> { block, head, output }

function setStatus(s) { statusEl.className = "status " + s; statusEl.textContent = s; }

function logMeta(html) {
  const div = document.createElement("div");
  div.className = "meta-line";
  div.innerHTML = html;
  logEl.appendChild(div);
  autoscroll();
}

function autoscroll() {
  // Only stick to the bottom if the user is already near it.
  if (logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 120) logEl.scrollTop = logEl.scrollHeight;
}

function stepBlock(step) {
  if (steps[step]) return steps[step];
  const block = document.createElement("div");
  block.className = "stepblock";
  block.id = `step-${step}`;
  block.innerHTML = `<div class="stephead"></div><div class="why"></div>`;
  logEl.appendChild(block);
  const s = { block, head: block.querySelector(".stephead"), why: block.querySelector(".why"), output: null };
  steps[step] = s;
  return s;
}

function handle(ev) {
  const d = ev.data || {};
  switch (ev.kind) {
    case "run_start":
      logMeta(`▸ run #${d.run_id} — <b>${esc(d.engagement)}</b>`); break;
    case "container":
      logMeta(`· ${esc(d.msg)}`); break;
    case "step": {
      const s = stepBlock(d.step);
      const gate = d.decision === "auto" ? "" : ` · <span class="gate">${esc(d.decision)}</span>`;
      const tech = d.attck ? ` <span class="attck" title="${esc(d.attck[1])}">${esc(d.attck[0])}</span>` : "";
      s.head.innerHTML = `<span class="num">#${d.step}</span> <b>${esc(d.tool)}</b> `
        + `<span class="arrow">→</span> <span class="tgt">${esc(d.target)}</span>${tech} `
        + `<span class="src">[${esc(d.source)}]</span>${gate} <span class="state running">running</span>`;
      s.why.textContent = d.rationale || "";
      autoscroll(); break;
    }
    case "cmd_start": {
      const s = stepBlock(d.step);
      const cmd = document.createElement("div");
      cmd.className = "cmdline";
      cmd.innerHTML = `<span class="prompt">$</span> ${esc(d.command)}`;
      s.block.appendChild(cmd);
      s.output = document.createElement("pre");
      s.output.className = "output";
      s.block.appendChild(s.output);
      autoscroll(); break;
    }
    case "cmd_output": {
      const s = steps[d.step];
      if (s && s.output) { s.output.textContent += d.line + "\n"; autoscroll(); }
      break;
    }
    case "result": {
      const s = stepBlock(d.step);
      const stEl = s.head.querySelector(".state");
      if (stEl) {
        stEl.className = "state " + (d.status === "done" ? "ok" : "warn");
        stEl.textContent = `${d.status} · ${d.elapsed}s · ${d.findings} finding(s)`;
      }
      refreshFindings(); break;
    }
    case "blocked": {
      const s = stepBlock(d.step);
      const stEl = s.head.querySelector(".state");
      if (stEl) { stEl.className = "state bad"; stEl.textContent = "blocked: " + d.reason; }
      break;
    }
    case "approval_needed":
      addApproval(d); break;
    case "approval_done": {
      const c = document.getElementById(`appr-${d.step}`);
      if (c) c.remove();
      if (!approvalsEl.children.length) approvalsEl.innerHTML = '<p class="empty">Gated steps will appear here.</p>';
      break;
    }
    case "thought":
      logMeta(`<span class="think">🧠 ${esc(d.msg)}</span>`); break;
    case "idle":
      logMeta(`· ${esc(d.msg)}`); break;
    case "error":
      logMeta(`<span class="bad">error: ${esc(d.msg)}</span>`); setStatus("error"); break;
    case "run_end":
      setStatus("done");
      logMeta(`<span class="ok">▪ run finished</span>`);
      $("#report").disabled = false;
      refreshFindings(); break;
  }
}

$("#start").onclick = async () => {
  logEl.innerHTML = ""; approvalsEl.innerHTML = '<p class="empty">Gated steps will appear here.</p>';
  findingsEl.innerHTML = '<p class="empty">No findings yet.</p>';
  for (const k in steps) delete steps[k];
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

function addApproval(d) {
  if (document.getElementById(`appr-${d.step}`)) return;   // already shown (e.g. on replay)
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
  if (graphVisible) renderGraph();   // keep the attack graph current as findings arrive
  const r = await fetch(`/api/runs/${token}/state`);
  const s = await r.json();
  if (!s.findings || !s.findings.length) return;
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  s.findings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  findingsEl.innerHTML = "";
  for (const f of s.findings) {
    const div = document.createElement("div");
    div.className = "finding " + f.severity;
    div.innerHTML = `<div class="t"><span class="dot"></span>${esc(f.title)}</div>`
      + `<div class="sev">${esc(f.severity)} · ${esc(f.confidence)}</div>`;
    findingsEl.appendChild(div);
  }
}

// ---- Live / Attack-graph view toggle ----
let cy = null;
let graphVisible = false;

function showView(v) {
  graphVisible = v === "graph";
  $("#log").hidden = graphVisible;
  $("#graph").hidden = !graphVisible;
  $("#tab-live").classList.toggle("active", !graphVisible);
  $("#tab-graph").classList.toggle("active", graphVisible);
  if (graphVisible) renderGraph();
}
$("#tab-live").onclick = () => showView("live");
$("#tab-graph").onclick = () => showView("graph");

async function renderGraph() {
  if (!token || typeof cytoscape === "undefined") return;
  let g;
  try { g = await (await fetch(`/api/runs/${token}/graph`)).json(); } catch (e) { return; }
  if (cy) { cy.destroy(); cy = null; }
  if (!g.nodes || !g.nodes.length) { $("#graph").innerHTML = '<p class="empty" style="padding:14px">No graph yet — run a scan.</p>'; return; }
  $("#graph").innerHTML = "";
  cy = cytoscape({
    container: $("#graph"),
    elements: [...g.nodes, ...g.edges],
    style: [
      { selector: "node", style: {
        "label": "data(label)", "color": "#cdd9e5", "font-size": 9, "font-family": "ui-monospace, monospace",
        "text-wrap": "wrap", "text-max-width": 90, "text-valign": "bottom", "text-margin-y": 3 } },
      { selector: 'node[type="host"]', style: {
        "background-color": "#58a6ff", "shape": "round-rectangle", "width": 50, "height": 26,
        "font-weight": "bold", "color": "#07101f", "text-valign": "center", "text-margin-y": 0 } },
      { selector: 'node[type="service"]', style: { "background-color": "#2b3240", "shape": "ellipse", "width": 26, "height": 26 } },
      { selector: 'node[type="finding"]', style: { "background-color": "#8b949e", "shape": "diamond", "width": 20, "height": 20 } },
      { selector: 'node[sev="critical"], node[sev="high"]', style: { "background-color": "#f85149", "width": 26, "height": 26 } },
      { selector: 'node[sev="medium"]', style: { "background-color": "#d29922" } },
      { selector: 'node[sev="low"]', style: { "background-color": "#58a6ff" } },
      { selector: "edge", style: {
        "width": 1.4, "line-color": "#30363d", "target-arrow-color": "#30363d",
        "target-arrow-shape": "triangle", "arrow-scale": 0.8, "curve-style": "bezier" } },
    ],
    layout: { name: "breadthfirst", directed: true, spacingFactor: 1.25, padding: 24 },
  });
}

$("#report").onclick = () => window.open(`/api/runs/${token}/report`, "_blank");

["target", "scope"].forEach((id) =>
  $("#" + id).addEventListener("keydown", (e) => { if (e.key === "Enter") $("#start").click(); }));

// On page load: reconnect to a run still live on the server (survives navigation/reload).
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
    listen();            // replays every event, rebuilding the stream, findings and approvals
    refreshFindings();
  } catch (e) { try { sessionStorage.removeItem("reconToken"); } catch (_) {} }
})();
