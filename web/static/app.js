"use strict";
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);
let token = null;

const statusEl = $("#status");
const logEl = $("#log");
const approvalsEl = $("#approvals");
const esc = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

const steps = {};  // step number -> { block, head, output }
const PHASES = ["identify", "enumerate", "map-vulns", "exploit", "post", "follow-up"];
const PHASE_LABEL = { identify: "Identify", enumerate: "Enumerate", "map-vulns": "Map vulns",
  exploit: "Exploit", post: "Post", "follow-up": "Follow-up" };

/* ---------------- live run summary bar ---------------- */
const setText = (id, v) => { const e = $("#" + id); if (e) e.textContent = v; };
let runStartMs = 0, elapsedTimer = null;
function fmtDur(ms) { const s = Math.floor(ms / 1000); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; }
function summaryStart(target) {
  $("#summary").hidden = false;
  setText("s-target", target || "scanning…"); setText("s-os", "—"); setText("s-services", "0");
  setText("s-phase", "—"); setText("s-step", "0"); setText("s-findings", "0");
  setText("s-shell", "no"); $$("#summary .sev-good").forEach((e) => e.classList.remove("on"));
  runStartMs = Date.now();
  clearInterval(elapsedTimer);
  elapsedTimer = setInterval(() => setText("s-elapsed", fmtDur(Date.now() - runStartMs)), 1000);
  setText("s-elapsed", "0:00");
}
function summaryStop() { clearInterval(elapsedTimer); elapsedTimer = null; }

function setStatus(s, text) {
  statusEl.className = "status " + s;
  statusEl.textContent = text || s;
  const stop = $("#stop"); if (stop) stop.hidden = s !== "running";
}

(function () {
  const stop = $("#stop");
  if (stop) stop.onclick = async () => {
    if (!token) return;
    stop.disabled = true;
    try { await fetch(`/api/runs/${token}/stop`, { method: "POST" }); } catch (e) {}
    setTimeout(() => { stop.disabled = false; }, 2000);
  };
})();

function markPhase(phase) {
  if (!phase) return;
  const idx = PHASES.indexOf(phase);
  if (idx < 0) return;
  $$("#timeline .ph").forEach((el) => {
    const i = PHASES.indexOf(el.dataset.phase);
    el.classList.toggle("active", i === idx);
    // everything mechanical before this phase (not follow-up) is considered done
    el.classList.toggle("done", i < idx && el.dataset.phase !== "follow-up" && phase !== "follow-up");
  });
  setText("s-phase", PHASE_LABEL[phase] || phase);
}

function logMeta(html) {
  const hint = logEl.querySelector(".hero, .hint"); if (hint) hint.remove();
  const div = document.createElement("div");
  div.className = "meta-line";
  div.innerHTML = html;
  logEl.appendChild(div);
  autoscroll();
}
function autoscroll() {
  if (logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 140) logEl.scrollTop = logEl.scrollHeight;
}

function stepBlock(step) {
  if (steps[step]) return steps[step];
  const hint = logEl.querySelector(".hero, .hint"); if (hint) hint.remove();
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
      if ($("#summary").hidden) summaryStart($("#s-target").textContent);
      logMeta(`▸ run #${d.run_id} — <b>${esc(d.engagement)}</b>`); break;
    case "container":
      logMeta(`· ${esc(d.msg)}`); break;
    case "step": {
      markPhase(d.phase);
      const s = stepBlock(d.step);
      if (d.tool === "msf_exploit") s.block.classList.add("exploit");
      const gate = d.decision === "auto" ? "" : ` · <span class="gate">${esc(d.decision)}</span>`;
      const tech = d.attck ? ` <span class="attck" title="${esc(d.attck[1])}">${esc(d.attck[0])}</span>` : "";
      const ph = d.phase ? ` <span class="phase">${esc(d.phase)}</span>` : "";
      s.head.innerHTML = `<span class="num">#${d.step}</span> <b>${esc(d.tool)}</b> `
        + `<span class="arrow">→</span> <span class="tgt">${esc(d.target)}</span>${tech}${ph} `
        + `<span class="src">[${esc(d.source)}]</span>${gate} <span class="state running">running</span>`;
      s.why.textContent = d.rationale || "";
      setText("s-step", d.step);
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
    case "facts": {
      if (d.items && d.items.length) {
        const s = steps[d.step];
        const line = document.createElement("div");
        line.className = "facts-line";
        line.innerHTML = `✚ learned <b>${d.new}</b>: ${esc(d.items.join("  ·  "))}`;
        (s ? s.block : logEl).appendChild(line);
        autoscroll();
      }
      refreshKnowledge(); break;
    }
    case "result": {
      const s = stepBlock(d.step);
      const stEl = s.head.querySelector(".state");
      if (stEl) {
        stEl.className = "state " + (d.status === "done" ? "ok" : "warn");
        stEl.textContent = `${d.status} · ${d.elapsed}s · ${d.findings} finding(s)`;
      }
      refreshKnowledge(); break;
    }
    case "blocked": {
      const s = stepBlock(d.step);
      const stEl = s.head.querySelector(".state");
      if (stEl) { stEl.className = "state bad"; stEl.textContent = "blocked: " + d.reason; }
      break;
    }
    case "approval_needed": addApproval(d); break;
    case "approval_done": {
      const c = document.getElementById(`appr-${d.step}`);
      if (c) c.remove();
      refreshApprovalCount(); break;
    }
    case "thought":
      logMeta(`<span class="think">🧠 ${esc(d.msg)}</span>`); break;
    case "idle":
      logMeta(`· ${esc(d.msg)}`); break;
    case "error":
      logMeta(`<span class="bad">error: ${esc(d.msg)}</span>`); setStatus("error"); summaryStop(); break;
    case "run_end":
      setStatus("done"); summaryStop();
      logMeta(`<span class="ok">▪ run finished</span>`);
      $$("#timeline .ph").forEach((el) => el.classList.remove("active"));
      $("#report").disabled = false;
      refreshKnowledge(); break;
  }
}

/* ---------------- run form ---------------- */
$("#start").onclick = async () => {
  const target = $("#target").value.trim();
  if (!target) { $("#target").focus(); return; }
  logEl.innerHTML = ""; approvalsEl.innerHTML = ""; $("#approvals-wrap").hidden = true;
  for (const k in steps) delete steps[k];
  $$("#timeline .ph").forEach((el) => el.classList.remove("active", "done"));
  $("#report").disabled = true;
  setStatus("running");
  summaryStart(target);
  const body = {
    scope_path: "config/scope-vm.yaml",
    targets: $("#target").value.trim(),
    mode: $("#mode").value,
    autonomy: $("#autonomy").value,
    profile: $("#profile").value,
  };
  const r = await fetch("/api/runs", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  token = (await r.json()).token;
  try { sessionStorage.setItem("reconToken", token); } catch (e) {}
  listen();
};
$("#target").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#start").click(); });

function listen() {
  const es = new EventSource(`/api/runs/${token}/events`);
  es.onmessage = (m) => handle(JSON.parse(m.data));
  es.onerror = () => es.close();
}

/* ---------------- approvals ---------------- */
function refreshApprovalCount() {
  const n = approvalsEl.querySelectorAll(".card").length;
  $("#appr-count").textContent = n;
  $("#approvals-wrap").hidden = n === 0;
}
function addApproval(d) {
  if (document.getElementById(`appr-${d.step}`)) return;
  $("#approvals-wrap").hidden = false;
  const card = document.createElement("div");
  const danger = d.tier === "exploit";
  card.className = "card pending" + (danger ? " danger" : "");
  card.id = `appr-${d.step}`;
  card.innerHTML =
    (danger ? `<div class="warn-tag">⚠ EXPLOIT — will attempt code execution</div>` : "")
    + `<div class="meta">Step #${d.step} · tier <b>${esc(d.tier)}</b> · ${esc(d.target)}</div>`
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
      card.remove(); refreshApprovalCount();
    };
  });
  approvalsEl.appendChild(card);
  refreshApprovalCount();
}

/* ---------------- knowledge board ---------------- */
$$(".ktab").forEach((t) => t.onclick = () => {
  $$(".ktab").forEach((x) => x.classList.remove("active"));
  t.classList.add("active");
  $$(".kpane").forEach((p) => p.hidden = true);
  $(`#k-${t.dataset.k}`).hidden = false;
});

const SEV = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

async function refreshKnowledge() {
  if (graphVisible) renderGraph();
  if (!token) return;
  let st, kn;
  try {
    [st, kn] = await Promise.all([
      fetch(`/api/runs/${token}/state`).then((r) => r.json()),
      fetch(`/api/runs/${token}/knowledge`).then((r) => r.json()),
    ]);
  } catch (e) { return; }
  renderFindings(st.findings || []);
  renderEvidence(kn.facts || []);
  renderExploits(kn.hypotheses || []);
  renderCreds(kn.creds || [], kn.usernames || []);
  renderLlm(kn.llm || {});
  updateSummary(st, kn);
}

function updateSummary(st, kn) {
  const hosts = st.hosts || [];
  if (hosts[0] && hosts[0].ip) setText("s-target", hosts[0].ip);
  const services = hosts.reduce((n, h) => n + (h.services ? h.services.length : 0), 0);
  setText("s-services", services);
  const os = (kn.facts || []).find((f) => f.kind === "os");
  if (os) setText("s-os", os.value);
  const real = (st.findings || []).filter((f) => f.kind !== "service");
  setText("s-findings", real.length);
  const shell = real.some((f) => f.kind === "exploit-confirmed")
    || (kn.hypotheses || []).some((h) => h.status === "confirmed");
  setText("s-shell", shell ? "ROOT" : "no");
  $$("#summary .sev-good").forEach((e) => e.classList.toggle("on", shell));
}

function renderFindings(findings) {
  const el = $("#k-findings");
  const real = findings.filter((f) => f.kind !== "service");
  $("#n-findings").textContent = real.length;
  if (!real.length) { el.innerHTML = '<p class="empty">No findings yet.</p>'; return; }
  real.sort((a, b) => (SEV[a.severity] ?? 9) - (SEV[b.severity] ?? 9));
  el.innerHTML = real.map((f) =>
    `<div class="finding ${esc(f.severity)}"><div class="t"><span class="dot"></span>${esc(f.title)}</div>`
    + `<div class="sev">${esc(f.severity)} · ${esc(f.confidence)}</div></div>`).join("");
}

function renderEvidence(facts) {
  const el = $("#k-evidence");
  $("#n-evidence").textContent = facts.length;
  if (!facts.length) { el.innerHTML = '<p class="empty">No evidence gathered yet.</p>'; return; }
  const groups = {};
  for (const f of facts) (groups[f.port || 0] = groups[f.port || 0] || []).push(f);
  const tagClass = (k) => k === "vuln_hint" ? "vuln" : k === "version" ? "version" : (k === "anon" || k === "cred") ? "anon" : "";
  const label = (k) => ({ vuln_hint: "vuln", version: "ver", path: "path", user: "user", share: "share", anon: "anon", tech: "tech", form: "form", title: "title", os: "os" }[k] || k);
  let html = "";
  for (const port of Object.keys(groups).sort((a, b) => a - b)) {
    html += `<div class="evgroup"><h3>${port == 0 ? "host" : "port " + port}</h3>`;
    for (const f of groups[port]) {
      html += `<div class="ev"><span class="tag ${tagClass(f.kind)}">${esc(label(f.kind))}</span>`
        + `<span class="v">${esc(f.value)}</span></div>`;
    }
    html += `</div>`;
  }
  el.innerHTML = html;
}

function renderExploits(hyps) {
  const el = $("#k-exploits");
  $("#n-exploits").textContent = hyps.length;
  if (!hyps.length) { el.innerHTML = '<p class="empty">No exploit hypotheses yet.</p>'; return; }
  el.innerHTML = hyps.map((h) => {
    const fit = h.meta && h.meta.fit != null ? `fit ${h.meta.fit}` : "fit ?";
    return `<div class="hyp ${esc(h.status)}"><div class="mod">${esc(h.ref)}</div>`
      + `<div class="ev2">${esc(h.evidence || "")}</div>`
      + `<div class="bar"><span class="badge ${esc(h.status)}">${esc(h.status)}</span>`
      + `<span class="score">score ${esc(h.score)} · ${esc(fit)} · ${h.attempts || 0} tr</span></div></div>`;
  }).join("");
}

function renderCreds(creds, users) {
  const el = $("#k-creds");
  $("#n-creds").textContent = creds.length;
  let html = "";
  if (creds.length) html += creds.map((c) =>
    `<div class="cred"><span class="u">${esc(c.u)}</span><span class="sep">:</span><span class="p">${esc(c.p)}</span></div>`).join("");
  else html += '<p class="empty">No credentials found yet.</p>';
  if (users && users.length) html += `<div class="userchips">` + users.map((u) => `<span class="userchip">${esc(u)}</span>`).join("") + `</div>`;
  el.innerHTML = html;
}

function renderLlm(llm) {
  const b = $("#llmbadge");
  if (!llm || !llm.calls) { b.hidden = true; return; }
  b.hidden = false;
  b.innerHTML = `🧠 <b>${esc(llm.model || llm.profile || "model")}</b> · ${llm.calls} calls · ${llm.seconds}s`;
}

/* ---------------- live / graph toggle ---------------- */
let cy = null, graphVisible = false;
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
  if (!g.nodes || !g.nodes.length) { $("#graph").innerHTML = '<p class="empty" style="padding:16px">No graph yet — run a scan.</p>'; return; }
  $("#graph").innerHTML = "";
  cy = cytoscape({
    container: $("#graph"),
    elements: [...g.nodes, ...g.edges],
    style: [
      { selector: "node", style: { "label": "data(label)", "color": "#cdd9e5", "font-size": 9, "font-family": "ui-monospace, monospace", "text-wrap": "wrap", "text-max-width": 92, "text-valign": "bottom", "text-margin-y": 3 } },
      { selector: 'node[type="host"]', style: { "background-color": "#4c9bff", "shape": "round-rectangle", "width": 52, "height": 27, "font-weight": "bold", "color": "#06101e", "text-valign": "center", "text-margin-y": 0 } },
      { selector: 'node[type="service"]', style: { "background-color": "#2b3240", "shape": "ellipse", "width": 26, "height": 26 } },
      { selector: 'node[type="finding"]', style: { "background-color": "#8b949e", "shape": "diamond", "width": 20, "height": 20 } },
      { selector: 'node[sev="critical"], node[sev="high"]', style: { "background-color": "#f6564b", "width": 26, "height": 26 } },
      { selector: 'node[sev="medium"]', style: { "background-color": "#d6a017" } },
      { selector: 'node[sev="low"]', style: { "background-color": "#4c9bff" } },
      { selector: "edge", style: { "width": 1.4, "line-color": "#2d3745", "target-arrow-color": "#2d3745", "target-arrow-shape": "triangle", "arrow-scale": 0.8, "curve-style": "bezier" } },
    ],
    layout: { name: "breadthfirst", directed: true, spacingFactor: 1.25, padding: 26 },
  });
}

$("#report").onclick = () => window.open(`/api/runs/${token}/report`, "_blank");

/* ---------------- reconnect on reload ---------------- */
function attach(tk, done) {
  token = tk;
  try { sessionStorage.setItem("reconToken", tk); } catch (e) {}
  setStatus(done ? "done" : "running");
  if ($("#summary").hidden) { summaryStart(""); if (done) summaryStop(); }
  if (done) $("#report").disabled = false;
  listen();            // replays the whole event log, rebuilding the view
  refreshKnowledge();
}

(async function reconnect() {
  // 1. The token this tab started (survives reload in the same tab).
  let saved = null;
  try { saved = sessionStorage.getItem("reconToken"); } catch (e) {}
  if (saved) {
    try {
      const a = await (await fetch(`/api/runs/${saved}/alive`)).json();
      if (a.exists) { attach(saved, a.done); return; }
      try { sessionStorage.removeItem("reconToken"); } catch (_) {}
    } catch (e) {}
  }
  // 2. Otherwise pick up any run still live on the server — so a fresh page, a new tab, or
  //    another device shows the running agent instead of a blank screen.
  try {
    const a = await (await fetch(`/api/runs/active`)).json();
    if (a.token) attach(a.token, false);
  } catch (e) {}
})();
