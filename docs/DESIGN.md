# Design review — how good can this realistically get, and how

## The honest reality check first

**No pentest agent gets to a shell 99.99% of the time. Not ours, not the $1B ones.**
This isn't pessimism, it's the measured state of the art (see [RESEARCH.md](RESEARCH.md)):

- **PentestGPT v2** (the current best open research) roots **12 of 13** easy/medium HTB
  boxes — using **frontier models** (GPT‑5.2, Opus 4.5) with an attack tree and memory —
  and **fails on hard/insane boxes**. On a live HTB season it solved **10 of 13**.
- **XBOW** ($1B, frontier models, deterministic validators) reports ~91% on *web* tasks
  in a *bounded benchmark*, not "any box."
- Every serious write-up says the same thing: success **compounds down** with box
  difficulty and task length, and novel/creative exploitation is where agents fail.

So a realistic, honest target is: **near-complete recon on anything**, and **a shell on
easy / known-vulnerable boxes** (Metasploitable, Kioptrix, most easy HTB/VulnHub) — with
the agent *discovering and proposing* the right exploit, and landing it when the
box/payload cooperate. "Crazy scores on easy-medium" is reachable. "99.99% on everything"
is not, for anyone.

## The real bottleneck is the model, not the architecture

The single biggest lever on quality is the **reasoning model**, and ours is the weak link:

| | What the top results use | What we run |
|---|---|---|
| Model | Opus 4.5 / GPT‑5.2 (frontier) | a local **9B** abliterated model |
| Speed | fast | ~8 tok/s on an 8 GB laptop GPU |
| Judgement | roots 12/13 HTB | in testing, missed *obvious* vulns |

No architecture makes a 9B model reason like Opus. **If you want the scores to jump, the
highest-impact change by far is the brain:**

1. **Point the agent at a frontier API model** (it's already model-agnostic over the
   OpenAI API — just set `RECON_LLM_URL`/`RECON_LLM_MODEL` to Claude or GPT). This alone
   is the difference between "misses obvious things" and "roots easy/medium reliably."
2. Or a **bigger local model** if hardware grows (a 9B can't do what a 70B+ does).
3. Or **hybrid**: local model for cheap/mechanical steps, frontier API for the few hard
   decisions (which exploit, is this path worth it) — keeps cost down, buys most of the gain.

Everything below helps, but the model is the ceiling. Be clear-eyed about that.

## What the design already does well (keep)

- **Deterministic recon + discovery** — scope-locked sandbox, deep per-service enumeration,
  and now **Metasploit-search exploit discovery** so it finds exploits on *any* box, not a
  hardcoded list. This is the reliable backbone and doesn't depend on the LLM.
- **State outside the model** (SQLite) — the research says state loss is a top failure mode;
  we already keep hosts/services/findings/creds structured, not in the context window.
- **Approval-gated, scope-locked exploitation** — safe, and the right default.
- **Proof-first** confirmed findings (RCE proof), live streaming, attack graph, reports.

## The upgrades that measurably move the needle (in priority order)

1. **Attack‑tree planning with difficulty scoring** *(biggest measured win — XBOW 54%→85%
   in the PentestGPT v2 ablation).* Replace the linear rule list with a per‑host **attack
   tree**: each node is a hypothesis (a service, a credential, a path), scored by evidence
   confidence and estimated difficulty. Search it best‑first (UCB), **prune dead ends**,
   and **re‑activate pruned branches when new evidence appears** (a new credential, a new
   open port). This is literally "don't waste time on what won't work; always take the best
   path" — the thing you asked for.
2. **Credential store + reuse loop.** Every credential found (SSH/SMB/web/DB, hashes,
   default creds) goes into a store and is **tried everywhere** — the classic way easy‑medium
   boxes and AD fall. New creds re‑open the tree (ties to #1).
3. **Broaden exploitation beyond Metasploit.** Add web exploitation (sqlmap, nuclei
   templates), default‑credential checks, and **post‑exploitation** (loot, local enum,
   privilege‑escalation suggestions like linpeas) so "got a shell" becomes "got root."
4. **Verification / validators** (XBOW‑style) — re‑prove findings, kill false positives,
   so the score reflects reality.
5. **Session management + resume** — pause/resume long engagements (state is already in
   SQLite; this is mostly plumbing).
6. **Experience memory across runs** — the KB already learns enumeration; extend it to
   "which exploit/payload worked on which fingerprint," so the agent gets better each run.

## Recommended sequence

1. **Switch the brain to a frontier API model** (or hybrid). Biggest, cheapest win. One
   config change; no rewrite.
2. **Attack‑tree planner + difficulty scoring** (#1 above) — the core intelligence upgrade.
3. **Credential store + reuse** (#2).
4. **Post‑exploitation + web exploitation** (#3).
5. Validators, resume, cross‑run memory.

With a frontier brain + the attack tree + credential reuse, this becomes a genuinely strong
easy‑medium pentester. That's the honest ceiling worth aiming for — not 99.99%, but very good.
