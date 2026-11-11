# Fix plan after runs 22–26 (audit of commits bf07f6c..7e658a0)

## STATUS (2026-11-11) — ALL FIXES DONE
Stage 1 (0–10) and Stage 2 (11–13) implemented and committed (cd64f7d..553a35c), 84/84 tests.
LIVE SHELL ACHIEVED: run 27 on Kioptrix L1 got uid=0(root) autonomously (trans2open +
linux/x86/shell_bind_tcp, one operator approval). Stop-after-shell bug found and fixed (17ca25f).
Stage 2: 12 (learn across runs — remember_exploit/recalled_exploit), 11 (research the vulnerable
services with no module — the mod_ssl road — stored as findings/leads), 13 (reasoning step:
hypotheses+failures+research notes in the brief, three-question prompt; trigger kept at
queue-empty, not after every failure — latency vs the weak local model, revisit with openrouter).
Known limits still open: the agent reports but cannot RUN non-Metasploit exploits (Exploit-DB
C/py scripts); post-exploit loot thin; "prove every entry" is a separate mode, not built.
NEXT: re-run live (Kioptrix stops-after-root cleanly now) + a second box (Metasploitable) to
confirm it generalises, then review with mythos.


Scope: authorized lab targets only. Scope lock and operator approval for the exploit tier stay
exactly as they are; nothing below loosens them.

## What the runs show

| Run | Result | Cause |
|---|---|---|
| 22 | finished, never tried Samba | exploit gated on a flag written only at run end (fixed b6c0c3d) |
| 23 | finished, never tried Samba | search results not linked to the service (fixed abfe26b) |
| 24 | crashed after reading module info | JSON cut at 300 chars (fixed 699a5d3) |
| 25 | right module chosen, approved, hung 442 s, no shell, never retried | items 1–3 below, still open |
| 26 | stopped by hand during enumeration | bind-first default (7e658a0) has never run through the agent |

No run has produced a shell through the agent. The one shell this session came from running
the wrapper by hand, outside the engine.

Why 79 passing tests did not catch any of this: every planner test seeds the state by hand
(`mark_enumerated`, `add_finding(..., service_id)`, `add_fact`), which skips exactly the
plumbing that was broken. There is no test that drives `Engine` end to end.

## Fixes, in order

### 0. Engine replay test first (this is the fix for the process)
- New `tests/test_engine_replay.py`: run `Engine.run()` with a fake sandbox that returns the
  recorded outputs of run 25, keyed by binary; `approve_cb` returns True.
- Copy the ~10 outputs needed from `data/runs/25/` to `tests/fixtures/run25/` (`data/` is
  gitignored). Add one synthetic "no session" exploit output.
- Assert: run status is `done`; an `msf_exploit` step exists with the trans2open module;
  after the "no session" output a second `msf_exploit` step exists with a different payload;
  `cred_spray` comes after `smb_enum`.
- Items 1, 2, 3 and 6 must make this test pass. Do not start them before it exists and fails.

### 1. The retry ladder never retries (two bugs, `store.py`, `planner.py`)
Evidence: run 25 hypothesis shows `attempts=11`, `tried=[reverse]`, one exploit step.
- `Store.upsert_hypothesis` overwrites `meta` on every planner pass, erasing `tried`.
  Keep the stored `tried` when the row exists.
- `Planner._canon` has no `payload` or `tidx`, so a second attempt with another payload is
  dropped as a duplicate. Add both fields.
- `_exploit_attempt` writes `attempts`/`tried` before the action is accepted. Move that write
  to the new hook in item 2.

### 2. Failure handling is not wired (`engine.py`, `planner.py`)
- `hypotheses.classify_failure` is never called; `last_failure` is always empty.
- Add `Planner.observe(action, result)`; `Engine._execute` calls it after every step.
  For `msf_exploit`: record the attempt, store `classify_failure(output)`, mark the
  hypothesis `failed` on `not_vulnerable`/`bad_module`, `confirmed` on `ok`. A `timeout`
  counts as a failed attempt.

### 3. Bound the exploit wrapper (`kali/msf-run.sh`)
- Step 15 of run 25 ran 442 s. Wrap the `msfconsole` call in `timeout 150`. Rebuild image.

### 4. nuclei is silently broken (`kali/nuclei-scan.sh`, `kali/Dockerfile`)
- Both nuclei steps in runs 22–25 returned 0 bytes in 0 s and were recorded `done`
  (before the image rebuild they took ~100 s). The wrapper hides stderr and the Dockerfile
  ends the template download with `|| true`.
- Show stderr when stdout is empty; make the build fail if the templates directory is
  missing. Find the real cause from the stderr before changing anything else.

### 5. Order of work (`planner._service_frontier`)
- `cred_spray` runs at steps 2–3, before any enumeration. Gate it on `_is_enumerated(svc)`,
  the same gate the exploit path uses. This also stops the UI timeline jumping to "exploit"
  at step 2.
- Do not build the YAML playbooks from the original plan. The gate does the job.

### 6. Exploit-DB lookups always return nothing (`planner._mk_sploit`)
- Queries are built from nmap's product string ("Apache httpd 1.3.20", "Samba smbd"):
  0 results in every run. `hypotheses.search_queries()` and `score_edb()` were written for
  this and are never called.
- Build queries per component from `_svc_components()` with `search_queries()`; store rows
  that pass `score_edb()` as hypotheses of kind `edb`, status `manual`. This is what turns
  the nikto "mod_ssl 2.8.7 and lower" lead into a named reference in the report.

### 7. The agent accepts a failed step as done (`engine.py`, `doctor.py`)
- The doctor runs only when `status == "error"`, but the tools exit 0 on failure (run 25
  step 18: nikto "[FAIL] Unable to connect", status `done`; nuclei: 0 bytes in 0 s, `done`).
- Add one check after every step, `doctor.looks_failed(output, elapsed)`: empty output,
  a usage/syntax message ("usage:", "unknown option", "invalid argument", "command not
  found"), or a connect failure. A failed step gets status `failed`, not `done`.
- On `failed`: apply a `doctor.repair()` rule if one matches; otherwise ask the LLM once for
  a corrected command, giving it the command and the error text, validated by the same
  sandbox gate as any command. One retry per step. Tests for both paths.

### 10. Findings must feed later steps (`engine.py`, `planner._followups`)
- Two stores do not talk: evidence writes `user` facts, but credential testing reads the
  `usernames` table, which only the SMB parser fills. A user name found through NFS, a web
  page or any other tool is never tried anywhere. In `Engine._execute`, send every `user`
  fact to `store.add_username`.
- `_followups` reacts to two fact kinds (path, share). Make it one table, fact kind → next
  action, and add the missing rows: `user` → credential test on every auth service (exists,
  now fed), `cred` → retest the other services (exists), `vuln_hint` → Exploit-DB search
  for the component or CVE it names (missing), NFS export → list it (missing).
- Skip repeated work the facts make pointless: when two web ports report the same server
  banner, run the heavy scanners (nikto, nuclei) on one of them.

### 8. The LLM adds 65 s per run and changes nothing (`planner.py`)
- Run 25: three `assess` calls whose text is discarded, two `next-move` calls with the same
  prompt (2815 tokens each), both rejected, run ends.
- Delete `_assess_once`. In the retry of `_llm_next_move`, add the rejection reason to the
  prompt; without a reason, do not retry.
- Delete unused code: `advisor.py` (`pick_exploit`), `doctor.USAGE`/`usage_card`,
  `playbooks.phase_rank`.
- Do not build the "LLM picks from a shortlist" loop yet.

### 9. Stop button (`web/app.py`, `engine.py`, `app.js`)
- The server was killed six times this session to stop a run, and a restart kills the run.
- `RunSession.stop` flag, checked by the engine loop between steps;
  `POST /api/runs/{token}/stop`; one button. The in-flight step is bounded by item 3.

## Stage 2 — think, search, learn (starts when "Done means" 1 and 2 are met)

Fixes 0–10 make the agent stop fumbling. These three are what make it behave like a
pentester rather than a script. They come second because none of them can show a result
while a correct exploit still hangs or a failed tool is still recorded as done.

### 11. Search when it does not know (`research.py`, `planner.py`)
- `research.py` (SearXNG + page extraction) exists, and `Planner._exploit_notes` is defined
  but no longer called by anything. Today the agent never looks anything up during a run.
- Trigger a search at three moments: a service or version with no hypothesis after the
  local searches; a `vuln_hint` naming a CVE or component; an exploit that failed with
  `no_session` (search "<module> <version> fails / payload"). Queries carry product and
  version only, never the target address (`_assert_no_ip` already enforces this).
- The notes go into the state card for fix 13 and into the report beside the finding.

### 12. Learn from each run (`store.py` knowledge table, `planner.py`)
- The `knowledge` table and `record_outcome` exist but only store enumeration tool names.
- When an exploit is confirmed, save the fingerprint → module, payload, target index.
  When one fails, save that too with the failure class. On a later run with the same
  fingerprint, the saved winner is tried first and saved failures are tried last.
- Same for commands the doctor repaired: save tool + error pattern → working flags, and
  apply it before the first attempt next time.

### 13. A reasoning step that questions the picture (`planner.py`)
- Replaces the deleted `_assess_once` and the end-of-run `_llm_next_move`.
- Runs at decision points only: after a failed step, after a phase finishes, and when the
  queue is empty. Input: the facts, hypotheses with their failures, what was tried, and
  research notes from fix 11. Three questions, one JSON answer: what here contradicts
  something else or looks wrong; what has not been tested that the evidence suggests; the
  single next action (a typed tool or an allowed command).
- Every answer still passes the sandbox gate and the duplicate check; a rejected answer is
  sent back once with the reason. The deterministic queue remains the floor.
- State plainly in the UI which steps came from this reasoning, so its value can be judged.
- Limit to accept now: the quality of this step is the quality of the model. Run 25's local
  9B model produced two suggestions and both were rejected. Build it, test it locally, and
  expect the real gain when the `openrouter` profile is switched on.

## Not doing
Phases 6–8 (web mode, API mode, benchmark), more UI work, the follow-up path filter, the
empty loot section. None of it matters until the agent lands a shell by itself on two boxes.

## Done means
1. `tests/test_engine_replay.py` passes with the rest of the suite.
2. One Kioptrix run from the UI: one approval click, confirmed shell, no command typed by
   hand, under 6 minutes.
3. The same on Metasploitable (172.16.148.153), which the agent has not been tuned on.

## Working rules for whoever implements this
- A commit message says "verified live" only when a run id is quoted that shows it.
- Never run `msf-run` by hand to prove a fix; the engine with its approval log is the proof.
- Restarting the server ends the active run. Say so before doing it.
