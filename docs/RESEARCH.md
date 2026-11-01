# Competitive research: AI pentest agents and platforms (Nov 2026)

What other projects and vendors do, what recon-agent is missing, and what we're taking.

## Open-source agents

| Project | How it works | Worth taking |
|---|---|---|
| **PentestGPT v1 / v2** ([repo](https://github.com/GreyDGL/PentestGPT/wiki), [v2 paper](https://www.alphaxiv.org/abs/2602.17622.md)) | Autonomous loop in Docker; keeps a progress context file; resumes sessions. The v2 paper adds typed tools (38, with pre/postconditions and fallbacks), a **Task Difficulty Index**, an **evidence-guided attack tree** (UCB search, pruning, pivot subtrees) and a **structured state store outside the LLM context**. Roots 12/13 HTB/VulnHub boxes. | Their failure analysis: **58% of failed runs are planning/state failures, not missing tools.** State lives outside the model (we already do this in SQLite). New credentials re-open pruned branches. Evidence confidence scores (verified creds 1.0, version match 0.5, speculative 0.3). |
| **PentAGI** ([review](https://emelia.io/hub/pentagi-ai-penetration-testing-review), [Help Net](https://www.helpnetsecurity.com/2026/04/22/pentagi-autonomous-ai-penetration-testing/), [multi-agent write-up](https://themenonlab.blog/blog/pentagi-autonomous-ai-pentesting-multi-agent)) | Multi-agent (researcher / developer / executor) over flows → tasks → subtasks → actions. Postgres + pgvector long-term memory. **Optional Neo4j + Graphiti knowledge graph** (off by default) linking targets, tools and vulns across engagements. Web UI plus Langfuse LLM tracing. | Per-action log records (time, agent, action, output). Reports carry evidence. Cross-engagement memory. |
| **Strix** ([review](https://dev.to/andrew-ooo/strix-review-the-open-source-ai-pentester-that-attacks-3d3o), [Help Net](https://www.helpnetsecurity.com/?p=348469)) | Agents get **interactive shells**, a browser and a Python runtime. Live terminal UI plus a local results dashboard. Every finding ships with a PoC. | Live terminal view. "Prove it or don't report it." |
| **CAI** ([repo](https://github.com/aliasrobotics/CAI), [paper](https://arxiv.org/html/2504.06017v2)) | ReAct agents that hand tasks to each other; specialised agents. | Agent hand-offs by phase. |
| **HexStrike AI** ([repo](https://github.com/0x4m4/hexstrike-ai)) | MCP server exposing 150+ tools to any LLM. | Later: expose our typed tools over MCP. |

## Enterprise platforms

| Platform | What stands out | Worth taking |
|---|---|---|
| **Horizon3 NodeZero** ([blog](https://horizon3.ai/using-nodezero-to-uncover-the-paths-attackers-take-before-they-do)) | Chains weaknesses into **proven attack paths**, with a step-by-step summary of each, **ranked by impact**. Uses knowledge-graph analytics. One cited domain compromise used no CVE at all (JMX misconfig + SAM dump). | **Attack-path view** of how the agent got from scan to shell. Misconfigurations and credentials count as much as CVEs. |
| **XBOW** ([platform](https://xbow.com/platform)) | Autonomous agents plus **deterministic validators**: "if it can't be proven, it doesn't ship." Every finding comes with a reproducible exploit. | Our `exploit-confirmed` finding is this idea. Extend proof to non-shell access (file read, authenticated access). |
| **Pentera** ([datasheet](https://pentera.io/wp-content/uploads/2024/07/pentera_datasheet_core.pdf)) | Full kill-chain emulation without predefined scripts, **MITRE ATT&CK-aligned**, built-in safety controls, remediation guidance. | **ATT&CK technique tag on every step**, plus remediation text on findings. |

## Neo4j: why people use it, and our decision

BloodHound made graphs standard in offensive work: AD privilege escalation is a **shortest-path problem** over thousands of nodes, and Neo4j answers "path from owned user to Domain Admin" in seconds ([Neo4j / Andy Robbins](https://neo4j.com/?p=113825), [interview](https://www.odbms.org/?p=11920), [practical guide](https://hivesecurity.gitlab.io/blog/bloodhound-practical-guide-ad-attack-paths)). PentAGI uses it optionally for cross-engagement memory.

**Decision: model the data as a graph now; don't run Neo4j yet.** Our engagements are one host to a small subnet (tens of nodes), and the laptop has 16 GB RAM with the LLM and VMs already competing. A JVM database adds about 1 GB and buys nothing at this size. We expose a graph API (host → service → finding → exploit → session) from SQLite and draw it live with Cytoscape.js. When internal/AD multi-host sweeps land, where BloodHound-style path finding actually pays off, a Neo4j export is a contained addition on top of the same graph model.

## Gap analysis: recon-agent vs the field

| Gap | Who does it | Status |
|---|---|---|
| Live view of every command and its output | Strix, PentAGI | **This release** |
| Interactive shell on a compromised target, inside the UI | Strix (agent-side), Metasploit RPC (`session.shell_read/write`) | **This release** |
| Attack-path / graph view | NodeZero, BloodHound | **This release** |
| Exact commands and outputs in the report | PentAGI evidence, XBOW proof | **This release** |
| ATT&CK technique per step, remediation per finding | Pentera, NodeZero | **This release** |
| Proof-first findings | XBOW, Strix | Exists (exploit validation); extend to non-shell access |
| Attack tree with difficulty scoring and pruning | PentestGPT v2 | Next: biggest measured win for autonomy |
| Credential store and reuse loop (new creds re-open branches) | PentestGPT v2, NodeZero | Next |
| Session save / resume | PentestGPT | Next (state already in SQLite) |
| LLM call tracing | PentAGI (Langfuse) | Later |
| MCP tool server | HexStrike | Later |
| Neo4j export for multi-host / AD | BloodHound, PentAGI | Later, with AD support |
