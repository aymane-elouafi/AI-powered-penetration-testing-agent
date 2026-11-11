"""Persistence: the state map, the audit log, and the learned knowledge base.

One SQLite file. The state map (hosts/services/findings) is per run; the
knowledge base (playbooks) is shared across runs so the agent improves over time.
Every action the agent takes is written to the audit log before it runs.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT, authorized_by TEXT,
  started REAL, finished REAL, status TEXT, autonomy TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, ip TEXT, state TEXT DEFAULT 'up',
  UNIQUE(run_id, ip)
);
CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host_id INTEGER, port INTEGER, proto TEXT DEFAULT 'tcp',
  name TEXT, product TEXT, version TEXT,
  enumerated INTEGER DEFAULT 0,
  UNIQUE(host_id, port, proto)
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, host_id INTEGER, service_id INTEGER,
  kind TEXT, title TEXT, detail TEXT,
  severity TEXT DEFAULT 'info',          -- info|low|medium|high|critical
  confidence TEXT DEFAULT 'unconfirmed', -- unconfirmed|likely|confirmed
  refs TEXT,                             -- JSON list of {type,id,url}
  created REAL
);
CREATE TABLE IF NOT EXISTS actions (           -- the audit log: every step, before it runs
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, step INTEGER,
  tool TEXT, args TEXT, target TEXT, tier TEXT,
  rationale TEXT,                        -- the planner's one-line reason
  decision TEXT,                         -- auto|approved|denied|blocked
  status TEXT,                           -- pending|running|done|error|timeout
  artifact TEXT,                         -- path to full output
  summary TEXT, started REAL, finished REAL
);
CREATE TABLE IF NOT EXISTS knowledge (         -- learned playbooks, shared across runs
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service TEXT, version_pat TEXT,        -- e.g. 'smb', 'samba 3.'
  technique TEXT, suggested_tool TEXT,
  sources TEXT,                          -- JSON list of urls
  status TEXT DEFAULT 'unverified',      -- unverified|verified|demoted
  used INTEGER DEFAULT 0, worked INTEGER DEFAULT 0,
  created REAL, updated REAL
);
CREATE TABLE IF NOT EXISTS credentials (       -- working creds found, reused across services
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, host_id INTEGER, service_id INTEGER,
  proto TEXT, username TEXT, password TEXT,
  source TEXT, created REAL,
  UNIQUE(run_id, proto, username, password)
);
CREATE TABLE IF NOT EXISTS usernames (         -- usernames harvested, tried against auth services
  run_id INTEGER, username TEXT, source TEXT,
  UNIQUE(run_id, username)
);
CREATE TABLE IF NOT EXISTS facts (             -- typed evidence extracted from tool output
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, host_id INTEGER, port INTEGER,
  kind TEXT, key TEXT, value TEXT,       -- version|vuln_hint|path|user|share|os|anon|tech|form|title
  conf REAL, detail TEXT, action_id INTEGER, created REAL,
  UNIQUE(run_id, host_id, port, kind, key, value)
);
CREATE TABLE IF NOT EXISTS llm_calls (         -- a trace of every model call (for the UI + cost)
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, profile TEXT, model TEXT, purpose TEXT,
  seconds REAL, prompt_tokens INTEGER, completion_tokens INTEGER,
  ok INTEGER, error TEXT, created REAL
);
CREATE TABLE IF NOT EXISTS hypotheses (        -- ways in the agent believes may work, and how they went
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER, host_id INTEGER, service_id INTEGER,
  kind TEXT,                             -- msf | edb | curated
  ref TEXT,                              -- module path or EDB id
  title TEXT, evidence TEXT,
  score REAL, status TEXT,               -- open|testing|failed|confirmed|rejected|manual
  attempts INTEGER DEFAULT 0, last_failure TEXT,
  meta TEXT,                             -- JSON: rank, platform, arch, payloads, lport
  created REAL, updated REAL,
  UNIQUE(run_id, service_id, ref)
);
"""


class Store:
    def __init__(self, path: str | Path = config.DB_PATH):
        self.db = sqlite3.connect(str(path))
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        # Migrations: the exact command string each action ran (shown live and in reports),
        # and the evidence digest (the output lines that matter) per action.
        for col in ("command TEXT", "digest TEXT"):
            try:
                self.db.execute(f"ALTER TABLE actions ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # column already exists
        self.db.commit()

    # ---- evidence: facts + digests ----

    def set_digest(self, action_id: int, digest: str) -> None:
        self.db.execute("UPDATE actions SET digest=? WHERE id=?", (digest[:4000], action_id))
        self.db.commit()

    def add_fact(self, run_id, host_id, fact: dict, action_id=None) -> bool:
        """Record one fact; True if it is NEW (so the planner knows evidence changed)."""
        cur = self.db.execute(
            """INSERT OR IGNORE INTO facts(run_id,host_id,port,kind,key,value,conf,detail,action_id,created)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (run_id, host_id or 0, fact.get("port") or 0, fact["kind"], fact["key"], fact["value"],
             fact.get("conf", 0.5), fact.get("detail", ""), action_id, time.time()))
        self.db.commit()
        return cur.rowcount > 0

    def facts(self, run_id: int, kind: str | None = None, host_id: int | None = None) -> list[dict]:
        q, p = "SELECT * FROM facts WHERE run_id=?", [run_id]
        if kind:
            q, p = q + " AND kind=?", p + [kind]
        if host_id is not None:
            q, p = q + " AND host_id=?", p + [host_id]
        return [dict(r) for r in self.db.execute(q + " ORDER BY id", p)]

    def refine_service(self, service_id: int, product: str = "", version: str = "") -> None:
        """Later evidence upgrades what we know about a service (only fills blanks)."""
        self.db.execute(
            """UPDATE services SET
                 product=CASE WHEN COALESCE(product,'')='' THEN ? ELSE product END,
                 version=CASE WHEN COALESCE(version,'')='' THEN ? ELSE version END
               WHERE id=?""", (product, version, service_id))
        self.db.commit()

    def recent_digests(self, run_id: int, limit: int = 4) -> list[dict]:
        rows = self.db.execute(
            "SELECT step,tool,command,status,digest FROM actions WHERE run_id=? AND digest IS NOT NULL "
            "ORDER BY id DESC LIMIT ?", (run_id, limit)).fetchall()
        return [dict(r) for r in reversed(rows)]

    # ---- LLM call trace ----

    def add_llm_call(self, run_id: int, info: dict) -> None:
        self.db.execute(
            """INSERT INTO llm_calls(run_id,profile,model,purpose,seconds,prompt_tokens,
                                     completion_tokens,ok,error,created)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (run_id, info.get("profile", ""), info.get("model", ""), info.get("purpose", ""),
             info.get("seconds", 0), info.get("prompt_tokens", 0), info.get("completion_tokens", 0),
             1 if info.get("ok") else 0, info.get("error", ""), time.time()))
        self.db.commit()

    def llm_calls(self, run_id: int) -> list[dict]:
        return [dict(r) for r in
                self.db.execute("SELECT * FROM llm_calls WHERE run_id=? ORDER BY id", (run_id,))]

    # ---- hypotheses ----

    def upsert_hypothesis(self, run_id, host_id, service_id, kind, ref, title, evidence,
                          score, status="open", meta=None) -> int:
        now = time.time()
        meta = dict(meta or {})
        # Carry the attempt history forward: the planner re-scores every pass and would
        # otherwise overwrite `tried`, so the retry ladder forgot what it had already run.
        old = self.db.execute("SELECT meta FROM hypotheses WHERE run_id=? AND service_id=? AND ref=?",
                              (run_id, service_id or 0, ref)).fetchone()
        if old:
            old_meta = json.loads(old["meta"] or "{}")
            if "tried" not in meta and old_meta.get("tried"):
                meta["tried"] = old_meta["tried"]
        self.db.execute(
            """INSERT INTO hypotheses(run_id,host_id,service_id,kind,ref,title,evidence,score,status,meta,created,updated)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(run_id,service_id,ref) DO UPDATE SET
                 title=excluded.title, evidence=excluded.evidence, score=excluded.score,
                 status=CASE WHEN hypotheses.status IN ('failed','confirmed','testing')
                             THEN hypotheses.status ELSE excluded.status END,
                 meta=excluded.meta, updated=excluded.updated""",
            (run_id, host_id, service_id or 0, kind, ref, title, evidence, score, status,
             json.dumps(meta), now, now))
        self.db.commit()
        return self.db.execute("SELECT id FROM hypotheses WHERE run_id=? AND service_id=? AND ref=?",
                               (run_id, service_id or 0, ref)).fetchone()["id"]

    def update_hypothesis(self, hyp_id: int, **fields) -> None:
        if "meta" in fields:
            fields["meta"] = json.dumps(fields["meta"])
        fields["updated"] = time.time()
        sets = ",".join(f"{k}=?" for k in fields)
        self.db.execute(f"UPDATE hypotheses SET {sets} WHERE id=?", (*fields.values(), hyp_id))
        self.db.commit()

    def hypotheses(self, run_id: int) -> list[dict]:
        out = []
        for r in self.db.execute("SELECT * FROM hypotheses WHERE run_id=? ORDER BY score DESC, id", (run_id,)):
            d = dict(r)
            d["meta"] = json.loads(d["meta"] or "{}")
            out.append(d)
        return out

    def set_command(self, action_id: int, command: str) -> None:
        self.db.execute("UPDATE actions SET command=? WHERE id=?", (command, action_id))
        self.db.commit()

    # ---- runs ----

    def start_run(self, scope) -> int:
        cur = self.db.execute(
            "INSERT INTO runs(engagement,authorized_by,started,status,autonomy) VALUES(?,?,?,?,?)",
            (scope.engagement, scope.authorized_by, time.time(), "running", scope.autonomy),
        )
        self.db.commit()
        return cur.lastrowid

    def finish_run(self, run_id: int, status: str = "done") -> None:
        self.db.execute("UPDATE runs SET finished=?,status=? WHERE id=?", (time.time(), status, run_id))
        self.db.commit()

    # ---- state map ----

    def upsert_host(self, run_id: int, ip: str) -> int:
        self.db.execute("INSERT OR IGNORE INTO hosts(run_id,ip) VALUES(?,?)", (run_id, ip))
        self.db.commit()
        return self.db.execute("SELECT id FROM hosts WHERE run_id=? AND ip=?", (run_id, ip)).fetchone()["id"]

    def upsert_service(self, host_id: int, port: int, proto: str, name="", product="", version="") -> int:
        self.db.execute(
            """INSERT INTO services(host_id,port,proto,name,product,version) VALUES(?,?,?,?,?,?)
               ON CONFLICT(host_id,port,proto) DO UPDATE SET
                 name=COALESCE(NULLIF(excluded.name,''),services.name),
                 product=COALESCE(NULLIF(excluded.product,''),services.product),
                 version=COALESCE(NULLIF(excluded.version,''),services.version)""",
            (host_id, port, proto, name, product, version),
        )
        self.db.commit()
        return self.db.execute(
            "SELECT id FROM services WHERE host_id=? AND port=? AND proto=?", (host_id, port, proto)
        ).fetchone()["id"]

    def mark_enumerated(self, service_id: int) -> None:
        self.db.execute("UPDATE services SET enumerated=1 WHERE id=?", (service_id,))
        self.db.commit()

    def add_finding(self, run_id, host_id, service_id, kind, title, detail,
                    severity="info", confidence="unconfirmed", refs=None) -> int:
        cur = self.db.execute(
            """INSERT INTO findings(run_id,host_id,service_id,kind,title,detail,severity,confidence,refs,created)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (run_id, host_id, service_id, kind, title, detail, severity, confidence,
             json.dumps(refs or []), time.time()),
        )
        self.db.commit()
        return cur.lastrowid

    # ---- audit log ----

    def log_action(self, run_id, step, tool, args, target, tier, rationale, decision) -> int:
        cur = self.db.execute(
            """INSERT INTO actions(run_id,step,tool,args,target,tier,rationale,decision,status,started)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (run_id, step, tool, json.dumps(args), target, tier, rationale, decision, "pending", time.time()),
        )
        self.db.commit()
        return cur.lastrowid

    def finish_action(self, action_id, status, artifact="", summary="") -> None:
        self.db.execute(
            "UPDATE actions SET status=?,artifact=?,summary=?,finished=? WHERE id=?",
            (status, artifact, summary[: config.MAX_OUTPUT_INLINE], time.time(), action_id),
        )
        self.db.commit()

    # ---- knowledge base ----

    def knowledge_for(self, service: str, version: str = "") -> list[sqlite3.Row]:
        rows = self.db.execute(
            "SELECT * FROM knowledge WHERE service=? AND status!='demoted' ORDER BY worked DESC, used DESC LIMIT 10",
            (service.lower(),),
        ).fetchall()
        v = (version or "").lower()
        return [r for r in rows if not r["version_pat"] or r["version_pat"] in v]

    def remember_exploit(self, key, version, module, payload, tidx, worked: bool) -> None:
        """Cross-run learning: record that <module>/<payload> worked (or failed) against this
        component+version, so next time the same fingerprint is met the winner is tried first
        and known failures last. Stored in the shared knowledge table (technique holds the
        payload/target)."""
        svc = f"exploit:{(key or '').lower()}"
        row = self.db.execute(
            "SELECT id FROM knowledge WHERE service=? AND version_pat=? AND suggested_tool=?",
            (svc, (version or "").lower(), module)).fetchone()
        if row:
            self.record_outcome(row["id"], worked)
        else:
            kid = self.add_knowledge(svc, version, json.dumps([payload, tidx]), module, [],
                                     status="verified" if worked else "unverified")
            if not worked:
                self.record_outcome(kid, False)   # count the failure toward demotion

    def recalled_exploit(self, key, version) -> dict | None:
        """The best remembered working exploit for this component+version, or None."""
        svc = f"exploit:{(key or '').lower()}"
        v = (version or "").lower()
        for r in self.db.execute(
                "SELECT * FROM knowledge WHERE service=? AND status!='demoted' "
                "ORDER BY worked DESC, used DESC", (svc,)):
            if r["worked"] > 0 and (not r["version_pat"] or r["version_pat"] in v):
                try:
                    payload, tidx = json.loads(r["technique"])
                except (json.JSONDecodeError, TypeError, ValueError):
                    payload, tidx = "", 0
                return {"module": r["suggested_tool"], "payload": payload, "tidx": tidx}
        return None

    def add_knowledge(self, service, version_pat, technique, suggested_tool, sources, status="unverified") -> int:
        now = time.time()
        cur = self.db.execute(
            """INSERT INTO knowledge(service,version_pat,technique,suggested_tool,sources,status,created,updated)
               VALUES(?,?,?,?,?,?,?,?)""",
            (service.lower(), (version_pat or "").lower(), technique, suggested_tool,
             json.dumps(sources or []), status, now, now),
        )
        self.db.commit()
        return cur.lastrowid

    def record_outcome(self, knowledge_id: int, worked: bool) -> None:
        """Feedback loop: an entry that keeps working gets verified; one that keeps failing gets demoted."""
        self.db.execute(
            "UPDATE knowledge SET used=used+1, worked=worked+?, updated=? WHERE id=?",
            (1 if worked else 0, time.time(), knowledge_id),
        )
        row = self.db.execute("SELECT used,worked FROM knowledge WHERE id=?", (knowledge_id,)).fetchone()
        if row:
            if row["worked"] >= 2:
                self.db.execute("UPDATE knowledge SET status='verified' WHERE id=?", (knowledge_id,))
            elif row["used"] >= 4 and row["worked"] == 0:
                self.db.execute("UPDATE knowledge SET status='demoted' WHERE id=?", (knowledge_id,))
        self.db.commit()

    # ---- read helpers for the planner + report ----

    def state_summary(self, run_id: int) -> dict:
        hosts = self.db.execute("SELECT * FROM hosts WHERE run_id=?", (run_id,)).fetchall()
        out = []
        for h in hosts:
            svcs = self.db.execute("SELECT * FROM services WHERE host_id=? ORDER BY port", (h["id"],)).fetchall()
            out.append({
                "ip": h["ip"],
                "services": [dict(s) for s in svcs],
            })
        findings = self.db.execute(
            "SELECT * FROM findings WHERE run_id=? ORDER BY created", (run_id,)
        ).fetchall()
        return {"hosts": out, "findings": [dict(f) for f in findings]}

    # ---- credentials (found, and reused across services) ----

    def add_cred(self, run_id, host_id, service_id, proto, username, password, source) -> None:
        self.db.execute(
            """INSERT OR IGNORE INTO credentials(run_id,host_id,service_id,proto,username,password,source,created)
               VALUES(?,?,?,?,?,?,?,?)""",
            (run_id, host_id, service_id, proto, username, password, source, time.time()),
        )
        self.db.commit()

    def found_creds(self, run_id: int) -> list[tuple[str, str]]:
        """Every working (username, password) found this run — for reuse on other services."""
        rows = self.db.execute(
            "SELECT DISTINCT username, password FROM credentials WHERE run_id=?", (run_id,)
        ).fetchall()
        return [(r["username"], r["password"]) for r in rows]

    def add_username(self, run_id: int, username: str, source: str = "enum") -> None:
        username = (username or "").strip()
        if username:
            self.db.execute("INSERT OR IGNORE INTO usernames(run_id,username,source) VALUES(?,?,?)",
                            (run_id, username, source))
            self.db.commit()

    def found_usernames(self, run_id: int) -> list[str]:
        return [r["username"] for r in
                self.db.execute("SELECT username FROM usernames WHERE run_id=?", (run_id,))]

    def resolve_context(self, run_id: int, ip: str, port: int | None) -> tuple[int | None, int | None]:
        """Map an action's target (ip, port) to (host_id, service_id) for apply()."""
        row = self.db.execute("SELECT id FROM hosts WHERE run_id=? AND ip=?", (run_id, ip)).fetchone()
        if not row:
            return None, None
        host_id = row["id"]
        if port is None:
            return host_id, None
        srow = self.db.execute(
            "SELECT id FROM services WHERE host_id=? AND port=?", (host_id, port)
        ).fetchone()
        return host_id, (srow["id"] if srow else None)

    def recent_actions(self, run_id: int, limit: int = 100) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM actions WHERE run_id=? ORDER BY id DESC LIMIT ?", (run_id, limit)
        ).fetchall()

    def close(self) -> None:
        self.db.close()
