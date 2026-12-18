"""SQLite persistence for runs, agents, messages, tool calls, events, snapshots, findings, graph."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .models import NormalizedFinding, now_iso


def _j(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _unjson(value: Any, default: Any = None) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  goal TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'live',
  dry_run INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued',
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  error TEXT,
  summary TEXT,
  result_json TEXT
);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  parent_id TEXT,
  role TEXT NOT NULL,
  task TEXT NOT NULL,
  tools_json TEXT,
  status TEXT NOT NULL DEFAULT 'spawned',
  depth INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  finished_at TEXT,
  steps INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  result_json TEXT
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  role TEXT NOT NULL,
  content TEXT,
  tool_calls_json TEXT,
  tool_call_id TEXT,
  name TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tool_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  arguments_json TEXT,
  result_json TEXT,
  ok INTEGER NOT NULL DEFAULT 1,
  blocked INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  agent_id TEXT,
  type TEXT NOT NULL,
  payload_json TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
  id TEXT PRIMARY KEY,
  run_id TEXT,
  agent_id TEXT,
  tool_call_id TEXT,
  target_id TEXT,
  kind TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  raw_text TEXT,
  parsed_json TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  target_id TEXT,
  source TEXT,
  source_id TEXT,
  cve_ids_json TEXT,
  title TEXT,
  description TEXT,
  severity TEXT,
  cvss REAL,
  cvss_vector TEXT,
  epss REAL,
  kev INTEGER,
  ecosystem TEXT,
  package_manager TEXT,
  package_name TEXT,
  installed_version TEXT,
  fixed_versions_json TEXT,
  purl TEXT,
  target_json TEXT,
  location TEXT,
  references_json TEXT,
  raw_ref TEXT,
  metadata_json TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  status_note TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  last_run_id TEXT,
  raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE TABLE IF NOT EXISTS llm_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  agent_id TEXT,
  model TEXT,
  provider TEXT,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  total_tokens INTEGER,
  reasoning_tokens INTEGER,
  reported INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_created ON llm_usage(created_at);
CREATE INDEX IF NOT EXISTS idx_llm_usage_run ON llm_usage(run_id);
CREATE TABLE IF NOT EXISTS finding_status_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL,
  run_id TEXT,
  agent_id TEXT,
  agent_role TEXT,
  from_status TEXT,
  to_status TEXT NOT NULL,
  note TEXT,
  verification_json TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_history_finding ON finding_status_history(finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_history_run ON finding_status_history(run_id);
CREATE TABLE IF NOT EXISTS run_reports (
  run_id TEXT PRIMARY KEY,
  title TEXT,
  sections_json TEXT,
  markdown TEXT,
  model TEXT,
  source TEXT,
  generated_at TEXT NOT NULL,
  error TEXT
);
CREATE TABLE IF NOT EXISTS run_plans (
  run_id TEXT PRIMARY KEY,
  tasks_json TEXT,
  updated_by TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kg_nodes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  name TEXT,
  target_id TEXT,
  properties_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(kind, key)
);
CREATE TABLE IF NOT EXISTS kg_edges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  src_id TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  properties_json TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(src_id, dst_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_kg_edges_src ON kg_edges(src_id);
CREATE INDEX IF NOT EXISTS idx_kg_edges_dst ON kg_edges(dst_id);
CREATE INDEX IF NOT EXISTS idx_messages_agent ON messages(agent_id);
CREATE INDEX IF NOT EXISTS idx_tool_calls_run ON tool_calls(run_id);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA)
                # additive migrations for existing databases
                cols = {r[1] for r in conn.execute("PRAGMA table_info(llm_usage)").fetchall()}
                for col, ddl in (
                    ("cached_tokens", "INTEGER"),
                    ("step", "INTEGER"),
                    ("cost_usd", "REAL"),
                    ("list_cost_usd", "REAL"),
                    ("allowance_usd", "REAL"),
                    ("cost_source", "TEXT"),
                    ("billing_source", "TEXT"),
                ):
                    if col not in cols:
                        conn.execute(f"ALTER TABLE llm_usage ADD COLUMN {col} {ddl}")
                conn.commit()
            finally:
                conn.close()

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    # ---------------------------------------------------------------- runs
    def create_run(self, goal: str, mode: str = "live", dry_run: bool = False) -> str:
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        with self.session() as c:
            c.execute("INSERT INTO runs(id,goal,mode,dry_run,status,created_at) VALUES (?,?,?,?,?,?)",
                      (run_id, goal, mode, int(bool(dry_run)), "queued", now_iso()))
        return run_id

    def update_run(self, run_id: str, **fields: Any) -> None:
        allowed = {"status", "started_at", "finished_at", "error", "summary", "result_json"}
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k}=?")
            if k == "result_json" and not isinstance(v, str) and v is not None:
                v = _j(v)
            params.append(v)
        if not sets:
            return
        params.append(run_id)
        with self.session() as c:
            c.execute(f"UPDATE runs SET {', '.join(sets)} WHERE id=?", params)

    def _run_row(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["dryRun"] = bool(d.pop("dry_run"))
        d["result"] = _unjson(d.pop("result_json"), None)
        return d

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        return self._run_row(row)

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.session() as c:
            rows = c.execute("SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [self._run_row(r) for r in rows if r is not None]  # type: ignore[misc]

    # ---------------------------------------------------------------- agents
    def create_agent(self, run_id: str, parent_id: str | None, role: str, task: str,
                     tools: list[str] | None = None, depth: int = 0) -> str:
        aid = f"agent-{uuid.uuid4().hex[:12]}"
        with self.session() as c:
            c.execute("""INSERT INTO agents(id,run_id,parent_id,role,task,tools_json,status,depth,created_at)
                         VALUES (?,?,?,?,?,?,?,?,?)""",
                      (aid, run_id, parent_id, role, task[:20000], _j(tools or []), "spawned", depth, now_iso()))
        return aid

    def update_agent(self, agent_id: str, **fields: Any) -> None:
        allowed = {"status", "finished_at", "steps", "error", "result_json"}
        sets, params = [], []
        for k, v in fields.items():
            if k not in allowed:
                continue
            sets.append(f"{k}=?")
            if k == "result_json" and not isinstance(v, str) and v is not None:
                v = _j(v)
            params.append(v)
        if not sets:
            return
        params.append(agent_id)
        with self.session() as c:
            c.execute(f"UPDATE agents SET {', '.join(sets)} WHERE id=?", params)

    def _agent_row(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        d = dict(row)
        d["tools"] = _unjson(d.pop("tools_json"), [])
        d["result"] = _unjson(d.pop("result_json"), None)
        return d

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
        return self._agent_row(row)

    def list_agents(self, run_id: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        with self.session() as c:
            if run_id:
                rows = c.execute("SELECT * FROM agents WHERE run_id=? ORDER BY created_at LIMIT ?", (run_id, limit)).fetchall()
            else:
                rows = c.execute("SELECT * FROM agents ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [self._agent_row(r) for r in rows if r is not None]  # type: ignore[misc]

    def count_subagents(self, run_id: str) -> int:
        with self.session() as c:
            row = c.execute("SELECT COUNT(*) FROM agents WHERE run_id=? AND parent_id IS NOT NULL", (run_id,)).fetchone()
        return int(row[0] if row else 0)

    # ---------------------------------------------------------------- messages / tool calls / events
    def add_message(self, run_id: str, agent_id: str, role: str, content: Any = None,
                    tool_calls: Any = None, tool_call_id: str | None = None, name: str | None = None) -> None:
        with self.session() as c:
            c.execute("""INSERT INTO messages(run_id,agent_id,role,content,tool_calls_json,tool_call_id,name,created_at)
                         VALUES (?,?,?,?,?,?,?,?)""",
                      (run_id, agent_id, role, _j(content) if not isinstance(content, str) and content is not None else content,
                       _j(tool_calls) if tool_calls is not None else None, tool_call_id, name, now_iso()))

    def list_messages(self, agent_id: str, limit: int = 1000) -> list[dict[str, Any]]:
        with self.session() as c:
            rows = c.execute("SELECT * FROM messages WHERE agent_id=? ORDER BY id LIMIT ?", (agent_id, limit)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["tool_calls"] = _unjson(d.pop("tool_calls_json"), None)
            out.append(d)
        return out

    def add_tool_call(self, run_id: str, agent_id: str, tool: str, arguments: Any, result: Any,
                      ok: bool, blocked: bool, duration_ms: int) -> int:
        with self.session() as c:
            cur = c.execute("""INSERT INTO tool_calls(run_id,agent_id,tool,arguments_json,result_json,ok,blocked,duration_ms,created_at)
                               VALUES (?,?,?,?,?,?,?,?,?)""",
                            (run_id, agent_id, tool, _j(arguments), _j(result), int(ok), int(blocked), int(duration_ms), now_iso()))
            return int(cur.lastrowid)

    def list_tool_calls(self, run_id: str | None = None, agent_id: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        q = "SELECT * FROM tool_calls"
        where, params = [], []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if agent_id:
            where.append("agent_id=?")
            params.append(agent_id)
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.session() as c:
            rows = c.execute(q, params).fetchall()
        out = []
        for r in reversed(rows):
            d = dict(r)
            d["arguments"] = _unjson(d.pop("arguments_json"), {})
            d["result"] = _unjson(d.pop("result_json"), None)
            d["ok"] = bool(d["ok"])
            d["blocked"] = bool(d["blocked"])
            out.append(d)
        return out

    # ---------------------------------------------------------------- LLM token usage (real provider-reported only)
    @staticmethod
    def _usage_extract(usage: dict[str, Any] | None) -> dict[str, Any]:
        u = usage if isinstance(usage, dict) else {}

        def _int(*keys: str) -> int | None:
            for k in keys:
                v = u.get(k)
                if isinstance(v, bool):
                    continue
                if isinstance(v, (int, float)):
                    return int(v)
                if isinstance(v, str) and v.strip().lstrip("-").isdigit():
                    return int(v.strip())
            return None

        def _num(*keys: str) -> float | None:
            for k in keys:
                v = u.get(k)
                if isinstance(v, bool):
                    continue
                if isinstance(v, (int, float)):
                    return float(v)
            return None

        prompt = _int("prompt_tokens", "input_tokens", "promptTokens", "inputTokens")
        completion = _int("completion_tokens", "output_tokens", "completionTokens", "outputTokens")
        total = _int("total_tokens", "totalTokens")
        if total is None and prompt is not None and completion is not None:
            total = prompt + completion
        reasoning = None
        details = u.get("completion_tokens_details") or u.get("output_tokens_details") or {}
        if isinstance(details, dict):
            reasoning = details.get("reasoning_tokens")
            reasoning = int(reasoning) if isinstance(reasoning, (int, float)) and not isinstance(reasoning, bool) else None
        if reasoning is None and isinstance(u.get("reasoning_tokens"), (int, float)):
            reasoning = int(u["reasoning_tokens"])
        pdet = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
        cached = _int("cached_tokens")
        if cached is None and isinstance(pdet, dict) and isinstance(pdet.get("cached_tokens"), (int, float)):
            cached = int(pdet["cached_tokens"])
        oc = u.get("opencode") if isinstance(u.get("opencode"), dict) else {}
        oc_tokens = oc.get("tokens") if isinstance(oc.get("tokens"), dict) else {}
        if cached is None and isinstance(oc_tokens.get("cache_read"), (int, float)):
            cached = int(oc_tokens["cache_read"])
        provider_cost = None
        c = u.get("cost")
        if isinstance(c, (int, float)) and not isinstance(c, bool):
            provider_cost = float(c)
        elif isinstance(c, dict) and isinstance(c.get("total"), (int, float)):
            provider_cost = float(c["total"])
        list_cost = _num("list_cost")
        if list_cost is None and isinstance(oc.get("list_cost"), (int, float)):
            list_cost = float(oc["list_cost"])
        allowance = _num("allowance")
        if allowance is None and isinstance(oc.get("allowance"), (int, float)):
            allowance = float(oc["allowance"])
        billing_source = oc.get("billing_source") if isinstance(oc.get("billing_source"), str) else None
        return {"prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": total,
                "reasoning_tokens": reasoning, "cached_tokens": cached,
                "provider_cost": provider_cost, "provider_list_cost": list_cost,
                "provider_allowance": allowance, "billing_source": billing_source}

    def add_llm_usage(self, run_id: str | None, agent_id: str | None, *, model: str | None, provider: str | None,
                      usage: dict[str, Any] | None, step: int | None = None,
                      cost_usd: float | None = None, list_cost_usd: float | None = None,
                      allowance_usd: float | None = None, cost_source: str | None = None,
                      billing_source: str | None = None, cached_tokens: int | None = None) -> int:
        """Record one LLM call's provider-reported token usage + USD cost. Missing values stay NULL (never invented)."""
        x = self._usage_extract(usage)
        prompt, completion, total = x["prompt_tokens"], x["completion_tokens"], x["total_tokens"]
        reasoning = x["reasoning_tokens"]
        cached = cached_tokens if cached_tokens is not None else x["cached_tokens"]
        # Provider-reported cost fields win; caller may pass a computed fallback.
        final_cost = x["provider_cost"] if x["provider_cost"] is not None else cost_usd
        final_list = x["provider_list_cost"] if x["provider_list_cost"] is not None else list_cost_usd
        final_allow = x["provider_allowance"] if x["provider_allowance"] is not None else allowance_usd
        final_source = "provider" if x["provider_cost"] is not None else (cost_source or ("computed" if final_cost is not None or final_list is not None else None))
        final_billing = billing_source or x["billing_source"]
        reported = 1 if (prompt is not None or completion is not None or total is not None) else 0
        with self.session() as c:
            cur = c.execute(
                """INSERT INTO llm_usage(run_id,agent_id,model,provider,prompt_tokens,completion_tokens,total_tokens,reasoning_tokens,
                       reported,created_at,cached_tokens,step,cost_usd,list_cost_usd,allowance_usd,cost_source,billing_source)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, agent_id, (model or "")[:200] or None, (provider or "")[:80] or None,
                 prompt, completion, total, reasoning, reported, now_iso(), cached, step,
                 final_cost, final_list, final_allow, final_source, final_billing))
            return int(cur.lastrowid)

    def llm_usage_summary(self, *, days: int = 30, pricing_prompt_per_m: float | None = None,
                          pricing_completion_per_m: float | None = None,
                          pricing_info: dict[str, Any] | None = None) -> dict[str, Any]:
        """Exact aggregates from real usage rows + USD cost (provider-reported or computed from the rate card)."""
        days = max(1, min(int(days or 30), 3660))
        with self.session() as c:
            rows = c.execute("SELECT * FROM llm_usage ORDER BY created_at").fetchall()
            run_rows = c.execute("SELECT created_at FROM runs").fetchall()

        def _num_field(r: Any, key: str) -> float | int | None:
            try:
                return r[key]
            except Exception:
                return None

        def _row_parts(r: Any) -> dict[str, Any]:
            """Classify one usage row's real cost pieces.

            - provider_billed: actual amount the provider charged for the call (usage.cost / usage.total_cost).
            - provider_list: provider-published list-price value of the tokens (e.g. opencode.list_cost).
            - computed: vendor-price value computed from the live rate card for calls without provider cost fields.
            - legacy_computed: operator-price fallback used only when a row has no stored cost and prices are configured.
            - vendor: the headline "what these tokens cost at vendor list rates" (provider list > provider billed > computed).
            - recorded: legacy total recorded cost value (provider billed + computed) kept for compatibility.
            """
            src = str(_num_field(r, "cost_source") or "") or None
            cost_v = _num_field(r, "cost_usd")
            list_v = _num_field(r, "list_cost_usd")
            bill = _num_field(r, "billing_source")
            provider_billed = float(cost_v) if (src == "provider" and cost_v is not None) else None
            provider_list = float(list_v) if (src == "provider" and list_v is not None) else None
            computed = None
            legacy = None
            if src != "provider":
                if src == "computed":
                    v = list_v if list_v is not None else cost_v
                    computed = float(v) if v is not None else None
                elif cost_v is not None or list_v is not None:
                    # legacy rows without an explicit source: treat recorded value as computed value
                    v = list_v if list_v is not None else cost_v
                    computed = float(v) if v is not None else None
                elif pricing_prompt_per_m is not None and pricing_completion_per_m is not None:
                    p = r["prompt_tokens"] or 0
                    comp = r["completion_tokens"] or 0
                    legacy = round(p / 1_000_000 * float(pricing_prompt_per_m) + comp / 1_000_000 * float(pricing_completion_per_m), 8)
                    computed = legacy
            vendor = provider_list if provider_list is not None else (provider_billed if provider_billed is not None else computed)
            recorded = provider_billed if provider_billed is not None else (computed if computed is not None else legacy)
            return {"provider_billed": provider_billed, "provider_list": provider_list, "computed": computed,
                    "vendor": vendor, "recorded": recorded, "source": src or ("computed" if (computed is not None or legacy is not None) else "unpriced"),
                    "billing": str(bill) if bill else None}

        def _s(rows_: list[Any]) -> dict[str, Any]:
            parts = [_row_parts(r) for r in rows_]
            def _sum(key: str) -> float | None:
                vals = [p[key] for p in parts if p[key] is not None]
                return round(sum(vals), 8) if vals else None
            sources: dict[str, int] = {}
            billings: set[str] = set()
            for p in parts:
                sources[p["source"]] = sources.get(p["source"], 0) + 1
                if p["billing"]:
                    billings.add(p["billing"])
            return {"calls": len(rows_),
                    "reportedCalls": sum(1 for r in rows_ if r["reported"]),
                    "unreportedCalls": sum(1 for r in rows_ if not r["reported"]),
                    "costKnownCalls": sum(1 for p in parts if p["vendor"] is not None),
                    "promptTokens": sum(r["prompt_tokens"] or 0 for r in rows_),
                    "completionTokens": sum(r["completion_tokens"] or 0 for r in rows_),
                    "totalTokens": sum((r["total_tokens"] if r["total_tokens"] is not None
                                        else (r["prompt_tokens"] or 0) + (r["completion_tokens"] or 0)) for r in rows_),
                    "reasoningTokens": sum(r["reasoning_tokens"] or 0 for r in rows_),
                    "cachedTokens": sum((_num_field(r, "cached_tokens") or 0) for r in rows_),
                    "costUsd": _sum("recorded"),
                    "listCostUsd": _sum("vendor"),
                    "vendorCostUsd": _sum("vendor"),
                    "providerBilledUsd": _sum("provider_billed"),
                    "providerListCostUsd": _sum("provider_list"),
                    "computedCostUsd": _sum("computed"),
                    "costSources": sources,
                    "billingSources": sorted(billings),
                    "unpricedCalls": sum(1 for p in parts if p["vendor"] is None)}

        total = _s(rows)
        by_model: dict[str, dict[str, Any]] = {}
        accum_keys = ("calls", "reportedCalls", "unreportedCalls", "costKnownCalls", "promptTokens", "completionTokens",
                      "totalTokens", "reasoningTokens", "cachedTokens")
        cost_keys = ("costUsd", "listCostUsd", "vendorCostUsd", "providerBilledUsd", "providerListCostUsd", "computedCostUsd")
        for r in rows:
            key = r["model"] or "(unknown model)"
            if key not in by_model:
                by_model[key] = {"model": key, "provider": r["provider"], "billingSource": _num_field(r, "billing_source"),
                                 "billingSources": [], "costSources": {}, **{k: 0 for k in accum_keys},
                                 **{k: None for k in cost_keys}}
            b = by_model[key]
            s = _s([r])
            for k in accum_keys:
                b[k] += s[k]
            for k in cost_keys:
                if s[k] is not None:
                    b[k] = round((b[k] or 0) + s[k], 8)
            for k, v in s["costSources"].items():
                b["costSources"][k] = b["costSources"].get(k, 0) + v
            for bs in s["billingSources"]:
                if bs not in b["billingSources"]:
                    b["billingSources"].append(bs)
            if not b.get("billingSource") and s["billingSources"]:
                b["billingSource"] = s["billingSources"][0]
            if s["calls"] and b.get("provider") is None:
                b["provider"] = r["provider"]
        by_model_list = sorted(by_model.values(), key=lambda x: -x["totalTokens"])

        by_day: dict[str, dict[str, Any]] = {}
        weekdays = [{"weekday": i, "label": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][i],
                     "calls": 0, "reportedCalls": 0, "tokens": 0, "costUsd": 0.0, "vendorCostUsd": 0.0, "runs": 0} for i in range(7)]
        for r in rows:
            day = str(r["created_at"] or "")[:10]
            if day:
                d = by_day.setdefault(day, {"date": day, "calls": 0, "reportedCalls": 0, "promptTokens": 0,
                                            "completionTokens": 0, "totalTokens": 0, "costUsd": None, "listCostUsd": None,
                                            "vendorCostUsd": None, "providerBilledUsd": None, "computedCostUsd": None})
                s = _s([r])
                for k in ("calls", "reportedCalls", "promptTokens", "completionTokens", "totalTokens"):
                    d[k] += s[k]
                for sk, dk in (("costUsd", "costUsd"), ("listCostUsd", "listCostUsd"), ("vendorCostUsd", "vendorCostUsd"),
                               ("providerBilledUsd", "providerBilledUsd"), ("computedCostUsd", "computedCostUsd")):
                    if s[sk] is not None:
                        d[dk] = round((d[dk] or 0) + s[sk], 8)
            try:
                from datetime import datetime as _dt
                wd = _dt.fromisoformat(str(r["created_at"]).replace("Z", "+00:00")).weekday()
                weekdays[wd]["calls"] += 1
                weekdays[wd]["reportedCalls"] += int(bool(r["reported"]))
                weekdays[wd]["tokens"] += (r["total_tokens"] if r["total_tokens"] is not None
                                           else (r["prompt_tokens"] or 0) + (r["completion_tokens"] or 0))
                p = _row_parts(r)
                if p["vendor"] is not None:
                    weekdays[wd]["vendorCostUsd"] = round(weekdays[wd]["vendorCostUsd"] + p["vendor"], 8)
                    weekdays[wd]["costUsd"] = weekdays[wd]["vendorCostUsd"]
            except Exception:
                pass
        for rr in run_rows:
            try:
                from datetime import datetime as _dt
                wd = _dt.fromisoformat(str(rr["created_at"]).replace("Z", "+00:00")).weekday()
                weekdays[wd]["runs"] += 1
            except Exception:
                pass
        by_day_list = [by_day[k] for k in sorted(by_day)][-days:]
        last_day = by_day_list[-1]["date"] if by_day_list else None
        today = by_day.get(last_day, {}) if last_day else {}
        window = by_day_list[-7:]
        last7 = {"calls": sum(d["calls"] for d in window), "totalTokens": sum(d["totalTokens"] for d in window),
                 "costUsd": round(sum(d.get("vendorCostUsd") or 0 for d in window), 8),
                 "listCostUsd": round(sum(d.get("vendorCostUsd") or 0 for d in window), 8),
                 "providerBilledUsd": round(sum(d.get("providerBilledUsd") or 0 for d in window), 8)}
        legacy_prompt = (round(total["promptTokens"] / 1_000_000 * float(pricing_prompt_per_m), 6)
                         if pricing_prompt_per_m is not None else None)
        legacy_completion = (round(total["completionTokens"] / 1_000_000 * float(pricing_completion_per_m), 6)
                             if pricing_completion_per_m is not None else None)
        total["promptCostUsd"] = legacy_prompt
        total["completionCostUsd"] = legacy_completion
        return {"generatedAt": now_iso(),
                "note": ("Tokens are real provider-reported counts. Headline USD is the vendor list-price value of those tokens: "
                         "provider-reported list_cost where available (e.g. OpenCode), otherwise computed from the live provider/registry "
                         "rate card. Billed USD is the provider-reported charge (usage.cost); OpenCode Go plan calls bill $0 while their "
                         "list-price value is shown. Nothing is estimated."),
                "total": total, "today": today, "last7Days": last7,
                "pricingConfigured": pricing_prompt_per_m is not None and pricing_completion_per_m is not None,
                "pricing": pricing_info or {"source": "provider_usage" if total.get("costKnownCalls") else "unavailable"},
                "byModel": by_model_list, "byDay": by_day_list, "byWeekday": weekdays,
                "runsTotal": len(run_rows)}

    def llm_usage_for_run(self, run_id: str) -> list[dict[str, Any]]:
        with self.session() as c:
            rows = c.execute("SELECT * FROM llm_usage WHERE run_id=? ORDER BY id", (run_id,)).fetchall()
        return [dict(r) for r in rows]

    def add_event(self, run_id: str | None, agent_id: str | None, type_: str, payload: Any = None) -> None:
        with self.session() as c:
            c.execute("INSERT INTO events(run_id,agent_id,type,payload_json,created_at) VALUES (?,?,?,?,?)",
                      (run_id, agent_id, type_, _j(payload) if payload is not None else None, now_iso()))

    def list_events(self, run_id: str | None = None, after: int = 0, limit: int = 500, *,
                    agent_id: str | None = None, types: list[str] | None = None, q: str | None = None,
                    failed: bool | None = None, order: str = "asc") -> list[dict[str, Any]]:
        where, params = [], []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if agent_id:
            where.append("agent_id=?")
            params.append(agent_id)
        if after:
            where.append("id>?")
            params.append(int(after))
        if types:
            placeholders = ",".join("?" for _ in types)
            where.append(f"type IN ({placeholders})")
            params.extend(types)
        sql = "SELECT * FROM events"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id " + ("DESC" if str(order).lower() == "desc" else "ASC")
        fetch_limit = 20000 if (q or failed is not None) else max(1, min(int(limit), 5000))
        sql += " LIMIT ?"
        params.append(fetch_limit)
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        out = []
        needle = (q or "").strip().lower()
        for r in rows:
            d = dict(r)
            payload = _unjson(d.pop("payload_json"), None)
            d["payload"] = payload
            if needle:
                hay = f"{d.get('type') or ''} {d.get('agent_id') or ''} {d.get('run_id') or ''} {_j(payload)}".lower()
                if needle not in hay:
                    continue
            if failed is not None:
                p = payload if isinstance(payload, dict) else {}
                is_fail = (d.get("type") == "tool.completed" and p.get("ok") is False) or \
                          (d.get("type") == "agent.finished" and p.get("status") in ("failed", "stopped_max_steps")) or \
                          d.get("type") == "run.failed"
                if bool(failed) != bool(is_fail):
                    continue
            out.append(d)
            if len(out) >= max(1, min(int(limit), 5000)):
                break
        return out

    def get_tool_call(self, call_id: int) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute(
                """SELECT t.*, a.role AS agent_role FROM tool_calls t LEFT JOIN agents a ON a.id=t.agent_id
                   WHERE t.id=?""", (int(call_id),)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["arguments"] = _unjson(d.pop("arguments_json"), {})
        d["result"] = _unjson(d.pop("result_json"), None)
        d["ok"] = bool(d["ok"])
        d["blocked"] = bool(d["blocked"])
        return d

    def latest_tool_call_id(self, run_id: str, agent_id: str | None, tool: str, near_ts: str | None = None) -> int | None:
        """Best-effort lookup used to link legacy tool.completed events (without toolCallId) to their exact result."""
        with self.session() as c:
            rows = c.execute("SELECT id, created_at FROM tool_calls WHERE run_id=? AND tool=? AND (? IS NULL OR agent_id=?) ORDER BY id",
                             (run_id, tool, agent_id, agent_id)).fetchall()
        if not rows:
            return None
        if not near_ts:
            return int(rows[-1]["id"])
        try:
            from datetime import datetime as _dt
            target = _dt.fromisoformat(str(near_ts).replace("Z", "+00:00"))
            best, best_diff = None, None
            for r in rows:
                try:
                    dt = abs((_dt.fromisoformat(str(r["created_at"]).replace("Z", "+00:00")) - target).total_seconds())
                except Exception:
                    continue
                if best_diff is None or dt < best_diff:
                    best, best_diff = r["id"], dt
            return int(best) if best is not None else int(rows[-1]["id"])
        except Exception:
            return int(rows[-1]["id"])

    # ---------------------------------------------------------------- snapshots (raw evidence)
    def save_snapshot(self, run_id: str | None, agent_id: str | None, tool_call_id: str | None,
                      target_id: str | None, kind: str, raw: Any, parsed: Any = None) -> str:
        if isinstance(raw, str):
            raw_text = raw
        else:
            raw_text = _j(raw)
        content_hash = hashlib.sha256(raw_text.encode("utf-8", errors="replace")).hexdigest()
        snap_id = f"snap-{content_hash[:16]}"
        with self.session() as c:
            existing = c.execute("SELECT id FROM snapshots WHERE id=?", (snap_id,)).fetchone()
            if existing is None:
                c.execute("""INSERT INTO snapshots(id,run_id,agent_id,tool_call_id,target_id,kind,content_hash,raw_text,parsed_json,created_at)
                             VALUES (?,?,?,?,?,?,?,?,?,?)""",
                          (snap_id, run_id, agent_id, tool_call_id, target_id, kind, content_hash, raw_text[:5_000_000],
                           _j(parsed) if parsed is not None else None, now_iso()))
        return snap_id

    def get_snapshot(self, snap_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM snapshots WHERE id=?", (snap_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["parsed"] = _unjson(d.pop("parsed_json"), None)
        return d

    def latest_snapshot(self, target_id: str, kind: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM snapshots WHERE target_id=? AND kind=? ORDER BY created_at DESC, id DESC LIMIT 1",
                            (target_id, kind)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["parsed"] = _unjson(d.pop("parsed_json"), None)
        return d

    # ---------------------------------------------------------------- findings
    def upsert_findings(self, run_id: str | None, findings: list[NormalizedFinding], raw_ref: str | None = None) -> int:
        ts = now_iso()
        count = 0
        with self.session() as c:
            for f in findings:
                existing = c.execute("SELECT status, first_seen FROM findings WHERE id=?", (f.id,)).fetchone()
                target_id = f.target.targetId or f.target.host or f.target.image or f.target.container or f.target.workloadName
                raw_json = _j(f.model_dump(mode="json"))
                if existing is None:
                    c.execute("""INSERT INTO findings(id,target_id,source,source_id,cve_ids_json,title,description,severity,cvss,cvss_vector,
                                 epss,kev,ecosystem,package_manager,package_name,installed_version,fixed_versions_json,purl,target_json,location,
                                 references_json,raw_ref,metadata_json,status,first_seen,last_seen,last_run_id,raw_json)
                                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                              (f.id, target_id, f.source, f.sourceId, _j(f.cveIds), f.title, f.description, f.severity,
                               f.cvssScore, f.cvssVector, f.epss, (int(f.kev) if f.kev is not None else None),
                               f.component.ecosystem, f.component.packageManager, f.component.name, f.component.installedVersion,
                               _j(f.component.fixedVersions), f.component.purl, _j(f.target.model_dump(mode="json")),
                               f.location, _j(f.references), raw_ref or f.rawRef, _j(f.metadata), "open", ts, ts, run_id, raw_json))
                else:
                    c.execute("""UPDATE findings SET target_id=?,source=?,source_id=?,cve_ids_json=?,title=?,description=?,severity=?,cvss=?,
                                 cvss_vector=?,epss=?,kev=?,ecosystem=?,package_manager=?,package_name=?,installed_version=?,
                                 fixed_versions_json=?,purl=?,target_json=?,location=?,references_json=?,raw_ref=?,metadata_json=?,
                                 last_seen=?,last_run_id=?,raw_json=? WHERE id=?""",
                              (target_id, f.source, f.sourceId, _j(f.cveIds), f.title, f.description, f.severity, f.cvssScore,
                               f.cvssVector, f.epss, (int(f.kev) if f.kev is not None else None), f.component.ecosystem,
                               f.component.packageManager, f.component.name, f.component.installedVersion,
                               _j(f.component.fixedVersions), f.component.purl, _j(f.target.model_dump(mode="json")),
                               f.location, _j(f.references), raw_ref or f.rawRef, _j(f.metadata), ts, run_id, raw_json, f.id))
                count += 1
        return count

    def _finding_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["cveIds"] = _unjson(d.pop("cve_ids_json"), [])
        d["fixedVersions"] = _unjson(d.pop("fixed_versions_json"), [])
        d["target"] = _unjson(d.pop("target_json"), {})
        d["references"] = _unjson(d.pop("references_json"), [])
        d["metadata"] = _unjson(d.pop("metadata_json"), {})
        d["kev"] = (bool(d["kev"]) if d.get("kev") is not None else None)
        d.pop("raw_json", None)
        return d

    def list_findings(self, target_id: str | None = None, status: str | None = None, severity: str | None = None,
                      limit: int = 500) -> list[dict[str, Any]]:
        q = "SELECT * FROM findings"
        where, params = [], []
        for k, v in (("target_id", target_id), ("status", status), ("severity", severity)):
            if v:
                where.append(f"{k}=?")
                params.append(v)
        if where:
            q += " WHERE " + " AND ".join(where)
        q += " ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, last_seen DESC LIMIT ?"
        params.append(limit)
        with self.session() as c:
            rows = c.execute(q, params).fetchall()
        return [self._finding_row(r) for r in rows]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return self._finding_row(row) if row is not None else None

    def update_finding_status(self, finding_id: str, status: str, note: str | None = None, *,
                              run_id: str | None = None, agent_id: str | None = None, agent_role: str | None = None,
                              verification: dict[str, Any] | None = None) -> bool:
        """Update status, store the note and append an immutable history row (with verification evidence)."""
        ts = now_iso()
        with self.session() as c:
            prev = c.execute("SELECT status FROM findings WHERE id=?", (finding_id,)).fetchone()
            if prev is None:
                return False
            cur = c.execute("UPDATE findings SET status=?, status_note=?, last_seen=? WHERE id=?",
                            (status[:60], (note or "")[:20000], ts, finding_id))
            if cur.rowcount > 0:
                c.execute("""INSERT INTO finding_status_history(finding_id,run_id,agent_id,agent_role,from_status,to_status,note,verification_json,created_at)
                             VALUES (?,?,?,?,?,?,?,?,?)""",
                          (finding_id, run_id, agent_id, agent_role, prev["status"], status[:60], (note or "")[:20000],
                           _j(verification) if verification else None, ts))
            return cur.rowcount > 0

    def list_finding_status_history(self, finding_id: str | None = None, run_id: str | None = None,
                                    limit: int = 200) -> list[dict[str, Any]]:
        where, params = [], []
        if finding_id:
            where.append("finding_id=?")
            params.append(finding_id)
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        sql = "SELECT * FROM finding_status_history"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit or 200), 2000)))
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["verification"] = _unjson(d.pop("verification_json"), None)
            out.append(d)
        return out

    # ---------------------------------------------------------------- agent-drafted run reports
    def save_run_report(self, run_id: str, *, title: str | None, sections: list[dict[str, Any]] | None,
                        markdown: str | None, model: str | None, source: str, error: str | None = None) -> None:
        with self.session() as c:
            c.execute("""INSERT INTO run_reports(run_id,title,sections_json,markdown,model,source,generated_at,error)
                         VALUES (?,?,?,?,?,?,?,?)
                         ON CONFLICT(run_id) DO UPDATE SET title=excluded.title, sections_json=excluded.sections_json,
                           markdown=excluded.markdown, model=excluded.model, source=excluded.source,
                           generated_at=excluded.generated_at, error=excluded.error""",
                      (run_id, title, _j(sections or []), markdown, model, source, now_iso(), error))

    def get_run_report(self, run_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM run_reports WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        d["sections"] = _unjson(d.pop("sections_json"), []) or []
        return d

    # ---------------------------------------------------------------- shared agent plan (agent-owned task board)
    def save_run_plan(self, run_id: str, tasks: list[dict[str, Any]], updated_by: str | None = None) -> None:
        with self.session() as c:
            c.execute("""INSERT INTO run_plans(run_id,tasks_json,updated_by,updated_at) VALUES (?,?,?,?)
                         ON CONFLICT(run_id) DO UPDATE SET tasks_json=excluded.tasks_json,
                           updated_by=excluded.updated_by, updated_at=excluded.updated_at""",
                      (run_id, _j(tasks or []), updated_by, now_iso()))

    def get_run_plan(self, run_id: str | None) -> dict[str, Any] | None:
        if not run_id:
            return None
        with self.session() as c:
            row = c.execute("SELECT * FROM run_plans WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            return None
        d = dict(row)
        return {"runId": d["run_id"], "tasks": _unjson(d.pop("tasks_json"), []) or [],
                "updatedBy": d.get("updated_by"), "updatedAt": d.get("updated_at")}

    # ---------------------------------------------------------------- misc stats
    def stats(self) -> dict[str, Any]:
        with self.session() as c:
            def count(table: str) -> int:
                try:
                    return int(c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                except Exception:
                    return 0
            return {"runs": count("runs"), "agents": count("agents"), "toolCalls": count("tool_calls"),
                    "events": count("events"), "findings": count("findings"), "snapshots": count("snapshots"),
                    "kgNodes": count("kg_nodes"), "kgEdges": count("kg_edges")}
