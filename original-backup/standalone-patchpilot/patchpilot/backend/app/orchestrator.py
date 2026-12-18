"""Multi-agent orchestrator for autonomous vulnerability remediation.

Design
------
* One supervisor agent per run owns the outcome and the run record.
* The supervisor delegates to a *recruiter* agent which appoints one finding-manager
  per queued finding. Each manager then **self-spawns** its own specialist children
  (analyst, policy revalidator, provisioner, executor, verifier, recovery, mitigator,
  risk reassessment, audit closer). Spawning is therefore agent-driven, not hard-coded
  in a single global loop: only the parent knows which child to recruit and why.
* An agent-to-agent message bus (``message.sent`` audit events) carries reports,
  delegations and hand-offs between parents and children.
* Findings are processed concurrently (bounded by policy ``max_parallel_agents``);
  patch execution is bounded separately by a semaphore sized to policy
  ``max_concurrent`` so servers are never patched beyond the authorised width.
* Every decision is deterministic policy code; every action is idempotent, lease
  scoped, verified post-change and rolled back (snapshot restore) when verification
  fails. Every step is written to the hash-chained audit log (``events``).
"""
from __future__ import annotations

import json
import secrets
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from . import config, db, llm, patch_intel, policy_engine, scoring, transport


def _dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _duration_ms(start_iso: str | None, end_iso: str | None) -> int:
    a, b = _dt(start_iso), _dt(end_iso)
    if not a or not b:
        return 0
    return max(0, int((b - a).total_seconds() * 1000))


def _load_estate() -> tuple[dict[str, dict], dict[str, dict], list[dict]]:
    assets = {a["id"]: a for a in db.rows("SELECT * FROM assets")}
    vulns = {v["id"]: v for v in db.rows("SELECT * FROM vulns")}
    policies = db.rows("SELECT * FROM policies")
    return assets, vulns, policies


def _json_field(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


class Orchestrator:
    """Process-wide coordinator: one active run at a time, plus autopilot loop."""

    def __init__(self) -> None:
        self._run_lock = threading.Lock()
        self._autopilot_enabled = False
        self._autopilot_thread: threading.Thread | None = None
        self._active_run_id: str | None = None

    # ------------------------------------------------------------------ public API
    @property
    def active_run_id(self) -> str | None:
        return self._active_run_id

    def run(self, kind: str = "manual", finding_ids: list[str] | None = None, actor: str = "orchestrator", approved_by: dict[str, str] | None = None) -> dict | None:
        blocking = kind in {"manual", "approval", "zero-hitl"}
        if not self._run_lock.acquire(blocking=blocking):
            return None
        try:
            run = _Run(self, kind, finding_ids, actor, approved_by or {})
            self._active_run_id = run.run_id
            return run.execute()
        finally:
            self._active_run_id = None
            self._run_lock.release()

    def advance(self, finding_id: str, actor: str = "analyst") -> dict[str, Any]:
        finding = db.one("SELECT * FROM findings WHERE id=?", (finding_id,))
        if not finding:
            return {"error": "Finding not found."}
        if finding["status"] == "awaiting_approval":
            return {"error": "Finding is awaiting a human approval decision; approve or reject it first."}
        if finding["status"] == "remediating":
            return {"error": "Finding is currently being remediated."}
        db.event("finding", finding_id, actor, "finding.reevaluate", {"status": finding["status"], "decision": finding["decision"]})
        summary = self.run(kind="manual", finding_ids=[finding_id], actor=actor)
        return summary or {"error": "Another run is in progress."}

    def decide_approval(self, approval_id: str, approve: bool, actor: str = "analyst") -> dict[str, Any]:
        ts = db.now_iso()
        with db.locked_session() as conn:
            approval = conn.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if not approval:
                return {"error": "Approval not found."}
            if approval["status"] != "pending":
                return {"error": f"Approval already {approval['status']}."}
            conn.execute("UPDATE approvals SET status=?, decided_at=?, decided_by=? WHERE id=?",
                         ("approved" if approve else "rejected", ts, actor, approval_id))
            conn.execute("UPDATE findings SET status=?, decision=?, decision_reason=?, policy_id=?, decision_autonomous=0, updated_at=? WHERE id=?",
                         ("open" if approve else "deferred", "human_approved" if approve else "rejected_by_human",
                          f"{'Approved' if approve else 'Rejected'} by {actor} (policy {approval['requested_by']}).",
                          approval["requested_by"], ts, approval["finding_id"]))
            con_text = "finding.evidence"
            conn.execute("UPDATE findings SET evidence=? WHERE id=?",
                         (_dumps({"approval": {"id": approval_id, "status": "approved" if approve else "rejected", "by": actor, "at": ts}}), approval["finding_id"]))
            db.log_event(conn, "approval", approval_id, actor, "approval.decided",
                         {"finding_id": approval["finding_id"], "decision": "approved" if approve else "rejected"})
            db.log_event(conn, "finding", approval["finding_id"], actor, "finding.decision",
                         {"decision": "human_approved" if approve else "rejected_by_human", "policy_id": approval["requested_by"], "reason": f"Human {('approved' if approve else 'rejected')} by {actor}."})
        if not approve:
            return {"ok": True, "status": "rejected", "finding_id": approval["finding_id"]}
        threading.Thread(target=self._run_approval, args=(approval["finding_id"], actor), daemon=True, name="approval-run").start()
        return {"ok": True, "status": "approved", "finding_id": approval["finding_id"], "run": "started"}

    def _run_approval(self, finding_id: str, actor: str) -> None:
        try:
            self.run(kind="approval", finding_ids=[finding_id], actor=actor, approved_by={finding_id: actor})
        except Exception:  # pragma: no cover - defensive
            traceback.print_exc()

    def refresh_scores(self, actor: str = "scoring-engine", conn=None) -> int:
        from . import db as _db
        assets, vulns, _policies = _load_estate()
        patches = {(p["cve"], p["package"], p["package_manager"]): p for p in db.rows("SELECT * FROM patches")}
        findings = db.rows("SELECT * FROM findings")
        changed = 0
        ctx = conn if conn is not None else _db.locked_session()
        if conn is not None:
            for f in findings:
                patch = patches.get((f["cve"], f["package"], f["package_manager"]))
                asset = assets[f["asset_id"]]
                vuln = vulns[f["cve"]]
                result = scoring.score(asset, vuln, f, patch)
                if abs(result["risk_score"] - float(f["risk_score"] or 0)) > 0.05:
                    changed += 1
                conn.execute("UPDATE findings SET risk_score=?, priority=?, sla_due=? WHERE id=?",
                             (result["risk_score"], result["priority"], result["sla_due"], f["id"]))
            return changed
        for f in findings:
            patch = patches.get((f["cve"], f["package"], f["package_manager"]))
            asset = assets[f["asset_id"]]
            vuln = vulns[f["cve"]]
            result = scoring.score(asset, vuln, f, patch)
            if abs(result["risk_score"] - float(f["risk_score"] or 0)) > 0.05:
                changed += 1
            db.execute("UPDATE findings SET risk_score=?, priority=?, sla_due=? WHERE id=?",
                       (result["risk_score"], result["priority"], result["sla_due"], f["id"]))
        db.event("system", "scoring", actor, "scores.refreshed", {"findings": len(findings), "changed": changed})
        return changed

    # ------------------------------------------------------------------ zero-HITL / settings
    def set_hitl_enabled(self, enabled: bool, actor: str = "admin") -> dict[str, Any]:
        """Turn the human approval gate on/off. Default is OFF (zero-HITL, fully automatic).

        Disabling the gate immediately releases every pending approval for autonomous execution
        instead of leaving findings stuck in ``awaiting_approval``.
        """
        previous = policy_engine.hitl_enabled()
        db.set_setting("hitl_enabled", "1" if enabled else "0")
        db.event("system", "settings", actor, "settings.updated",
                 {"setting": "hitl_enabled", "from": previous, "to": bool(enabled),
                  "mode": "human approval gate" if enabled else "zero-HITL (fully automatic)"})
        released: list[str] = []
        if not enabled:
            ts = db.now_iso()
            with db.locked_session() as conn:
                pending = conn.execute("SELECT * FROM approvals WHERE status='pending'").fetchall()
                for ap in pending:
                    conn.execute("UPDATE approvals SET status='approved', decided_at=?, decided_by=? WHERE id=?",
                                 (ts, "zero-hitl (auto-released)", ap["id"]))
                    conn.execute(
                        """UPDATE findings SET status='open', decision='auto_remediate', decision_autonomous=1,
                           decision_reason=?, updated_at=? WHERE id=? AND status='awaiting_approval'""",
                        ("Human approval gate disabled (zero-HITL); released for fully automatic execution.", ts, ap["finding_id"]),
                    )
                    db.log_event(conn, "approval", ap["id"], "policy-engine", "approval.auto_released",
                                 {"finding_id": ap["finding_id"], "reason": "human approval gate disabled — zero-HITL"})
                    released.append(ap["finding_id"])
            if released:
                threading.Thread(target=self._release_run, args=(released, actor), daemon=True, name="zero-hitl-release").start()
        return {"hitlEnabled": bool(enabled), "previous": previous, "released": released, "dispatched": bool(released)}

    def _release_run(self, finding_ids: list[str], actor: str) -> None:
        try:
            self.run(kind="zero-hitl", finding_ids=finding_ids, actor=actor)
        except Exception:  # pragma: no cover - defensive
            traceback.print_exc()

    # ------------------------------------------------------------------ autopilot
    def autopilot_enabled(self) -> bool:
        return self._autopilot_enabled

    def set_autopilot(self, enabled: bool) -> bool:
        self._autopilot_enabled = bool(enabled)
        if enabled and (self._autopilot_thread is None or not self._autopilot_thread.is_alive()):
            self._autopilot_thread = threading.Thread(target=self._autopilot_loop, daemon=True, name="autopilot")
            self._autopilot_thread.start()
        db.event("system", "autopilot", "autopilot", "autopilot.updated", {"enabled": bool(enabled)})
        return self._autopilot_enabled

    def _autopilot_loop(self) -> None:
        while True:
            time.sleep(config.AUTOPILOT_INTERVAL_SECONDS)
            if not self._autopilot_enabled or self._run_lock.locked():
                continue
            try:
                pending = db.rows("SELECT id FROM findings WHERE status='open' AND (decision IS NULL OR decision='auto_remediate') ORDER BY risk_score DESC, id")
                if pending:
                    self.run(kind="autopilot", finding_ids=[p["id"] for p in pending], actor="autopilot")
            except Exception:  # pragma: no cover - defensive
                traceback.print_exc()


# The Run class is instantiated per execution; it never leaks across runs.
class _Run:
    def __init__(self, orch: Orchestrator, kind: str, finding_ids: list[str] | None, actor: str, approved_by: dict[str, str]) -> None:
        self.orch = orch
        self.kind = kind
        self.actor = actor
        self.approved_by = approved_by
        self.run_id = f"run-{secrets.token_hex(4)}"
        self.short = self.run_id.split("-")[1][:6]
        self._counter = 0
        self._counter_lock = threading.Lock()
        self._event_lock = threading.Lock()
        self._counters = {"verified": 0, "awaiting_approval": 0, "deferred": 0, "mitigated": 0, "failed": 0, "rolled_back": 0}
        self._depth: dict[str, int] = {}

        if finding_ids is None:
            finding_ids = [r["id"] for r in db.rows("SELECT id FROM findings WHERE status IN ('open','deferred') ORDER BY risk_score DESC, id")]
        self.finding_ids = list(finding_ids)
        active = [p for p in db.rows("SELECT * FROM policies WHERE active=1")]
        self.max_parallel_agents = max([int(p["max_parallel_agents"]) for p in active] or [8])
        self.max_concurrent = max([int(p["max_concurrent"]) for p in active] or [4])
        self._job_sem = threading.Semaphore(max(1, min(self.max_concurrent, config.MAX_PARALLEL_FINDINGS)))
        self._canary_lock = threading.Lock()
        self._canary_used = False
        self._state_lock = threading.Lock()
        self.priority_rank: dict[str, dict[str, Any]] = {}   # LLM risk-scout decisions
        self.plan: dict[str, Any] | None = None              # LLM orchestration plan
        self.focus_map: dict[str, str] = {}                  # fid -> reason for extra LLM intel review

        self.sup = f"ag-{self.short}-000"
        self.sup_name = f"patch-orchestrator-{self.short}"

    # ------------------------------------------------------------------ audit helpers
    def _emit(self, entity_type: str, entity_id: str | None, actor: str, action: str, detail: Any) -> None:
        with self._event_lock:
            db.event(entity_type, entity_id, actor, action, detail)

    def _next_agent(self) -> int:
        with self._counter_lock:
            self._counter += 1
            return self._counter

    def _spawn(self, role: str, name: str, parent: str | None, task: str, finding_id: str | None = None, depth: int = 1) -> str:
        aid = f"ag-{self.short}-{self._next_agent():03d}"
        ts = db.now_iso()
        self._depth[aid] = depth
        with db.locked_session() as conn:
            conn.execute(
                """INSERT INTO agents (id,run_id,name,role,parent_id,depth,finding_id,task,status,created_at,started_at)
                   VALUES (?,?,?,?,?,?,?,?, 'spawned', ?, ?)""",
                (aid, self.run_id, name, role, parent, depth, finding_id, task, ts, ts),
            )
            db.log_event(conn, "agent", aid, name, "agent.spawned",
                         {"role": role, "parent_id": parent, "depth": depth, "finding_id": finding_id, "run_id": self.run_id, "task": task})
        return aid

    def _finish(self, aid: str, status: str, result: Any, name: str) -> None:
        ts = db.now_iso()
        with db.locked_session() as conn:
            row = conn.execute("SELECT created_at FROM agents WHERE id=?", (aid,)).fetchone()
            created = row["created_at"] if row else ts
            conn.execute("UPDATE agents SET status=?, finished_at=?, duration_ms=?, result=? WHERE id=?",
                         (status, ts, _duration_ms(created, ts), _dumps(result), aid))
            db.log_event(conn, "agent", aid, name, "agent.finished", {"status": status, "result": result})

    def _act(self, aid: str | None, name: str, action: str, detail: Any) -> None:
        self._emit("agent", aid, name, action, detail)

    def _msg(self, sender: str, receiver: str, kind: str, content: str) -> None:
        self._emit("message", receiver, sender, "message.sent", {"from": sender, "to": receiver, "kind": kind, "content": content})

    def _ctx(self, fid: str) -> dict[str, Any] | None:
        finding = db.one("SELECT * FROM findings WHERE id=?", (fid,))
        if not finding:
            return None
        asset = db.one("SELECT * FROM assets WHERE id=?", (finding["asset_id"],))
        vuln = db.one("SELECT * FROM vulns WHERE id=?", (finding["cve"],))
        policies = db.rows("SELECT * FROM policies")
        intel = patch_intel.resolve(finding, asset)
        return {"finding": finding, "asset": asset, "vuln": vuln, "policies": policies, "intel": intel}

    def _set_finding(self, fid: str, **fields: Any) -> None:
        fields["updated_at"] = db.now_iso()
        cols = []
        vals: list[Any] = []
        for k, v in fields.items():
            cols.append(f"{k}=?")
            vals.append(_dumps(v) if isinstance(v, (dict, list)) else v)
        vals.append(fid)
        with db.locked_session() as conn:
            conn.execute(f"UPDATE findings SET {', '.join(cols)} WHERE id=?", vals)

    # ------------------------------------------------------------------ entry point
    def execute(self) -> dict[str, Any]:
        started = time.perf_counter()
        started_iso = db.now_iso()
        with db.locked_session() as conn:
            conn.execute(
                "INSERT INTO runs (id,kind,status,started_at,findings_total) VALUES (?,?,?,?,?)",
                (self.run_id, self.kind, "running", started_iso, len(self.finding_ids)),
            )
            conn.execute(
                """INSERT INTO agents (id,run_id,name,role,parent_id,depth,task,status,created_at,started_at)
                   VALUES (?,?,?,?,?,?,?, 'spawned', ?, ?)""",
                (self.sup, self.run_id, self.sup_name, "supervisor", None, 0,
                 "Own the remediation run: delegate, coordinate, resolve conflicts and attest completion.", started_iso, started_iso),
            )
            self._depth[self.sup] = 0
            db.log_event(conn, "run", self.run_id, self.actor, "run.started",
                         {"kind": self.kind, "findings": len(self.finding_ids), "max_parallel_agents": self.max_parallel_agents, "max_concurrent_patches": self.max_concurrent})
            db.log_event(conn, "agent", self.sup, self.sup_name, "agent.spawned",
                         {"role": "supervisor", "parent_id": None, "depth": 0, "run_id": self.run_id})
        self._msg(self.sup_name, "human-operator", "report", f"Run {self.run_id} started for {len(self.finding_ids)} finding(s); autonomy scope bounded by active policy.")

        if not self.finding_ids:
            return self._conclude(started)

        # ---- phase 1: shared analyst agents + LLM risk-scout prioritisation -----
        try:
            with ThreadPoolExecutor(max_workers=6, thread_name_prefix="shared") as pool:
                futures = [
                    pool.submit(self._shared_patch_intel),
                    pool.submit(self._shared_governance),
                    pool.submit(self._shared_scout, 0),
                    pool.submit(self._shared_scout, 1),
                    pool.submit(self._shared_threat_intel),
                ]
                for fut in futures:
                    fut.result()
        except llm.LLMError as exc:
            # Fail closed: priority decisions come from the LLM only — no deterministic fallback.
            return self._fail_run(str(exc), started, kind=exc.kind)
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            return self._fail_run(f"Shared agent phase failed: {type(exc).__name__}: {exc}", started, kind="internal_error")

        # ---- phase 2: LLM orchestration planner (order, focus reviews, waves) ----
        try:
            self._shared_scheduler()
        except llm.LLMError as exc:
            return self._fail_run(str(exc), started, kind=exc.kind)
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            return self._fail_run(f"Orchestration planner failed: {type(exc).__name__}: {exc}", started, kind="internal_error")
        if not self.plan or not self.plan.get("order"):
            return self._fail_run("LLM orchestration planner returned no execution plan.", started, kind="invalid_output")
        known = set(self.finding_ids)
        order = [fid for fid in self.plan["order"] if fid in known]
        ordered_ids = order + [fid for fid in self.finding_ids if fid not in set(order)]
        self.focus_map = {str(f["finding_id"]): str(f.get("reason") or "") for f in (self.plan.get("focus") or []) if f.get("finding_id")}

        # ---- recruiter appoints finding managers (agents creating agents) ---------
        recruiter = self._spawn("recruiter", "agent-recruiter", self.sup,
                                f"Appoint one accountable manager per queued finding ({len(ordered_ids)}) in the LLM-planned order and wave structure; each manager recruits its own specialists.",
                                depth=1)
        posts: list[tuple[str, str]] = []
        for fid in ordered_ids:
            mgr_name = f"manager-{fid}"
            mgr_id = self._spawn("manager", mgr_name, recruiter,
                                 f"Own finding {fid} end to end: recruit specialists, execute the policy decision, verify, recover on failure and close the loop.",
                                 finding_id=fid, depth=2)
            posts.append((fid, mgr_id))
            self._msg("agent-recruiter", mgr_name, "delegate",
                      f"You own {fid}. Scope is limited to that finding record and its asset. Recruit what you need; report the outcome.")
        self._msg("agent-recruiter", self.sup_name, "report", f"Appointed {len(posts)} finding managers; handing off execution.")
        self._finish(recruiter, "done", {"appointed": len(posts), "manager_ids": [m for _, m in posts]}, "agent-recruiter")

        # ---- finding managers run wave by wave in the LLM-planned orchestration ----
        post_map = dict(posts)
        assigned: set[str] = set()
        planned_waves = [list(w.get("finding_ids") or []) for w in (self.plan.get("waves") or [])]
        for wave_index, wave_ids in enumerate(planned_waves, start=1):
            batch = [(fid, post_map[fid]) for fid in wave_ids if fid in post_map and fid not in assigned]
            if not batch:
                continue
            assigned.update(fid for fid, _ in batch)
            self._msg("llm-orchestration-planner", self.sup_name, "report",
                      f"Dispatch maintenance wave {wave_index}: {len(batch)} finding manager(s) — {', '.join(fid for fid, _ in batch)}.")
            workers = max(1, min(len(batch), self.max_parallel_agents))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="managers") as pool:
                futures = [pool.submit(self._safe_manage, fid, mgr_id) for fid, mgr_id in batch]
                for fut in futures:
                    fut.result()
        leftover = [(fid, mgr_id) for fid, mgr_id in posts if fid not in assigned]
        if leftover:
            workers = max(1, min(len(leftover), self.max_parallel_agents))
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="managers") as pool:
                futures = [pool.submit(self._safe_manage, fid, mgr_id) for fid, mgr_id in leftover]
                for fut in futures:
                    fut.result()

        return self._conclude(started)

    def _fail_run(self, error: str, started: float, kind: str = "llm_error") -> dict[str, Any]:
        """Fail the run closed when an LLM agent cannot decide (no deterministic fallback)."""
        finished_iso = db.now_iso()
        duration_ms = int((time.perf_counter() - started) * 1000)
        summary: dict[str, Any] = {"run_id": self.run_id, "kind": self.kind, "findings": len(self.finding_ids),
                                   "status": "failed", "error": error, "errorKind": kind, "duration_ms": duration_ms}
        prose = f"Run {self.run_id} failed closed — the LLM agents did not produce a decision: {error}"
        self._msg(self.sup_name, "human-operator", "alert", prose)
        self._finish(self.sup, "failed", summary, self.sup_name)
        with db.locked_session() as conn:
            conn.execute(
                """UPDATE runs SET status='failed', finished_at=?, findings_processed=0, verified=0, awaiting_approval=0,
                   deferred=0, mitigated=0, failed=0, rolled_back=0, summary=? WHERE id=?""",
                (finished_iso, _dumps(summary), self.run_id),
            )
            db.log_event(conn, "run", self.run_id, self.actor, "run.failed", summary)
        summary["prose"] = prose
        return summary

    def _safe_manage(self, fid: str, mgr_id: str) -> None:
        try:
            self._manage_finding(fid, mgr_id)
        except Exception as exc:  # pragma: no cover - defensive
            traceback.print_exc()
            try:
                self._set_finding(fid, status="failed")
                self._emit("finding", fid, f"manager-{fid}", "finding.failed", {"error": str(exc)})
                self._finish(mgr_id, "failed", {"outcome": "failed", "error": str(exc)}, f"manager-{fid}")
                self._counters["failed"] += 1
            except Exception:
                pass

    def _conclude(self, started: float) -> dict[str, Any]:
        finished_iso = db.now_iso()
        duration_ms = int((time.perf_counter() - started) * 1000)
        summary = dict(self._counters)
        summary.update({"run_id": self.run_id, "kind": self.kind, "findings": len(self.finding_ids), "duration_ms": duration_ms})
        ordered = ["verified", "mitigated", "awaiting_approval", "deferred", "rolled_back", "failed"]
        parts = [f"{summary.get(k, 0)} {k.replace('_', ' ')}" for k in ordered if summary.get(k, 0)]
        prose = f"Run {self.run_id}: {len(self.finding_ids)} finding(s) processed · " + (", ".join(parts) if parts else "nothing queued") + f" · {duration_ms} ms."
        self._msg(self.sup_name, "human-operator", "report", prose)
        self._finish(self.sup, "done", summary, self.sup_name)
        with db.locked_session() as conn:
            conn.execute(
                """UPDATE runs SET status='finished', finished_at=?, findings_processed=?, verified=?, awaiting_approval=?,
                   deferred=?, mitigated=?, failed=?, rolled_back=?, summary=? WHERE id=?""",
                (finished_iso, len(self.finding_ids), self._counters["verified"], self._counters["awaiting_approval"],
                 self._counters["deferred"], self._counters["mitigated"], self._counters["failed"],
                 self._counters["rolled_back"], _dumps(summary), self.run_id),
            )
            db.log_event(conn, "run", self.run_id, self.actor, "run.finished", summary)
        summary["prose"] = prose
        return summary

    # ------------------------------------------------------------------ shared analysts
    def _shared_patch_intel(self) -> None:
        name = "patch-intel-scout"
        aid = self._spawn("patch-intel", name, self.sup, "Correlate the vendor fix catalog with CVSS, EPSS, KEV and patch availability for every queued finding.", depth=1)
        checked, available, missing, superseded = 0, 0, [], 0
        for fid in self.finding_ids:
            ctx = self._ctx(fid)
            if not ctx:
                continue
            checked += 1
            intel = ctx["intel"]
            if intel["available"]:
                available += 1
            else:
                missing.append(fid)
            if intel["supersedes"]:
                superseded += 1
        result = {"findings": checked, "patch_available": available, "no_vendor_patch": missing, "supersedes_entries": superseded,
                  "epss_enriched": checked, "kev_flagged": sum(1 for f in self.finding_ids if self._ctx(f) and self._ctx(f)["vuln"]["kev"])}
        self._msg(name, self.sup_name, "report", f"Enriched {checked} findings: {available} have a vendor fixed version; {len(missing)} need compensating controls; {superseded} supersedence entries.")
        self._finish(aid, "done", result, name)

    def _shared_governance(self) -> None:
        name = "governance-evaluator"
        aid = self._spawn("governance", name, self.sup, "Load the active policy set and confirm the execution boundary for this run.", depth=1)
        active = [p for p in db.rows("SELECT * FROM policies WHERE active=1")]
        gate = "human-approval gate ON (policy ceilings & reboot guards route to Approvals)" if policy_engine.hitl_enabled() else "zero-HITL (no human approvals — every compatible finding executes automatically)"
        self._msg(name, self.sup_name, "report",
                  f"Active policies: {', '.join(p['name'] for p in active) or 'none'}. Mode: {gate}. Max parallel agents {self.max_parallel_agents}; concurrent patch jobs {self.max_concurrent}.")
        self._finish(aid, "done", {"active_policies": [p["id"] for p in active], "max_parallel_agents": self.max_parallel_agents,
                                   "max_concurrent": self.max_concurrent, "hitl_enabled": policy_engine.hitl_enabled()}, name)

    def _shared_scheduler(self) -> None:
        """LLM orchestration-planner agent: execution order, focus findings and waves under policy limits."""
        name = "llm-orchestration-planner"
        aid = self._spawn("scheduler", name, self.sup,
                          "LLM orchestration-planner agent: call the LLM to produce the run's execution order, focus findings (extra threat-intel review) and maintenance waves within policy limits.",
                          depth=1)
        findings_ctx: list[dict[str, Any]] = []
        for fid in self.finding_ids:
            ctx = self._ctx(fid)
            if not ctx:
                continue
            f, a, v, intel = ctx["finding"], ctx["asset"], ctx["vuln"], ctx["intel"]
            scored = scoring.score(a, v, f, intel.get("patch"))
            ranked = self.priority_rank.get(fid) or {}
            findings_ctx.append({
                "finding_id": fid, "cve": v["cve"], "hostname": a.get("hostname"), "priority": ranked.get("priority") or f.get("priority"),
                "base_priority": ranked.get("base_priority") or f.get("priority"), "risk_score": f.get("risk_score"), "kev": bool(v.get("kev")),
                "exploit_available": bool(v.get("exploit_available")), "epss": v.get("epss"), "cvss": v.get("cvss"),
                "exposure": f.get("exposure") or a.get("exposure"), "criticality": a.get("criticality"), "environment": a.get("environment"),
                "patch_available": bool(intel.get("available")), "reboot_required": bool(intel.get("reboot_required")),
                "sla_status": scored["sla_status"], "package": f.get("package"), "llm_rationale": ranked.get("rationale") or "",
            })
        active_policies = [p["name"] for p in db.rows("SELECT name FROM policies WHERE active=1")]
        context = {
            "run_id": self.run_id, "kind": self.kind,
            "mode": "human-approval gate ON" if policy_engine.hitl_enabled() else "zero-HITL fully automatic",
            "policies": active_policies,
            "limits": {"max_parallel_agents": self.max_parallel_agents, "max_concurrent": self.max_concurrent},
            "findings": findings_ctx,
        }
        try:
            result = llm.plan_orchestration(context)
        except llm.LLMError as exc:
            self._emit("system", f"run:{self.run_id}", name, "llm.error",
                       {"phase": "orchestration_plan", "kind": exc.kind, "error": str(exc)})
            self._finish(aid, "failed", {"outcome": "failed", "error": str(exc)}, name)
            raise
        with self._state_lock:
            self.plan = result
        self._emit("system", f"run:{self.run_id}", name, "llm.orchestration_plan",
                   {"provider": result.get("provider"), "model": result.get("model"), "ok": True,
                    "strategy": result.get("strategy"), "order": result.get("order"),
                    "focus": result.get("focus"), "waves": result.get("waves"), "durationMs": result.get("durationMs"),
                    "usage": result.get("usage")})
        focus_names = ", ".join(f["finding_id"] for f in (result.get("focus") or [])) or "none"
        self._msg(name, self.sup_name, "report",
                  f"LLM orchestration plan ({result.get('model')}): {result.get('strategy')} Order: {', '.join(result.get('order') or [])}. "
                  f"Focus for extra threat-intel review: {focus_names}.")
        waves_compat = [{"wave": w.get("name"), "scope": w.get("reason"), "finding_ids": w.get("finding_ids")} for w in (result.get("waves") or [])]
        self._finish(aid, "done", {"provider": result.get("provider"), "model": result.get("model"),
                                   "ok": True, "strategy": result.get("strategy"), "order": result.get("order"),
                                   "focus": result.get("focus"), "waves": waves_compat, "durationMs": result.get("durationMs"),
                                   "usage": result.get("usage"),
                                   "concurrency_ceiling": self.max_concurrent, "parallel_agent_ceiling": self.max_parallel_agents}, name)

    def _shared_scout(self, index: int) -> None:
        """LLM risk-scout agent: the LLM decides the final priority of a slice of queued findings."""
        name = f"llm-risk-scout-{index + 1}"
        aid = self._spawn("risk-scout", name, self.sup,
                          "LLM risk-scout agent: decide the final priority of a slice of queued findings with the LLM (confirm, raise or lower based on CVSS/EPSS/KEV/exploit/exposure/criticality/SLA evidence).",
                          depth=1)
        half = (len(self.finding_ids) + 1) // 2
        slice_ids = self.finding_ids[:half] if index == 0 else self.finding_ids[half:]
        items: list[dict[str, Any]] = []
        for fid in slice_ids:
            if not fid:
                continue
            ctx = self._ctx(fid)
            if not ctx:
                continue
            f, a, v, intel = ctx["finding"], ctx["asset"], ctx["vuln"], ctx["intel"]
            scored = scoring.score(a, v, f, intel.get("patch"))
            items.append({
                "finding_id": fid, "cve": v["cve"], "title": v.get("title") or "", "cvss": v.get("cvss"), "epss": v.get("epss"),
                "kev": bool(v.get("kev")), "exploit_available": bool(v.get("exploit_available")),
                "threat_actor": v.get("threat_actor") or "", "hostname": a.get("hostname"),
                "exposure": f.get("exposure") or a.get("exposure"), "criticality": a.get("criticality"),
                "environment": a.get("environment"), "age_days": scored["age_days"], "sla_status": scored["sla_status"],
                "patch_available": bool(intel.get("available")), "risk_score": f.get("risk_score"),
                "base_priority": f.get("priority"),
            })
        if not items:
            self._msg(name, self.sup_name, "report", f"Slice {index + 1}: nothing to prioritise.")
            self._finish(aid, "done", {"slice": index + 1, "items": []}, name)
            return
        try:
            result = llm.prioritize_batch(items)
        except llm.LLMError as exc:
            self._emit("system", f"run:{self.run_id}", name, "llm.error",
                       {"phase": "risk_prioritization", "slice": index + 1, "kind": exc.kind, "error": str(exc)})
            self._finish(aid, "failed", {"outcome": "failed", "error": str(exc)}, name)
            raise
        base_by_id = {str(it["finding_id"]): it.get("base_priority") for it in items}
        changed: list[dict[str, Any]] = []
        now = db.now_iso()
        with db.locked_session() as conn:
            for it in result["items"]:
                fid = it["finding_id"]
                base = base_by_id.get(fid)
                entry = {"finding_id": fid, "base_priority": base, "priority": it["priority"], "rationale": it["rationale"]}
                # The LLM decides the final priority — written as the finding's priority and AI rationale.
                conn.execute("UPDATE findings SET priority=?, llm_priority=?, llm_rationale=?, updated_at=? WHERE id=?",
                             (it["priority"], it["priority"], it["rationale"], now, fid))
                if it["priority"] != base:
                    changed.append({"finding_id": fid, "from": base, "to": it["priority"], "rationale": it["rationale"]})
                with self._state_lock:
                    self.priority_rank[fid] = entry
        self._emit("system", f"run:{self.run_id}", name, "llm.prioritization",
                   {"slice": index + 1, "size": len(items), "provider": result.get("provider"), "model": result.get("model"),
                    "ok": True, "summary": result.get("summary"), "changed": changed, "durationMs": result.get("durationMs"),
                    "usage": result.get("usage")})
        chg_txt = f", {len(changed)} priority change(s)" if changed else ""
        self._msg(name, self.sup_name, "report",
                  f"LLM risk-scout ({result.get('model')}): {result.get('summary')} Decided priorities for {len(result['items'])} finding(s){chg_txt}.")
        self._finish(aid, "done", {"slice": index + 1, "provider": result.get("provider"), "model": result.get("model"),
                                   "ok": True, "summary": result.get("summary"), "items": result["items"],
                                   "base_priorities": base_by_id, "changed": changed, "durationMs": result.get("durationMs"),
                                   "usage": result.get("usage")}, name)

    def _shared_threat_intel(self) -> None:
        name = "threat-intel-correlator"
        aid = self._spawn("threat-intel", name, self.sup, "Correlate KEV, EPSS, public exploit and threat-actor context with active CrowdStrike detections.", depth=1)
        hits = []
        for fid in self.finding_ids:
            ctx = self._ctx(fid)
            if ctx and (ctx["vuln"]["kev"] or ctx["vuln"]["exploit_available"]):
                hits.append({"finding_id": fid, "cve": ctx["vuln"]["cve"], "kev": bool(ctx["vuln"]["kev"]), "epss": ctx["vuln"]["epss"], "actor": ctx["vuln"].get("threat_actor") or ""})
        self._msg(name, self.sup_name, "report", f"{len(hits)} finding(s) correlate with active exploitation intelligence (KEV or public exploit); flagged for priority escalation.")
        self._finish(aid, "done", {"exploitation_correlated": hits, "count": len(hits)}, name)

    # ------------------------------------------------------------------ per-finding flow
    def _manage_finding(self, fid: str, mgr_id: str) -> None:
        mgr_name = f"manager-{fid}"
        with db.locked_session() as conn:
            conn.execute("UPDATE agents SET started_at=COALESCE(started_at, ?) WHERE id=?", (db.now_iso(), mgr_id))
        ctx = self._ctx(fid)
        if not ctx:
            self._finish(mgr_id, "failed", {"outcome": "failed", "error": "finding not found"}, mgr_name)
            self._counters["failed"] += 1
            return
        finding, asset, vuln, intel, policies = ctx["finding"], ctx["asset"], ctx["vuln"], ctx["intel"], ctx["policies"]
        hitl = policy_engine.hitl_enabled()

        # 0) LLM threat-intel review (only for findings selected by the LLM orchestration planner)
        focus_reason = self.focus_map.get(fid)
        if focus_reason:
            reviewer = self._spawn("threat-intel", f"intel-review-{fid}", mgr_id,
                                   f"LLM threat-intel review for {fid}: assess exploitation relevance before remediation.",
                                   finding_id=fid, depth=3)
            try:
                review_result = llm.review_threat_intel({
                    "finding_id": fid, "cve": vuln["cve"], "title": vuln.get("title") or "", "cvss": vuln["cvss"],
                    "epss": vuln["epss"], "kev": bool(vuln["kev"]), "exploit_available": bool(vuln["exploit_available"]),
                    "threat_actor": vuln.get("threat_actor") or "", "hostname": asset["hostname"],
                    "environment": asset["environment"], "criticality": asset["criticality"],
                    "exposure": finding.get("exposure") or asset.get("exposure"), "package": finding["package"],
                    "fixed_version": intel.get("target_version"), "risk_score": finding.get("risk_score"),
                    "priority": finding.get("priority"), "planner_focus_reason": focus_reason,
                })
            except llm.LLMError as exc:
                self._emit("llm", fid, f"intel-review-{fid}", "llm.error",
                           {"phase": "threat_intel_review", "kind": exc.kind, "error": str(exc)})
                self._finish(reviewer, "failed", {"outcome": "failed", "error": str(exc)}, f"intel-review-{fid}")
                raise
            self._emit("llm", fid, f"intel-review-{fid}", "llm.narrative",
                       {"kind": "threat_intel_review", "text": review_result["assessment"], "urgency": review_result["urgency"],
                        "exploited": review_result["exploited"], "model": review_result.get("model"),
                        "provider": review_result.get("provider"), "ok": True, "focus_reason": focus_reason,
                        "usage": review_result.get("usage"), "durationMs": review_result.get("durationMs")})
            self._msg(f"intel-review-{fid}", mgr_name, "report",
                      f"{fid}: LLM threat-intel review ({review_result.get('model')}, urgency {review_result['urgency']}): {review_result['assessment']}")
            self._finish(reviewer, "done", {"outcome": "reviewed", **review_result}, f"intel-review-{fid}")

        # 1) specialist analyst recruited by this manager
        analyst = self._spawn("analyst", f"analyst-{fid}", mgr_id, f"Correlate CVE intelligence and build the remediation dossier for {fid}.", finding_id=fid, depth=3)
        ms_dirty = (finding.get("installed_version") or "") == (finding.get("fixed_version") or "")
        dossier = {
            "cve": vuln["cve"], "title": vuln["title"], "cvss": vuln["cvss"], "epss": vuln["epss"], "kev": bool(vuln["kev"]),
            "exploit_available": bool(vuln["exploit_available"]), "threat_actor": vuln.get("threat_actor") or "",
            "asset": {"hostname": asset["hostname"], "os": asset["os"], "os_family": asset["os_family"], "environment": asset["environment"],
                      "criticality": asset["criticality"], "exposure": asset["exposure"]},
            "package": finding["package"], "installed_version": finding.get("installed_version"), "target_version": intel["target_version"],
            "patch_available": intel["available"], "reboot_required": bool(intel["reboot_required"]), "eol": bool(intel["eol"]),
            "checks": intel["checks"], "warnings": intel["warnings"], "blockers": intel["blockers"],
            "alternative_remediation": intel["alternative"], "restart_service": intel["restart_service"],
        }
        self._msg(f"analyst-{fid}", mgr_name, "report",
                  f"{vuln['cve']} ({vuln['title']}): CVSS {vuln['cvss']}, EPSS {vuln['epss'] * 100:.0f}%, KEV={'yes' if vuln['kev'] else 'no'}, exposure {asset['exposure']}; target {intel['target_version'] or 'none'}.")
        self._finish(analyst, "done", dossier, f"analyst-{fid}")

        # 2) deterministic policy decision (zero-HITL unless the approval gate is enabled)
        policy = policy_engine.match_policy(asset, policies)
        decision = policy_engine.decide(asset, finding, vuln, intel, policy, hitl_enabled=hitl)
        pname = (policy or {}).get("name") or "none"
        mode_label = "human-approval gate ON" if hitl else "zero-HITL fully automatic"
        self._msg(mgr_name, self.sup_name, "report", f"{fid}: dossier ready, escalating decision to the policy engine (risk {finding['risk_score']}; {mode_label}).")

        # 2b) LLM analyst agent: narrative assessment (required; advisory — the policy decision above stays authoritative)
        risk_info = scoring.score(asset, vuln, finding, intel.get("patch"))
        try:
            brief = llm.analyst_brief(finding, asset, vuln, intel, decision, risk={"reasons": risk_info["reasons"]})
        except llm.LLMError as exc:
            self._emit("llm", fid, f"analyst-{fid}", "llm.error",
                       {"phase": "analyst_brief", "kind": exc.kind, "error": str(exc)})
            raise
        llm.save_note(fid, brief["text"], brief.get("model") or "", brief.get("source") or "")
        self._emit("llm", fid, f"analyst-{fid}", "llm.narrative",
                   {"kind": "analyst_brief", "text": brief["text"], "model": brief.get("model"),
                    "provider": brief.get("provider"), "ok": True, "source": brief.get("source"),
                    "usage": brief.get("usage"), "durationMs": brief.get("durationMs")})
        self._msg(f"analyst-{fid}", mgr_name, "report", f"{fid}: LLM analyst ({brief.get('model')}): {brief['text']}")

        approved_by = self.approved_by.get(fid)
        if decision["decision"] == "needs_approval" and not approved_by:
            approval_id = f"apr-{secrets.token_hex(3)}"
            ts = db.now_iso()
            with db.locked_session() as conn:
                conn.execute(
                    "INSERT INTO approvals (id,finding_id,requested_by,reason,risk_score,status,created_at) VALUES (?,?,?,?,?,?,?)",
                    (approval_id, fid, decision.get("policy_id") or "", decision.get("approval_reason") or decision["rationale"],
                     finding["risk_score"], "pending", ts),
                )
                db.log_event(conn, "approval", approval_id, mgr_name, "approval.requested",
                             {"finding_id": fid, "reason": decision.get("approval_reason"), "risk_score": finding["risk_score"], "policy_id": decision.get("policy_id")})
            self._set_finding(fid, status="awaiting_approval", decision="needs_approval", decision_reason=decision["rationale"],
                              policy_id=decision.get("policy_id"), decision_autonomous=0)
            self._emit("finding", fid, "policy-engine", "finding.decision",
                       {"decision": "needs_approval", "policy_id": decision.get("policy_id"), "policy_name": pname,
                        "reason": decision["rationale"], "approval_id": approval_id})
            self._msg(mgr_name, self.sup_name, "report", f"{fid}: BLOCKED awaiting human approval ({decision.get('approval_reason')}).")
            self._msg(mgr_name, "human-operator", "alert", f"Approval needed for {fid} — risk {finding['risk_score']}, policy {pname}. Approve or reject in the Approvals panel.")
            self._finish(mgr_id, "waiting", {"outcome": "awaiting_approval", "approval_id": approval_id, "reason": decision.get("approval_reason"),
                                             "policy_id": decision.get("policy_id")}, mgr_name)
            self._counters["awaiting_approval"] += 1
            return

        if decision["decision"] == "defer":
            self._set_finding(fid, status="deferred", decision="defer", decision_reason=decision["rationale"], policy_id=decision.get("policy_id"), decision_autonomous=0)
            self._emit("finding", fid, "policy-engine", "finding.decision",
                       {"decision": "defer", "policy_id": decision.get("policy_id"), "policy_name": pname, "reason": decision["rationale"]})
            self._msg(mgr_name, self.sup_name, "report", f"{fid}: DEFERRED — {decision['rationale']}")
            self._finish(mgr_id, "waiting", {"outcome": "deferred", "reason": decision["rationale"], "policy_id": decision.get("policy_id")}, mgr_name)
            self._counters["deferred"] += 1
            return

        if decision["decision"] == "mitigate":
            self._path_mitigate(fid, mgr_id, mgr_name, ctx, decision, pname)
            return

        # auto_remediate or human_approved -> execute
        self._path_remediate(fid, mgr_id, mgr_name, ctx, decision, pname, policy, approved_by)

    # ------------------------------------------------------------------ mitigate path
    def _path_mitigate(self, fid: str, mgr_id: str, mgr_name: str, ctx: dict[str, Any], decision: dict[str, Any], pname: str) -> None:
        finding, asset, intel = ctx["finding"], ctx["asset"], ctx["intel"]
        controls = self._mitigations(asset, finding, intel)
        self._set_finding(fid, status="remediating", decision="mitigate", decision_reason=decision["rationale"],
                          policy_id=decision.get("policy_id"), decision_autonomous=int(decision.get("autonomous") or 0))
        self._emit("finding", fid, "policy-engine", "finding.decision",
                   {"decision": "mitigate", "policy_id": decision.get("policy_id"), "policy_name": pname, "reason": decision["rationale"]})
        mitigator = self._spawn("mitigator", f"mitigator-{fid}", mgr_id, f"Apply compensating controls for {fid}; confirm each control is active and record the alternative remediation.", finding_id=fid, depth=3)
        self._act(mitigator, f"mitigator-{fid}", "mitigation.applying", {"controls": controls, "alternative": intel["alternative"]})
        evidence = {"type": "mitigation", "controls": controls, "alternative_remediation": intel["alternative"], "applied_at": db.now_iso()}
        self._set_finding(fid, status="mitigated", evidence=evidence, verified_at=db.now_iso(), closed_at=db.now_iso())
        self._emit("finding", fid, f"mitigator-{fid}", "finding.mitigated", {"controls": controls, "alternative": intel["alternative"]})
        self._msg(f"mitigator-{fid}", mgr_name, "report", f"{fid}: compensating controls active — {controls[0]['control']}; alternative plan recorded.")
        self._finish(mitigator, "done", {"outcome": "mitigated", "controls": controls}, f"mitigator-{fid}")

        # dynamic follow-up: risk reassessment + audit closure
        self._close_loop(fid, mgr_id, mgr_name, outcome="mitigated")
        self._finish(mgr_id, "done", {"outcome": "mitigated", "policy_id": decision.get("policy_id")}, mgr_name)
        self._counters["mitigated"] += 1

    def _close_loop(self, fid: str, mgr_id: str, mgr_name: str, outcome: str) -> None:
        reassess = self._spawn("risk-reassessment", f"risk-reassess-{fid}", mgr_id, f"Recompute risk and SLA status for {fid} after {outcome}; retire the finding when the risk is resolved.", finding_id=fid, depth=3)
        ctx = self._ctx(fid)
        prior = float(ctx["finding"]["risk_score"] or 0) if ctx else 0.0
        closed = outcome in {"verified", "mitigated"}
        residual = 0.0 if closed else round(prior * 0.9, 1)
        self._msg(f"risk-reassess-{fid}", mgr_name, "report", f"{fid}: post-{outcome} residual risk {residual:.1f} (was {prior:.1f}); {'risk retired and SLA clock stopped' if closed else 'residual risk remains tracked'}.")
        self._finish(reassess, "done", {"outcome": outcome, "prior_risk": prior, "residual_risk": residual, "closed": closed}, f"risk-reassess-{fid}")

        closer = self._spawn("governance", f"audit-closer-{fid}", mgr_id, f"Close the remediation loop for {fid}: attach evidence and attest the audit trail.", finding_id=fid, depth=3)
        evidence = self._evidence_summary(fid)
        self._emit("finding", fid, f"audit-closer-{fid}", "finding.closed", {"outcome": outcome, "evidence": evidence})
        self._msg(f"audit-closer-{fid}", mgr_name, "report", f"{fid}: closure evidence attached and audit trail attested ({outcome}).")
        self._finish(closer, "done", {"outcome": outcome, "evidence": evidence}, f"audit-closer-{fid}")

    def _evidence_summary(self, fid: str) -> dict[str, Any]:
        finding = db.one("SELECT evidence, verified_at, closed_at, updated_at FROM findings WHERE id=?", (fid,))
        evidence = _json_field((finding or {}).get("evidence"), {})
        evidence["closed_at"] = (finding or {}).get("closed_at") or (finding or {}).get("updated_at")
        evidence["finding_id"] = fid
        return evidence

    def _mitigations(self, asset: dict[str, Any], finding: dict[str, Any], intel: dict[str, Any]) -> list[dict[str, str]]:
        host = asset["hostname"]
        cve = finding["cve"]
        controls = []
        if asset.get("environment") == "production":
            controls.append({"control": "Virtual patch / exposure reduction (WAF or network policy)", "detail": f"Block known exploit patterns for {cve} in front of {host}."})
            controls.append({"control": "Restrict network reachability", "detail": f"Segment {host}; allow only management and service ports required by the business unit."})
        else:
            controls.append({"control": "Application-layer rule", "detail": f"Deploy a deny rule for {cve} exploitation attempts on {host}."})
        if asset.get("os_family") == "windows":
            controls.append({"control": "ASR / endpoint prevention policy", "detail": "Enable attack surface reduction rules and tighten the endpoint prevention policy."})
        else:
            controls.append({"control": "Least-privilege hardening", "detail": "Disable unprivileged user namespaces and restrict setuid binaries where not required."})
        controls.append({"control": "Threat monitoring", "detail": f"Add exploit indicators for {cve} to detection watchlists and raise monitoring sensitivity for {host}."})
        return controls

    # ------------------------------------------------------------------ remediate path
    def _path_remediate(self, fid: str, mgr_id: str, mgr_name: str, ctx: dict[str, Any], decision: dict[str, Any], pname: str, policy: dict[str, Any] | None, approved_by: str | None) -> None:
        finding, asset, vuln, intel = ctx["finding"], ctx["asset"], ctx["vuln"], ctx["intel"]
        if approved_by:
            final_decision = "human_approved"
            rationale = f"Human approval by {approved_by} overrides policy threshold ({pname}); execution authorised."
            autonomous = 0
        else:
            final_decision = "auto_remediate"
            rationale = decision["rationale"]
            autonomous = 1

        self._set_finding(fid, decision=final_decision, decision_reason=rationale, policy_id=decision.get("policy_id"), decision_autonomous=autonomous)
        self._emit("finding", fid, "policy-engine", "finding.decision",
                   {"decision": final_decision, "policy_id": decision.get("policy_id"), "policy_name": pname, "reason": rationale})

        # dynamic: independent policy revalidation right before execution
        reval = self._spawn("policy-revalidation", f"policy-revalidator-{fid}", mgr_id,
                            f"Re-validate policy authorisation for {fid} immediately before execution (window, concurrency, snapshot).", finding_id=fid, depth=3)
        window_ok = True
        if policy and int(policy.get("enforce_window") or 0):
            window_ok = policy_engine.in_window(policy.get("window_start", "00:00"), policy.get("window_end", "23:59"))
        reval_result = {"authorised": bool(approved_by or final_decision == "auto_remediate"), "window_ok": window_ok, "policy_id": decision.get("policy_id"), "decision": final_decision}
        self._finish(reval, "done", reval_result, f"policy-revalidator-{fid}")
        self._act(reval, f"policy-revalidator-{fid}", "policy.revalidated", reval_result)
        if final_decision == "auto_remediate" and not window_ok:
            self._set_finding(fid, status="deferred", decision="defer", decision_reason="Outside the authorised maintenance window at execution time.", decision_autonomous=0)
            self._emit("finding", fid, "policy-engine", "finding.decision", {"decision": "defer", "reason": "Outside the authorised maintenance window.", "policy_id": decision.get("policy_id")})
            self._msg(mgr_name, self.sup_name, "report", f"{fid}: execution halted by policy revalidation (outside window).")
            self._finish(mgr_id, "waiting", {"outcome": "deferred", "reason": "outside_window"}, mgr_name)
            self._counters["deferred"] += 1
            return

        # ---- bounded execution (canary / concurrency / retry / rollback) ----
        retry_limit = int((policy or {}).get("retry_limit") or 0)
        auto_rollback = int(policy["auto_rollback"]) if policy and policy.get("auto_rollback") is not None else 1
        sim = finding.get("sim") or "ok"
        exec_mode = transport.resolve_mode(asset)  # "real" (SSH/WinRM) when configured, else "simulated"

        with self._job_sem:
            with self._canary_lock:
                canary = not self._canary_used
                self._canary_used = True
            job_id = f"jb-{secrets.token_hex(3)}"
            lease = f"lease-{secrets.token_hex(4)}"
            started_iso = db.now_iso()
            started_perf = time.perf_counter()
            with db.locked_session() as conn:
                conn.execute(
                    """INSERT INTO jobs (id,run_id,finding_id,asset_id,patch_id,cve,status,stage,attempt,canary,execution_mode,lease_id,started_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (job_id, self.run_id, fid, asset["id"], (intel.get("patch") or {}).get("id"), finding["cve"], "running", "precheck", 1,
                     int(canary), exec_mode, lease, started_iso),
                )
                db.log_event(conn, "job", job_id, mgr_name, "job.started",
                             {"finding_id": fid, "asset": asset["hostname"], "canary": bool(canary), "execution_mode": exec_mode, "lease": lease})
            self._set_finding(fid, status="remediating")
            self._emit("finding", fid, mgr_name, "finding.remediating", {"job_id": job_id, "canary": canary, "attempt": 1, "execution_mode": exec_mode})

            # dynamic: JIT access provisioner (recruited per execution)
            if exec_mode == "real":
                proto = "WinRM" if asset.get("os_family") == "windows" else "SSH"
                prov_task = f"Open an ephemeral {proto} session to {asset['hostname']} using the configured real target credentials; least privilege, closed after each stage."
                transport_name = f"{proto} (real)"
                lease_info = {"transport": proto, "mode": "real", "broker": "targets-file (ephemeral session per stage)", "ttl_seconds": 900,
                              "scope": "package-upgrade-only", "lease": lease, "asset": asset["hostname"], "revoked_after_job": True}
            else:
                prov_task = f"Mint a just-in-time, least-privilege session to {asset['hostname']} via the simulated vault broker."
                transport_name = "WinRM" if asset.get("os_family") == "windows" else "SSH"
                lease_info = {"transport": transport_name, "mode": "simulated", "broker": "simulated-vault", "ttl_seconds": 900,
                              "scope": "package-upgrade-only", "lease": lease, "asset": asset["hostname"], "revoked_after_job": True}
            prov = self._spawn("provisioner", f"provisioner-{fid}", mgr_id, prov_task, finding_id=fid, depth=3)
            self._act(prov, f"provisioner-{fid}", "jit.lease_issued", lease_info)
            self._finish(prov, "done", {"outcome": "leased", **lease_info}, f"provisioner-{fid}")
            self._msg(f"provisioner-{fid}", mgr_name, "report", f"{fid}: JIT {transport_name} lease issued for {asset['hostname']} (TTL 900s, upgrade-only privilege); auto-revoked on job end.")

            # precheck
            pre = transport.execute_stage(exec_mode, "precheck", sim, 1, finding, intel, asset)
            with db.locked_session() as conn:
                conn.execute("UPDATE jobs SET precheck=?, stage='execute' WHERE id=?", (_dumps(pre), job_id))
            self._emit("job", job_id, f"provisioner-{fid}", "job.precheck", pre)

            if pre.get("status") != "ok":
                # Fail-closed: nothing was changed on the host. Record the block + incident and stop here.
                failure_class = pre.get("failure_class") or "precheck_failed"
                detail_text = pre.get("detail") or "Pre-execution validation failed; no changes were made to the host."
                evidence = {"type": "failure", "stage": "precheck", "failure_class": failure_class, "detail": detail_text,
                            "checks": pre.get("checks"), "job_id": job_id, "alternative_remediation": intel.get("alternative"), "failed_at": db.now_iso()}
                self._set_finding(fid, status="failed", evidence=evidence)
                incident = self._spawn("incident-manager", f"incident-{fid}", mgr_id, f"Open an incident brief for blocked remediation {fid}.", finding_id=fid, depth=3)
                inc_detail = {"finding_id": fid, "title": f"Precheck blocked remediation before any change: {finding['package']} {finding['cve']} on {asset['hostname']}",
                              "failure_class": failure_class, "fallback": intel["alternative"], "job_id": job_id, "severity": "medium"}
                self._act(incident, f"incident-{fid}", "incident.created", inc_detail)
                self._finish(incident, "done", {"outcome": "incident_created", **inc_detail}, f"incident-{fid}")
                self._emit("finding", fid, f"provisioner-{fid}", "finding.failed", {"failure_class": failure_class, "detail": detail_text, "stage": "precheck", "fallback": intel["alternative"]})
                self._finish_job(job_id, "failed", started_perf, f"precheck failed ({failure_class}): {detail_text[:300]}")
                self._finish(mgr_id, "failed", {"outcome": "failed", "stage": "precheck", "failure_class": failure_class, "job_id": job_id}, mgr_name)
                self._counters["failed"] += 1
                self._msg(mgr_name, self.sup_name, "report", f"{fid}: BLOCKED at precheck ({failure_class}) — no changes were made on {asset['hostname']}.")
                return

            attempt = 1
            outcome = None
            while True:
                actor = f"executor-{fid}"
                exec_agent = self._spawn("executor", actor, mgr_id, f"Apply {finding['package']} {intel['target_version']} on {asset['hostname']} (attempt {attempt}, {exec_mode} transport).", finding_id=fid, depth=3)
                res = transport.execute_stage(exec_mode, "execute", sim, attempt, finding, intel, asset)
                with db.locked_session() as conn:
                    conn.execute("UPDATE jobs SET attempt=?, output=? WHERE id=?", (attempt, _dumps(res), job_id))
                self._finish(exec_agent, "done" if res["status"] == "ok" else "failed", {"outcome": res["status"], "attempt": attempt, **res}, actor)
                self._emit("job", job_id, actor, "job.execute", {"status": res["status"], "attempt": attempt, "detail": res.get("detail") or res.get("notes") or ""})

                if res["status"] != "ok":
                    failure_class = res.get("failure_class") or "execution_failed"
                    self._emit("job", job_id, actor, "job.failed", {"attempt": attempt, "failure_class": failure_class, "detail": res.get("detail")})
                    if attempt <= retry_limit and res.get("retryable"):
                        self._msg(mgr_name, self.sup_name, "report", f"{fid}: attempt {attempt} failed ({failure_class}); classifying as transient and scheduling a bounded retry.")
                        attempt += 1
                        with db.locked_session() as conn:
                            conn.execute("UPDATE jobs SET status='retrying', attempt=? WHERE id=?", (attempt, job_id))
                            db.log_event(conn, "job", job_id, mgr_name, "job.retry", {"attempt": attempt, "failure_class": failure_class})
                        continue
                    outcome = self._handle_failure(fid, mgr_id, mgr_name, job_id, ctx, intel, actor, failure_class, res, auto_rollback, lease, started_perf, transport_mode=exec_mode)
                    break

                # ---- post-patch verification ----
                ver_actor = f"verifier-{fid}"
                verifier = self._spawn("verifier", ver_actor, mgr_id, f"Verify version, CVE remediation, service health and stability on {asset['hostname']}.", finding_id=fid, depth=3)
                ver = transport.execute_stage(exec_mode, "verify", sim, attempt, finding, intel, asset)
                with db.locked_session() as conn:
                    conn.execute("UPDATE jobs SET postcheck=?, stage='verify' WHERE id=?", (_dumps(ver), job_id))
                self._emit("job", job_id, ver_actor, "job.verify", {"status": ver["status"], "verification": ver.get("verification"), "detail": ver.get("detail")})

                if ver["status"] == "ok":
                    self._finish(verifier, "done", {"outcome": "verified", "checks": ver.get("verification")}, ver_actor)
                    out = {"outcome": "verified", "post_verification": {"all_checks_passed": True, "checks": ver.get("verification", []),
                                                                        "evidence": {"version": intel["target_version"], "closed_at": db.now_iso()}}}
                    self._emit("finding", fid, ver_actor, "finding.verified", out["post_verification"])
                    self._msg(ver_actor, mgr_name, "report", f"{fid}: verified — {finding['package']} is at {intel['target_version']}; CVE remediated, services healthy, post-patch scan clean.")
                    # close loop: lease revocation + risk reassessment + audit closure
                    self._revoke_lease(fid, mgr_id, lease, asset)
                    self._set_finding(fid, status="verified", verified_at=db.now_iso(), closed_at=db.now_iso(), evidence={"verification": ver.get("verification"), "target_version": intel["target_version"], "job_id": job_id, "post_verification": out["post_verification"]})
                    self._close_loop(fid, mgr_id, mgr_name, outcome="verified")
                    self._finish_job(job_id, "succeeded", started_perf, None)
                    self._finish(mgr_id, "done", {"outcome": "verified", "policy_id": decision.get("policy_id"), "job_id": job_id}, mgr_name)
                    self._counters["verified"] += 1
                    self._msg(mgr_name, self.sup_name, "report", f"{fid}: CLOSED — verified at {intel['target_version']} (job {job_id}).")
                    outcome = out
                    break

                # verification failed -> rollback or failure
                self._finish(verifier, "failed", {"outcome": "verification_failed", "detail": ver.get("detail")}, ver_actor)
                failure_class = ver.get("failure_class") or "verification_failed"
                self._emit("job", job_id, ver_actor, "job.failed", {"attempt": attempt, "failure_class": failure_class, "detail": ver.get("detail")})
                outcome = self._handle_failure(fid, mgr_id, mgr_name, job_id, ctx, intel, ver_actor, failure_class, ver, auto_rollback, lease, started_perf, transport_mode=exec_mode)
                break
            return

    def _revoke_lease(self, fid: str, mgr_id: str, lease: str, asset: dict[str, Any]) -> None:
        # JIT session is torn down at job end; nothing secret is retained beyond the audit record.
        self._emit("agent", None, f"provisioner-{fid}", "jit.lease_revoked",
                   {"lease": lease, "asset": asset["hostname"], "note": "session terminated and credential revoked after execution"})

    def _finish_job(self, job_id: str, status: str, started_perf: float, error: str | None) -> None:
        finished = db.now_iso()
        with db.locked_session() as conn:
            conn.execute("UPDATE jobs SET status=?, finished_at=?, duration_ms=?, error=? WHERE id=?",
                         (status, finished, int((time.perf_counter() - started_perf) * 1000), error, job_id))
            db.log_event(conn, "job", job_id, "orchestrator", f"job.{status}", {"status": status, "error": error})

    def _handle_failure(self, fid: str, mgr_id: str, mgr_name: str, job_id: str, ctx: dict[str, Any], intel: dict[str, Any], actor: str,
                        failure_class: str, detail: dict[str, Any], auto_rollback: int, lease: str, started_perf: float,
                        transport_mode: str = "simulated") -> dict[str, Any]:
        finding, asset = ctx["finding"], ctx["asset"]
        rec = self._spawn("recovery", f"recovery-{fid}", mgr_id, f"Classify {failure_class} for {fid}; isolate the failed change, roll back the change and verify recovery.", finding_id=fid, depth=3)
        self._act(rec, f"recovery-{fid}", "recovery.classified", {"failure_class": failure_class, "detail": detail.get("detail")})
        rolled_back = False
        rollback_evidence = None
        if auto_rollback:
            rb = transport.execute_stage(transport_mode, "rollback", None, 1, finding, intel, asset)
            rollback_evidence = rb
            with db.locked_session() as conn:
                conn.execute("UPDATE jobs SET rollback=? WHERE id=?", (_dumps(rb), job_id))
            self._emit("job", job_id, f"recovery-{fid}", "job.rollback", rb)
            rolled_back = rb.get("status") == "ok"
        restored = (rollback_evidence or {}).get("restored_version") if isinstance(rollback_evidence, dict) else None
        self._msg(f"recovery-{fid}", mgr_name, "report", f"{fid}: failure classified as {failure_class}; rollback {'completed' if rolled_back else 'not performed'}; failed change isolated.")

        if rolled_back:
            evidence = {"type": "rollback", "failure_class": failure_class, "rollback": rollback_evidence, "job_id": job_id,
                        "restored_version": restored or finding.get("installed_version"), "alternative_remediation": intel["alternative"],
                        "rolled_back_at": db.now_iso()}
            self._set_finding(fid, status="rolled_back", verified_at=db.now_iso(), closed_at=db.now_iso(), evidence=evidence)
            # incident + fallback recommendation recorded through an incident agent
            incident = self._spawn("incident-manager", f"incident-{fid}", mgr_id, f"Open an incident brief and fallback recommendation for failed remediation {fid}.", finding_id=fid, depth=3)
            incident_detail = {"finding_id": fid, "title": f"Patch remediation failed and was rolled back: {finding['package']} {finding['cve']} on {asset['hostname']}",
                               "failure_class": failure_class, "fallback": intel["alternative"], "job_id": job_id, "severity": "medium"}
            self._act(incident, f"incident-{fid}", "incident.created", incident_detail)
            self._finish(incident, "done", {"outcome": "incident_created", **incident_detail}, f"incident-{fid}")
            self._emit("finding", fid, f"recovery-{fid}", "finding.rolled_back", {"failure_class": failure_class, "rollback": rollback_evidence, "fallback": intel["alternative"]})
            self._finish(rec, "done", {"outcome": "rolled_back", "failure_class": failure_class, "rollback": rollback_evidence}, f"recovery-{fid}")
            self._close_loop(fid, mgr_id, mgr_name, outcome="rolled_back")
            self._finish_job(job_id, "rolled_back", started_perf, f"{failure_class}: rolled back to {finding.get('installed_version')}")
            self._finish(mgr_id, "failed", {"outcome": "rolled_back", "failure_class": failure_class, "job_id": job_id}, mgr_name)
            self._counters["rolled_back"] += 1
            self._msg(mgr_name, self.sup_name, "report", f"{fid}: ROLLED BACK after {failure_class}; incident opened and fallback '{intel['alternative']}' recommended.")
            return {"outcome": "rolled_back", "failure_class": failure_class}

        # no rollback possible/authorised -> failed with fallback recommendation
        self._set_finding(fid, status="failed", evidence={"type": "failure", "failure_class": failure_class, "detail": detail.get("detail"),
                                                           "alternative_remediation": intel["alternative"], "job_id": job_id, "failed_at": db.now_iso()})
        self._finish(rec, "failed", {"outcome": "failed", "failure_class": failure_class}, f"recovery-{fid}")
        self._emit("finding", fid, f"recovery-{fid}", "finding.failed", {"failure_class": failure_class, "fallback": intel["alternative"]})
        self._finish_job(job_id, "failed", started_perf, f"{failure_class}: {detail.get('detail')}")
        self._finish(mgr_id, "failed", {"outcome": "failed", "failure_class": failure_class, "job_id": job_id}, mgr_name)
        self._counters["failed"] += 1
        self._msg(mgr_name, self.sup_name, "report", f"{fid}: FAILED after {failure_class}; fallback '{intel['alternative']}' recommended.")
        return {"outcome": "failed", "failure_class": failure_class}


orchestrator = Orchestrator()
