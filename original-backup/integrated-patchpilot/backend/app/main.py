"""PatchPilot API — autonomous patch management orchestrator."""
from __future__ import annotations

import asyncio
import hmac
import json
import os
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import adapters, collector, config, db, llm, patch_intel, policy_engine, remote, report, scoring, seed, transport
from .orchestrator import orchestrator

VERSION = "1.0.0"
OPEN_STATUSES = ["open", "awaiting_approval", "remediating", "deferred"]
ALL_STATUSES = OPEN_STATUSES + ["verified", "mitigated", "rolled_back", "failed"]


def _json(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list, bool, int, float)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


def _event_out(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": row["id"], "ts": row["ts"], "entityType": row["entity_type"], "entityId": row["entity_id"],
            "actor": row["actor"], "action": row["action"], "detail": _json(row["detail"], {}),
            "hash": row["hash"], "prevHash": row["prev_hash"]}


def _agent_out(row: dict[str, Any]) -> dict[str, Any]:
    return {"id": row["id"], "runId": row["run_id"], "name": row["name"], "role": row["role"],
            "parentId": row["parent_id"], "depth": row["depth"], "findingId": row["finding_id"],
            "task": row["task"], "status": row["status"], "createdAt": row["created_at"],
            "startedAt": row["started_at"], "finishedAt": row["finished_at"], "durationMs": row["duration_ms"],
            "result": _json(row["result"], None)}


def _job_out(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    for key in ("precheck", "output", "postcheck", "rollback"):
        out[key] = _json(out.get(key), None)
    return out


def _finding_out(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"], "assetId": row["asset_id"], "hostname": row.get("asset_hostname"), "ip": row.get("asset_ip"),
        "environment": row.get("asset_environment"), "criticality": row.get("asset_criticality"),
        "businessUnit": row.get("asset_business_unit"), "assetOs": row.get("asset_os"), "assetExposure": row.get("asset_exposure"),
        "cve": row["cve"], "title": row.get("vuln_title"), "severity": row.get("severity"), "cvss": row.get("cvss"),
        "epss": row.get("epss"), "kev": bool(row.get("kev")), "exploitAvailable": bool(row.get("exploit_available")),
        "threatActor": row.get("threat_actor") or "",
        "package": row["package"], "packageManager": row.get("package_manager"), "installedVersion": row.get("installed_version"),
        "fixedVersion": row.get("fixed_version"), "patchAvailable": bool(row.get("patch_available")), "eol": bool(row.get("eol")),
        "exposure": row.get("exposure"), "status": row["status"], "riskScore": row.get("risk_score"), "priority": row["priority"],
        "slaDue": row.get("sla_due"), "slaStatus": row.get("sla_status"), "slaHoursLeft": row.get("sla_hours_left"),
        "detectedAt": row.get("detected_at"), "closedAt": row.get("closed_at"), "updatedAt": row.get("updated_at"),
        "decision": row.get("decision"), "decisionReason": row.get("decision_reason"), "policyId": row.get("policy_id"),
        "autonomous": bool(row.get("decision_autonomous")), "verifiedAt": row.get("verified_at"),
        "altRemediation": row.get("alt_remediation"), "evidence": row.get("evidence"),
        "llmPriority": row.get("llm_priority"), "llmRationale": row.get("llm_rationale"),
    }


class ScannerIngest(BaseModel):
    source: str = "generic"
    payload: Any
    actor: str = "ingest"


class RunCreate(BaseModel):
    findingIds: list[str] | None = None
    actor: str = "analyst"


class Decision(BaseModel):
    actor: str = "analyst"
    reason: str | None = None


class AutopilotToggle(BaseModel):
    enabled: bool


class SettingsUpdate(BaseModel):
    """Runtime switches. Both are optional so callers can flip just one."""
    hitlEnabled: bool | None = None
    autopilot: bool | None = None
    actor: str = "admin"


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = "admin"
    name: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=400)
    environment: str | None = None
    min_risk_autonomous: float | None = Field(default=None, ge=0, le=100)
    require_approval_above_risk: float | None = Field(default=None, ge=0, le=100)
    require_approval_on_reboot: bool | None = None
    reboot_allowed: bool | None = None
    canary_enabled: bool | None = None
    max_concurrent: int | None = Field(default=None, ge=1, le=16)
    max_parallel_agents: int | None = Field(default=None, ge=1, le=32)
    enforce_window: bool | None = None
    window_start: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}$")
    window_end: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}$")
    retry_limit: int | None = Field(default=None, ge=0, le=5)
    auto_rollback: bool | None = None
    allow_mitigation: bool | None = None
    active: bool | None = None
    resetEstate: bool = False


class LabIngest(BaseModel):
    source: str = "tenable"
    actor: str = "ingest"


class LabRce(BaseModel):
    hostname: str = "web-prod-01"
    cve: str | None = None
    command: str = "Simulated: listing processes via RTR admin console"
    actor: str = "crowdstrike-rtr (simulated)"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    seed.seed()
    # Fully automatic by default: autopilot watches for new findings and remediates them.
    # Set PATCHPILOT_AUTOPILOT=0 to start idle. Human approvals are OFF by default (zero-HITL).
    if os.getenv("PATCHPILOT_AUTOPILOT", "1") != "0":
        orchestrator.set_autopilot(True)
    yield


app = FastAPI(title="PatchPilot API", version=VERSION, description="Autonomous patch management orchestrator (simulated transport).", docs_url="/docs", redoc_url=None, openapi_url="/openapi.json", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False, allow_methods=["*"], allow_headers=["*"])


# --------------------------------------------------------------------------- health & meta
@app.get("/api/health")
def health():
    ok = db.one("SELECT 1 AS ok")
    return {"status": "ok" if ok else "degraded", "time": db.now_iso(), "autopilot": orchestrator.autopilot_enabled(), "activeRunId": orchestrator.active_run_id}


@app.get("/api/meta")
def meta():
    tinfo = remote.target_summary()
    exec_mode = remote.execution_mode()
    mode = {"execution": exec_mode, "transport": tinfo["description"], "transportMode": tinfo["mode"], "realTargets": len(tinfo["targets"]),
            "llm": llm.status()["label"], "llmProvider": llm.status()["provider"],
            "llmLive": bool(llm.status()["configured"]), "llmConfigured": bool(llm.status()["configured"])}
    if exec_mode == "real":
        mode["note"] = "Real SSH/WinRM transport is active for configured targets; the simulated demo transport remains for unconfigured assets unless PATCHPILOT_TRANSPORT=real."
    else:
        mode["note"] = "No server is contacted; every change is sandboxed until real targets are configured (secrets/targets.json)."
    return {
        "name": "PatchPilot",
        "tagline": "Autonomous, policy-bounded patch management for vulnerability remediation",
        "version": VERSION,
        "mode": mode,
        "autopilot": orchestrator.autopilot_enabled(),
        "activeRunId": orchestrator.active_run_id,
        "hitlEnabled": policy_engine.hitl_enabled(),
        "hitlEnvDefault": os.getenv("PATCHPILOT_HITL", "0").strip().lower() in {"1", "true", "yes", "on"},
        "autopilotEnvDefault": os.getenv("PATCHPILOT_AUTOPILOT", "1") != "0",
        "autonomy": {
            "mode": "zero-HITL — fully automatic (no human approvals)" if not policy_engine.hitl_enabled() else "human approval gate enabled",
            "hitlEnvVar": "PATCHPILOT_HITL (default 0 = off / fully automatic; set 1 to require human approvals)",
            "autopilotEnvVar": "PATCHPILOT_AUTOPILOT (default 1 = on; set 0 to start with autopilot idle)",
        },
        "limits": {"maxParallelAgents": 8, "maxConcurrentPatches": 4, "retryLimit": 2},
        "capabilities": [
            "Multi-scanner ingestion normalisation (CrowdStrike Spotlight, Rapid7, Tenable)",
            "CVE / CVSS / EPSS / CISA KEV correlation and deterministic risk scoring",
            "Dynamic priority ordering and SLA clock",
            "Patch intelligence: fixed version, compatibility, supersedence, EOL, alternatives",
            "Policy-bounded autonomy with human approval gate for high-impact changes",
            "Self-spawning multi-agent orchestration with parallel execution waves",
            "Idempotent remediation, post-patch verification, automatic rollback and incident brief",
            "Compensating mitigation when no vendor patch exists",
            "Hash-chained immutable audit trail, compliance and executive reporting",
            "Read-only ingestion from aisocbench-main and Agentic_SOC-main",
        ],
        "docs": "/docs",
        "openapi": "/openapi.json",
        "services": {"api": "http://127.0.0.1:8002", "docs": "http://127.0.0.1:8002/docs", "frontendDev": "http://127.0.0.1:4175"},
    }


@app.get("/api/overview")
def overview():
    return report.overview()


@app.get("/api/risks")
def risks():
    rows = report.enriched_findings()
    open_rows = [r for r in rows if r["status"] in report.OPEN_STATUSES]
    fixed = [r for r in rows if r["status"] in report.CLOSED_OK]
    now = db.now_iso()
    buckets = []
    for env in sorted({r["asset_environment"] or "unknown" for r in open_rows}):
        rel = [r for r in open_rows if (r["asset_environment"] or "unknown") == env]
        buckets.append({"environment": env, "open": len(rel), "risk": round(sum(float(r["risk_score"] or 0) for r in rel), 1)})
    by_bu: dict[str, dict[str, Any]] = {}
    for r in open_rows:
        bu = r.get("asset_business_unit") or "Unassigned"
        b = by_bu.setdefault(bu, {"businessUnit": bu, "open": 0, "risk": 0.0, "kev": 0})
        b["open"] += 1
        b["risk"] += float(r["risk_score"] or 0)
        b["kev"] += 1 if r.get("kev") else 0
    business_units = [dict(v, risk=round(v["risk"], 1)) for v in sorted(by_bu.values(), key=lambda x: -x["risk"])]
    sla = {"breached": sum(1 for r in open_rows if r["sla_status"] == "breached"),
           "due_soon": sum(1 for r in open_rows if r["sla_status"] == "due_soon"),
           "ok": sum(1 for r in open_rows if r["sla_status"] == "ok")}
    escalations = sorted(open_rows, key=lambda r: -float(r["risk_score"] or 0))[:10]
    priority_order = ["P0", "P1", "P2", "P3"]
    ranked = sorted(open_rows, key=lambda r: (priority_order.index(r["priority"]) if r["priority"] in priority_order else 9, -float(r["risk_score"] or 0)))
    return {
        "generatedAt": db.now_iso(),
        "kevOpen": [{"id": r["id"], "cve": r["cve"], "title": r["vuln_title"], "hostname": r["asset_hostname"], "package": r["package"],
                     "priority": r["priority"], "riskScore": r["risk_score"], "epss": r["epss"], "threatActor": r.get("threat_actor") or "",
                     "status": r["status"], "slaStatus": r["sla_status"]} for r in open_rows if r.get("kev")],
        "exploitOpen": [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "priority": r["priority"], "riskScore": r["risk_score"]} for r in open_rows if r.get("exploit_available")],
        "sla": sla,
        "byEnvironment": buckets,
        "byBusinessUnit": business_units,
        "escalations": [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "priority": r["priority"], "riskScore": r["risk_score"],
                         "reason": r.get("decision_reason") or "Risk-based automatic escalation"} for r in escalations],
        "ranked": [{"rank": i + 1, "id": r["id"], "cve": r["cve"], "title": r["vuln_title"], "hostname": r["asset_hostname"],
                    "environment": r["asset_environment"], "criticality": r["asset_criticality"], "package": r["package"],
                    "priority": r["priority"], "riskScore": r["risk_score"], "kev": bool(r.get("kev")), "epss": r["epss"],
                    "slaStatus": r["sla_status"], "status": r["status"]} for i, r in enumerate(ranked[:15])],
        "verifiedStat": {"count": len(fixed), "riskReduced": round(sum(float(r["risk_score"] or 0) for r in fixed), 1),
                         "totalRisk": round(sum(float(r["risk_score"] or 0) for r in rows), 1)},
        "scoringModel": {
            "weights": {"severity": 30, "threatIntel": 35, "exposure": 10, "criticality": 12, "age": 8, "slaPressure": 8, "mitigation": 3, "eol": 4},
            "priorityThresholds": [{"priority": "P0", "rule": "KEV & risk ≥ 82, or risk ≥ 88, or critical internet-facing asset with KEV"}, {"priority": "P1", "rule": "risk ≥ 68"},
                                   {"priority": "P2", "rule": "risk ≥ 48"}, {"priority": "P3", "rule": "risk < 48"}],
            "slaDays": scoring.SLA_DAYS, "generatedAt": now,
        },
    }


# --------------------------------------------------------------------------- findings
@app.get("/api/findings")
def list_findings(status: str | None = None, priority: str | None = None, environment: str | None = None,
                  search: str | None = None, sort: str = "priority", limit: int = Query(default=200, ge=1, le=1000)):
    rows = report.enriched_findings()
    statuses = [s.strip() for s in (status or "").split(",") if s.strip()]
    if statuses:
        if "open" == statuses[0] and len(statuses) == 1:
            rows = [r for r in rows if r["status"] in OPEN_STATUSES]
        else:
            rows = [r for r in rows if r["status"] in statuses]
    if priority:
        prios = [p.strip().upper() for p in priority.split(",") if p.strip()]
        rows = [r for r in rows if r["priority"] in prios]
    if environment:
        rows = [r for r in rows if (r["asset_environment"] or "").lower() == environment.lower()]
    if search:
        q = search.lower()
        rows = [r for r in rows if q in " ".join(str(r.get(k) or "") for k in ("id", "cve", "vuln_title", "asset_hostname", "package", "asset_business_unit", "threat_actor")).lower()]
    order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    if sort == "risk":
        rows.sort(key=lambda r: -float(r["risk_score"] or 0))
    elif sort == "sla":
        rows.sort(key=lambda r: r.get("sla_due") or "9999")
    elif sort == "cve":
        rows.sort(key=lambda r: (r["cve"], r["id"]))
    else:
        rows.sort(key=lambda r: (order.get(r["priority"], 9), -float(r["risk_score"] or 0), r["id"]))
    items = [_finding_out(r) for r in rows[:limit]]
    return {"items": items, "count": len(items), "total": len(rows),
            "statuses": ALL_STATUSES}


@app.get("/api/findings/{fid}")
def get_finding(fid: str):
    rows = report.enriched_findings()
    row = next((r for r in rows if r["id"] == fid), None)
    if not row:
        raise HTTPException(404, "Finding not found.")
    finding_raw = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    asset = db.one("SELECT * FROM assets WHERE id=?", (row["asset_id"],))
    vuln = db.one("SELECT * FROM vulns WHERE id=?", (row["cve"],))
    asset["tags"] = _json(asset.get("tags"), [])
    intel = patch_intel.resolve(finding_raw, asset)
    patch = intel.get("patch")
    if patch and patch.get("cves"):
        patch["cves"] = _json(patch["cves"], [])
    score = scoring.score(asset, vuln, finding_raw, patch)
    policies = db.rows("SELECT * FROM policies")
    policy = policy_engine.match_policy(asset, policies)
    approval = db.one("SELECT * FROM approvals WHERE finding_id=? ORDER BY created_at DESC LIMIT 1", (fid,))
    jobs = [_job_out(j) for j in db.rows("SELECT * FROM jobs WHERE finding_id=? ORDER BY started_at DESC, id DESC", (fid,))]
    agents = [_agent_out(a) for a in db.rows("SELECT * FROM agents WHERE finding_id=? ORDER BY created_at ASC, id ASC", (fid,))]
    job_ids = [j["id"] for j in jobs]
    ev_rows = db.rows(
        """SELECT * FROM events WHERE (entity_type='finding' AND entity_id=?)
           OR (entity_type IN ('job','approval') AND entity_id IN (SELECT id FROM jobs WHERE finding_id=? UNION SELECT id FROM approvals WHERE finding_id=?))
           OR (entity_type='message') ORDER BY id DESC LIMIT 160""", (fid, fid, fid))
    events = [_event_out(e) for e in reversed(ev_rows) if e["entity_type"] != "message" or fid in (e["detail"] or "") or (e["entity_id"] or "").endswith(fid) or (e["actor"] or "").endswith(fid)]
    commands = transport._commands(asset, finding_raw, intel)
    out = _finding_out(row)
    out.update({
        "asset": {k: asset.get(k) for k in ("id", "hostname", "ip", "os", "os_family", "os_version", "package_manager", "environment", "criticality", "business_unit", "owner", "exposure", "tags", "source", "application_id", "last_seen")},
        "vuln": {k: vuln.get(k) for k in ("cve", "title", "description", "cvss", "severity", "epss", "kev", "threat_actor", "exploit_available", "published", "cwe", "source")},
        "risk": {"score": score["risk_score"], "priority": score["priority"], "breakdown": score["breakdown"], "reasons": score["reasons"],
                 "ageDays": score["age_days"], "slaDue": score["sla_due"], "slaHoursLeft": score["sla_hours_left"], "slaStatus": score["sla_status"],
                 "slaDays": score["sla_days"], "raw": finding_raw.get("risk_score")},
        "intel": {
            "available": intel["available"], "eol": bool(intel["eol"]), "checks": intel["checks"], "blockers": intel["blockers"],
            "warnings": intel["warnings"], "targetVersion": intel["target_version"], "packageManager": intel["package_manager"],
            "kind": intel["kind"], "rebootRequired": bool(intel["reboot_required"]), "restartService": intel["restart_service"],
            "alternativeRemediation": intel["alternative"], "notes": intel["notes"], "supersedes": intel["supersedes"],
            "patch": patch, "commandsPreview": commands,
        },
        "policy": {"matched": policy_engine.policy_snapshot(policy), "decision": row.get("decision"),
                   "decisionReason": row.get("decision_reason"), "autonomous": bool(row.get("decision_autonomous")),
                   "policyId": row.get("policy_id"),
                   "hypothetical": policy_engine.decide(asset, finding_raw, vuln, intel, policy) if row["status"] in {"open", "awaiting_approval", "remediating", "deferred"} else None},
        "approval": approval,
        "llmNote": llm.get_note(fid),
        "jobs": jobs,
        "agents": agents,
        "events": events,
        "sla": {"due": row.get("sla_due"), "hoursLeft": row.get("sla_hours_left"), "status": row.get("sla_status")},
    })
    return out


@app.post("/api/findings/{fid}/explain")
def explain_finding(fid: str, body: RunCreate | None = None):
    """LLM analyst explanation for one finding (advisory narrative only; persisted as the finding's AI note)."""
    rows = report.enriched_findings()
    row = next((r for r in rows if r["id"] == fid), None)
    if not row:
        raise HTTPException(404, "Finding not found.")
    finding_raw = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    asset = db.one("SELECT * FROM assets WHERE id=?", (row["asset_id"],))
    vuln = db.one("SELECT * FROM vulns WHERE id=?", (row["cve"],))
    intel = patch_intel.resolve(finding_raw, asset)
    policy = policy_engine.match_policy(asset, db.rows("SELECT * FROM policies"))
    risk = scoring.score(asset, vuln, finding_raw, intel.get("patch"))
    if finding_raw.get("decision"):
        decision = {"decision": finding_raw["decision"], "rationale": finding_raw.get("decision_reason") or risk.get("rationale") or "",
                    "policy_id": finding_raw.get("policy_id"), "policy_name": (policy or {}).get("name")}
    else:
        decision = policy_engine.decide(asset, finding_raw, vuln, intel, policy, hitl_enabled=policy_engine.hitl_enabled())
    actor = (body.actor if body else None) or "console"
    try:
        brief = llm.analyst_brief(finding_raw, asset, vuln, intel, decision, risk={"reasons": risk["reasons"]})
    except llm.LLMError as exc:
        db.event("finding", fid, actor, "finding.explain_failed", {"kind": exc.kind, "error": str(exc)})
        raise HTTPException(503 if exc.kind == "not_configured" else 502, detail=str(exc))
    llm.save_note(fid, brief["text"], brief.get("model") or "", brief.get("source") or "")
    db.event("finding", fid, actor, "finding.explained",
             {"model": brief.get("model"), "provider": brief.get("provider"),
              "ok": True, "durationMs": brief.get("durationMs"), "usage": brief.get("usage")})
    return {"ok": True, "configured": True, "findingId": fid, "text": brief["text"],
            "source": brief.get("source"), "model": brief.get("model"), "provider": brief.get("provider"),
            "usage": brief.get("usage"), "durationMs": brief.get("durationMs")}


@app.post("/api/findings/{fid}/advance")
def advance_finding(fid: str, body: RunCreate | None = None):
    actor = (body.actor if body else None) or "analyst"
    result = orchestrator.advance(fid, actor=actor)
    if isinstance(result, dict) and result.get("status") == "failed":
        code = 503 if result.get("errorKind") == "not_configured" else 502
        raise HTTPException(code, result.get("error") or "LLM agent error — run failed.")
    if isinstance(result, dict) and "error" in result:
        raise HTTPException(409, result["error"])
    return {"run": result}


# --------------------------------------------------------------------------- runs & orchestration
@app.post("/api/runs")
def create_run(body: RunCreate | None = None):
    body = body or RunCreate()
    ids = body.findingIds
    if ids is not None:
        valid = {r["id"] for r in db.rows("SELECT id FROM findings")}
        ids = [i for i in ids if i in valid]
    summary = orchestrator.run(kind="manual", finding_ids=ids, actor=body.actor or "analyst")
    if summary is None:
        raise HTTPException(409, "A run is already in progress.")
    if summary.get("status") == "failed":
        code = 503 if summary.get("errorKind") == "not_configured" else 502
        raise HTTPException(code, summary.get("error") or "LLM agent error — run failed.")
    return {"run": summary}


@app.get("/api/runs")
def list_runs(limit: int = Query(default=20, ge=1, le=100)):
    rows = db.rows("SELECT * FROM runs ORDER BY started_at DESC, id DESC LIMIT ?", (limit,))
    for r in rows:
        r["summary"] = _json(r.get("summary"), {})
    return {"items": rows, "count": len(rows)}


@app.get("/api/runs/{run_id}")
def get_run(run_id: str):
    run = db.one("SELECT * FROM runs WHERE id=?", (run_id,))
    if not run:
        raise HTTPException(404, "Run not found.")
    run["summary"] = _json(run.get("summary"), {})
    agents = [_agent_out(a) for a in db.rows("SELECT * FROM agents WHERE run_id=? ORDER BY created_at ASC, id ASC", (run_id,))]
    names = sorted({a["name"] for a in agents})
    waves = []
    for a in agents:
        if a["role"] == "scheduler" and isinstance(a["result"], dict):
            waves = a["result"].get("waves", [])
    messages = []
    if names:
        marks = ",".join("?" for _ in names)
        rows = db.rows(f"SELECT * FROM events WHERE entity_type='message' AND actor IN ({marks}) ORDER BY id ASC", names)
        messages = [_event_out(r) for r in rows]
    return {"run": run, "agents": agents, "messages": messages, "waves": waves, "agentCount": len(agents)}


@app.get("/api/agents")
def list_agents(runId: str | None = None, findingId: str | None = None, role: str | None = None, limit: int = Query(default=500, ge=1, le=3000)):
    clauses, params = [], []
    if runId:
        clauses.append("run_id=?")
        params.append(runId)
    if findingId:
        clauses.append("finding_id=?")
        params.append(findingId)
    if role:
        clauses.append("role=?")
        params.append(role)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    total = db.one(f"SELECT COUNT(*) AS n FROM agents {where}", params)["n"]
    rows = db.rows(f"SELECT * FROM agents {where} ORDER BY created_at ASC, id ASC LIMIT ?", params + [limit])
    return {"items": [_agent_out(r) for r in rows], "count": len(rows), "total": total}


@app.get("/api/events")
def list_events(after: int = 0, limit: int = Query(default=300, ge=1, le=2000), entityType: str | None = None,
                entityId: str | None = None, actor: str | None = None, action: str | None = None):
    clauses, params = ["id > ?"], [after]
    if entityType:
        clauses.append("entity_type=?")
        params.append(entityType)
    if entityId:
        clauses.append("entity_id=?")
        params.append(entityId)
    if actor:
        clauses.append("actor=?")
        params.append(actor)
    if action:
        clauses.append("action LIKE ?")
        params.append(action + "%")
    rows = db.rows(f"SELECT * FROM events WHERE {' AND '.join(clauses)} ORDER BY id DESC LIMIT ?", params + [limit])
    events = [_event_out(r) for r in reversed(rows)]
    last = db.one("SELECT COALESCE(MAX(id), 0) AS m FROM events")["m"]
    return {"events": events, "count": len(events), "latestId": last}


@app.get("/api/events/stream")
async def events_stream(request: Request, after: int | None = None):
    """Server-sent events: every audit event emitted after connection (or ``after`` id)."""
    async def gen():
        last = after if after is not None else db.one("SELECT COALESCE(MAX(id), 0) AS m FROM events")["m"]
        yield ": connected\n\n"
        idle = 0.0
        while True:
            if await request.is_disconnected():
                break
            rows = db.rows("SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT 200", (last,))
            for r in rows:
                last = r["id"]
                payload = json.dumps(_event_out(r), ensure_ascii=False)
                yield f"id: {r['id']}\nevent: change\ndata: {payload}\n\n"
            if not rows:
                idle += 0.25
                if idle >= 10.0:
                    idle = 0.0
                    yield ": keep-alive\n\n"
            await asyncio.sleep(0.25)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"})


@app.get("/api/jobs")
def list_jobs(limit: int = Query(default=200, ge=1, le=1000), status: str | None = None):
    clauses, params = [], []
    if status:
        clauses.append("status=?")
        params.append(status)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.rows(f"SELECT j.*, a.hostname AS hostname FROM jobs j LEFT JOIN assets a ON a.id=j.asset_id {where} ORDER BY j.started_at DESC, j.id DESC LIMIT ?", params + [limit])
    return {"items": [_job_out(r) for r in rows], "count": len(rows)}


# --------------------------------------------------------------------------- policies
@app.get("/api/policies")
def list_policies():
    policies = db.rows("SELECT * FROM policies ORDER BY active DESC, environment, id")
    counts: dict[str, int] = {}
    for a in db.rows("SELECT environment FROM assets"):
        counts[a["environment"]] = counts.get(a["environment"], 0) + 1
    return {"items": policies, "environmentAssets": counts, "hitlEnabled": policy_engine.hitl_enabled(),
            "hitlEnvDefault": os.getenv("PATCHPILOT_HITL", "0").strip().lower() in {"1", "true", "yes", "on"}}


@app.put("/api/policies/{policy_id}")
def update_policy(policy_id: str, body: PolicyUpdate):
    existing = db.one("SELECT * FROM policies WHERE id=?", (policy_id,))
    if not existing:
        raise HTTPException(404, "Policy not found.")
    data = body.model_dump(exclude_none=True)
    actor = data.pop("actor", "admin") or "admin"
    data.pop("resetEstate", None)
    if not data:
        raise HTTPException(422, "No policy fields supplied.")
    bool_fields = {"require_approval_on_reboot", "reboot_allowed", "canary_enabled", "enforce_window", "auto_rollback", "allow_mitigation", "active"}
    changes: dict[str, Any] = {}
    sets, vals = [], []
    for key, value in data.items():
        coerced: Any = int(value) if key in bool_fields else value
        if key in bool_fields and isinstance(value, bool):
            coerced = int(value)
        if existing.get(key) == coerced:
            continue
        changes[key] = {"from": existing.get(key), "to": coerced}
        sets.append(f"{key}=?")
        vals.append(coerced)
    if not sets:
        return {"item": existing, "changed": {}}
    sets.append("updated_at=?")
    vals.append(db.now_iso())
    vals.append(policy_id)
    with db.locked_session() as conn:
        conn.execute(f"UPDATE policies SET {', '.join(sets)} WHERE id=?", vals)
        db.log_event(conn, "policy", policy_id, actor, "policy.updated", changes)
    return {"item": db.one("SELECT * FROM policies WHERE id=?", (policy_id,)), "changed": changes}


# --------------------------------------------------------------------------- settings (zero-HITL / autopilot)
@app.get("/api/settings")
def get_settings():
    return {
        "hitlEnabled": policy_engine.hitl_enabled(),
        "autopilot": orchestrator.autopilot_enabled(),
        "hitlEnvDefault": os.getenv("PATCHPILOT_HITL", "0").strip().lower() in {"1", "true", "yes", "on"},
        "autopilotEnvDefault": os.getenv("PATCHPILOT_AUTOPILOT", "1") != "0",
        "autopilotIntervalSeconds": config.AUTOPILOT_INTERVAL_SECONDS,
        "mode": "zero-HITL — fully automatic" if not policy_engine.hitl_enabled() else "human approval gate enabled",
    }


@app.post("/api/settings")
def update_settings(body: SettingsUpdate):
    result: dict[str, Any] = {}
    if body.hitlEnabled is not None:
        result.update(orchestrator.set_hitl_enabled(body.hitlEnabled, actor=body.actor or "admin"))
    if body.autopilot is not None:
        result["autopilot"] = orchestrator.set_autopilot(body.autopilot)
    result["hitlEnabled"] = policy_engine.hitl_enabled()
    result["autopilot"] = orchestrator.autopilot_enabled()
    result["mode"] = "zero-HITL — fully automatic" if not policy_engine.hitl_enabled() else "human approval gate enabled"
    return result


# --------------------------------------------------------------------------- approvals
@app.get("/api/approvals")
def list_approvals(status: str | None = None):
    hitl = policy_engine.hitl_enabled()
    clauses, params = [], []
    if status:
        clauses.append("ap.status=?")
        params.append(status)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.rows(
        f"""SELECT ap.*, f.cve, f.package, f.priority, f.status AS finding_status, a.hostname, a.environment, f.risk_score AS current_risk
            FROM approvals ap JOIN findings f ON f.id=ap.finding_id LEFT JOIN assets a ON a.id=f.asset_id
            {where} ORDER BY (ap.status='pending') DESC, ap.created_at DESC""", params)
    return {"items": rows, "count": len(rows), "pending": sum(1 for r in rows if r["status"] == "pending"), "hitlEnabled": hitl,
            "mode": "zero-HITL — fully automatic (no human approvals)" if not hitl else "human approval gate enabled"}


@app.post("/api/approvals/{approval_id}/approve")
def approve_approval(approval_id: str, body: Decision | None = None):
    actor = (body.actor if body else None) or "analyst"
    result = orchestrator.decide_approval(approval_id, True, actor=actor)
    if "error" in result:
        raise HTTPException(409 if "already" in result["error"] else 404, result["error"])
    return result


@app.post("/api/approvals/{approval_id}/reject")
def reject_approval(approval_id: str, body: Decision | None = None):
    actor = (body.actor if body else None) or "analyst"
    result = orchestrator.decide_approval(approval_id, False, actor=actor)
    if "error" in result:
        raise HTTPException(409 if "already" in result["error"] else 404, result["error"])
    return result


# --------------------------------------------------------------------------- autopilot
@app.get("/api/autopilot")
def get_autopilot():
    return {"enabled": orchestrator.autopilot_enabled(), "intervalSeconds": config.AUTOPILOT_INTERVAL_SECONDS, "activeRunId": orchestrator.active_run_id}


@app.post("/api/autopilot")
def set_autopilot(body: AutopilotToggle):
    enabled = orchestrator.set_autopilot(body.enabled)
    return {"enabled": enabled, "intervalSeconds": config.AUTOPILOT_INTERVAL_SECONDS, "activeRunId": orchestrator.active_run_id}


# --------------------------------------------------------------------------- estate views
@app.get("/api/patches")
def list_patches():
    return report.patch_catalog()


@app.get("/api/assets")
def list_assets():
    assets = db.rows("SELECT * FROM assets ORDER BY id")
    rows = report.enriched_findings()
    out = []
    for a in assets:
        rel = [r for r in rows if r["asset_id"] == a["id"]]
        open_rel = [r for r in rel if r["status"] in report.OPEN_STATUSES]
        out.append({**{k: a.get(k) for k in ("id", "hostname", "ip", "os", "os_family", "os_version", "package_manager", "environment", "criticality", "business_unit", "owner", "exposure", "source", "application_id", "last_seen")},
                    "tags": _json(a.get("tags"), []),
                    "findings": len(rel), "open": len(open_rel),
                    "maxRisk": max((float(r["risk_score"] or 0) for r in open_rel), default=0.0),
                    "highestPriority": min((r["priority"] for r in open_rel), default=None),
                    "verified": sum(1 for r in rel if r["status"] in report.CLOSED_OK),
                    "kev": sum(1 for r in rel if r.get("kev") and r["status"] in report.OPEN_STATUSES),
                    "compliancePct": round(sum(1 for r in rel if r["status"] in report.CLOSED_OK) / len(rel) * 100, 1) if rel else 100.0})
    return {"items": out, "count": len(out)}


@app.get("/api/compliance")
def get_compliance():
    return report.compliance()


@app.get("/api/reports/executive")
def executive():
    try:
        return report.executive_report()
    except llm.LLMError as exc:
        raise HTTPException(503 if exc.kind == "not_configured" else 502, detail=str(exc))


# --------------------------------------------------------------------------- audit
@app.get("/api/audit/verify")
def audit_verify():
    valid, count, error = db.verify_audit_chain()
    return {"valid": valid, "events": count, "error": error, "verifiedAt": db.now_iso()}


@app.get("/api/audit/export")
def audit_export(format: str = "jsonl"):
    rows = db.rows("SELECT * FROM events ORDER BY id ASC")
    if format == "text":
        lines = [f"#{r['id']} {r['ts']} [{r['entity_type']}:{r['entity_id'] or '-'}] {r['actor']} :: {r['action']} :: {r['detail']} :: {r['hash'][:16]}" for r in rows]
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; charset=utf-8")
    lines = [json.dumps(_event_out(r), ensure_ascii=False) for r in rows]
    valid, count, error = db.verify_audit_chain()
    return PlainTextResponse("\n".join(lines) + "\n", media_type="application/x-ndjson",
                             headers={"X-Audit-Chain-Valid": str(valid).lower(), "X-Audit-Events": str(count)})


@app.get("/api/audit/stats")
def audit_stats():
    total = db.one("SELECT COUNT(*) AS n FROM events")["n"]
    by_entity = db.rows("SELECT entity_type, COUNT(*) AS n FROM events GROUP BY entity_type ORDER BY n DESC")
    actions = db.rows("SELECT action, COUNT(*) AS n FROM events GROUP BY action ORDER BY n DESC LIMIT 20")
    valid, count, error = db.verify_audit_chain()
    return {"events": total, "byEntity": by_entity, "actions": actions, "chain": {"valid": valid, "count": count, "error": error}}


# --------------------------------------------------------------------------- integrations & ingestion
@app.get("/api/integrations")
def integrations():
    ais = collector.aisocbench_status()
    agentic = collector.agentic_soc_status()
    snapshot = _json((db.one("SELECT value FROM meta WHERE key='agentic_soc_snapshot'") or {}).get("value"), None)
    tinfo = remote.target_summary()
    tx_mode = remote.execution_mode()
    items = [
        {"id": "transport", "name": "Execution transport (real patching)", "category": "Remediation",
         "status": "real" if tx_mode == "real" else "simulated", "mode": tinfo["description"],
         "capabilities": ["SSH · apt / dnf / yum / apk", "WinRM · Windows Update KBs", "Real verification & downgrade/uninstall rollback", "No automatic reboot", "Simulated sandbox for unconfigured demo assets"],
         "endpoint": "GET /api/transport",
         "note": f"Targets file: {tinfo['targetsFile']} ({len(tinfo['targets'])} configured) · PATCHPILOT_TRANSPORT={tinfo['mode']} · probe with scripts/check_targets.py."},
        {"id": "crowdstrike-mcp", "name": "CrowdStrike Falcon MCP", "category": "EDR / exposure telemetry", "status": "simulated",
         "mode": "simulated data provider", "capabilities": ["Exposure / Spotlight findings", "Host context", "Firewall / prevention posture read", "Simulated RTR response (lab)"],
         "endpoint": "(simulated · Falcon MCP read-only surface)", "note": "Seeded demo findings mirror Falcon Spotlight fields; connect a real MCP client in the transport adapter."},
        {"id": "scanners", "name": "Vulnerability scanners", "category": "Ingestion", "status": "available",
         "mode": "normalisers ready", "capabilities": ["CrowdStrike Spotlight", "Rapid7 InsightVM", "Tenable / Nessus", "Trivy JSON (FixedVersion → patch intel)", "Generic JSON"],
         "endpoint": "POST /api/ingest/scanner", "note": "Normalises scanner payloads into findings, correlates CVE intelligence and re-scores. Optional X-Ingest-Token when PATCHPILOT_INGEST_TOKEN is set."},
        {"id": "webhook", "name": "Webhook / scheduler ingestion", "category": "Ingestion", "status": "available",
         "mode": "pull + push", "capabilities": ["POST /api/ingest/scanner", "POST /api/lab/ingest-demo", "POST /api/pull/aisocbench", "POST /api/pull/agentic-soc"],
         "endpoint": "/api/ingest/scanner", "note": "Any scanner or upstream system can push normalised findings."},
        {"id": "aisocbench", "name": "aisocbench-main (read-only)", "category": "Neighbour solution",
         "status": "connected" if ais.get("connected") else "disconnected", "mode": "read-only SQLite + REST",
         "capabilities": ["application_assets registry (application scope, criticality)", "cases / evidence counts", "OpenAPI inspection"],
         "endpoint": ais.get("api"), "note": f"DB: {ais.get('db')}", "detail": ais},
        {"id": "agentic-soc", "name": "Agentic_SOC-main (read-only)", "category": "Neighbour solution",
         "status": "connected" if agentic.get("connected") else "disconnected", "mode": "read-only REST",
         "capabilities": ["/api/meta (model mode)", "/api/cases (alert triage outcomes)"],
         "endpoint": agentic.get("api"), "note": "Case/alert outcomes are mirrored into the audit trail; nothing is written back.", "detail": agentic},
        {"id": "autopilot", "name": "Autopilot scheduler", "category": "Autonomy", "status": "enabled" if orchestrator.autopilot_enabled() else "idle",
         "mode": "continuous decision reassessment", "capabilities": ["Polls for un-decided findings", "Triggers orchestrator runs", "Respects active policy"],
         "endpoint": f"every {config.AUTOPILOT_INTERVAL_SECONDS:.0f}s", "note": "Toggle in the console header or via POST /api/autopilot."},
        {"id": "policy-engine", "name": "Policy decision engine", "category": "Governance", "status": "active",
         "mode": "deterministic", "capabilities": ["Environment policies", "Risk thresholds", "Reboot authorisation", "Maintenance windows", "Retry / rollback limits"],
         "endpoint": "/api/policies", "note": "No model decides authorisation."},
        {"id": "llm", "name": "LLM agents (prioritisation, orchestration, narrative)", "category": "AI",
         "status": "live" if llm.status()["configured"] else "not configured",
         "mode": llm.status()["label"],
         "capabilities": ["LLM risk-scout prioritisation (LLM decides final priority)", "LLM orchestration planning (order, focus reviews, waves)",
                          "LLM threat-intel focus review", "LLM analyst finding briefs", "LLM executive report narrative"],
         "endpoint": llm.status()["endpoint"] or "(not configured)",
         "note": "Prioritisation, orchestration planning, threat-intel focus reviews and narratives are produced by a live LLM only - there is no mock or deterministic fallback, and a run fails closed when the LLM is unavailable. By default PatchPilot uses the shared aisocbench LLM config in the repo .env: SOC_AI_PROVIDER / SOC_AI_MODEL / SOC_AI_BASE_URL / OPENAI_API_KEY (OpenAI-compatible), SOC_OLLAMA_URL (Ollama), or Vertex AI service-account credentials (SOC_AI_PROVIDER=vertex + GOOGLE_APPLICATION_CREDENTIALS, project and location). PATCHPILOT_LLM_* remain optional overrides. The deterministic policy engine remains the authorisation boundary."},
    ]
    return {"items": items, "neighbours": {"aisocbench": ais, "agenticSoc": agentic, "snapshot": snapshot}, "generatedAt": db.now_iso()}


@app.get("/api/transport")
def get_transport():
    """Real-transport configuration summary (never exposes secrets)."""
    return remote.target_summary()


def _script_download(name: str, media: str) -> PlainTextResponse:
    path = config.ROOT / "scripts" / name
    if not path.is_file():
        raise HTTPException(404, f"{name} not found on the server.")
    return PlainTextResponse(path.read_text(encoding="utf-8"), media_type=media,
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.get("/api/scripts/trivy_push.py")
@app.get("/trivy_push.py")
def download_trivy_push():
    return _script_download("trivy_push.py", "text/x-python; charset=utf-8")


@app.get("/api/scripts/linux_setup.sh")
@app.get("/linux_setup.sh")
def download_linux_setup():
    return _script_download("linux_setup.sh", "text/x-shellscript; charset=utf-8")


@app.get("/api/scripts/add_linux_target.ps1")
@app.get("/add_linux_target.ps1")
def download_add_linux_target():
    return _script_download("add_linux_target.ps1", "text/plain; charset=utf-8")


@app.post("/api/pull/aisocbench")
def pull_aisocbench():
    return collector.pull_aisocbench()


@app.post("/api/pull/agentic-soc")
def pull_agentic_soc():
    return collector.pull_agentic_soc()


def _check_ingest_token(request: Request) -> None:
    expected = os.getenv("PATCHPILOT_INGEST_TOKEN", "").strip()
    if not expected:
        return
    supplied = (request.headers.get("x-ingest-token") or "").strip()
    auth = request.headers.get("authorization") or ""
    if not supplied and auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(401, "Invalid or missing ingest token (send X-Ingest-Token or Authorization: Bearer <token>).")


def _parse_auto_upload(body: Any) -> tuple[Any, str | None, str, dict[str, Any] | None]:
    """Accept either the raw JSON document or {filename?, actor?, asset?, data} wrapper."""
    if isinstance(body, dict) and "data" in body and set(body.keys()) <= {"data", "filename", "actor", "asset"}:
        asset = body.get("asset") if isinstance(body.get("asset"), dict) else None
        return body["data"], body.get("filename"), body.get("actor") or "upload", asset
    return body, None, "upload", None


def _auto_ingest_response(doc: Any, filename: str | None, actor: str, asset: dict[str, Any] | None) -> dict[str, Any]:
    try:
        summary = collector.ingest_auto(doc, filename=filename, actor=actor, asset=asset)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if not summary.get("received"):
        raise HTTPException(422, collector.SUPPORTED_UPLOAD_HINT)
    return {"ok": True, "summary": summary}


@app.post("/api/ingest/scanner")
def ingest_scanner(body: ScannerIngest, request: Request):
    _check_ingest_token(request)
    summary = collector.ingest_scanner(body.source, body.payload, actor=body.actor or "ingest")
    return {"ok": True, "summary": summary}


@app.post("/api/ingest/auto")
async def ingest_auto(request: Request):
    """Upload-style ingestion with automatic shape detection (Trivy / Tenable / Rapid7 / Falcon / generic)."""
    _check_ingest_token(request)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body.")
    doc, filename, actor, asset = _parse_auto_upload(body)
    return _auto_ingest_response(doc, filename or request.query_params.get("filename"), actor or "upload", asset)


@app.post("/api/lab/ingest-json")
async def lab_ingest_json(request: Request):
    """Demo JSON upload used by the Patch Management console page (no token; lab endpoint)."""
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body.")
    doc, filename, actor, asset = _parse_auto_upload(body)
    return _auto_ingest_response(doc, filename, actor or "console-upload", asset)


@app.post("/api/lab/ingest-demo")
def lab_ingest_demo(body: LabIngest | None = None):
    source = (body.source if body else "tenable") or "tenable"
    if source == "rapid7":
        payload = adapters.demo_rapid7_payload()
    elif source == "trivy":
        payload = adapters.demo_trivy_payload()
    else:
        payload = adapters.demo_tenable_payload()
    summary = collector.ingest_scanner(source, payload, actor=(body.actor if body else "ingest"))
    return {"ok": True, "summary": summary}


@app.post("/api/lab/rce/execute")
def lab_rce(body: LabRce | None = None):
    body = body or LabRce()
    asset = db.one("SELECT * FROM assets WHERE lower(hostname)=lower(?)", (body.hostname,))
    if not asset:
        raise HTTPException(404, "Asset not found.")
    params: list[Any] = [asset["id"]]
    sql = "SELECT * FROM findings WHERE asset_id=?"
    if body.cve:
        sql += " AND cve=?"
        params.append(body.cve.upper())
    sql += " ORDER BY CASE WHEN status IN ('open','remediating','awaiting_approval','deferred') THEN 0 ELSE 1 END, risk_score DESC LIMIT 1"
    finding = db.one(sql, params)
    if not finding:
        return {"ok": False, "verdict": "no_matching_finding", "hostname": asset["hostname"], "cve": body.cve,
                "message": "No finding matches this host/CVE; nothing to demonstrate."}
    ts = db.now_iso()
    detail = {"origin": "CrowdStrike Falcon RTR (simulated)", "hostname": asset["hostname"], "cve": finding["cve"],
              "package": finding["package"], "command": body.command, "verdict": "blocked", "prevented": True,
              "policy": "lab-simulation (no real endpoint contacted)", "note": "Simulated containment event mirroring the existing sensor prevention policy."}
    db.event("finding", finding["id"], body.actor or "crowdstrike-rtr (simulated)", "lab.rce.blocked", detail)
    return {"ok": True, "verdict": "blocked", "prevents": True, "findingId": finding["id"], "cve": finding["cve"],
            "package": finding["package"], "hostname": asset["hostname"], "command": body.command, "ts": ts, **detail}


@app.post("/api/lab/reset")
def lab_reset():
    seed.reset()
    db.event("system", "estate", "system", "lab.reset",
             {"note": "demo estate reseeded; policies verified, runs/agents/events history cleared",
              "hitl_enabled": policy_engine.hitl_enabled(), "autopilot": orchestrator.autopilot_enabled()})
    return {"ok": True, "seeded": True, "hitlEnabled": policy_engine.hitl_enabled(), "autopilot": orchestrator.autopilot_enabled(),
            "note": "With autopilot enabled, the fresh estate is remediated automatically within seconds."}


# --------------------------------------------------------------------------- static dashboard (built)
_DIST = config.ROOT / "frontend" / "dist"
if _DIST.is_dir():
    app.mount("/", StaticFiles(directory=str(_DIST), html=True), name="console")
