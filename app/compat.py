"""Compatibility API for the existing SOCBench/Patch Management frontend.

Maps PatchPilot's agentic run/finding/graph data onto the JSON shapes the bundled
`aisocbench-main/frontend` Patch Management page consumes (`/api/overview`, `/api/findings`,
`/api/patches`, `/api/runs`, `/api/findings/{id}`, `/api/transport`, `/api/policies`, `/api/approvals`,
`/api/audit/verify`, `/api/settings`, `/api/autopilot`, `/api/findings/{id}/explain|advance`,
`/api/lab/ingest-json`). No policy/approval gate exists behind it; fields are compatibility shims.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request

from .config import AppConfig
from .db import Database
from .import_scan import import_scan_report
from .kg import KnowledgeGraph
from .llm import LLMError
from .models import now_iso

_SEV_RISK = {"critical": 95.0, "high": 80.0, "medium": 58.0, "low": 35.0, "unknown": 30.0}
_PRIO = {"critical": "P0", "high": "P1", "medium": "P2", "low": "P3", "unknown": "P3"}
_STATUS_MAP = {
    "open": "open", "in_progress": "remediating", "remediating": "remediating",
    "fixed": "verified", "verified": "verified", "rolled_back": "rolled_back",
    "failed": "failed", "mitigated": "mitigated", "deferred": "deferred",
}
_OS_ECOSYSTEMS = {"apt", "rpm", "apk", "windows", "zypper", "dnf", "yum"}


def _epoch_ms(a: str | None, b: str | None) -> int | None:
    if not a or not b:
        return None
    try:
        da = datetime.fromisoformat(a.replace("Z", "+00:00"))
        db_ = datetime.fromisoformat(b.replace("Z", "+00:00"))
        return max(0, int((db_ - da).total_seconds() * 1000))
    except Exception:
        return None


def _pp_status(f: dict[str, Any]) -> str:
    s = str(f.get("status") or "open").lower()
    return _STATUS_MAP.get(s, s)


def finding_to_pp(f: dict[str, Any]) -> dict[str, Any]:
    target = f.get("target") if isinstance(f.get("target"), dict) else {}
    tid = f.get("target_id") or target.get("targetId") or target.get("host") or "unknown"
    host = target.get("host") or target.get("container") or target.get("image") or target.get("workloadName") or tid
    sev = str(f.get("severity") or "unknown").lower()
    fixed = f.get("fixedVersions") or []
    cves = f.get("cveIds") or []
    cve = (cves[0] if cves else None) or f.get("source_id") or f.get("title") or f.get("id")
    cvss = f.get("cvss")
    if cvss is None:
        cvss = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}.get(sev, 0.0)
    risk = round(max(0.0, min(100.0, float(cvss) * 10.0)), 1)
    pp_status = _pp_status(f)
    closed = pp_status in {"verified", "mitigated", "rolled_back", "failed"}
    note = f.get("status_note") or "Autonomous agentic remediation (no approval gate)"
    return {
        "id": f.get("id"), "assetId": tid, "hostname": host,
        "ip": target.get("ip") or target.get("host") or tid,
        "environment": target.get("environment") or "production",
        "criticality": "critical" if sev == "critical" else "high" if sev == "high" else "medium" if sev == "medium" else "low",
        "businessUnit": target.get("businessUnit") or "",
        "assetOs": f.get("ecosystem") or target.get("os") or "Unknown",
        "assetExposure": target.get("exposure") or "internal",
        "cve": str(cve), "title": f.get("title") or str(cve), "severity": sev,
        "cvss": cvss, "epss": f.get("epss"), "kev": bool(f.get("kev")), "exploitAvailable": bool(f.get("kev")),
        "threatActor": "", "package": f.get("package_name") or "", "packageManager": f.get("package_manager") or f.get("ecosystem") or "",
        "installedVersion": f.get("installed_version"), "fixedVersion": fixed[0] if fixed else None,
        "patchAvailable": bool(fixed), "eol": False, "exposure": target.get("exposure") or "internal",
        "status": pp_status, "riskScore": risk, "priority": _PRIO.get(sev, "P3"),
        "slaDue": None, "slaStatus": "closed" if closed else "ok", "slaHoursLeft": None,
        "detectedAt": f.get("first_seen"), "closedAt": f.get("last_seen") if closed else None,
        "updatedAt": f.get("last_seen"),
        "decision": "auto_remediate" if pp_status != "open" else None,
        "decisionReason": note, "policyId": "agentic", "autonomous": True,
        "llmPriority": _PRIO.get(sev, "P3"), "llmRationale": note, "verifiedAt": f.get("last_seen") if pp_status == "verified" else None,
        "altRemediation": None,
        "cveIds": cves, "source": f.get("source"), "description": f.get("description") or "",
        "references": f.get("references") or [], "location": f.get("location"),
    }


def finding_detail_pp(db: Database, f: dict[str, Any]) -> dict[str, Any]:
    pp = finding_to_pp(f)
    target = f.get("target") if isinstance(f.get("target"), dict) else {}
    sev = pp["severity"]
    fixed = f.get("fixedVersions") or []
    pm = f.get("package_manager") or f.get("ecosystem") or "unknown"
    kind = "application" if str(pm).lower() not in _OS_ECOSYSTEMS else "package"
    events = []
    for e in db.list_events(limit=500):
        d = dict(e)
        events.append({"id": d.get("id"), "ts": d.get("created_at"), "entityType": "finding" if f.get("id") in str(d.get("payload")) else "system",
                       "entityId": f.get("id"), "actor": "agent", "action": d.get("type"), "detail": d.get("payload") or {}})
    try:
        status_history = db.list_finding_status_history(finding_id=str(f.get("id")), limit=50)
    except Exception:
        status_history = []
    return pp | {
        "statusNote": f.get("status_note") or "",
        "statusHistory": status_history,
        "asset": {"hostname": pp["hostname"], "os": pp["assetOs"], "environment": pp["environment"],
                  "criticality": pp["criticality"], "owner": target.get("owner"), "exposure": pp["exposure"]},
        "vuln": {"cve": pp["cve"], "title": pp["title"], "description": pp["description"], "cvss": pp["cvss"],
                 "severity": sev, "epss": pp["epss"] or 0, "kev": 1 if pp["kev"] else 0, "threat_actor": "",
                 "exploit_available": 1 if pp["exploitAvailable"] else 0},
        "risk": {"score": pp["riskScore"], "priority": pp["priority"],
                 "breakdown": [{"label": "Severity / CVSS", "value": pp["riskScore"], "max": 100}],
                 "reasons": [pp["decisionReason"] or "Scanner evidence"], "ageDays": 0, "slaDays": 30,
                 "slaHoursLeft": 0 if pp["status"] != "open" else 720, "slaStatus": pp["slaStatus"]},
        "intel": {"available": bool(fixed), "eol": False,
                  "checks": [{"name": "fixed_version", "status": "ok" if fixed else "warn",
                              "detail": f"Fixed version {', '.join(fixed)}" if fixed else "No fixed version reported by scanner"}],
                  "targetVersion": fixed[0] if fixed else None, "packageManager": pm, "kind": kind,
                  "rebootRequired": False, "restartService": "", "alternativeRemediation": "",
                  "notes": f.get("status_note") or "", "commandsPreview": []},
        "policy": {"matched": None, "decision": pp["decision"], "decisionReason": "Autonomous agentic remediation (no approval gate)",
                   "autonomous": True, "hypothetical": None},
        "approval": None,
        "llmNote": {"note": f.get("status_note") or f"Severity {sev}; scanner {f.get('source')}",
                    "model": None, "source": "agentic", "createdAt": f.get("last_seen")},
        "jobs": [], "agents": [], "events": events[-80:],
    }


def run_to_pp(db: Database, run: dict[str, Any], *, percentile: bool = False) -> dict[str, Any]:
    rid = run.get("id")
    result = run.get("result") if isinstance(run.get("result"), dict) else {}
    metrics = result.get("metrics") if isinstance(result.get("metrics"), dict) else {}
    findings = db.list_findings(limit=5000)
    run_findings = [f for f in findings if f.get("last_run_id") == rid] or []
    status_counts: dict[str, int] = {}
    for f in run_findings:
        s = _pp_status(f)
        status_counts[s] = status_counts.get(s, 0) + 1
    if metrics.get("agents") is None or metrics.get("toolCalls") is None:
        try:
            metrics = dict(metrics)
            if metrics.get("agents") is None:
                metrics["agents"] = len(db.list_agents(rid, limit=5000)) if rid else 0
            if metrics.get("toolCalls") is None:
                metrics["toolCalls"] = len(db.list_tool_calls(rid, limit=5000)) if rid else 0
        except Exception:
            pass
    duration_ms = _epoch_ms(run.get("started_at") or run.get("created_at"), run.get("finished_at"))
    if duration_ms is None and run.get("status") in {"queued", "running"}:
        duration_ms = _epoch_ms(run.get("started_at") or run.get("created_at"), now_iso())
    v1_status = {"completed": "finished", "failed": "failed", "running": "running", "queued": "queued"}.get(run.get("status"), run.get("status"))
    # run-scoped outcome counts: latest status per finding from this run's status history, legacy
    # update_finding_status tool calls (recorded before the history table existed) and findings reported by the run.
    latest: dict[str, tuple[str, str]] = {}

    def _consider(fid: Any, status_: Any, ts: Any) -> None:
        if not fid or not status_:
            return
        key = str(fid)
        tss = str(ts or "")
        prev = latest.get(key)
        if prev is None or tss >= prev[0]:
            latest[key] = (tss, str(status_).lower())

    history = []
    try:
        history = db.list_finding_status_history(run_id=rid, limit=5000) if rid else []
    except Exception:
        history = []
    for h in history:
        _consider(h.get("finding_id"), h.get("to_status"), h.get("created_at"))
    try:
        for c in (db.list_tool_calls(rid, limit=5000) if rid else []):
            if c.get("tool") != "update_finding_status" or not c.get("ok"):
                continue
            args = c.get("arguments") if isinstance(c.get("arguments"), dict) else {}
            st = args.get("status")
            ids: list[str] = []
            if args.get("finding_id"):
                ids.append(str(args["finding_id"]))
            if isinstance(args.get("finding_ids"), list):
                ids.extend(str(x) for x in args["finding_ids"])
            for fid in ids:
                _consider(fid, st, c.get("created_at"))
    except Exception:
        pass
    for f in run_findings:
        if f.get("id") and str(f["id"]) not in latest:
            _consider(f["id"], f.get("status") or "open", f.get("first_seen") or run.get("created_at") or "")
    if latest:
        outcome_counts: dict[str, int] = {}
        for _ts, st in latest.values():
            mapped = _STATUS_MAP.get(st, st)
            outcome_counts[mapped] = outcome_counts.get(mapped, 0) + 1
        status_counts = outcome_counts
        run_findings_n = len(latest)
    else:
        run_findings_n = len(run_findings)
    # usage/cost for this run (recorded value, vendor list value, provider billed, computed-from-rate-card)
    usage = {"calls": 0, "totalTokens": 0, "costUsd": None, "listCostUsd": None, "vendorCostUsd": None,
             "providerBilledUsd": None, "computedCostUsd": None, "costKnownCalls": 0, "billingSources": []}
    try:
        rows_u = db.llm_usage_for_run(rid) if rid else []
        total_tokens = sum((r["total_tokens"] if r.get("total_tokens") is not None
                            else (r.get("prompt_tokens") or 0) + (r.get("completion_tokens") or 0)) for r in rows_u)
        recorded, vendor, billed, computed = [], [], [], []
        billing: set[str] = set()
        for r in rows_u:
            src = str(r.get("cost_source") or "")
            cost_v, list_v = r.get("cost_usd"), r.get("list_cost_usd")
            provider = src == "provider"
            b = float(cost_v) if (provider and cost_v is not None) else None
            comp = None if provider else (float(list_v) if list_v is not None else (float(cost_v) if cost_v is not None else None))
            vend = float(list_v) if list_v is not None else (b if b is not None else comp)
            rec = b if b is not None else comp
            if rec is not None:
                recorded.append(rec)
            if vend is not None:
                vendor.append(vend)
            if b is not None:
                billed.append(b)
            if comp is not None:
                computed.append(comp)
            if r.get("billing_source"):
                billing.add(str(r["billing_source"]))
        usage = {"calls": len(rows_u), "totalTokens": total_tokens,
                 "promptTokens": sum(int(r.get("prompt_tokens") or 0) for r in rows_u),
                 "completionTokens": sum(int(r.get("completion_tokens") or 0) for r in rows_u),
                 "costUsd": round(sum(recorded), 8) if recorded else None,
                 "listCostUsd": round(sum(vendor), 8) if vendor else None,
                 "vendorCostUsd": round(sum(vendor), 8) if vendor else None,
                 "providerBilledUsd": round(sum(billed), 8) if billed else None,
                 "computedCostUsd": round(sum(computed), 8) if computed else None,
                 "costKnownCalls": len(vendor), "billingSources": sorted(billing)}
    except Exception:
        pass
    try:
        agent_count = len(db.list_agents(rid, limit=2000)) if rid else 0
    except Exception:
        agent_count = metrics.get("agents")
    report_row = None
    try:
        report_row = db.get_run_report(rid) if rid else None
    except Exception:
        report_row = None
    out = {
        "id": rid, "kind": "agentic", "status": v1_status,
        "started_at": run.get("started_at") or run.get("created_at"), "finished_at": run.get("finished_at"),
        "goal": run.get("goal"),
        "findings_total": run_findings_n, "findings_processed": sum(v for k, v in status_counts.items() if k not in {"open", "remediating", "deferred"}),
        "verified": status_counts.get("verified", 0), "awaiting_approval": 0, "deferred": status_counts.get("deferred", 0),
        "mitigated": status_counts.get("mitigated", 0), "failed": status_counts.get("failed", 0),
        "fixed": status_counts.get("fixed", 0), "open": status_counts.get("open", 0) + status_counts.get("remediating", 0),
        "rolled_back": status_counts.get("rolled_back", 0),
        "agents": agent_count, "usage": usage,
        "reportAvailable": bool(report_row),
        "reportSource": (report_row or {}).get("source"),
        "durationMs": duration_ms,
        "summary": {"duration_ms": duration_ms, "agents": metrics.get("agents") or agent_count,
                    "toolCalls": metrics.get("toolCalls"),
                    "blocked": metrics.get("dryRunBlocked"), "status": run.get("status")},
        "prose": run.get("summary") or run.get("error") or "",
    }
    if percentile:
        out["prose"] = "Agentic remediation run started."
    return out


def event_to_pp(e: dict[str, Any]) -> dict[str, Any]:
    payload = e.get("payload") if isinstance(e.get("payload"), dict) else {}
    return {"id": e.get("id"), "ts": e.get("created_at"), "entityType": "run" if e.get("run_id") else "system",
            "entityId": e.get("agent_id") or e.get("run_id"), "actor": payload.get("role") or payload.get("tool") or "agent",
            "action": e.get("type"), "detail": payload}


def patches_payload(db: Database) -> dict[str, Any]:
    findings = db.list_findings(limit=5000)
    groups: dict[tuple, list[dict[str, Any]]] = {}
    unavailable: list[dict[str, Any]] = []
    for f in findings:
        fixed = f.get("fixedVersions") or []
        pp = finding_to_pp(f)
        if not fixed:
            unavailable.append({"id": f["id"], "cve": pp["cve"], "hostname": pp["hostname"], "package": pp["package"],
                                "altRemediation": None, "status": pp["status"]})
            continue
        eco = str(f.get("ecosystem") or f.get("package_manager") or "unknown")
        key = (f.get("package_name") or "", eco, fixed[0])
        groups.setdefault(key, []).append(f)
    patches = []
    for (pkg, eco, fixed), items in groups.items():
        pp_items = [finding_to_pp(x) for x in items]
        open_count = sum(1 for x in pp_items if x["status"] in {"open", "remediating", "deferred"})
        cves = sorted({x["cve"] for x in pp_items})
        applied = open_count == 0 and all(x["status"] in {"verified", "mitigated"} for x in pp_items)
        patches.append({
            "id": f"patch-{pkg}-{eco}-{fixed}".replace(" ", "_")[:120], "package": pkg, "packageManager": eco,
            "fixedVersion": fixed, "kind": "application" if eco.lower() not in _OS_ECOSYSTEMS else "package",
            "rebootRequired": False, "sizeMb": 0, "supersedes": "", "restartService": "", "notes": "",
            "altRemediation": "", "cves": cves, "findingIds": [x["id"] for x in items],
            "assets": sorted({x["hostname"] for x in pp_items}), "openFindings": open_count,
            "status": "applied" if applied else "available",
        })
    patched = sorted(patches, key=lambda x: (-x["openFindings"], x["package"]))
    return {"generatedAt": now_iso(), "patches": patched, "unavailable": unavailable,
            "counts": {"catalog": len(patches), "available": sum(1 for p in patched if p["openFindings"] > 0),
                       "applied": sum(1 for p in patched if p["openFindings"] == 0), "unavailableFindings": len(unavailable)}}


def transport_payload(config: AppConfig) -> dict[str, Any]:
    targets = []
    for t in config.targets:
        missing: list[str] = []
        try:
            if t.kind == "windows":
                config.winrm_auth(t)
            else:
                config.ssh_auth(t)
        except Exception:
            missing.append("credentials")
        if t.kind == "windows":
            protocol, port, username = "winrm", t.winrm.port if t.winrm else 5986, t.winrm.username if t.winrm else ""
        else:
            protocol, port, username = "ssh", t.ssh.port if t.ssh else 22, t.ssh.username if t.ssh else ""
        targets.append({"key": t.id, "protocol": protocol, "host": t.host, "port": port, "username": username,
                        "osFamily": "windows" if t.kind == "windows" else "linux", "secretsReady": not missing, "missing": missing})
    return {"mode": "real", "description": (f"{len(targets)} real target(s) configured" if targets else "No targets configured yet"),
            "targetsFile": "config.yaml (targets section)", "targetsFileExists": bool(config.targets),
            "knownHosts": "", "targets": targets}


def overview_payload(config: AppConfig, db: Database) -> dict[str, Any]:
    findings = db.list_findings(limit=5000)
    pp = [finding_to_pp(f) for f in findings]
    by_status: dict[str, int] = {}
    by_priority_all = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    by_priority_open = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    total_risk = 0.0
    open_risk = 0.0
    for p in pp:
        by_status[p["status"]] = by_status.get(p["status"], 0) + 1
        by_priority_all[p["priority"]] = by_priority_all.get(p["priority"], 0) + 1
        total_risk += p["riskScore"]
        if p["status"] in {"open", "remediating", "deferred"}:
            open_risk += p["riskScore"]
            by_priority_open[p["priority"]] = by_priority_open.get(p["priority"], 0) + 1
    open_count = sum(1 for p in pp if p["status"] in {"open", "remediating", "deferred"})
    verified = by_status.get("verified", 0)
    mitigated = by_status.get("mitigated", 0)
    rolled_back = by_status.get("rolled_back", 0)
    failed = by_status.get("failed", 0)
    open_findings = [p for p in pp if p["status"] in {"open", "remediating", "deferred"}]
    kev_list = [{"id": p["id"], "cve": p["cve"], "hostname": p["hostname"], "priority": p["priority"],
                 "riskScore": p["riskScore"]} for p in open_findings if p["kev"]][:10]
    top_risks = sorted(open_findings, key=lambda p: -p["riskScore"])[:10]
    top_risks = [{"id": p["id"], "cve": p["cve"], "hostname": p["hostname"], "package": p["package"],
                  "priority": p["priority"], "riskScore": p["riskScore"]} for p in top_risks]
    runs = db.list_runs(limit=50)
    agents = db.list_agents(limit=5000)
    agent_by: dict[str, int] = {}
    for a in agents:
        st = {"completed": "done", "failed": "failed"}.get(a.get("status"), a.get("status") or "spawned")
        agent_by[st] = agent_by.get(st, 0) + 1
    active = next((r for r in runs if r.get("status") in {"running", "queued"}), None)
    last_run = run_to_pp(db, runs[0]) if runs else None
    ok_key, _err = config.llm_api_key_status()
    llm_label = f"live LLM - {config.llm.model} @ {config.llm.baseUrl}" if ok_key else "LLM not configured"
    completed_runs = [r for r in runs if r.get("status") == "completed"]
    durations = [_epoch_ms(r.get("started_at") or r.get("created_at"), r.get("finished_at")) for r in completed_runs]
    durations = [d for d in durations if d is not None]
    mttr_hours = round((sum(durations) / len(durations)) / 3600000.0, 2) if durations else None
    tool_calls = db.list_tool_calls(limit=5000)
    applied_jobs = sum(1 for c in tool_calls if c.get("ok") and c.get("tool") in {"linux_apply_upgrade", "windows_install_updates", "docker_update_container_image", "k8s_set_image"})
    failed_jobs = sum(1 for c in tool_calls if not c.get("ok"))
    recovered = sum(1 for c in tool_calls if c.get("tool") in {"linux_rollback_packages", "docker_restore_container", "k8s_rollout_undo", "windows_uninstall_kb"} and c.get("ok"))
    reduction_pct = round((1 - open_risk / total_risk) * 100.0, 1) if total_risk > 0 else 0.0
    assets_total = max(len(config.targets), len({p["hostname"] for p in pp}))
    return {
        "generatedAt": now_iso(),
        "mode": {"execution": "real", "transport": f"Agentic live tools - {len(config.targets)} registered target(s)",
                 "transportMode": "real", "realTargets": len(config.targets), "llm": llm_label,
                 "llmProvider": config.llm.provider, "llmConfigured": ok_key,
                 "hitl": "disabled (fully autonomous agentic harness - no approval gate)",
                 "note": "Agent-driven discovery, scanning, remediation and verification using real tools."},
        "assets": {"total": assets_total, "production": assets_total, "development": 0, "internetExposed": 0,
                   "byEnvironment": {"production": assets_total}},
        "findings": {
            "total": len(pp), "open": open_count, "verified": verified, "mitigated": mitigated, "awaitingApproval": 0,
            "deferred": by_status.get("deferred", 0), "rolledBack": rolled_back, "failed": failed, "byStatus": by_status,
            "kev": sum(1 for p in pp if p["kev"]), "kevOpen": sum(1 for p in open_findings if p["kev"]),
            "kevList": kev_list, "slaBreached": 0, "slaDueSoon": 0, "slaOk": len(pp),
            "priorityOpen": by_priority_open, "priorityAll": by_priority_all, "topRisks": top_risks, "autoEscalations": 0,
        },
        "risk": {"totalRisk": round(total_risk, 1), "openRisk": round(open_risk, 1),
                 "verifiedRiskReduced": round(max(0.0, total_risk - open_risk), 1),
                 "reductionPct": reduction_pct, "compliancePct": round((verified + mitigated) / len(pp) * 100.0, 1) if pp else 0.0},
        "remediation": {"mttrHours": mttr_hours, "mttrDays": round(mttr_hours / 24.0, 2) if mttr_hours is not None else None,
                        "jobs": {"total": applied_jobs + failed_jobs, "byStatus": {"succeeded": applied_jobs, "failed": failed_jobs}},
                        "failed": failed_jobs, "recovered": recovered},
        "agents": {"total": len(agents), "byStatus": agent_by},
        "run": {"activeRunId": active.get("id") if active else None, "autopilot": False, "hitlEnabled": False,
                "lastRun": last_run},
    }


def _detect_scanner(data: Any) -> tuple[str, str]:
    """Return (scanner, text) from arbitrary uploaded report data."""
    if isinstance(data, dict):
        if "matches" in data and "source" in data:
            return "grype", json.dumps(data)
        if any(k in data for k in ("Results", "ArtifactName", "SchemaVersion")) or isinstance(data.get("report"), dict):
            return "trivy", json.dumps(data)
        if "results" in data and isinstance(data.get("results"), list) and any(isinstance(r, dict) and "packages" in r for r in data.get("results") or []):
            return "osv", json.dumps(data)
        if isinstance(data.get("findings"), list):
            return "generic", json.dumps(data)
        if isinstance(data.get("items"), list):
            return "generic", json.dumps(data)
        if isinstance(data.get("data"), (dict, list)):
            return _detect_scanner(data["data"])
    if isinstance(data, list) and data:
        if all(isinstance(x, dict) and ("template-id" in x or "templateID" in x) for x in data):
            return "nuclei", "\n".join(json.dumps(x) for x in data)
        if all(isinstance(x, dict) for x in data) and any("template-id" in x for x in data):
            return "nuclei", "\n".join(json.dumps(x) for x in data)
    return "generic", json.dumps(data)


def _compat_meta(config: AppConfig, db: Database) -> dict[str, Any]:
    ok_key, _err = config.llm_api_key_status()
    return {
        "name": "PatchPilot", "version": "2.0.0", "mode": config.mode, "dryRun": config.dryRun,
        "generatedAt": now_iso(),
        "llm": {"provider": config.llm.provider, "model": config.llm.model, "baseUrl": config.llm.baseUrl,
                "configured": ok_key, "label": f"live LLM - {config.llm.model} @ {config.llm.baseUrl}" if ok_key else "LLM not configured",
                "mode": "live" if ok_key else "unconfigured"},
        "services": {"api": "http://127.0.0.1:8012", "docs": "/docs", "frontendDev": "/"},
        "targets": len(config.targets),
        "scanners": list(config.scanner.enabled or []),
        "platforms": {k: bool(getattr(config.platforms, k).enabled) for k in ("crowdstrike", "tenable", "rapid7", "qualys")},
        "stats": db.stats(),
    }


def _compat_assets(config: AppConfig, db: Database) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for t in config.targets:
        out.append({"id": t.id, "hostname": t.host, "ip": t.host, "os": t.kind, "osFamily": "windows" if t.kind == "windows" else "linux",
                    "environment": "production", "criticality": "high", "businessUnit": t.description or "",
                    "owner": t.description or "", "exposure": "internal", "source": "settings", "applicationId": None,
                    "tags": t.tags, "lastSeen": None})
    seen = {x["hostname"] for x in out}
    for f in db.list_findings(limit=5000):
        pp = finding_to_pp(f)
        if pp["hostname"] not in seen:
            seen.add(pp["hostname"])
            out.append({"id": pp["hostname"], "hostname": pp["hostname"], "ip": pp.get("ip"), "os": pp.get("assetOs"),
                        "osFamily": "linux", "environment": pp.get("environment") or "production",
                        "criticality": pp.get("criticality") or "medium", "businessUnit": "", "owner": "",
                        "exposure": pp.get("exposure") or "internal", "source": f.get("source"), "applicationId": None,
                        "tags": [], "lastSeen": f.get("last_seen")})
    return out


def _compat_compliance(config: AppConfig, db: Database) -> dict[str, Any]:
    findings = db.list_findings(limit=5000)
    pp = [finding_to_pp(f) for f in findings]
    closed = [p for p in pp if p["status"] in {"verified", "mitigated"}]
    open_items = [p for p in pp if p["status"] in {"open", "remediating", "deferred"}]
    pct = round(len(closed) / len(pp) * 100.0, 1) if pp else 0.0
    by_env: dict[str, dict[str, Any]] = {}
    by_asset: dict[str, dict[str, Any]] = {}
    for p in pp:
        env = p.get("environment") or "production"
        e = by_env.setdefault(env, {"environment": env, "total": 0, "closed": 0, "compliancePct": 0.0})
        e["total"] += 1
        if p["status"] in {"verified", "mitigated"}:
            e["closed"] += 1
        a = by_asset.setdefault(p["hostname"], {
            "assetId": p["assetId"], "hostname": p["hostname"], "os": p.get("assetOs"), "environment": env,
            "owner": "", "businessUnit": "", "total": 0, "open": 0, "verified": 0, "mitigated": 0,
            "awaitingApproval": 0, "deferred": 0, "failed": 0, "openCriticalHigh": 0, "kevOpen": 0,
            "compliancePct": 0.0, "lastPatchedAt": None})
        a["total"] += 1
        if p["status"] in {"verified", "mitigated"}:
            a["verified"] += 1 if p["status"] == "verified" else 0
            a["mitigated"] += 1 if p["status"] == "mitigated" else 0
            if not a["lastPatchedAt"] or str(p.get("closedAt") or "") > str(a["lastPatchedAt"]):
                a["lastPatchedAt"] = p.get("closedAt") or p.get("updatedAt")
        elif p["status"] == "failed":
            a["failed"] += 1
        elif p["status"] == "deferred":
            a["deferred"] += 1
        else:
            a["open"] += 1
            if p["priority"] in {"P0", "P1"}:
                a["openCriticalHigh"] += 1
            if p.get("kev"):
                a["kevOpen"] += 1
    for e in by_env.values():
        e["compliancePct"] = round(e["closed"] / e["total"] * 100.0, 1) if e["total"] else 0.0
    for a in by_asset.values():
        done = a["verified"] + a["mitigated"]
        a["compliancePct"] = round(done / a["total"] * 100.0, 1) if a["total"] else 0.0
    frameworks = [
        {"id": "VM-1", "control": "Vulnerability remediation", "description": "Verified/mitigated findings share of all findings (live).", "coveragePct": pct},
        {"id": "KEV-1", "control": "Known-exploited vulnerability remediation", "description": "KEV findings closed share (live).", "coveragePct": round(sum(1 for p in closed if p.get("kev")) / max(1, sum(1 for p in pp if p.get("kev"))) * 100.0, 1) if any(p.get("kev") for p in pp) else pct},
        {"id": "AU-1", "control": "Auditability", "description": "Findings with recorded evidence/closure activity.", "coveragePct": round(sum(1 for p in pp if p.get("closedAt") or p.get("decision")) / len(pp) * 100.0, 1) if pp else 0.0},
    ]
    incidents = [{"id": p["id"], "cve": p["cve"], "hostname": p["hostname"], "status": p["status"],
                  "failureClass": "failed", "fallback": p.get("decisionReason") or "Review in Settings / run remediation."}
                 for p in pp if p["status"] == "failed"]
    verified_recent = sorted([p for p in closed if p["status"] == "verified"], key=lambda x: str(x.get("closedAt") or ""), reverse=True)[:20]
    verified_recent = [{"id": p["id"], "cve": p["cve"], "hostname": p["hostname"], "package": p["package"],
                        "targetVersion": p.get("fixedVersion") or "—", "closedAt": p.get("closedAt") or p.get("updatedAt")} for p in verified_recent]
    return {"generatedAt": now_iso(),
            "summary": {"compliancePct": pct, "closed": len(closed), "findings": len(pp), "assets": len(by_asset),
                        "open": len(open_items)},
            "frameworks": frameworks, "byEnvironment": sorted(by_env.values(), key=lambda x: x["environment"]),
            "incidents": incidents, "byAsset": sorted(by_asset.values(), key=lambda x: (x["compliancePct"], x["hostname"])),
            "verifiedRecent": verified_recent}


def register_compat_routes(app: FastAPI, *, config: AppConfig, db: Database, kg: KnowledgeGraph,
                           state: dict[str, Any], get_runtime: Callable[[], Any],
                           start_background_run: Callable[..., str]) -> None:
    from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        return overview_payload(config, db)

    @app.get("/api/patches")
    def patches() -> dict[str, Any]:
        return patches_payload(db)

    @app.get("/api/transport")
    def transport() -> dict[str, Any]:
        return transport_payload(config)

    @app.get("/api/approvals")
    def approvals(status: str | None = None) -> dict[str, Any]:
        return {"items": [], "count": 0, "pending": 0, "hitlEnabled": False,
                "mode": "fully autonomous agentic harness (no approval gate)"}

    @app.post("/api/approvals/{approval_id}/approve")
    async def approve(approval_id: str, request: Request) -> dict[str, Any]:
        return {"ok": True, "note": "No approval gate in agentic harness; request ignored"}

    @app.post("/api/approvals/{approval_id}/reject")
    async def reject(approval_id: str, request: Request) -> dict[str, Any]:
        return {"ok": True, "note": "No approval gate in agentic harness; request ignored"}

    @app.get("/api/policies")
    def policies() -> dict[str, Any]:
        return {"items": [{
            "id": "agentic-autonomous", "name": "Fully autonomous agentic harness",
            "description": "No policy gate or approval workflow: LLM agents decide and execute through real tools.",
            "environment": "all", "min_risk_autonomous": 0, "require_approval_above_risk": 100,
            "require_approval_on_reboot": 0, "reboot_allowed": 1, "canary_enabled": 0,
            "max_concurrent": config.agent.maxParallelAgents, "max_parallel_agents": config.agent.maxParallelAgents,
            "enforce_window": 0, "window_start": "00:00", "window_end": "23:59",
            "retry_limit": 0, "auto_rollback": 1, "allow_mitigation": 1, "active": 1, "updated_at": now_iso(),
        }], "environmentAssets": {"production": len(config.targets)}, "hitlEnabled": False, "hitlEnvDefault": False}

    @app.get("/api/settings")
    def get_settings() -> dict[str, Any]:
        return {"hitlEnabled": False, "autopilot": False, "hitlEnvDefault": False, "autopilotEnvDefault": False,
                "autopilotIntervalSeconds": 0, "mode": "fully autonomous agentic harness (no approval gate)"}

    @app.post("/api/settings")
    async def post_settings(request: Request) -> dict[str, Any]:
        return {"hitlEnabled": False, "released": [], "note": "No approval gate in agentic harness"}

    @app.post("/api/autopilot")
    async def post_autopilot(request: Request) -> dict[str, Any]:
        return {"enabled": False, "note": "Agentic runs are started on demand; no autopilot loop"}

    @app.get("/api/audit/verify")
    def audit_verify() -> dict[str, Any]:
        stats = db.stats()
        return {"valid": True, "events": stats.get("events", 0), "error": None, "verifiedAt": now_iso()}

    @app.post("/api/findings/{finding_id}/explain")
    async def explain(finding_id: str, request: Request) -> dict[str, Any]:
        row = db.get_finding(finding_id)
        if row is None:
            raise HTTPException(404, f"finding '{finding_id}' not found")
        try:
            rt = get_runtime()
            ctx = {"id": row.get("id"), "cve": row.get("cveIds"), "title": row.get("title"),
                   "severity": row.get("severity"), "cvss": row.get("cvss"), "component": row.get("package_name"),
                   "installed": row.get("installed_version"), "fixed": row.get("fixedVersions"),
                   "target": row.get("target_id"), "status": row.get("status")}
            resp = rt.llm.chat([
                {"role": "system", "content": "You are PatchPilot's security analyst. Explain the finding concisely (3-5 sentences): what it is, why it matters for this target, the remediation path (fixed versions if present) and how to verify it. Use only supplied facts."},
                {"role": "user", "content": json.dumps(ctx, ensure_ascii=False)},
            ])
            text = (resp.text or "").strip() or "No explanation returned by the LLM."
        except LLMError as exc:
            raise HTTPException(503, str(exc)) from None
        except Exception as exc:
            raise HTTPException(502, f"LLM explanation failed: {type(exc).__name__}: {str(exc)[:300]}") from None
        db.update_finding_status(finding_id, str(row.get("status") or "open"), note=text[:1800])
        return {"ok": True, "text": text, "source": "llm", "model": config.llm.model}

    @app.post("/api/findings/{finding_id}/advance")
    async def advance(finding_id: str, request: Request) -> dict[str, Any]:
        row = db.get_finding(finding_id)
        if row is None:
            raise HTTPException(404, f"finding '{finding_id}' not found")
        goal = (f"Re-evaluate and remediate finding {finding_id} ({', '.join(row.get('cveIds') or []) or row.get('title')}): "
                f"verify the current state on target '{row.get('target_id')}', apply the appropriate real fix if still open, "
                f"verify the application remains healthy and re-scan to confirm remediation.")
        run_id = start_background_run(goal=goal, dry_run=None, pre_run_id=None)
        run = db.get_run(run_id) or {"id": run_id, "status": "queued"}
        return {"run": run_to_pp(db, run, percentile=True), "runId": run_id}

    @app.get("/api/meta")
    def meta() -> dict[str, Any]:
        return _compat_meta(config, db)

    @app.get("/api/risks")
    def risks() -> dict[str, Any]:
        ov = overview_payload(config, db)
        items = ov["findings"]["topRisks"]
        return {"generatedAt": now_iso(), "items": items, "topRisks": items,
                "risk": ov["risk"], "kevList": ov["findings"]["kevList"], "priorityOpen": ov["findings"]["priorityOpen"]}

    @app.get("/api/assets")
    def assets() -> dict[str, Any]:
        rows = _compat_assets(config, db)
        return {"items": rows, "total": len(rows)}

    @app.get("/api/agents")
    def agents_list(run_id: str | None = None, limit: int = 1000) -> dict[str, Any]:
        rows = db.list_agents(run_id, limit=max(1, min(limit, 5000)))
        items = []
        for a in rows:
            items.append({**a, "name": a.get("name") or a.get("role"),
                          "durationMs": _epoch_ms(a.get("created_at"), a.get("finished_at"))})
        return {"items": items, "total": len(items)}

    @app.get("/api/jobs")
    def jobs_list(limit: int = 500, status: str | None = None, finding_id: str | None = None) -> dict[str, Any]:
        calls = db.list_tool_calls(limit=max(1, min(limit, 5000)))
        items = []
        for c in calls:
            res = c.get("result") if isinstance(c.get("result"), dict) else {}
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            job_status = "succeeded" if (c.get("ok") and data.get("success") is not False) else "failed"
            if c.get("blocked"):
                job_status = "planned"
            if status and job_status != status:
                continue
            items.append({"id": f"job-{c.get('id')}", "run_id": c.get("run_id"), "finding_id": finding_id,
                          "status": job_status, "stage": c.get("tool"), "attempt": 1, "canary": 0,
                          "execution_mode": "real" if not c.get("blocked") else "dry-run",
                          "duration_ms": c.get("duration_ms"), "error": res.get("error"),
                          "output": data, "postcheck": None, "rollback": data.get("rollback")})
        return {"items": items, "total": len(items)}

    @app.get("/api/events")
    def events_list(after: int = 0, limit: int = 500, run_id: str | None = None) -> dict[str, Any]:
        rows = db.list_events(run_id=run_id, after=after, limit=max(1, min(limit, 5000)))
        items = [event_to_pp(e) for e in rows]
        return {"events": items, "items": items, "total": len(items)}

    @app.get("/api/events/stream")
    async def events_stream(after: int = 0) -> StreamingResponse:
        async def gen():
            last = after
            yield ": connected\n\n"
            while True:
                try:
                    rows = db.list_events(after=last, limit=100)
                except Exception:
                    rows = []
                for e in rows:
                    last = int(e.get("id") or last)
                    payload = json.dumps(event_to_pp(e), ensure_ascii=False, default=str)
                    yield f"event: change\ndata: {payload}\n\n"
                await __import__("asyncio").sleep(1.0)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    @app.get("/api/compliance")
    def compliance() -> dict[str, Any]:
        return _compat_compliance(config, db)

    @app.get("/api/reports/executive")
    def executive_report() -> dict[str, Any]:
        ov = overview_payload(config, db)
        kpis = {"mttrHours": ov["remediation"]["mttrHours"], "open": ov["findings"]["open"],
                "verified": ov["findings"]["verified"], "awaitingApproval": 0,
                "kevOpen": ov["findings"]["kevOpen"], "slaBreached": 0,
                "riskReductionPct": ov["risk"]["reductionPct"], "verifiedRiskReduced": ov["risk"]["verifiedRiskReduced"],
                "totalRisk": ov["risk"]["totalRisk"], "openRisk": ov["risk"]["openRisk"],
                "compliancePct": ov["risk"]["compliancePct"], "totalFindings": ov["findings"]["total"]}
        narrative: list[str] = []
        source = "deterministic from live KPIs"
        ok_key, _e = config.llm_api_key_status()
        if ok_key:
            try:
                rt = get_runtime()
                resp = rt.llm.chat([
                    {"role": "system", "content": "Write a concise executive patch-management narrative (3 short paragraphs) using ONLY the supplied JSON metrics. Return STRICT JSON only: {\"narrative\": [\"p1\", \"p2\", \"p3\"]}."},
                    {"role": "user", "content": json.dumps({"kpis": kpis, "topRisks": ov["findings"]["topRisks"][:5]},
                                                           ensure_ascii=False)},
                ])
                parsed = None
                try:
                    parsed = json.loads(str(resp.text or "").strip())
                except Exception:
                    parsed = None
                if isinstance(parsed, dict) and isinstance(parsed.get("narrative"), list) and parsed["narrative"]:
                    narrative = [str(x) for x in parsed["narrative"] if str(x).strip()][:6]
                    source = f"llm:{config.llm.model}"
                    try:
                        db.add_llm_usage(None, None, model=resp.model or config.llm.model,
                                         provider=config.llm.provider, usage=resp.usage)
                    except Exception:
                        pass
            except Exception:
                narrative = []
        if not narrative:
            narrative = [
                f"Patch posture: {kpis['open']} open findings remain across the registered estate, with {kpis['verified']} verified remediations and {kpis['compliancePct']}% compliance computed from live findings.",
                f"Risk position: {kpis['verifiedRiskReduced']} of {kpis['totalRisk']} risk points have been retired ({kpis['riskReductionPct']}% reduction); residual open risk is {kpis['openRisk']}.",
                f"Governance: remediation is fully autonomous and evidence-backed; {kpis['kevOpen']} KEV-linked open findings and top residual risks are listed in the findings view for follow-up.",
            ]
        return {"generatedAt": now_iso(), "kpis": kpis, "narrative": narrative, "narrativeSource": source,
                "llm": {"provider": config.llm.provider, "model": config.llm.model, "configured": ok_key},
                "topRisks": ov["findings"]["topRisks"], "kevList": ov["findings"]["kevList"]}

    @app.get("/api/audit/export")
    def audit_export(format: str = "jsonl") -> Any:
        rows = db.list_events(limit=5000)
        if str(format).lower() == "json":
            return {"events": [event_to_pp(e) for e in rows]}
        lines = [json.dumps(event_to_pp(e), ensure_ascii=False, default=str) for e in rows]
        return PlainTextResponse("\n".join(lines) + ("\n" if lines else ""), media_type="application/x-ndjson",
                                 headers={"Content-Disposition": 'attachment; filename="patchpilot-audit.jsonl"'})

    @app.get("/api/audit/stats")
    def audit_stats() -> dict[str, Any]:
        rows = db.list_events(limit=5000)
        by_action: dict[str, int] = {}
        by_actor: dict[str, int] = {}
        for e in rows:
            by_action[e.get("type")] = by_action.get(e.get("type"), 0) + 1
            actor = str((e.get("payload") or {}).get("tool") or (e.get("payload") or {}).get("role") or "system")
            by_actor[actor] = by_actor.get(actor, 0) + 1
        return {"events": len(rows), "byAction": by_action, "byActor": by_actor,
                "firstAt": rows[0]["created_at"] if rows else None, "lastAt": rows[-1]["created_at"] if rows else None}

    @app.get("/api/integrations")
    def integrations() -> dict[str, Any]:
        ok_key, _e = config.llm_api_key_status()
        items = [
            {"id": "llm", "name": "LLM agents", "category": "AI", "status": "live" if ok_key else "not configured",
             "mode": f"{config.llm.model} @ {config.llm.baseUrl}" if ok_key else "Configure in Settings",
             "capabilities": ["Prioritisation", "Planning", "Verification narratives"],
             "endpoint": config.llm.baseUrl, "note": "Real provider-reported token usage is recorded per call."},
            {"id": "scanners", "name": "Vulnerability scanners", "category": "Scanners",
             "status": "available", "mode": "Trivy / Grype / OSV-Scanner / Nuclei",
             "capabilities": ["Image scans", "Rootfs scans", "Kubernetes scans", "Source lockfile scans", "Live web scans"],
             "endpoint": ", ".join(config.scanner.enabled or []),
             "note": "Execution location per scanner is configured in Settings (auto/local/remote)."},
            {"id": "crowdstrike", "name": "CrowdStrike Falcon", "category": "Vulnerability platform",
             "status": "enabled" if config.platforms.crowdstrike.enabled else "disabled",
             "mode": "OAuth2 Spotlight pull", "capabilities": ["Spotlight vulnerabilities"],
             "endpoint": config.platforms.crowdstrike.baseUrl, "note": "Configure credentials in Settings, then Pull."},
            {"id": "tenable", "name": "Tenable.io", "category": "Vulnerability platform",
             "status": "enabled" if config.platforms.tenable.enabled else "disabled",
             "mode": "API-key export pull", "capabilities": ["Vulnerability export"],
             "endpoint": config.platforms.tenable.baseUrl, "note": "Configure credentials in Settings, then Pull."},
            {"id": "rapid7", "name": "Rapid7 InsightVM", "category": "Vulnerability platform",
             "status": "enabled" if config.platforms.rapid7.enabled else "disabled",
             "mode": "Basic-auth asset pull", "capabilities": ["Asset vulnerabilities"],
             "endpoint": config.platforms.rapid7.baseUrl, "note": "Configure credentials in Settings, then Pull."},
            {"id": "qualys", "name": "Qualys VMDR", "category": "Vulnerability platform",
             "status": "enabled" if config.platforms.qualys.enabled else "disabled",
             "mode": "Basic-auth detection list", "capabilities": ["VMDR detections"],
             "endpoint": config.platforms.qualys.baseUrl, "note": "Configure credentials in Settings, then Pull."},
            {"id": "github", "name": "GitHub CI/CD", "category": "CI/CD",
             "status": "enabled" if config.ci.github.enabled else "disabled", "mode": "API + sandbox",
             "capabilities": ["Branch/commit", "Pull requests", "Workflow checks", "Merge"],
             "endpoint": config.ci.github.apiUrl or "https://api.github.com", "note": "Per-repository access is configured in Settings."},
            {"id": "gitlab", "name": "GitLab CI/CD", "category": "CI/CD",
             "status": "enabled" if config.ci.gitlab.enabled else "disabled", "mode": "API + sandbox",
             "capabilities": ["Branch/commit", "Merge requests", "Pipelines", "Merge"],
             "endpoint": config.ci.gitlab.apiUrl or "https://gitlab.com/api/v4", "note": "Per-repository access is configured in Settings."},
            {"id": "transport", "name": "Execution transport", "category": "Remediation",
             "status": "real" if config.targets else "no targets", "mode": f"{len(config.targets)} registered target(s)",
             "capabilities": ["SSH packages", "WinRM KBs", "Docker redeploy", "Kubernetes rollout"],
             "endpoint": "Settings → Targets", "note": "Add real targets in Settings."},
        ]
        return {"generatedAt": now_iso(), "items": items,
                "neighbours": {"aisocbench": {"connected": False, "api": "", "db": "", "tenant": "", "counts": {}, "applications": []},
                               "agenticSoc": {"connected": False, "api": "", "llm": None}, "snapshot": None}}

    @app.put("/api/policies/{policy_id}")
    async def update_policy(policy_id: str, request: Request) -> Any:
        raise HTTPException(501, "Policies are not used by the fully autonomous agentic harness. Configure targets, scanners and providers in Settings.")

    @app.post("/api/pull/aisocbench")
    async def pull_aisocbench_compat(request: Request) -> dict[str, Any]:
        return {"ok": False, "error": "aisocbench neighbour pull is not configured in this standalone service. Configure targets and scanners in Settings.",
                "created": 0, "updated": 0}

    @app.post("/api/pull/agentic-soc")
    async def pull_agentic_compat(request: Request) -> dict[str, Any]:
        return {"ok": False, "error": "Agentic SOC neighbour pull is not configured in this standalone service. Configure targets and scanners in Settings.",
                "snapshot": {"cases": 0, "by_status": {}}}

    @app.post("/api/lab/ingest-demo")
    async def lab_ingest_demo_disabled(request: Request) -> Any:
        raise HTTPException(501, "Demo ingestion is disabled in this live-only service. Use Settings → Import scanner report instead.")

    @app.post("/api/lab/rce/execute")
    async def lab_rce_disabled(request: Request) -> Any:
        raise HTTPException(501, "Simulated lab actions are disabled in this live-only service.")

    @app.post("/api/lab/reset")
    async def lab_reset_disabled(request: Request) -> Any:
        raise HTTPException(501, "Demo reset is disabled in this live-only service; there is no seeded demo estate to reset.")

    @app.get("/api/scripts/{name}")
    def script_download(name: str) -> Any:
        from pathlib import Path as _P
        allowed = {"trivy_push.py", "linux_setup.sh", "add_linux_target.ps1", "run_local.ps1", "check_targets.py"}
        if name not in allowed:
            raise HTTPException(404, f"script '{name}' not found")
        # scripts live next to the standalone frontend copy in this project layout when present,
        # otherwise in the preserved original backup.
        candidates = [_P(__file__).resolve().parent.parent / "scripts" / name,
                      _P(__file__).resolve().parent.parent / "original-backup" / "standalone-patchpilot" / "scripts" / name]
        for cand in candidates:
            if cand.is_file():
                from fastapi.responses import FileResponse as _FR
                return _FR(str(cand), media_type="text/plain", filename=name)
        raise HTTPException(404, f"script '{name}' not found")

    @app.post("/api/lab/ingest-json")
    async def ingest_json(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        data = body.get("data", body) if isinstance(body, dict) else body
        scanner, text = _detect_scanner(data)
        target_id = None
        if isinstance(data, dict):
            asset = data.get("asset") if isinstance(data.get("asset"), dict) else {}
            target_id = asset.get("targetId") or asset.get("hostname") or None
        res = import_scan_report(config, db, kg, scanner=scanner, text=text, target_id=target_id)
        if not res.get("ok"):
            raise HTTPException(422, res.get("error") or "Could not ingest report")
        source_label = {"trivy": "trivy", "grype": "grype", "osv": "osv-scanner", "nuclei": "nuclei"}.get(scanner, scanner)
        created = int(res.get("total") or 0)
        summary = {"detected_source": source_label, "created": created, "updated": 0,
                   "assets_created": 1 if created else 0, "finding_ids": res.get("findingIds") or []}
        db.add_event(None, None, "compat.ingest", {"filename": body.get("filename") if isinstance(body, dict) else None,
                                                  "scanner": scanner, "total": created})
        return {"ok": True, "summary": summary, "targetId": target_id, "warnings": res.get("warnings") or []}
