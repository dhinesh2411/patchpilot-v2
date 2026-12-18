"""Aggregates for the dashboard, compliance views and the executive report."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from . import db, llm, scoring

OPEN_STATUSES = {"open", "awaiting_approval", "remediating", "deferred"}
CLOSED_OK = {"verified", "mitigated"}
CLOSED_ALL = {"verified", "mitigated", "rolled_back", "failed"}


def _json(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _hours(a: str | None, b: str | None) -> float | None:
    da, dbb = _parse(a), _parse(b)
    if not da or not dbb:
        return None
    return round((dbb - da).total_seconds() / 3600, 2)


def _sev_for_row(row: dict[str, Any]) -> str:
    return (row.get("severity") or "medium").lower()


def _enrich(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    out = []
    for r in rows:
        item = dict(r)
        due = _parse(r.get("sla_due"))
        hours_left = round((due - now).total_seconds() / 3600, 1) if due else None
        item["sla_hours_left"] = hours_left
        if r.get("status") in OPEN_STATUSES and hours_left is not None:
            item["sla_status"] = "breached" if hours_left < 0 else "due_soon" if hours_left <= 24 else "ok"
        else:
            item["sla_status"] = "closed" if r.get("status") in CLOSED_ALL else "ok"
        item["evidence"] = _json(r.get("evidence"), None)
        item["is_open"] = r.get("status") in OPEN_STATUSES
        out.append(item)
    return out


def enriched_findings() -> list[dict[str, Any]]:
    rows = db.rows(
        """SELECT f.*, a.hostname AS asset_hostname, a.ip AS asset_ip, a.environment AS asset_environment, a.criticality AS asset_criticality,
                  a.business_unit AS asset_business_unit, a.os AS asset_os, a.exposure AS asset_exposure,
                  v.title AS vuln_title, v.severity AS severity, v.cvss AS cvss, v.epss AS epss, v.kev AS kev,
                  v.exploit_available AS exploit_available, v.threat_actor AS threat_actor, v.cvss AS cvss_score
           FROM findings f
           LEFT JOIN assets a ON a.id = f.asset_id
           LEFT JOIN vulns v ON v.id = f.cve"""
    )
    return _enrich(rows)


def _count(values: list[str]) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


def _base_counts() -> dict[str, Any]:
    rows = enriched_findings()
    status_counts: dict[str, int] = {}
    for r in rows:
        status_counts[r["status"]] = status_counts.get(r["status"], 0) + 1
    open_rows = [r for r in rows if r["status"] in OPEN_STATUSES]
    closed_ok = [r for r in rows if r["status"] in CLOSED_OK]
    total_risk = sum(float(r["risk_score"] or 0) for r in rows)
    open_risk = sum(float(r["risk_score"] or 0) for r in open_rows)
    verified_risk = sum(float(r["risk_score"] or 0) for r in closed_ok)
    return {"rows": rows, "status_counts": status_counts, "open_rows": open_rows, "closed_ok": closed_ok,
            "total_risk": total_risk, "open_risk": open_risk, "verified_risk": verified_risk}


def _mttr_hours(rows: list[dict[str, Any]]) -> float | None:
    durations = [h for h in (_hours(r.get("detected_at"), r.get("closed_at")) for r in rows) if h is not None]
    return round(sum(durations) / len(durations), 2) if durations else None


def overview() -> dict[str, Any]:
    from . import orchestrator as orch_mod
    from . import policy_engine, remote

    hitl = policy_engine.hitl_enabled()
    tinfo = remote.target_summary()
    exec_mode = remote.execution_mode()
    if exec_mode == "real":
        transport_line = tinfo["description"]
        mode_note = ("Real execution transport: configured targets are patched over SSH/WinRM; assets without a target entry use the "
                     "simulated demo transport (PATCHPILOT_TRANSPORT=auto).") if tinfo["mode"] == "auto" else "Real execution transport active for every asset (PATCHPILOT_TRANSPORT=real)."
    else:
        transport_line = "simulated SSH/WinRM (no real targets configured)"
        mode_note = "Simulated transport: no server is contacted. Add real targets in secrets/targets.json to enable SSH/WinRM patching."
    base = _base_counts()
    rows, open_rows, closed_ok = base["rows"], base["open_rows"], base["closed_ok"]
    total = len(rows)
    assets = db.rows("SELECT environment, exposure FROM assets")
    sla = _count([r["sla_status"] for r in open_rows])
    priorities_open = _count([r["priority"] for r in open_rows])
    priorities_all = _count([r["priority"] for r in rows])
    kev_open = [r for r in open_rows if r.get("kev")]
    overdue = [r for r in open_rows if r["sla_status"] == "breached"]

    jobs = {r["status"]: r["n"] for r in db.rows("SELECT status, COUNT(*) AS n FROM jobs GROUP BY status")}
    agents = {r["status"]: r["n"] for r in db.rows("SELECT status, COUNT(*) AS n FROM agents GROUP BY status")}
    last_run = db.one("SELECT * FROM runs ORDER BY started_at DESC, id DESC LIMIT 1")
    if last_run:
        last_run["summary"] = _json(last_run.get("summary"), {})
    active_policies = db.rows("SELECT id, name, environment FROM policies WHERE active=1")
    mttr = _mttr_hours([r for r in rows if r["status"] in CLOSED_ALL])
    mttr_ok = _mttr_hours(closed_ok)

    escalation = [r for r in open_rows if r["priority"] in {"P0", "P1"} and r["priority"] != "P2"]
    return {
        "generatedAt": db.now_iso(),
        "mode": {
            "execution": exec_mode,
            "transport": transport_line,
            "transportMode": tinfo["mode"],
            "realTargets": len(tinfo["targets"]),
            "llm": llm.status()["label"],
            "llmProvider": llm.status()["provider"],
            "llmConfigured": bool(llm.status()["configured"]),
            "hitl": "enabled (human approval gate)" if hitl else "disabled (zero-HITL — fully automatic, no human approvals)",
            "note": mode_note,
        },
        "assets": {
            "total": len(assets),
            "production": sum(1 for a in assets if a["environment"] == "production"),
            "development": sum(1 for a in assets if a["environment"] == "development"),
            "internetExposed": sum(1 for a in assets if a["exposure"] == "internet"),
            "byEnvironment": _count([a["environment"] for a in assets]),
        },
        "findings": {
            "total": total,
            "open": len(open_rows),
            "verified": len(closed_ok),
            "mitigated": base["status_counts"].get("mitigated", 0),
            "awaitingApproval": base["status_counts"].get("awaiting_approval", 0),
            "deferred": base["status_counts"].get("deferred", 0),
            "rolledBack": base["status_counts"].get("rolled_back", 0),
            "failed": base["status_counts"].get("failed", 0),
            "byStatus": base["status_counts"],
            "kev": sum(1 for r in rows if r.get("kev")),
            "kevOpen": len(kev_open),
            "kevList": [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "priority": r["priority"], "riskScore": r["risk_score"]} for r in kev_open[:12]],
            "slaBreached": sla.get("breached", 0),
            "slaDueSoon": sla.get("due_soon", 0),
            "slaOk": sla.get("ok", 0),
            "priorityOpen": {k: priorities_open.get(k, 0) for k in ("P0", "P1", "P2", "P3")},
            "priorityAll": {k: priorities_all.get(k, 0) for k in ("P0", "P1", "P2", "P3")},
            "topRisks": [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "package": r["package"], "priority": r["priority"], "riskScore": r["risk_score"]} for r in sorted(open_rows, key=lambda r: -float(r["risk_score"] or 0))[:5]],
            "autoEscalations": len(escalation),
        },
        "risk": {
            "totalRisk": round(base["total_risk"], 1),
            "openRisk": round(base["open_risk"], 1),
            "verifiedRiskReduced": round(base["verified_risk"], 1),
            "reductionPct": round((base["verified_risk"] / base["total_risk"] * 100) if base["total_risk"] else 0.0, 1),
            "compliancePct": round((len(closed_ok) / total * 100) if total else 0.0, 1),
        },
        "remediation": {
            "mttrHours": mttr, "mttrDays": round(mttr / 24, 2) if mttr is not None else None,
            "mttrVerifiedHours": mttr_ok,
            "jobs": {"total": sum(jobs.values()), "byStatus": jobs},
            "failed": jobs.get("failed", 0) + jobs.get("rolled_back", 0),
            "recovered": jobs.get("rolled_back", 0),
        },
        "agents": {"total": sum(agents.values()), "byStatus": agents},
        "run": {
            "activeRunId": orch_mod.orchestrator.active_run_id,
            "autopilot": orch_mod.orchestrator.autopilot_enabled(),
            "hitlEnabled": hitl,
            "lastRun": last_run,
        },
        "policies": [{"id": p["id"], "name": p["name"], "environment": p["environment"]} for p in active_policies],
    }


def compliance() -> dict[str, Any]:
    rows = enriched_findings()
    assets = db.rows("SELECT * FROM assets")
    by_asset = []
    for a in assets:
        rel = [r for r in rows if r["asset_id"] == a["id"]]
        if not rel:
            continue
        closed = [r for r in rel if r["status"] in CLOSED_OK]
        by_asset.append({
            "assetId": a["id"], "hostname": a["hostname"], "environment": a["environment"], "criticality": a["criticality"],
            "owner": a["owner"], "businessUnit": a["business_unit"], "os": a["os"],
            "total": len(rel), "verified": sum(1 for r in rel if r["status"] == "verified"),
            "mitigated": sum(1 for r in rel if r["status"] == "mitigated"),
            "awaitingApproval": sum(1 for r in rel if r["status"] == "awaiting_approval"),
            "deferred": sum(1 for r in rel if r["status"] == "deferred"),
            "open": sum(1 for r in rel if r["status"] in {"open", "remediating"}),
            "failed": sum(1 for r in rel if r["status"] in {"failed", "rolled_back"}),
            "openCriticalHigh": sum(1 for r in rel if r["status"] in OPEN_STATUSES and _sev_for_row(r) in {"critical", "high"}),
            "kevOpen": sum(1 for r in rel if r["status"] in OPEN_STATUSES and r.get("kev")),
            "compliancePct": round(len(closed) / len(rel) * 100, 1),
            "lastPatchedAt": max((r.get("closed_at") or "" for r in rel if r["status"] in CLOSED_OK), default=None),
        })
    by_asset.sort(key=lambda x: (x["compliancePct"], -x["openCriticalHigh"], x["hostname"]))
    env: dict[str, dict[str, int]] = {}
    for r in rows:
        key = r.get("asset_environment") or "unknown"
        bucket = env.setdefault(key, {"total": 0, "closed": 0})
        bucket["total"] += 1
        if r["status"] in CLOSED_OK:
            bucket["closed"] += 1
    by_environment = [{"environment": k, "total": v["total"], "closed": v["closed"], "compliancePct": round(v["closed"] / v["total"] * 100, 1)}
                      for k, v in sorted(env.items())]
    total = len(rows)
    closed_ok = sum(1 for r in rows if r["status"] in CLOSED_OK)
    coverage = round(closed_ok / total * 100, 1) if total else 0.0
    frameworks = [
        {"id": "PCI-DSS 4.0", "control": "6.3.3 / 11.3", "description": "Security patches installed within one month of release (critical: per policy)", "coveragePct": coverage},
        {"id": "SOC 2", "control": "CC7.1", "description": "Detection and remediation of vulnerabilities in infrastructure", "coveragePct": coverage},
        {"id": "ISO/IEC 27001", "control": "A.8.8", "description": "Management of technical vulnerabilities", "coveragePct": coverage},
        {"id": "CIS Controls v8", "control": "7.3 / 7.4", "description": "Automated patch management and remediation tracking", "coveragePct": coverage},
    ]
    incidents = [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "status": r["status"],
                  "failureClass": (r.get("evidence") or {}).get("failure_class") if isinstance(r.get("evidence"), dict) else None,
                  "fallback": (r.get("evidence") or {}).get("alternative_remediation") if isinstance(r.get("evidence"), dict) else None,
                  "jobId": (r.get("evidence") or {}).get("job_id") if isinstance(r.get("evidence"), dict) else None}
                 for r in rows if r["status"] in {"rolled_back", "failed"}]
    verified_recent = sorted(
        [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "package": r["package"], "targetVersion": r["fixed_version"],
          "closedAt": r.get("closed_at"), "riskScore": r["risk_score"]} for r in rows if r["status"] in CLOSED_OK],
        key=lambda x: x.get("closedAt") or "", reverse=True,
    )[:10]
    return {
        "generatedAt": db.now_iso(),
        "summary": {"assets": len(by_asset), "findings": total, "closed": closed_ok, "open": total - closed_ok, "compliancePct": coverage},
        "byAsset": by_asset,
        "byEnvironment": by_environment,
        "frameworks": frameworks,
        "verifiedRecent": verified_recent,
        "incidents": incidents,
    }


def patch_catalog() -> dict[str, Any]:
    findings = enriched_findings()
    open_rows = [r for r in findings if r["status"] in OPEN_STATUSES]
    patches = db.rows("SELECT * FROM patches")
    groups: dict[tuple, dict[str, Any]] = {}
    for p in patches:
        key = (p["package"], p["package_manager"], p["fixed_version"])
        g = groups.setdefault(key, {
            "id": p["id"], "package": p["package"], "packageManager": p["package_manager"], "fixedVersion": p["fixed_version"],
            "kind": p["kind"], "rebootRequired": bool(p["reboot_required"]), "sizeMb": p["size_mb"], "supersedes": p["supersedes"],
            "restartService": p["restart_service"], "notes": p["notes"], "altRemediation": p["alt_remediation"], "cves": [],
            "findingIds": [], "assets": [], "openFindings": 0, "status": "idle",
        })
        if p["cve"] not in g["cves"]:
            g["cves"].append(p["cve"])
        for r in findings:
            if r["cve"] == p["cve"] and r["package"] == p["package"] and r["package_manager"] == p["package_manager"]:
                if r["id"] not in g["findingIds"]:
                    g["findingIds"].append(r["id"])
                    g["assets"].append(r["asset_hostname"])
                if r["status"] in OPEN_STATUSES:
                    g["openFindings"] += 1
    grouped = list(groups.values())
    for g in grouped:
        if g["openFindings"] == 0 and g["findingIds"]:
            g["status"] = "applied"
        elif g["openFindings"]:
            g["status"] = "available"
    grouped.sort(key=lambda g: (-g["openFindings"], g["package"]))
    unavailable = [{"id": r["id"], "cve": r["cve"], "hostname": r["asset_hostname"], "package": r["package"],
                    "altRemediation": r.get("alt_remediation"), "status": r["status"], "priority": r["priority"], "riskScore": r["risk_score"]}
                   for r in open_rows if not r.get("patch_available")]
    superseded = [{"package": p["package"], "fixedVersion": p["fixed_version"], "supersedes": p["supersedes"], "cves": _json(p.get("cves"), [p["cve"]])}
                  for p in patches if p.get("supersedes")]
    return {"generatedAt": db.now_iso(), "patches": grouped, "unavailable": unavailable, "superseded": superseded[:20],
            "counts": {"catalog": len(grouped), "available": sum(1 for g in grouped if g["status"] == "available"),
                       "applied": sum(1 for g in grouped if g["status"] == "applied"), "unavailableFindings": len(unavailable)}}


def executive_report() -> dict[str, Any]:
    ov = overview()
    comp = compliance()
    findings = enriched_findings()
    open_rows = [r for r in findings if r["status"] in OPEN_STATUSES]
    # When zero-HITL has cleared every open item, report on the highest-risk findings overall
    # (remediated + incident history) instead of showing an empty section.
    top_pool = open_rows if open_rows else [r for r in findings if r["status"] in CLOSED_ALL]
    top = sorted(top_pool, key=lambda r: -float(r["risk_score"] or 0))[:8]
    approvals = db.rows("SELECT COUNT(*) AS n FROM approvals WHERE status='pending'")[0]["n"]
    rk = ov["risk"]
    hitl_on = bool(ov["run"]["hitlEnabled"])
    kpis = {
        "assets": ov["assets"]["total"], "findings": ov["findings"]["total"], "open": ov["findings"]["open"],
        "verified": ov["findings"]["verified"], "awaitingApproval": approvals, "deferred": ov["findings"]["deferred"],
        "kevOpen": ov["findings"]["kevOpen"], "slaBreached": ov["findings"]["slaBreached"],
        "mttrHours": ov["remediation"]["mttrHours"], "mttrDays": ov["remediation"]["mttrDays"],
        "riskReductionPct": rk["reductionPct"], "compliancePct": rk["compliancePct"],
        "verifiedRiskReduced": rk["verifiedRiskReduced"], "openRisk": rk["openRisk"], "totalRisk": rk["totalRisk"],
        "rolledBack": ov["findings"]["rolledBack"], "mitigated": ov["findings"]["mitigated"],
    }
    top_risks = [{"id": r["id"], "cve": r["cve"], "title": r["vuln_title"], "hostname": r["asset_hostname"],
                  "environment": r["asset_environment"], "criticality": r["asset_criticality"], "package": r["package"],
                  "priority": r["priority"], "riskScore": r["risk_score"], "slaStatus": r["sla_status"], "status": r["status"]}
                 for r in top]
    llm_context = {
        "kpis": kpis,
        "priorityOpen": ov["findings"]["priorityOpen"],
        "byEnvironment": comp["byEnvironment"],
        "topRisks": top_risks[:5],
        "frameworks": [{"id": f["id"], "control": f["control"], "coveragePct": f["coveragePct"]} for f in comp["frameworks"]],
        "incidents": len(comp["incidents"]),
        "hitlEnabled": hitl_on,
        "pendingApprovals": approvals,
        "mode": {"hitl": ov["mode"]["hitl"], "transport": ov["mode"]["transport"], "autopilot": ov["run"]["autopilot"]},
    }
    llm_res = llm.executive_narrative(llm_context)
    return {
        "generatedAt": db.now_iso(),
        "title": "PatchPilot Executive Remediation Report",
        "mode": ov["mode"],
        "kpis": kpis,
        "narrative": llm_res["narrative"],
        "narrativeSource": llm_res["source"],
        "llm": llm_res["llm"],
        "topRisksMode": "open residual risk" if open_rows else "highest-risk findings (no open findings remain; showing remediation & incident history)",
        "topRisks": top_risks,
        "priorityBreakdown": ov["findings"]["priorityOpen"],
        "byEnvironment": comp["byEnvironment"],
        "frameworks": comp["frameworks"],
        "verifiedRecent": comp["verifiedRecent"],
        "incidents": comp["incidents"],
        "pendingApprovals": approvals,
    }
