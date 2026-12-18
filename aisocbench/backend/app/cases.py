import json
import time
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException

from .research_agent import redact


def _clean(value):
    return redact(value) if isinstance(value, str) else value


def iso(timestamp):
    return (
        datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        if timestamp is not None
        else None
    )


def case_view(row):
    text_fields = {"title", "entity", "source", "summary"}
    return {
        **{
            key: (_clean(row[key]) if key in text_fields else row[key])
            for key in (
                "id",
                "title",
                "entity",
                "source",
                "severity",
                "status",
                "verdict",
                "summary",
            )
        },
        "createdAt": iso(row["created_at"]),
        "updatedAt": iso(row["updated_at"]),
        "closedAt": iso(row["closed_at"]),
    }


def case_row(db, tenant, key):
    row = db.execute(
        "SELECT * FROM cases WHERE tenant_id=? AND id=?", (tenant, key)
    ).fetchone()
    if not row:
        raise HTTPException(404, "Investigation not found.")
    return row


SYSTEM_ACTORS = {
    "alert_received": "system:collector",
    "detection_promoted": "system:detector",
    "stage_started": "system:ai-worker",
    "assessment_saved": "system:ai-worker",
    "conflicting_evidence": "system:ai-worker",
    "stage_retry": "system:ai-worker",
    "recovery_exhausted": "system:ai-worker",
    "case_closed": "system:verifier",
    "case_escalated": "system:verifier",
    "investigation_report": "system:reporter",
    "related_case": "system:correlator",
    "case_reopened": "system:correlator",
}


def detail(db, tenant, key):
    row = case_row(db, tenant, key)
    args = (tenant, key)
    evidence = db.execute(
        "SELECT * FROM evidence WHERE tenant_id=? AND case_id=? ORDER BY observed_at,id",
        args,
    )
    events = db.execute(
        """SELECT e.*, ea.actor AS recorded_actor FROM events e
           LEFT JOIN event_actors ea ON ea.tenant_id=e.tenant_id AND ea.event_id=e.id
           WHERE e.tenant_id=? AND e.case_id=? ORDER BY e.id""",
        args,
    )
    techniques = db.execute(
        """SELECT t.id,t.name,t.url,e.id AS evidence_id FROM evidence e
           JOIN evidence_techniques et ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id
           JOIN attack_techniques t ON t.id=et.technique_id
           WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id,e.id""", args
    )
    reports = db.execute(
        "SELECT * FROM reports WHERE tenant_id=? AND case_id=? ORDER BY created_at,id",
        args,
    )
    meta = db.execute(
        "SELECT assigned_to, resolution_note, resolved_by FROM case_workflow_meta WHERE tenant_id=? AND case_id=?",
        args,
    ).fetchone()
    remediations = db.execute(
        "SELECT * FROM remediation_actions WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC, id",
        args,
    )
    recs = list_recommendations(db, tenant, key)
    return {
        "case": case_view(row),
        "assignedTo": _clean(meta["assigned_to"]) if meta and meta["assigned_to"] else None,
        "resolutionNote": _clean(meta["resolution_note"]) if meta and meta["resolution_note"] else None,
        "resolvedBy": _clean(meta["resolved_by"]) if meta and meta["resolved_by"] else None,
        "techniques": [
            {"id": t["id"], "name": t["name"], "url": t["url"], "evidenceId": t["evidence_id"]}
            for t in techniques
        ],
        "evidence": [
            {
                "id": r["id"],
                "source": _clean(r["source"]),
                "kind": _clean(r["kind"]),
                "summary": _clean(r["detail"]),
                "observedAt": iso(r["observed_at"]),
            }
            for r in evidence
        ],
        "timeline": [
            {
                "id": r["id"],
                "actor": _clean(r["recorded_actor"] or SYSTEM_ACTORS.get(r["kind"])),
                "event": r["kind"],
                "summary": _clean(r["message"]),
                "createdAt": iso(r["created_at"]),
            }
            for r in events
        ],
        "reports": [
            {
                "id": r["id"],
                "kind": r["kind"],
                "title": _clean(r["title"]),
                "summary": _clean(r["summary"]),
                "evidenceIds": json.loads(r["evidence_ids"]),
                "createdAt": iso(r["created_at"]),
            }
            for r in reports
        ],
        "recommendations": recs,
        "remediations": [
            {
                "id": r["id"],
                "caseId": r["case_id"],
                "recommendationId": r["recommendation_id"],
                "actionType": _clean(r["action_type"]),
                "category": _clean(r["category"]),
                "target": _clean(r["target"]),
                "priority": r["priority"],
                "highImpact": bool(r["high_impact"]),
                "status": r["status"],
                "executionMode": r["execution_mode"],
                "operatorNote": _clean(r["operator_note"]),
                "approvedBy": _clean(r["approved_by"]),
                "evidenceId": r["evidence_id"],
                "verificationEvidenceId": r["verification_evidence_id"],
                "createdAt": iso(r["created_at"]),
                "updatedAt": iso(r["updated_at"]),
                "completedAt": iso(r["completed_at"]),
            }
            for r in remediations
        ],
    }


def list_recommendations(db, tenant, case_id):
    rows = db.execute(
        """SELECT * FROM defense_recommendations
           WHERE tenant_id=? AND case_id=?
           ORDER BY CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, created_at DESC, id""",
        (tenant, case_id),
    )
    return [
        {
            "id": r["id"],
            "caseId": r["case_id"],
            "category": _clean(r["category"]),
            "priority": r["priority"],
            "actionType": _clean(r["action_type"]),
            "target": _clean(r["target"]),
            "rationale": _clean(r["rationale"]),
            "highImpactContainment": bool(r["high_impact_containment"]),
            "status": r["status"],
            "createdAt": iso(r["created_at"]),
        }
        for r in rows
    ]


def store_recommendations(db, tenant, case_id, items):
    now = int(time.time())
    stored = []
    for item in items:
        rec_id = f"rec-{uuid4().hex[:12]}"
        priority = str(item.get("priority") or "medium").lower()
        if priority not in {"critical", "high", "medium", "low"}:
            priority = "medium"
        category = _clean(str(item.get("category") or "hardening"))[:64]
        action_type = _clean(str(item.get("actionType") or item.get("action_type") or "review"))[:80]
        target = _clean(str(item.get("target") or "unknown"))[:160]
        rationale = _clean(str(item.get("rationale") or ""))[:1000]
        high_impact = 1 if item.get("highImpactContainment") or item.get("high_impact_containment") else 0
        db.execute(
            """INSERT INTO defense_recommendations
               (tenant_id,id,case_id,category,priority,action_type,target,rationale,high_impact_containment,status,created_at)
               VALUES (?,?,?,?,?,?,?,?,?,'recommended',?)""",
            (tenant, rec_id, case_id, category, priority, action_type, target, rationale, high_impact, now),
        )
        stored.append(rec_id)
    return stored


def list_cases(db, tenant, q, severity, status, limit, offset):
    clauses = ["tenant_id=?", "title NOT LIKE 'AIDR_Detections%'"]
    args = [tenant]
    if q:
        clauses.append(
            "(instr(lower(title),lower(?))>0 OR instr(lower(entity),lower(?))>0 OR id=?"
            " OR id IN (SELECT e.case_id FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id"
            " AND et.evidence_id=e.id WHERE e.tenant_id=cases.tenant_id AND upper(et.technique_id)=upper(?)))"
        )
        args.extend([q, q, q, q])
    for column, value in (("severity", severity), ("status", status)):
        if value:
            clauses.append(column + "=?")
            args.append(value)
    where = " AND ".join(clauses)
    rows = db.execute(
        "SELECT * FROM cases WHERE "
        + where
        + " ORDER BY updated_at DESC,id LIMIT ? OFFSET ?",
        (*args, limit, offset),
    )
    return {
        "items": [case_view(row) for row in rows],
        "total": db.execute(
            "SELECT count(*) FROM cases WHERE " + where, args
        ).fetchone()[0],
    }
