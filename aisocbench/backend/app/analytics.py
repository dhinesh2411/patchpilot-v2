"""Tenant-scoped chart series for the SOC overview: severity trends, sources, pipeline, techniques and entities."""
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request

from .cases import iso
from .ciso import tactic_coverage
from .db import connect
from .research_agent import redact

PERIODS = {1, 7, 30, 90}
SEVERITIES = ("critical", "high", "medium", "low")


def analytics(db, tenant, days, now=None):
    now_dt = datetime.fromtimestamp(int(now or time.time()), timezone.utc)
    first = now_dt.date() - timedelta(days=days - 1)
    start = int(datetime.combine(first, datetime.min.time(), timezone.utc).timestamp())
    end = int(now_dt.timestamp()) + 1
    labels = [(first + timedelta(days=i)).isoformat() for i in range(days)]
    args = (tenant, start, end)
    no_aidr = "title NOT LIKE 'AIDR_Detections%'"

    by_day = {d: dict.fromkeys(SEVERITIES, 0) for d in labels}
    for day, sev, n in db.execute(f"""SELECT date(created_at,'unixepoch'),severity,count(*) FROM cases
            WHERE tenant_id=? AND created_at>=? AND created_at<? AND {no_aidr} GROUP BY 1,2""", args):
        if day in by_day:
            by_day[day][sev] = n
    alerts = dict.fromkeys(labels, 0)
    for query in ("SELECT date(observed_at,'unixepoch'),count(*) FROM alert_receipts WHERE tenant_id=? AND observed_at>=? AND observed_at<? GROUP BY 1",
                  "SELECT date(observed_at,'unixepoch'),count(*) FROM ingested_events WHERE tenant_id=? AND observed_at>=? AND observed_at<? GROUP BY 1"):
        for day, n in db.execute(query, args):
            if day in alerts:
                alerts[day] += n
    tokens = dict.fromkeys(labels, 0)
    for day, n in db.execute("""SELECT date(created_at,'unixepoch'),sum(coalesce(input_tokens,0)+coalesce(output_tokens,0))
            FROM model_usage WHERE tenant_id=? AND created_at>=? AND created_at<? GROUP BY 1""", args):
        if day in tokens:
            tokens[day] = n or 0

    def counts(query):
        return [dict(key=redact(str(k)), count=n) for k, n in db.execute(query, args)]

    created = db.execute(f"SELECT count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? AND {no_aidr}", args).fetchone()[0]

    def reached(kind):
        return db.execute(f"""SELECT count(DISTINCT r.case_id) FROM reports r JOIN cases c ON c.tenant_id=r.tenant_id
            AND c.id=r.case_id WHERE r.tenant_id=? AND c.created_at>=? AND c.created_at<? AND c.{no_aidr} AND r.kind=?""",
                          (*args, kind)).fetchone()[0]

    status = dict(db.execute(f"SELECT status,count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? AND {no_aidr} "
                             "GROUP BY status", args))
    techniques = [dict(id=r[0], name=r[1], count=r[2], cases=r[3]) for r in db.execute(
        """SELECT t.id,t.name,count(*),count(DISTINCT e.case_id) FROM evidence_techniques et
           JOIN evidence e ON e.tenant_id=et.tenant_id AND e.id=et.evidence_id JOIN attack_techniques t ON t.id=et.technique_id
           WHERE et.tenant_id=? AND e.observed_at>=? AND e.observed_at<? GROUP BY t.id ORDER BY 3 DESC, t.id LIMIT 10""", args)]
    entities = [dict(entity=redact(r[0]), cases=r[1], worst=r[2], open=r[3]) for r in db.execute(
        f"""SELECT entity,count(*),max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END),
            sum(status!='closed') FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? AND {no_aidr}
            GROUP BY entity ORDER BY 2 DESC, 3 DESC LIMIT 8""", args)]
    for e in entities:
        e["worst"] = {4: "critical", 3: "high", 2: "medium", 1: "low"}[e["worst"]]
    recent = [dict(id=r["id"], title=redact(r["title"]), severity=r["severity"], status=r["status"],
                   entity=redact(r["entity"]), updatedAt=iso(r["updated_at"])) for r in db.execute(
        f"SELECT id,title,severity,status,entity,updated_at FROM cases WHERE tenant_id=? AND {no_aidr} ORDER BY updated_at DESC LIMIT 8",
        (tenant,))]
    return dict(
        periodDays=days, generatedAt=iso(int(now_dt.timestamp())),
        severityTrend=[dict(day=d, **by_day[d]) for d in labels],
        alertTrend=[dict(day=d, count=alerts[d]) for d in labels],
        tokenTrend=[dict(day=d, tokens=tokens[d]) for d in labels],
        sources=counts(f"SELECT source,count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? AND {no_aidr} "
                       "GROUP BY source ORDER BY 2 DESC LIMIT 8"),
        verdicts=counts(f"SELECT verdict,count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? AND {no_aidr} "
                        "GROUP BY verdict ORDER BY 2 DESC"),
        status={s: status.get(s, 0) for s in ("queued", "investigating", "escalated", "closed")},
        pipeline=[dict(stage="created", label="Cases created", count=created),
                  dict(stage="triage", label="L1 triage", count=reached("triage")),
                  dict(stage="deep", label="L2 deep analysis", count=reached("deep")),
                  dict(stage="advanced", label="L3 advanced", count=reached("advanced")),
                  dict(stage="report", label="Full report issued", count=reached("investigation"))],
        techniques=techniques, entities=entities, recent=recent,
        automation=automation(db, tenant, start, end, labels),
        tactics=tactic_coverage(db, tenant, int(now_dt.timestamp()), days),
    )


DECISIONS = ("case_closed", "case_escalated", "recovery_exhausted")
AGENT_ACTIONS = ("detection_promoted", "alert_received", "stage_started", "assessment_saved", "conflicting_evidence",
                 "stage_retry", "case_closed", "case_escalated", "recovery_exhausted", "case_reopened",
                 "investigation_report", "related_case")


def automation(db, tenant, start, end, labels):
    """How much of the SOC ran without a person: only the autonomous pipeline closes cases, after independent
    verification; anything it cannot verify is escalated. Rates are null when there is nothing to measure."""
    args = (tenant, start, end)
    _no_aidr = "title NOT LIKE 'AIDR_Detections%'"
    status = dict(db.execute(f"SELECT status,count(*) FROM cases WHERE tenant_id=? AND created_at>=? AND created_at<? AND {_no_aidr} "
                             "GROUP BY status", args))
    closed, escalated = status.get("closed", 0), status.get("escalated", 0)
    in_flight = status.get("queued", 0) + status.get("investigating", 0)
    decided = closed + escalated
    marks = ",".join("?" * len(DECISIONS))
    timing = db.execute(f"""SELECT avg(first - created_at), avg(CASE WHEN closed THEN first - created_at END), count(*)
        FROM (SELECT c.created_at, c.status='closed' AS closed, min(e.created_at) AS first FROM cases c
              JOIN events e ON e.tenant_id=c.tenant_id AND e.case_id=c.id AND e.kind IN ({marks})
              WHERE c.tenant_id=? AND c.created_at>=? AND c.created_at<? AND c.{_no_aidr} GROUP BY c.id)""",
                        (*DECISIONS, *args)).fetchone()
    by_day = {d: {"autoClosed": 0, "escalated": 0} for d in labels}
    for day, kind, n in db.execute(f"""SELECT date(created_at,'unixepoch'),kind,count(*) FROM events
            WHERE tenant_id=? AND created_at>=? AND created_at<? AND kind IN ({marks}) GROUP BY 1,2""",
                                   (*args, *DECISIONS)):
        if day in by_day:
            by_day[day]["autoClosed" if kind == "case_closed" else "escalated"] += n
    acts = ",".join("?" * len(AGENT_ACTIONS))
    actions = [dict(id=r[0], caseId=r[1], kind=r[2], message=redact(r[3]), at=iso(r[4]), title=redact(r[5] or ""),
                    severity=r[6]) for r in db.execute(
        f"""SELECT e.id,e.case_id,e.kind,e.message,e.created_at,c.title,c.severity FROM events e
            LEFT JOIN cases c ON c.tenant_id=e.tenant_id AND c.id=e.case_id
            WHERE e.tenant_id=? AND e.kind IN ({acts}) ORDER BY e.created_at DESC, e.id DESC LIMIT 14""", (tenant, *AGENT_ACTIONS))]
    return dict(
        autoClosed=closed, escalated=escalated, inFlight=in_flight, decided=decided,
        autonomyRate=round(closed / decided, 4) if decided else None,
        meanDecisionSeconds=round(timing[0]) if timing[0] is not None else None,
        meanAutoCloseSeconds=round(timing[1]) if timing[1] is not None else None,
        decisionTrend=[dict(day=d, **by_day[d]) for d in labels],
        actions=actions,
    )


def create_router(path, user):
    api = APIRouter()

    @api.get("/api/analytics")
    def get_analytics(request: Request, days: int = 7):
        if days not in PERIODS:
            raise HTTPException(422, "Period must be 1, 7, 30 or 90 days.")
        with connect(path) as db:
            principal = user(db, request)
            return analytics(db, principal["tenant_id"], days)

    return api
