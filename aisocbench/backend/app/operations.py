import json
from fastapi import APIRouter, Query, Request

from .cases import iso, list_recommendations
from .db import connect
from .research_agent import redact


def _clean(value):
    return redact(value) if isinstance(value, str) else value


def create_router(path, user):
    router = APIRouter()

    @router.get("/api/operations")
    def operations(request: Request):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            db.execute("BEGIN")
            collectors = db.execute(
                "SELECT * FROM collector_state WHERE tenant_id=? ORDER BY source",
                (tenant,),
            )
            work = db.execute(
                "SELECT stage,count(*) jobs,min(due) due FROM work WHERE tenant_id=? GROUP BY stage ORDER BY stage",
                (tenant,),
            )
            models = db.execute(
                """SELECT stage,model,count(*) runs,sum(input_tokens) input,sum(output_tokens) output
                               FROM model_usage WHERE tenant_id=? GROUP BY stage,model ORDER BY stage,model""",
                (tenant,),
            )
            deliveries = db.execute(
                """SELECT channel,state,count(*) n FROM notification_deliveries
                                 WHERE tenant_id=? GROUP BY channel,state ORDER BY channel,state""",
                (tenant,),
            )
            return {
                "collectors": [
                    {
                        "source": r["source"],
                        "cursorPresent": bool(r["cursor"]),
                        "lastSuccess": iso(r["last_success"]),
                        "lastError": _clean(r["last_error"]),
                        "failures": r["failures"],
                        "nextPoll": iso(r["next_at"]),
                    }
                    for r in collectors
                ],
                "work": [
                    {
                        "stage": r["stage"],
                        "jobs": r["jobs"],
                        "earliestDue": iso(r["due"]),
                    }
                    for r in work
                ],
                "models": [
                    {
                        "model": _clean(r["model"]),
                        "stage": r["stage"],
                        "runs": r["runs"],
                        "inputTokens": r["input"],
                        "outputTokens": r["output"],
                    }
                    for r in models
                ],
                "deliveries": [
                    {"channel": r["channel"], "state": r["state"], "count": r["n"]}
                    for r in deliveries
                ],
            }

    @router.get("/api/reports")
    def reports(
        request: Request,
        q: str = Query("", max_length=200),
        kind: str = Query("", max_length=30),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            db.execute("BEGIN")
            relation = """ FROM reports r JOIN cases c ON c.tenant_id=r.tenant_id AND c.id=r.case_id
                         WHERE r.tenant_id=? AND (?='' OR kind=?) AND (instr(lower(r.title),lower(?))>0
                         OR instr(lower(c.title),lower(?))>0 OR instr(lower(r.summary),lower(?))>0)"""
            parameters = (tenant, kind, kind, q, q, q)
            total = db.execute("SELECT count(*)" + relation, parameters).fetchone()[0]
            rows = db.execute(
                "SELECT r.*,c.title case_title"
                + relation
                + " ORDER BY r.created_at DESC,r.id LIMIT ? OFFSET ?",
                (*parameters, limit, offset),
            ).fetchall()
            recs_by_case = {}
            for r in rows:
                cid = r["case_id"]
                if cid not in recs_by_case:
                    recs_by_case[cid] = list_recommendations(db, tenant, cid)
            return {
                "total": total,
                "items": [
                    {
                        "id": r["id"],
                        "caseId": r["case_id"],
                        "caseTitle": _clean(r["case_title"]),
                        "kind": r["kind"],
                        "title": _clean(r["title"]),
                        "summary": _clean(r["summary"]),
                        "evidenceIds": json.loads(r["evidence_ids"]),
                        "recommendations": recs_by_case[r["case_id"]],
                        "createdAt": iso(r["created_at"]),
                    }
                    for r in rows
                ],
            }

    return router
