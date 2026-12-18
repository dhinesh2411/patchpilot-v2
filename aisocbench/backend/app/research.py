"""Scoped research over observed case evidence. All query values are bound parameters."""
import json
import re
import time
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from typing import Literal

from .db import connect, transaction
from .intel_provider import enrich
from .research_agent import assess, redact_obj as sanitize_report

router = APIRouter()
COMMON = set("find suspicious activity in for during the last past days day hours hour investigate analyze search records about any all look up show me security related to seven thirty".split())
AUTH_TERMS = ("authentication", "login", "sign-in", "logon")
WINDOW = re.compile(r"\b(?:last|past)\s+(\d+|seven|thirty)\s+(days?|hours?)\b", re.I)


class Query(BaseModel):
    kind: Literal["intel"]
    prompt: str = Field(min_length=2, max_length=500)


def iso(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def collect(db, tenant, query, now):
    prompt = query.prompt.strip()
    match = WINDOW.search(prompt)
    duration = 7 * 86400
    if match:
        raw = match[1].lower()
        n = int({"seven": "7", "thirty": "30"}.get(raw, raw))
        duration = n * (3600 if match[2].lower().startswith("hour") else 86400)
        if not 0 < duration <= 90 * 86400:
            raise HTTPException(422, "Choose a window of up to 90 days.")
        prompt = WINDOW.sub("", prompt)
    terms = list(dict.fromkeys(t.strip(".").lower() for t in re.findall(r"[\w.@:/-]{2,}", prompt)
                               if t.lower() not in COMMON and t.strip(".")))[:8]
    if not terms:
        raise HTTPException(422, "Include an indicator, entity, or event type.")
    groups = []
    params = [tenant, now - duration, now]
    for term in terms:
        alternatives = AUTH_TERMS if term in AUTH_TERMS else (term,)
        groups.append("(" + " OR ".join("instr(haystack, ?) > 0" for _ in alternatives) + ")")
        params.extend(alternatives)
    where = " AND ".join(groups)
    rows = db.execute(f"""SELECT * FROM (SELECT e.*, lower(c.title || ' ' || c.entity || ' ' ||
         e.source || ' ' || e.kind || ' ' || e.detail) AS haystack FROM evidence e JOIN cases c
         ON c.tenant_id=e.tenant_id AND c.id=e.case_id WHERE e.tenant_id=? AND e.observed_at BETWEEN ? AND ?)
         WHERE {where} ORDER BY observed_at DESC,id LIMIT 51""", params).fetchall()
    items = [dict(id=r["id"], caseId=r["case_id"], source=r["source"], detail=r["detail"],
                  observedAt=iso(r["observed_at"])) for r in rows[:50]]
    limitations = ["Coverage is limited to this tenant's collected case evidence.",
                   "Matching text establishes a sighting. Reputation and attribution require further evidence."]
    if len(rows) > 50:
        limitations.append("Showing the 50 most recent matching records.")
    return dict(id=str(uuid.uuid4()), kind=query.kind, prompt=query.prompt, createdAt=iso(now),
                windowStart=iso(now-duration), terms=terms, items=items, limitations=limitations,
                summary=f"Returned {len(items)} matching records across {len({r['caseId'] for r in items})} cases.")


def create_router(path, user, check_csrf):
    api = APIRouter()

    @api.get("/api/research")
    def history(request: Request):
        with connect(path) as db:
            actor = user(db, request)
            rows = db.execute("""SELECT snapshot FROM research_reports WHERE tenant_id=? AND json_extract(snapshot,'$.kind')='intel'
                              ORDER BY created_at DESC,id DESC LIMIT 25""", (actor["tenant_id"],)).fetchall()
            return {"items":[sanitize_report(json.loads(r[0])) for r in rows]}

    @api.post("/api/research", status_code=201)
    def run(request: Request, query: Query):
        check_csrf(request)
        now = int(time.time())
        with connect(path) as db, transaction(db):
            actor = user(db, request)
            specialty = "intelligence_analyst"
            if actor["role"] not in ("super_admin","tenant_admin","soc_manager","soc_analyst",specialty):
                raise HTTPException(403,"Your role cannot run this research workflow.")
            tenant = actor["tenant_id"]
            if db.execute("SELECT count(*) FROM research_reports WHERE tenant_id=? AND created_at>?",
                          (tenant, now-60)).fetchone()[0]>=12:
                raise HTTPException(429,"Research budget reached. Retry in one minute.")
            result = sanitize_report(collect(db, tenant, query, now))
            db.execute("INSERT INTO research_reports VALUES (?,?,?,?,?)",
                       (tenant,result["id"],actor["id"],now,json.dumps(result)))
            db.execute("INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                       (tenant,actor["id"],"research."+query.kind,now))
        sources, note = enrich(tenant,query.prompt)
        if note:
            result["externalSources"]=sources
            result["limitations"].append(note)
        assessment = assess(tenant,result)
        if assessment:
            result["assessment"]=assessment
        if assessment or note:
            result = sanitize_report(result)
            with connect(path) as db, transaction(db):
                current=user(db,request)
                if (current["id"]!=actor["id"] or current["tenant_id"]!=tenant or
                        current["role"] not in ("super_admin","tenant_admin","soc_manager","soc_analyst",specialty)):
                    raise HTTPException(403,"Session changed during research.")
                db.execute("UPDATE research_reports SET snapshot=? WHERE tenant_id=? AND id=? AND actor=?",
                           (json.dumps(result),tenant,result["id"],actor["id"]))
        return sanitize_report(result)

    @api.get("/api/research/{report_id}/report.pdf")
    def research_pdf(request: Request, report_id: str):
        from fastapi.responses import Response
        from .report_pdf import render_research_pdf
        with connect(path) as db:
            actor = user(db, request)
            row = db.execute("SELECT snapshot FROM research_reports WHERE tenant_id=? AND id=?",
                             (actor["tenant_id"],report_id)).fetchone()
            if not row:
                raise HTTPException(404,"Research report not found.")
            result=sanitize_report(json.loads(row[0]))
        return Response(render_research_pdf(result),media_type="application/pdf",
                        headers={"Content-Disposition":'attachment; filename="research-report.pdf"'})

    @api.get("/api/metrics")
    def operational_metrics(request: Request, days: int = 7):
        from .metrics import metrics
        if days not in (1,7,30):
            raise HTTPException(422,"Choose 1, 7 or 30 days.")
        with connect(path) as db:
            actor=user(db,request)
            return metrics(db,actor["tenant_id"],days)

    return api
