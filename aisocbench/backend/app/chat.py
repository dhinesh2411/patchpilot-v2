"""Autonomous Security Chatbot Assistant API and SSE stream."""
import asyncio
import json
import time
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from . import auth, research_agent
from .cases import case_row, iso
from .db import connect, transaction
from .research_agent import redact


class ChatPrompt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=2000)
    caseId: str | None = Field(default=None, max_length=64)


CHAT_USER_PER_MINUTE = 10
CHAT_TENANT_PER_MINUTE = 40


def _transport():
    return None


def _proactive_snapshot(db, tenant: str) -> dict:
    alerts = [
        {
            "caseId": r["id"],
            "title": redact(r["title"]),
            "severity": r["severity"],
            "status": r["status"],
            "entity": redact(r["entity"]),
            "updatedAt": iso(r["updated_at"]),
        }
        for r in db.execute(
            """SELECT id, title, severity, status, entity, updated_at FROM cases
               WHERE tenant_id=? AND (severity IN ('high','critical') OR status IN ('queued','investigating','escalated'))
               ORDER BY updated_at DESC, id LIMIT 20""",
            (tenant,),
        )
    ]
    recommendations = [
        {
            "id": r["id"],
            "caseId": r["case_id"],
            "priority": r["priority"],
            "actionType": redact(r["action_type"]),
            "target": redact(r["target"]),
            "highImpactContainment": bool(r["high_impact_containment"]),
            "createdAt": iso(r["created_at"]),
        }
        for r in db.execute(
            """SELECT id, case_id, priority, action_type, target, high_impact_containment, created_at
               FROM defense_recommendations WHERE tenant_id=?
               ORDER BY created_at DESC, id LIMIT 20""",
            (tenant,),
        )
    ]
    return {"alerts": alerts, "recommendations": recommendations}


def _gather_context(db, tenant: str, case_id: str | None) -> tuple[list[dict], list[dict], list[dict]]:
    case_filter = " AND case_id=?" if case_id else ""
    params = (tenant, case_id) if case_id else (tenant,)
    ev_rows = db.execute(
        f"SELECT id, source, detail FROM evidence WHERE tenant_id=?{case_filter} ORDER BY observed_at DESC, id LIMIT 8",
        params,
    ).fetchall()
    rep_rows = db.execute(
        f"SELECT id, title, summary FROM reports WHERE tenant_id=?{case_filter} ORDER BY created_at DESC, id LIMIT 3",
        params,
    ).fetchall()
    case_sql = (
        "SELECT id, title, severity, status, verdict, summary, entity FROM cases WHERE tenant_id=? AND id=?"
        if case_id
        else "SELECT id, title, severity, status, verdict, summary, entity FROM cases WHERE tenant_id=? ORDER BY updated_at DESC, id LIMIT 3"
    )
    case_rows = db.execute(case_sql, params).fetchall()
    rec_rows = db.execute(
        f"SELECT id, priority, action_type, target, rationale FROM defense_recommendations WHERE tenant_id=?{case_filter} ORDER BY created_at DESC LIMIT 6",
        params,
    ).fetchall()

    items = [
        {"id": r["id"], "source": redact(r["source"]), "detail": redact(r["detail"])}
        for r in ev_rows
    ]
    recs = [
        {
            "id": r["id"],
            "priority": r["priority"],
            "actionType": redact(r["action_type"]),
            "target": redact(r["target"]),
            "rationale": redact(r["rationale"]),
        }
        for r in rec_rows
    ]
    extra_items = []
    for r in case_rows:
        extra_items.append({
            "id": r["id"],
            "source": redact(f"case:{r['id']} ({r['severity']}/{r['status']}/{r['verdict']})"),
            "detail": redact(f"{r['title']} on {r['entity']}: {r['summary'] or ''}"),
        })
    for r in rep_rows:
        extra_items.append({
            "id": r["id"],
            "source": redact(f"report:{r['title']}"),
            "detail": redact(r["summary"]),
        })
    for rec in recs[:3]:
        extra_items.append({
            "id": rec["id"],
            "source": redact(f"recommendation:{rec['priority']} {rec['actionType']}"),
            "detail": redact(f"Target {rec['target']}: {rec['rationale']}"),
        })
    return items, recs, extra_items


def _fallback_answer(items: list[dict], recs: list[dict], extra_items: list[dict] | None = None) -> tuple[str, list[str]]:
    extra = extra_items or []
    if not items and not recs and not extra:
        return ("No matching tenant evidence or defense recommendations are currently recorded.", [])
    ev_ids = [item["id"] for item in items[:5]]
    parts = []
    if items:
        parts.append(f"Reviewed {len(items)} evidence record(s): {items[0]['source']} — {items[0]['detail'][:240]}.")
    elif extra:
        parts.append(f"{extra[0]['source']}: {extra[0]['detail'][:240]}.")
    if recs:
        top = recs[0]
        parts.append(f"Top defense recommendation ({top['priority']}): {top['actionType']} on {top['target']} ({top['rationale'][:200]}).")
    return (redact(" ".join(parts)), ev_ids)


def create_router(path, user, check_csrf, cookie_name):
    router = APIRouter()

    @router.get("/api/chat/messages")
    def list_messages(
        request: Request,
        caseId: str | None = Query(None, max_length=64),
        limit: int = Query(50, ge=1, le=200),
    ):
        case_id = (caseId or "").strip() or None
        with connect(path) as db:
            principal = user(db, request)
            tenant = principal["tenant_id"]
            if case_id:
                case_row(db, tenant, case_id)
            case_filter = " AND case_id=?" if case_id else ""
            params = (tenant, principal["id"], case_id, limit) if case_id else (tenant, principal["id"], limit)
            rows = db.execute(
                f"""SELECT * FROM chat_messages
                   WHERE tenant_id=? AND user_id=?{case_filter}
                   ORDER BY created_at DESC, rowid DESC LIMIT ?""",
                params,
            ).fetchall()
            rows = list(reversed(rows))
            snapshot = _proactive_snapshot(db, tenant)
        return {
            "messages": [
                {
                    "id": r["id"],
                    "caseId": r["case_id"],
                    "role": r["role"],
                    "content": redact(r["content"]),
                    "evidenceIds": json.loads(r["evidence_ids"]),
                    "createdAt": iso(r["created_at"]),
                }
                for r in rows
            ],
            "alerts": snapshot["alerts"],
            "recommendations": snapshot["recommendations"],
        }

    @router.post("/api/chat")
    async def post_chat(body: ChatPrompt, request: Request):
        case_id = (body.caseId or "").strip() or None
        with connect(path) as db:
            principal = user(db, request)
            check_csrf(request)
            if principal["role"] == "viewer":
                raise HTTPException(403, "Chat requires an analyst or administrative role.")
            tenant = principal["tenant_id"]
            if case_id:
                case_row(db, tenant, case_id)
            now = int(time.time())
            # Each prompt can trigger a paid model call: bound it per analyst and per tenant.
            recent_user = db.execute(
                "SELECT count(*) FROM chat_messages WHERE tenant_id=? AND user_id=? AND role='user' AND created_at>?",
                (tenant, principal["id"], now - 60)).fetchone()[0]
            recent_tenant = db.execute(
                "SELECT count(*) FROM chat_messages WHERE tenant_id=? AND role='user' AND created_at>?",
                (tenant, now - 60)).fetchone()[0]
            if recent_user >= CHAT_USER_PER_MINUTE or recent_tenant >= CHAT_TENANT_PER_MINUTE:
                raise HTTPException(429, "Assistant budget reached. Retry in one minute.")
            clean_prompt = redact(body.message.strip())
            if not clean_prompt:
                raise HTTPException(422, "Message cannot be empty.")
            items, recs, extra_items = _gather_context(db, tenant, case_id)

        try:
            config = research_agent.settings(tenant, "assistant")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            config = None

        answer_text = ""
        cited_ids: list[str] = []
        agent_items = (items + extra_items)[:12]
        if config and agent_items:
            report_ctx = {"kind": "assistant", "prompt": clean_prompt, "items": agent_items}
            result = await research_agent.run_agent(report_ctx, config, transport=_transport())
            if result.get("status") == "assessed":
                answer_text = redact(result["summary"])
                for finding in result.get("findings", []):
                    for eid in finding.get("evidenceIds", []):
                        if eid not in cited_ids:
                            cited_ids.append(eid)
        if not answer_text:
            answer_text, cited_ids = _fallback_answer(items, recs, extra_items)

        now = int(time.time())
        user_msg_id = f"msg-{uuid4().hex[:12]}"
        asst_msg_id = f"msg-{uuid4().hex[:12]}"
        with connect(path) as db, transaction(db):
            db.execute(
                """INSERT INTO chat_messages(tenant_id,id,user_id,case_id,role,content,evidence_ids,created_at)
                   VALUES (?,?,?,?,'user',?,'[]',?)""",
                (tenant, user_msg_id, principal["id"], case_id, clean_prompt, now),
            )
            db.execute(
                """INSERT INTO chat_messages(tenant_id,id,user_id,case_id,role,content,evidence_ids,created_at)
                   VALUES (?,?,?,?,'assistant',?,?,?)""",
                (tenant, asst_msg_id, principal["id"], case_id, answer_text, json.dumps(cited_ids), now),
            )

        return {
            "user": {
                "id": user_msg_id,
                "caseId": case_id,
                "role": "user",
                "content": clean_prompt,
                "evidenceIds": [],
                "createdAt": iso(now),
            },
            "assistant": {
                "id": asst_msg_id,
                "caseId": case_id,
                "role": "assistant",
                "content": answer_text,
                "evidenceIds": cited_ids,
                "createdAt": iso(now),
            },
        }

    @router.get("/api/chat/stream")
    async def chat_stream(request: Request):
        token = request.cookies.get(cookie_name)

        def _auth_check():
            with connect(path) as db:
                user(db, request)

        await asyncio.to_thread(_auth_check)

        def _poll_snapshot():
            with connect(path) as db:
                try:
                    principal = auth.identity(db, token, touch=False)
                except HTTPException:
                    return None
                return _proactive_snapshot(db, principal["tenant_id"])

        async def updates():
            last_digest = None
            for _ in range(150):
                if await request.is_disconnected():
                    return
                snapshot = await asyncio.to_thread(_poll_snapshot)
                if snapshot is None:
                    yield "event: expired\ndata: {}\n\n"
                    return
                payload = json.dumps(snapshot, sort_keys=True)
                if payload != last_digest:
                    yield f"event: update\ndata: {payload}\n\n"
                    last_digest = payload
                else:
                    yield ": heartbeat\n\n"
                await asyncio.sleep(2)

        return StreamingResponse(
            updates(),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    return router
