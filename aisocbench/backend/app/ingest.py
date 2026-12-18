"""Push ingestion API for website, server, auth, cloud, and firewall telemetry."""
import hashlib
import hmac
import json
import math
import os
import time
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Query, Request

from . import application_registry, detection
from .db import connect, transaction
from .research_agent import env_token, redact, redact_obj

SOURCE_TYPES = {"website", "server", "auth", "cloud", "firewall"}
MAX_BATCH = 100


def _configured_token() -> str | None:
    try:
        token = env_token("SOC_INGEST_TOKEN")
    except ValueError as exc:
        raise HTTPException(500, "Configure only one of SOC_INGEST_TOKEN or SOC_INGEST_TOKEN_FILE.") from exc
    except OSError as exc:
        raise HTTPException(500, "Configured SOC_INGEST_TOKEN_FILE is unreadable.") from exc
    if not token:
        return None
    if len(token) < 32:
        raise HTTPException(500, "Configured SOC_INGEST_TOKEN must be at least 32 characters.")
    return token


def _parse_observed_at(value, now: int) -> int:
    lo = now - 86400 * 90
    hi = now + 60
    if value is None or value == "":
        return now
    parsed = now
    if isinstance(value, int) and not isinstance(value, bool):
        parsed = value
    elif isinstance(value, float):
        if not math.isfinite(value):
            return now
        parsed = int(value)
    else:
        text = str(value).strip()
        try:
            num = float(text)
            if not math.isfinite(num):
                return now
            parsed = int(num)
        except (ValueError, OverflowError):
            try:
                dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                parsed = int(dt.timestamp())
            except ValueError:
                return now
    return max(lo, min(hi, parsed))


def _normalize_event(raw_ev: dict, now: int) -> dict:
    if not isinstance(raw_ev, dict):
        raise HTTPException(422, "Each event must be a JSON object.")
    source_type = str(raw_ev.get("sourceType") or raw_ev.get("source_type") or "server").strip().lower()
    if source_type not in SOURCE_TYPES:
        raise HTTPException(422, f"Unsupported sourceType '{source_type}'.")
    message = str(raw_ev.get("message") or raw_ev.get("detail") or raw_ev.get("summary") or "").strip()
    if not message:
        raise HTTPException(422, "Event message is required.")
    source = str(raw_ev.get("source") or source_type).strip()[:120]
    entity = str(raw_ev.get("entity") or raw_ev.get("ip") or raw_ev.get("host") or raw_ev.get("user") or "unknown").strip()[:120]
    raw_obs = raw_ev.get("observedAt")
    if raw_obs is None:
        raw_obs = raw_ev.get("timestamp")
    observed_at = _parse_observed_at(raw_obs, now)
    ext_id = raw_ev.get("id") or raw_ev.get("eventId")
    clean_raw = redact_obj(raw_ev)
    clean_msg = redact(message)[:4000]
    if ext_id:
        dedup_basis = f"id:{source_type}:{ext_id}"
    else:
        dedup_basis = f"hash:{source_type}:{source}:{entity}:{observed_at}:{clean_msg}"
    dedup_key = hashlib.sha256(dedup_basis.encode("utf-8")).hexdigest()
    def _str_list(raw_val, max_len=128, max_items=32):
        if isinstance(raw_val, list):
            return [redact(str(x).strip())[:max_len] for x in raw_val if isinstance(x, str) and x.strip()][:max_items]
        if isinstance(raw_val, str) and raw_val.strip():
            return [redact(raw_val.strip())[:max_len]]
        return []

    host_groups = _str_list(raw_ev.get("hostGroups") or raw_ev.get("host_groups") or raw_ev.get("groups"))
    tags = _str_list(raw_ev.get("tags") or raw_ev.get("sensor_tags") or raw_ev.get("labels"))
    ips = list(dict.fromkeys([
        *_str_list(raw_ev.get("ips") or raw_ev.get("source_ips"), 64, 16),
        *_str_list(raw_ev.get("ip") or raw_ev.get("src_ip") or raw_ev.get("client_ip") or raw_ev.get("local_ip") or raw_ev.get("external_ip"), 64, 4),
    ]))[:16]
    source_products = _str_list(
        raw_ev.get("sourceProducts") or raw_ev.get("source_products") or raw_ev.get("product") or raw_ev.get("vendor"),
        128,
        16,
    )
    app_hint = (
        raw_ev.get("applicationId")
        or raw_ev.get("application_id")
        or raw_ev.get("endpointId")
        or raw_ev.get("endpoint_id")
        or raw_ev.get("app")
        or raw_ev.get("endpoint")
    )
    agent_hint = raw_ev.get("agentId") or raw_ev.get("agent_id") or raw_ev.get("device_id")
    host_hint = raw_ev.get("hostname") or raw_ev.get("host") or raw_ev.get("host_name")
    rule_hint = raw_ev.get("rule") or raw_ev.get("rule_name") or raw_ev.get("ruleName") or raw_ev.get("pattern_id")
    cloud_acct_hint = (
        raw_ev.get("cloudAccountId")
        or raw_ev.get("cloud_account_id")
        or raw_ev.get("aws_account_id")
        or raw_ev.get("azure_subscription_id")
    )
    cloud_res_hint = raw_ev.get("cloudResourceId") or raw_ev.get("cloud_resource_id") or raw_ev.get("resource_id")
    return {
        "id": f"ing-{uuid4().hex[:12]}",
        "dedupKey": dedup_key,
        "sourceType": source_type,
        "source": redact(source)[:120],
        "entity": redact(entity)[:120],
        "message": clean_msg,
        "raw": clean_raw,
        "observedAt": observed_at,
        "applicationId": str(app_hint).strip()[:64] if isinstance(app_hint, str) and app_hint.strip() else None,
        "agentId": str(agent_hint).strip()[:128] if isinstance(agent_hint, str) and agent_hint.strip() else None,
        "hostname": redact(str(host_hint).strip())[:200] if isinstance(host_hint, str) and host_hint.strip() else None,
        "ips": ips,
        "hostGroups": host_groups,
        "tags": tags,
        "sourceProducts": source_products,
        "rule": redact(str(rule_hint).strip())[:128] if isinstance(rule_hint, str) and rule_hint.strip() else None,
        "cloudAccountId": str(cloud_acct_hint).strip()[:128] if isinstance(cloud_acct_hint, str) and cloud_acct_hint.strip() else None,
        "cloudResourceId": str(cloud_res_hint).strip()[:200] if isinstance(cloud_res_hint, str) and cloud_res_hint.strip() else None,
    }


def create_router(path, user, check_csrf):
    router = APIRouter()

    def _resolve_ingest_tenant(db, request: Request) -> str:
        auth_header = request.headers.get("authorization") or ""
        if auth_header.lower().startswith("bearer "):
            presented = auth_header[7:].strip()
            expected = _configured_token()
            if not expected or not hmac.compare_digest(presented, expected):
                raise HTTPException(401, "Invalid ingest token.")
            tenant = (os.getenv("SOC_INGEST_TENANT") or "").strip()
            if not tenant:
                raise HTTPException(500, "SOC_INGEST_TENANT must bind the ingest token to one tenant.")
            claimed = (request.headers.get("x-soc-tenant") or "").strip()
            if claimed and claimed != tenant:
                raise HTTPException(403, "Ingest token is not authorized for this tenant.")
            if not db.execute("SELECT 1 FROM tenants WHERE id=?", (tenant,)).fetchone():
                raise HTTPException(500, "SOC_INGEST_TENANT does not name a provisioned tenant.")
            return tenant
        principal = user(db, request)
        check_csrf(request)
        if principal["role"] == "viewer":
            raise HTTPException(403, "Ingest requires an analyst or administrative role.")
        return principal["tenant_id"]

    @router.post("/api/ingest")
    async def ingest_events(request: Request):
        with connect(path) as db:
            tenant = _resolve_ingest_tenant(db, request)

        try:
            payload = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON payload.")

        if isinstance(payload, list):
            raw_events = payload
        elif isinstance(payload, dict) and "events" in payload:
            raw_events = payload["events"]
        elif isinstance(payload, dict):
            raw_events = [payload]
        else:
            raise HTTPException(422, "Payload must be an event object or {\"events\": [...]}.")

        if not isinstance(raw_events, list) or not 1 <= len(raw_events) <= MAX_BATCH:
            raise HTTPException(422, f"Batch must contain between 1 and {MAX_BATCH} events.")

        now = int(time.time())
        normalized = [_normalize_event(ev, now) for ev in raw_events]

        ingested = 0
        deduplicated = 0
        promoted = 0
        quarantined = 0
        case_ids: list[str] = []
        strict_scope = (os.getenv("STRICT_APPLICATION_SCOPE") or "true").strip().lower() == "true"
        quarantine_unmapped = (os.getenv("QUARANTINE_UNMAPPED_ALERTS") or "true").strip().lower() == "true"

        with connect(path) as db, transaction(db):
            has_registry = bool(
                db.execute("SELECT 1 FROM application_assets WHERE tenant_id=? LIMIT 1", (tenant,)).fetchone()
            )
            for ev in normalized:
                resolved_app_id = None
                if has_registry:
                    resolved_app_id = application_registry.resolve_application_id(
                        db,
                        tenant,
                        application_id=ev.get("applicationId"),
                        source=ev["source"],
                        entity=ev["entity"],
                        hostname=ev.get("hostname"),
                        ips=ev.get("ips"),
                        agent_id=ev.get("agentId"),
                        host_groups=ev.get("hostGroups"),
                        tags=ev.get("tags"),
                        source_products=ev.get("sourceProducts"),
                        rule=ev.get("rule"),
                        cloud_account_id=ev.get("cloudAccountId"),
                        cloud_resource_id=ev.get("cloudResourceId"),
                        message=ev["message"],
                    )
                    if strict_scope and not resolved_app_id:
                        if quarantine_unmapped:
                            db.execute(
                                """INSERT OR IGNORE INTO alert_quarantine
                                   (tenant_id,id,source,external_id,raw_entity,raw_hostname,reason,quarantined_at)
                                   VALUES (?,?,?,?,?,?,'unmapped_application',?)""",
                                (
                                    tenant,
                                    f"q-{uuid4().hex[:12]}",
                                    ev["source"],
                                    ev["dedupKey"][:64],
                                    ev["entity"],
                                    ev.get("hostname"),
                                    now,
                                ),
                            )
                        quarantined += 1
                        continue
                if db.execute(
                    "SELECT 1 FROM ingested_events WHERE tenant_id=? AND dedup_key=?",
                    (tenant, ev["dedupKey"]),
                ).fetchone():
                    deduplicated += 1
                    continue
                evaluation = detection.evaluate_event(db, tenant, ev)
                case_id = None
                if evaluation["promote"]:
                    case_id = detection.promote_event(
                        db, tenant, ev, evaluation, application_id=resolved_app_id
                    )
                    promoted += 1
                    if case_id not in case_ids:
                        case_ids.append(case_id)
                db.execute(
                    """INSERT INTO ingested_events
                       (tenant_id,id,dedup_key,source_type,source,entity,message,raw_payload,
                        risk_score,severity_level,matched_rules,mitre_techniques,case_id,
                        application_id,observed_at,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        tenant,
                        ev["id"],
                        ev["dedupKey"],
                        ev["sourceType"],
                        ev["source"],
                        ev["entity"],
                        ev["message"],
                        json.dumps(ev["raw"], default=str),
                        evaluation["riskScore"],
                        evaluation["severityLevel"],
                        json.dumps(evaluation["matchedRules"]),
                        json.dumps(evaluation["mitreTechniques"]),
                        case_id,
                        resolved_app_id,
                        ev["observedAt"],
                        now,
                    ),
                )
                ingested += 1

        return {
            "status": "ok",
            "ingested": ingested,
            "deduplicated": deduplicated,
            "promoted": promoted,
            "quarantined": quarantined,
            "caseIds": case_ids,
        }

    @router.get("/api/ingest/status")
    def ingest_status(request: Request):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            total = db.execute(
                "SELECT count(*) FROM ingested_events WHERE tenant_id=?", (tenant,)
            ).fetchone()[0]
            promoted_cases = db.execute(
                "SELECT count(DISTINCT case_id) FROM ingested_events WHERE tenant_id=? AND case_id IS NOT NULL",
                (tenant,),
            ).fetchone()[0]
            by_source = {
                r["source_type"]: r["n"]
                for r in db.execute(
                    "SELECT source_type, count(*) n FROM ingested_events WHERE tenant_id=? GROUP BY source_type",
                    (tenant,),
                )
            }
            by_severity = {
                str(r["severity_level"]): r["n"]
                for r in db.execute(
                    "SELECT severity_level, count(*) n FROM ingested_events WHERE tenant_id=? GROUP BY severity_level",
                    (tenant,),
                )
            }
            last_event = db.execute(
                "SELECT max(observed_at) FROM ingested_events WHERE tenant_id=?", (tenant,)
            ).fetchone()[0]
        return {
            "status": "ready",
            "threshold": detection.threshold(),
            "totalEvents": total,
            "promotedCases": promoted_cases,
            "bySourceType": by_source,
            "bySeverityLevel": by_severity,
            "lastIngestedAt": last_event,
        }

    @router.get("/api/ingest/events")
    def ingest_event_list(
        request: Request,
        limit: int = Query(30, ge=1, le=100),
        promoted: str = Query("all", pattern="^(all|true|false)$"),
        sourceType: str = Query("", max_length=20),
    ):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            clauses = ["tenant_id=?"]
            args: list = [tenant]
            if promoted == "true":
                clauses.append("case_id IS NOT NULL")
            elif promoted == "false":
                clauses.append("case_id IS NULL")
            if sourceType:
                if sourceType not in SOURCE_TYPES:
                    raise HTTPException(422, f"Unsupported sourceType '{sourceType}'.")
                clauses.append("source_type=?")
                args.append(sourceType)
            where = " AND ".join(clauses)
            rows = db.execute(
                f"SELECT * FROM ingested_events WHERE {where} ORDER BY created_at DESC, observed_at DESC, id LIMIT ?",
                (*args, limit),
            ).fetchall()
            total = db.execute(
                "SELECT count(*) FROM ingested_events WHERE tenant_id=?", (tenant,)
            ).fetchone()[0]
            promoted_total = db.execute(
                "SELECT count(*) FROM ingested_events WHERE tenant_id=? AND case_id IS NOT NULL",
                (tenant,),
            ).fetchone()[0]

        def _iso(ts):
            return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts is not None else None

        items = []
        for r in rows:
            try:
                raw_obj = redact_obj(json.loads(r["raw_payload"] or "{}"))
            except ValueError:
                raw_obj = {}
            try:
                rules = json.loads(r["matched_rules"] or "[]")
            except ValueError:
                rules = []
            try:
                techs = json.loads(r["mitre_techniques"] or "[]")
            except ValueError:
                techs = []
            items.append(
                {
                    "id": r["id"],
                    "sourceType": r["source_type"],
                    "source": redact(r["source"]),
                    "entity": redact(r["entity"]),
                    "message": redact(r["message"]),
                    "rawPayload": raw_obj,
                    "riskScore": r["risk_score"],
                    "severityLevel": r["severity_level"],
                    "caseSeverity": detection.level_to_case_severity(r["severity_level"]),
                    "matchedRules": rules,
                    "mitreTechniques": techs,
                    "promoted": bool(r["case_id"]),
                    "caseId": r["case_id"],
                    "observedAt": _iso(r["observed_at"]),
                    "createdAt": _iso(r["created_at"]),
                }
            )
        return {
            "threshold": detection.threshold(),
            "total": total,
            "promotedTotal": promoted_total,
            "suppressedTotal": max(0, total - promoted_total),
            "items": items,
        }

    return router
