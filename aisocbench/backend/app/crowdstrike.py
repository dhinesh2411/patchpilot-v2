"""CrowdStrike Falcon integration status, Test Connection and coverage figures. Read-only towards Falcon: the backend
never holds Falcon credentials; the worker reports health and runs connection tests on its behalf."""
import json
import time
import uuid

from fastapi import APIRouter, HTTPException, Request

from .cases import iso
from .db import connect, transaction

SOURCE = "crowdstrike"
CONTEXT_SOURCE = "crowdstrike-mcp"
STALE = 180
TEST_TIMEOUT = 150
WRITE_ROLES = {"tenant_admin", "super_admin", "soc_manager"}


def _worker_fresh(db, now):
    row = db.execute("SELECT published_at FROM runtime_publication WHERE service='worker'").fetchone()
    return bool(row) and 0 <= now - row[0] <= STALE


def health(report, collector):
    """healthy | degraded | down from the worker's last report and the persisted collector state."""
    api, mcp = report.get("api") or {}, report.get("mcp") or {}
    if not api.get("reachable"):
        return "down"
    inner = api.get("api") or {}
    failing = (collector and collector["failures"]) or (inner.get("lastErrorAt") or "") > (inner.get("lastSuccessAt") or "")
    stream = api.get("eventStream") or {}
    if failing or (mcp.get("enabled") and not mcp.get("reachable")) or (stream.get("enabled") and stream.get("state") != "connected"):
        return "degraded"
    if mcp.get("enabled") and any(t["state"] != "available" for t in mcp.get("tools", [])):
        return "degraded"
    return "healthy"


def status(db, tenant, now=None):
    now = int(now or time.time())
    row = db.execute("SELECT status,reported_at FROM integration_status WHERE tenant_id=? AND integration=?",
                     (tenant, SOURCE)).fetchone()
    collector = db.execute("SELECT cursor,last_success,last_error,failures FROM collector_state WHERE tenant_id=? AND source=?",
                           (tenant, SOURCE)).fetchone()
    counts = db.execute("""SELECT count(*) total, sum(observed_at>=?) day, max(observed_at) last
        FROM alert_receipts WHERE tenant_id=? AND source=?""", (now - 86400, tenant, SOURCE)).fetchone()
    open_cases = db.execute("SELECT count(*) FROM cases WHERE tenant_id=? AND source=? AND status!='closed'",
                            (tenant, SOURCE)).fetchone()[0]
    enriched = db.execute("SELECT count(DISTINCT case_id) FROM evidence WHERE tenant_id=? AND source=?",
                          (tenant, CONTEXT_SOURCE)).fetchone()[0]
    fresh = bool(row) and 0 <= now - row["reported_at"] <= STALE
    report = json.loads(row["status"]) if fresh else None
    state = health(report, collector) if report else ("unreported" if not _worker_fresh(db, now) else "not_configured")
    return {
        "state": state,
        "reportedAt": iso(row["reported_at"]) if row else None,
        "api": report.get("api") if report else None,
        "mcp": report.get("mcp") if report else None,
        "collector": {"lastSuccess": iso(collector["last_success"]), "failures": collector["failures"],
                      "lastError": collector["last_error"]} if collector else None,
        "alerts": {"total": counts["total"], "last24h": counts["day"] or 0, "lastObservedAt": iso(counts["last"]),
                   "openCases": open_cases, "casesWithFalconContext": enriched},
    }


def coverage(db, tenant, now, days):
    """CrowdStrike figures for the CISO overview and board report; None when no Falcon alert was ever ingested."""
    since = now - days * 86400
    total = db.execute("SELECT count(*) FROM alert_receipts WHERE tenant_id=? AND source=?", (tenant, SOURCE)).fetchone()[0]
    if not total:
        return None
    period = db.execute("""SELECT count(*) alerts, count(DISTINCT c.id) cases, sum(c.severity IN ('high','critical')) severe
        FROM alert_receipts a JOIN cases c ON c.tenant_id=a.tenant_id AND c.id=a.case_id
        WHERE a.tenant_id=? AND a.source=? AND a.observed_at>=?""", (tenant, SOURCE, since)).fetchone()
    enriched = db.execute("""SELECT count(DISTINCT e.case_id) FROM evidence e JOIN cases c ON c.tenant_id=e.tenant_id
        AND c.id=e.case_id WHERE e.tenant_id=? AND e.source=? AND c.created_at>=?""", (tenant, CONTEXT_SOURCE, since)).fetchone()[0]
    return {"alerts": period["alerts"], "cases": period["cases"], "highOrCritical": period["severe"] or 0,
            "casesWithFalconContext": enriched, "state": status(db, tenant, now)["state"]}


def create_router(path, user, check_csrf):
    api = APIRouter()

    @api.get("/api/integrations/crowdstrike")
    def get_status(request: Request):
        with connect(path) as db:
            return status(db, user(db, request)["tenant_id"])

    @api.post("/api/integrations/crowdstrike/test", status_code=202)
    def request_test(request: Request):
        with connect(path) as db:
            principal = user(db, request)
            if principal["role"] not in WRITE_ROLES:
                raise HTTPException(403, "Testing integrations requires an administrative role.")
            check_csrf(request)
            now, tenant = int(time.time()), principal["tenant_id"]
            if not _worker_fresh(db, now):
                raise HTTPException(409, "The investigation worker is not running, so the connection cannot be tested.")
            with transaction(db):
                pending = db.execute("""SELECT id FROM integration_tests WHERE tenant_id=? AND integration=?
                    AND completed_at IS NULL AND requested_at>=?""", (tenant, SOURCE, now - TEST_TIMEOUT)).fetchone()
                if pending:
                    return {"id": pending["id"]}
                test = str(uuid.uuid4())
                db.execute("INSERT INTO integration_tests(tenant_id,id,integration,requested_by,requested_at) VALUES (?,?,?,?,?)",
                           (tenant, test, SOURCE, principal["id"], now))
                db.execute("INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                           (tenant, principal["id"], "crowdstrike_connection_test", now))
            return {"id": test}

    @api.get("/api/integrations/crowdstrike/test/{test_id}")
    def get_test(request: Request, test_id: str):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            row = db.execute("SELECT * FROM integration_tests WHERE tenant_id=? AND id=? AND integration=?",
                             (tenant, test_id[:64], SOURCE)).fetchone()
            if not row:
                raise HTTPException(404, "Unknown connection test.")
            if row["completed_at"] is None:
                expired = int(time.time()) - row["requested_at"] > TEST_TIMEOUT
                return {"id": row["id"], "state": "expired" if expired else "pending"}
            return {"id": row["id"], "state": "done", "ok": bool(row["ok"]), "completedAt": iso(row["completed_at"]),
                    "result": json.loads(row["result"])}

    return api
