import asyncio
import hmac
import json
import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field

from . import auth, contracts
from .cases import case_row, detail, iso, list_cases
from .db import connect, database_path, migrate, transaction
from .env_loader import autoload_dotenv
from .investigation import create_router as investigation_router, latest_report


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


def create_app(path=None, secure=None):
    autoload_dotenv()
    path = Path(path) if path else database_path()
    secure = (
        os.getenv("SOC_SECURE_COOKIES", "1") != "0" if secure is None else secure
    )
    cookie = "__Host-soc_session" if secure else auth.COOKIE

    @asynccontextmanager
    async def lifespan(_app):
        migrate(path)
        yield

    api = FastAPI(
        title="Autonomous SOC Workbench API",
        version="1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
    )

    from .limits import RequestSizeLimit

    api.add_middleware(RequestSizeLimit)

    @api.middleware("http")
    async def security(request, call_next):
        started = time.monotonic()
        request_id = secrets.token_hex(16)
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            origin = request.headers.get("origin")
            expected = os.getenv("SOC_PUBLIC_ORIGIN") or str(
                request.base_url
            ).rstrip("/")
            if origin and origin != expected:
                return Response(status_code=403)
            if request.headers.get("sec-fetch-site") == "cross-site":
                return Response(status_code=403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "X-Request-ID": request_id,
            }
        )
        route = getattr(request.scope.get("route"), "path", "unknown")
        logging.getLogger("uvicorn.error").info(
            json.dumps(
                {
                    "service": "investigation-api",
                    "route": route,
                    "method": request.method,
                    "requestId": request_id,
                    "status": response.status_code,
                    "durationMs": round((time.monotonic() - started) * 1000),
                }
            )
        )
        return response

    def user(db, request):
        return auth.identity(db, request.cookies.get(cookie))

    def check_csrf(request):
        token = request.cookies.get(cookie, "")
        if not hmac.compare_digest(
            auth.csrf(token), request.headers.get("x-csrf-token", "")
        ):
            raise HTTPException(403, "Refresh the session and try again.")

    @api.get("/api/health")
    def health():
        with connect(path) as db:
            db.execute("SELECT 1 FROM cases LIMIT 1").fetchone()
        return {"status": "available"}

    @api.post("/api/login", response_model=contracts.Session)
    def login(body: Credentials, request: Request, response: Response):
        with connect(path) as db:
            token, row = auth.authenticate(
                db,
                body.email,
                body.password,
                request.client.host if request.client else "local",
            )
            previous = request.cookies.get(cookie)
            if previous:
                db.execute(
                    "DELETE FROM sessions WHERE digest=?", (auth.digest(previous),)
                )
        response.set_cookie(
            cookie,
            token,
            max_age=auth.TTL,
            httponly=True,
            secure=secure,
            samesite="strict",
            path="/",
        )
        return auth.session_payload(row, token)

    @api.get("/api/session", response_model=contracts.Session)
    def session(request: Request):
        with connect(path) as db:
            return auth.session_payload(user(db, request), request.cookies[cookie])

    @api.post("/api/logout", status_code=204)
    def logout(request: Request):
        with connect(path) as db, transaction(db):
            row = user(db, request)
            check_csrf(request)
            db.execute(
                "DELETE FROM sessions WHERE digest=?",
                (auth.digest(request.cookies[cookie]),),
            )
            db.execute(
                "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                (row["tenant_id"], row["id"], "logout", int(time.time())),
            )
        response = Response(status_code=204)
        response.delete_cookie(
            cookie, path="/", secure=secure, httponly=True, samesite="strict"
        )
        return response

    @api.get("/api/overview", response_model=contracts.Overview)
    def overview(request: Request):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            rows = db.execute(
                "SELECT severity,status,count(*) n FROM cases WHERE tenant_id=? GROUP BY severity,status",
                (tenant,),
            )
            counts = {
                "total": 0,
                "open": 0,
                "closed": 0,
                "critical": 0,
                "escalated": 0,
                "severity": dict.fromkeys(["low", "medium", "high", "critical"], 0),
            }
            for row in rows:
                number = row["n"]
                counts["total"] += number
                counts["severity"][row["severity"]] += number
                counts["closed" if row["status"] == "closed" else "open"] += number
                counts["critical"] += number * (row["severity"] == "critical")
                counts["escalated"] += number * (row["status"] == "escalated")
            return counts

    @api.get("/api/cases", response_model=contracts.Page)
    def cases(
        request: Request,
        q: str = Query("", max_length=200),
        severity: str = Query("", max_length=20),
        status: str = Query("", max_length=25),
        limit: int = Query(50, ge=1, le=100),
        offset: int = Query(0, ge=0),
    ):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            db.execute("BEGIN")
            try:
                return list_cases(db, tenant, q, severity, status, limit, offset)
            finally:
                if db.in_transaction:
                    db.rollback()

    @api.get("/api/cases/{key}", response_model=contracts.Detail)
    def investigation(key: str, request: Request):
        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            db.execute("BEGIN")
            try:
                return detail(db, tenant, key)
            finally:
                if db.in_transaction:
                    db.rollback()

    @api.get("/api/cases/{key}/report.pdf")
    @api.get("/api/cases/{key}/reports/{report_id}.pdf")
    def report(request: Request, key: str, report_id: str | None = None):
        from .report_pdf import render_case_pdf

        with connect(path) as db:
            tenant = user(db, request)["tenant_id"]
            db.execute("BEGIN")
            try:
                data = detail(db, tenant, key)
                data["investigation"] = None if report_id else latest_report(db, tenant, key)
            finally:
                if db.in_transaction:
                    db.rollback()
        if report_id:
            data["reports"] = [r for r in data["reports"] if r["id"] == report_id]
            if not data["reports"]:
                raise HTTPException(404, "Report not found.")
        return Response(
            render_case_pdf(data),
            media_type="application/pdf",
            headers={"Content-Disposition": 'attachment; filename="investigation.pdf"'},
        )

    @api.get("/api/cases/{key}/stream")
    async def stream(request: Request, key: str):
        token = request.cookies.get(cookie)

        def _initial_check():
            with connect(path) as db:
                tenant = user(db, request)["tenant_id"]
                case_row(db, tenant, key)

        await asyncio.to_thread(_initial_check)

        def _poll_version():
            with connect(path) as db:
                try:
                    row = auth.identity(db, token, touch=False)
                except HTTPException:
                    return None
                return (
                    db.execute(
                        "SELECT max(id) FROM events WHERE tenant_id=? AND case_id=?",
                        (row["tenant_id"], key),
                    ).fetchone()[0]
                    or 0
                )

        async def updates():
            last = None
            for _ in range(150):
                if await request.is_disconnected():
                    return
                version = await asyncio.to_thread(_poll_version)
                if version is None:
                    yield "event: expired\ndata: {}\n\n"
                    return
                if version != last:
                    yield f"id: {version}\nevent: update\ndata: {json.dumps({'version': version})}\n\n"
                    last = version
                else:
                    yield ": heartbeat\n\n"
                await asyncio.sleep(2)

        return StreamingResponse(
            updates(),
            media_type="text/event-stream",
            headers={"X-Accel-Buffering": "no"},
        )

    @api.get("/api/audit")
    def audit(request: Request):
        with connect(path) as db:
            row = user(db, request)
            if row["role"] not in ("tenant_admin", "super_admin", "soc_manager"):
                raise HTTPException(
                    403, "Audit access requires an administrative role."
                )
            records = db.execute(
                "SELECT id,actor,action,at FROM access_log WHERE tenant_id=? ORDER BY id DESC LIMIT 100",
                (row["tenant_id"],),
            )
            return {
                "items": [
                    {
                        "id": r["id"],
                        "actor": r["actor"],
                        "action": r["action"],
                        "at": iso(r["at"]),
                    }
                    for r in records
                ]
            }

    from .research import create_router

    api.include_router(create_router(path, user, check_csrf))
    from .inventory import create_router as inventory_router
    api.include_router(inventory_router(path, user))
    from .operations import create_router as operations_router

    api.include_router(operations_router(path, user))
    from .links import create_router as links_router

    api.include_router(links_router(path, user, check_csrf))
    from .voice_callback import mount_voice_callback

    mount_voice_callback(api, path)
    from .accounts import router as accounts_router

    api.include_router(accounts_router(path, user, check_csrf))
    from .monitoring import mount
    mount(api,path)
    from .ingest import create_router as ingest_router

    api.include_router(ingest_router(path, user, check_csrf))
    from .chat import create_router as chat_router

    api.include_router(chat_router(path, user, check_csrf, cookie))
    from .ciso import create_router as ciso_router

    api.include_router(ciso_router(path, user, check_csrf))
    from .attack_graph import create_router as attack_graph_router
    from .analytics import create_router as analytics_router

    api.include_router(attack_graph_router(path, user))
    api.include_router(analytics_router(path, user))
    from .dashboard import create_router as dashboard_router
    from .workflow import create_router as workflow_router

    api.include_router(dashboard_router(path, user, check_csrf))
    api.include_router(workflow_router(path, user, check_csrf))
    from .crowdstrike import create_router as crowdstrike_router

    api.include_router(crowdstrike_router(path, user, check_csrf))
    api.include_router(investigation_router(path, user))
    from .application_registry import create_router as app_registry_router

    api.include_router(app_registry_router(path, user, check_csrf))
    from .detection_engineering import create_router as detection_router

    api.include_router(detection_router(path, user))
    return api


app = create_app()
