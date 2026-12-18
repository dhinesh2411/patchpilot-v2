"""FastAPI application for PatchPilot v2 (API + embedded dashboard + background run execution)."""
from __future__ import annotations

import hmac
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from .compat import (event_to_pp, finding_detail_pp, finding_to_pp, register_compat_routes,
                     run_to_pp)
from .doctor import test_target as doctor_test_target
from .settings import SettingsManager

from . import __version__
from .config import AppConfig, ConfigError
from .db import Database
from .harness import AgentRuntime
from .kg import KnowledgeGraph
from .llm import LLMClient, LLMError
from .pricing import PricingService
from .trace import build_run_trace, enrich_events, tool_call_detail


class RunRequest(BaseModel):
    goal: str | None = None
    dryRun: bool | None = None


def create_app(config: AppConfig, *, runtime: AgentRuntime | None = None, llm: Any = None) -> FastAPI:
    data_dir = config.data_path()
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(data_dir / "patchpilot-v2.db")
    kg = KnowledgeGraph(db)
    injected_runtime = runtime
    _llm = llm
    state: dict[str, Any] = {"runtime": runtime, "active": None, "active_thread": None, "pending_runs": []}
    lock = threading.RLock()

    app = FastAPI(title="PatchPilot", version=__version__, docs_url="/docs", redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False,
                       allow_methods=["*"], allow_headers=["*"])

    def get_runtime() -> AgentRuntime:
        if state["runtime"] is None:
            client = _llm or LLMClient.from_config(config)
            state["runtime"] = AgentRuntime(config, db, client, kg=kg)
        return state["runtime"]

    def get_pricing(force_refresh: bool = False) -> PricingService:
        svc = state.get("pricing")
        key = (config.llm.baseUrl, config.llm.model)
        if svc is None or force_refresh or state.get("pricingKey") != key:
            svc = PricingService(config, force_refresh=force_refresh)
            state["pricing"] = svc
            state["pricingKey"] = key
        return svc

    def _on_config_change() -> None:
        if injected_runtime is None:
            state["runtime"] = None

    settings_mgr = SettingsManager(config, on_change=_on_config_change)
    app.state.settings = settings_mgr

    @app.middleware("http")
    async def _config_watch(request: Request, call_next: Any) -> Any:
        settings_mgr.maybe_reload()
        return await call_next(request)

    @app.exception_handler(LLMError)
    async def _llm_err(_request: Any, exc: LLMError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": str(exc), "error": str(exc)})

    @app.get("/")
    def service_root() -> dict[str, Any]:
        """API service descriptor. The PatchPilot UI is the aisocbench console (frontend) in this project."""
        return {"service": "PatchPilot", "version": __version__, "mode": config.mode,
                "dryRun": config.dryRun, "api": "/api/status", "docs": "/docs"}

    @app.get("/assets/setup-guide.svg")
    def setup_guide_svg() -> Response:
        svg = Path(__file__).with_name("assets") / "setup-guide.svg"
        if not svg.is_file():
            raise HTTPException(404, "setup guide image not found")
        return Response(content=svg.read_text(encoding="utf-8"), media_type="image/svg+xml")

    @app.get("/api/graph/targets")
    def graph_targets() -> dict[str, Any]:
        configured = [{"id": t.id, "kind": t.kind, "host": t.host, "description": t.description} for t in config.targets]
        return {"targets": kg.targets_overview(configured), "stats": kg.stats()}

    @app.get("/api/graph/views")
    def graph_views(target_id: str | None = Query(default=None)) -> dict[str, Any]:
        rows = kg.views_directory(limit=200)
        if target_id:
            rows = [r for r in rows if r.get("targetId") == str(target_id)]
        return {"count": len(rows), "views": rows, "maxViewsPerTarget": 4}

    @app.get("/api/graph/target/{target_id}")
    def graph_target(target_id: str, max_nodes: int = Query(default=2500, ge=50, le=5000),
                     service: str | None = Query(default=None), view: str | None = Query(default=None),
                     board: str | None = Query(default=None)) -> dict[str, Any]:
        selector = board or view or service
        data = kg.target_graph(target_id, max_nodes=max_nodes, service=selector, allow_service_fallback=False)
        t = config.target(target_id)
        if data is None:
            if selector:
                raise HTTPException(404, f"no agent knowledge board '{selector}' for target '{target_id}'")
            if t is None:
                raise HTTPException(404, f"no graph data for target '{target_id}'")
            data = {"target": {"id": t.id, "label": t.description or t.id, "kind": t.kind, "host": t.host,
                               "description": t.description, "configured": True},
                    "graphType": "target", "views": [],
                    "nodes": [], "edges": [], "nodeCount": 0, "edgeCount": 0, "totalNodeCount": 0,
                    "truncated": False, "byKind": {}}
        elif t is not None:
            data["target"] = {"id": t.id, "label": t.description or t.id, "kind": t.kind, "host": t.host,
                              "description": t.description, "configured": True}
        return data

    @app.get("/api/config")
    def get_config() -> dict[str, Any]:
        return settings_mgr.safe_config()

    @app.post("/api/config/targets")
    async def save_target(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "Target payload must be a JSON object")
        try:
            res = settings_mgr.upsert_target(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        tid = str((res.get("target") or {}).get("id") or body.get("id") or "").strip()
        if tid:
            res = {**res, "autoRun": enqueue_auto_run(
                "analysis", "target-configured", detail=f"target '{tid}' saved/updated", raw_target=tid)}
        return res

    @app.delete("/api/config/targets/{target_id}")
    def remove_target(target_id: str) -> dict[str, Any]:
        if not settings_mgr.delete_target(target_id):
            raise HTTPException(404, f"target '{target_id}' not found")
        return {"ok": True, "deleted": target_id}

    @app.post("/api/config/targets/{target_id}/test")
    async def test_target(target_id: str, request: Request) -> dict[str, Any]:
        body: dict[str, Any] = {}
        try:
            raw = await request.body()
            if raw:
                parsed = await request.json()
                if isinstance(parsed, dict):
                    body = parsed
        except Exception:
            body = {}
        if config.target(target_id) is None:
            raise HTTPException(404, f"target '{target_id}' not found")
        return doctor_test_target(config, target_id, fix=bool(body.get("fixHostKey")), check_network=True)

    @app.put("/api/config/scanner")
    async def save_scanner(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "Scanner payload must be a JSON object")
        try:
            return settings_mgr.update_scanner(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.put("/api/config/ci")
    async def save_ci(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "CI payload must be a JSON object")
        try:
            return settings_mgr.update_ci(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.put("/api/config/platforms")
    async def save_platforms(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "Platforms payload must be an object")
        try:
            return settings_mgr.update_platforms(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.put("/api/config/webhooks")
    async def save_webhooks(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "Webhooks payload must be an object")
        try:
            return settings_mgr.update_webhook(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.get("/api/usage/summary")
    def usage_summary(days: int = Query(default=30, ge=1, le=3660),
                      refresh: bool = Query(default=False)) -> dict[str, Any]:
        try:
            svc = get_pricing(force_refresh=refresh)
            pinfo = svc.info()
        except Exception as exc:
            pinfo = {"source": "unavailable", "error": str(exc)[:200]}
        return db.llm_usage_summary(days=days, pricing_prompt_per_m=config.llm.pricingPromptPerM,
                                    pricing_completion_per_m=config.llm.pricingCompletionPerM, pricing_info=pinfo)

    @app.get("/api/pricing")
    def pricing_info(refresh: bool = Query(default=False)) -> dict[str, Any]:
        try:
            svc = get_pricing(force_refresh=refresh)
            return svc.info()
        except Exception as exc:
            return {"source": "unavailable", "error": f"{type(exc).__name__}: {str(exc)[:300]}"}

    @app.post("/api/import-scan")
    async def import_scan_endpoint(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "Import payload must be an object")
        scanner = str(body.get("scanner") or "auto").strip().lower()
        target_id = body.get("targetId") or body.get("target_id") or None
        if target_id is not None:
            target_id = str(target_id).strip() or None
        text: str | None = None
        if isinstance(body.get("text"), str) and body["text"].strip():
            text = body["text"]
        elif isinstance(body.get("data"), str) and body["data"].strip():
            text = body["data"]
        elif body.get("data") is not None:
            import json as _json
            text = _json.dumps(body["data"])
        if not text:
            raise HTTPException(400, "Provide report JSON as 'text' (paste/file content) or 'data'")
        from .import_scan import SCANNERS, import_scan_report
        if scanner not in SCANNERS:
            raise HTTPException(422, f"unsupported scanner '{scanner}' (use {', '.join(SCANNERS)})")
        res = import_scan_report(config, db, kg, scanner=scanner, text=text, target_id=target_id)
        if not res.get("ok"):
            raise HTTPException(422, res.get("error") or "import failed")
        total = int(res.get("total") or 0)
        if total > 0:
            res = {**res, "autoRun": enqueue_auto_run(
                "patch", "scanner-import", detail=f"{total} {res.get('scanner') or 'scanner'} findings imported",
                raw_target=res.get("targetId") or target_id, finding_ids=res.get("findingIds"))}
        return res

    # ---------------------------------------------------------- live webhook ingestion
    def _webhook_auth(request: Request) -> None:
        wh = config.webhooks
        if not wh.enabled:
            raise HTTPException(403, "webhook ingestion is disabled in Settings")
        try:
            expected = config.webhook_token()
        except ConfigError as exc:
            raise HTTPException(503, f"webhook token is not configured: {exc}") from None
        if not expected:
            raise HTTPException(503, "webhook token is not configured. Generate or set the token in Settings -> Ingestion.")
        supplied = (request.headers.get("x-webhook-token") or "").strip()
        if not supplied:
            auth = (request.headers.get("authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
        if not supplied:
            supplied = (request.headers.get("x-api-key") or "").strip()
        if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            raise HTTPException(401, "invalid or missing webhook token (send X-Webhook-Token or Authorization: Bearer <token>)")

    async def _webhook_ingest(request: Request, *, scanner: str | None = None, target_id: str | None = None) -> dict[str, Any]:
        _webhook_auth(request)
        wh = config.webhooks
        max_bytes = int(wh.maxPayloadKb) * 1024
        raw_body = await request.body()
        if not raw_body:
            raise HTTPException(400, "empty request body — send the raw scanner report (JSON / JSONL / XML) as the request body")
        if len(raw_body) > max_bytes:
            raise HTTPException(413, f"payload too large ({len(raw_body)} bytes > {max_bytes} bytes)")
        text = raw_body.decode("utf-8", errors="replace").strip()
        if not text:
            raise HTTPException(400, "empty request body")
        q = request.query_params
        scanner_v = str(scanner or request.headers.get("x-scanner") or q.get("scanner") or q.get("source") or "auto").strip().lower()
        target_v = str(target_id or request.headers.get("x-target-id") or q.get("target_id") or q.get("targetId") or "").strip() or None
        from .import_scan import SCANNERS, import_scan_report
        if scanner_v not in SCANNERS:
            raise HTTPException(422, f"unsupported scanner '{scanner_v}' (use {', '.join(SCANNERS)})")
        res = import_scan_report(config, db, kg, scanner=scanner_v, text=text, target_id=target_v)
        if not res.get("ok"):
            raise HTTPException(422, res.get("error") or "webhook ingestion failed")
        try:
            db.add_event(None, None, "webhook.ingested", {
                "scanner": res.get("scanner"), "targetId": target_v, "total": res.get("total"),
                "bySeverity": res.get("bySeverity"), "snapshotId": res.get("snapshotId"), "bytes": len(raw_body),
                "source": (request.headers.get("x-source") or q.get("source") or "webhook")[:120],
                "userAgent": (request.headers.get("user-agent") or "")[:120],
            })
        except Exception:
            pass
        auto = None
        total = int(res.get("total") or 0)
        if total > 0:
            auto = enqueue_auto_run(
                "patch", "webhook-ingest", detail=f"{total} {res.get('scanner') or 'scanner'} findings via webhook",
                raw_target=res.get("targetId") or target_v, finding_ids=res.get("findingIds"))
        return {"ok": True, "via": "webhook", **res, "autoRun": auto}

    @app.post("/api/webhooks/ingest")
    async def webhook_ingest(request: Request, scanner: str | None = None, target_id: str | None = None) -> dict[str, Any]:
        return await _webhook_ingest(request, scanner=scanner, target_id=target_id)

    @app.post("/api/webhooks/ingest/{scanner}")
    async def webhook_ingest_scanner(scanner: str, request: Request, target_id: str | None = None) -> dict[str, Any]:
        return await _webhook_ingest(request, scanner=scanner, target_id=target_id)

    @app.post("/api/platforms/{platform}/pull")
    async def pull_platform(platform: str, request: Request) -> dict[str, Any]:
        from .tools import build_registry
        from .tools.base import ToolContext as _TC
        tool_map = {"crowdstrike": "crowdstrike_pull_vulnerabilities", "tenable": "tenable_pull_vulnerabilities",
                    "rapid7": "rapid7_pull_vulnerabilities", "qualys": "qualys_pull_vulnerabilities"}
        name = str(platform or "").strip().lower()
        if name not in tool_map:
            raise HTTPException(404, f"unknown platform '{platform}' (crowdstrike|tenable|rapid7|qualys)")
        body: dict[str, Any] = {}
        try:
            raw = await request.body()
            if raw:
                parsed = await request.json()
                if isinstance(parsed, dict):
                    body = parsed
        except Exception:
            body = {}
        target_id = body.get("targetId") or body.get("target_id") or None
        ctx = _TC(run_id=None, agent_id=None, config=config, db=db, kg=kg, dry_run=config.dryRun)
        reg = build_registry(config)
        res = reg.call(tool_map[name], ctx, {"target_id": target_id} if target_id else {})
        if not res.ok:
            raise HTTPException(502, res.error or f"{name} pull failed")
        data = res.data if isinstance(res.data, dict) else {"data": res.data}
        total = int(data.get("total") or 0)
        auto = None
        if total > 0:
            auto = enqueue_auto_run(
                "patch", f"{name}-pull", detail=f"{total} findings pulled from {name}",
                raw_target=target_id or data.get("targetId"), findings_briefs=data.get("findings"))
        return {"ok": True, "platform": name, **data, "autoRun": auto}

    @app.put("/api/config/llm")
    async def save_llm(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(400, "Invalid JSON body")
        if not isinstance(body, dict):
            raise HTTPException(400, "LLM payload must be a JSON object")
        try:
            return settings_mgr.update_llm(body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.get("/api/guide")
    def setup_guide() -> dict[str, Any]:
        return {
            "title": "Welcome to PatchPilot",
            "subtitle": "Autonomous patch management for servers, containers, Kubernetes and code",
            "image": "/assets/setup-guide.svg",
            "nextLabel": "Next",
            "doneLabel": "Get started",
            "steps": [
                {"tag": "Discover", "title": "See every target automatically",
                 "body": "Agents map your Linux and Windows servers, Docker hosts, Kubernetes workloads and GitHub or GitLab repositories — services, packages, images and dependencies — into a live knowledge graph."},
                {"tag": "Scan", "title": "Scan with multiple real scanners",
                 "body": "Trivy, Grype, OSV-Scanner and Nuclei run against the right targets, with every finding normalised and correlated by CVE, package, fixed version and blast radius."},
                {"tag": "Remediate", "title": "Agents plan and apply the fix",
                 "body": "A supervisor agent spawns specialist agents that choose and execute real fixes — OS package upgrades, Windows KBs, container image redeploys, Kubernetes rollouts and dependency PR/MR pipelines."},
                {"tag": "Verify", "title": "Verify health before closing the loop",
                 "body": "Every change is checked with version checks, HTTP and service probes, container and pod health, logs and a fresh scan. Anything unhealthy is rolled back automatically."},
                {"tag": "Report", "title": "Get an agent-written report",
                 "body": "Completed runs get a human-readable report written by the agent — outcomes, evidence summaries, residual risk, recommendations and cost — with optional HTML/PDF export. Full action logs stay in the Activity Log."},
            ],
        }

    @app.get("/api/runs/{run_id}/report")
    def run_report(run_id: str, format: str = Query(default="html", pattern="^(html|pdf|json)$")) -> Response:
        r = db.get_run(run_id)
        if r is None:
            raise HTTPException(404, f"run '{run_id}' not found")
        report = db.get_run_report(run_id)
        if format == "json":
            if r.get("status") != "completed":
                return JSONResponse({"available": False, "runId": run_id, "status": r.get("status"),
                                     "reason": "a full report is only drafted for completed runs", "report": None})
            if report is None:
                return JSONResponse({"available": False, "runId": run_id, "status": r.get("status"),
                                     "reason": "no agent-drafted report yet — POST /api/runs/{id}/report/draft to draft it",
                                     "report": None})
            return JSONResponse({"available": True, "runId": run_id, "status": r.get("status"), "report": report,
                                 "export": {"html": f"/api/runs/{run_id}/report?format=html",
                                            "pdf": f"/api/runs/{run_id}/report?format=pdf"}})
        if r.get("status") != "completed":
            raise HTTPException(409, f"no report for run with status '{r.get('status')}' — full reports are only drafted for completed runs")
        if report is None:
            raise HTTPException(404, "no agent-drafted report stored for this run yet; draft it via POST /api/runs/{run_id}/report/draft")
        from .report import generate_run_reports
        result = r.get("result") or {}
        reports = result.get("reports") if isinstance(result, dict) else None
        reports = reports if isinstance(reports, dict) else {}
        path_str = reports.get(format)
        if not path_str or not Path(path_str).is_file():
            reports = generate_run_reports(config, db, kg, run_id)
            result = dict(result) if isinstance(result, dict) else {}
            result["reports"] = reports
            db.update_run(run_id, result_json=result)
            path_str = reports.get(format)
        if not path_str or not Path(path_str).is_file():
            err = reports.get("error") or f"report ({format}) is not available"
            raise HTTPException(500, str(err))
        p = Path(path_str)
        if format == "pdf":
            return FileResponse(str(p), media_type="application/pdf", filename=f"{run_id}.pdf")
        return HTMLResponse(p.read_text(encoding="utf-8"))

    @app.post("/api/runs/{run_id}/report/draft")
    def run_report_draft(run_id: str) -> dict[str, Any]:
        r = db.get_run(run_id)
        if r is None:
            raise HTTPException(404, f"run '{run_id}' not found")
        if r.get("status") != "completed":
            raise HTTPException(400, f"run is '{r.get('status')}'; a full report is only drafted for completed runs")
        try:
            rt = get_runtime()
        except LLMError as exc:
            raise HTTPException(503, str(exc)) from None
        drafted = rt._draft_report(run_id)
        reports = rt._generate_reports_safe(run_id)
        result = r.get("result") or {}
        result = dict(result) if isinstance(result, dict) else {}
        result["reports"] = reports
        db.update_run(run_id, result_json=result)
        report = db.get_run_report(run_id)
        return {"ok": bool(drafted.get("ok")), "runId": run_id, "report": report, "reports": reports,
                "error": drafted.get("error")}

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "version": __version__, "mode": config.mode, "dryRun": config.dryRun}

    @app.get("/api/status")
    def status() -> dict[str, Any]:
        red = config.redacted()
        api_key_ok, api_key_err = config.llm_api_key_status()
        active = state.get("active")
        thread: threading.Thread | None = state.get("active_thread")
        active_run = None
        if active and thread and thread.is_alive():
            active_row = db.get_run(active)
            if active_row is not None and active_row.get("status") in {"queued", "running"}:
                active_run = active
        return {
            "name": "PatchPilot", "version": __version__, "mode": config.mode, "dryRun": config.dryRun,
            "autoRun": {"enabled": config.autoRun.enabled, "analyzeOnTargetSave": config.autoRun.analyzeOnTargetSave,
                        "patchOnFindings": config.autoRun.patchOnFindings},
            "queuedAutoRuns": [{"targetId": p.get("target_id"), "kind": p.get("kind"),
                                "reasons": p.get("reasons"), "queued": True}
                               for p in (state.get("pending_runs") or [])],
            "llm": {"provider": config.llm.provider, "baseUrl": config.llm.baseUrl, "model": config.llm.model,
                    "configured": api_key_ok, **({"error": api_key_err} if api_key_err else {})},
            "targets": red.get("targets", []),
            "ci": red.get("ci", {}),
            "scanner": red.get("scanner", {}),
            "stats": db.stats(), "graph": kg.stats(),
            "activeRun": active_run,
            "config": {"mode": config.mode, "dryRun": config.dryRun, "dataDir": str(data_dir)},
        }

    @app.get("/api/targets")
    def targets() -> dict[str, Any]:
        out = []
        for t in config.targets:
            d = t.model_dump(mode="json", exclude={"ssh": {"password", "privateKeyFile", "privateKeyEnv", "passwordFile", "passwordEnv", "sudoPasswordFile", "knownHostsFile", "privateKeyPassphraseFile"}, "winrm": {"password", "passwordFile", "passwordEnv"}})
            out.append(d)
        repos = []
        for pname, prov in (("github", config.ci.github), ("gitlab", config.ci.gitlab)):
            if prov.enabled:
                for r in prov.repositories:
                    repos.append({"provider": pname, "id": r.id, "owner": r.owner, "name": r.name,
                                  "projectPath": r.projectPath, "projectId": r.projectId,
                                  "defaultBranch": r.defaultBranch})
        return {"targets": out, "ciRepositories": repos}

    @app.get("/api/findings")
    def findings(target_id: str | None = None, status: str | None = None, severity: str | None = None,
                 limit: int = Query(default=200, ge=1, le=2000)) -> dict[str, Any]:
        rows = db.list_findings(target_id=target_id, status=status, severity=severity, limit=limit)
        return {"findings": rows, "items": [finding_to_pp(r) for r in rows], "total": len(rows)}

    @app.get("/api/findings/{finding_id}")
    def finding(finding_id: str) -> dict[str, Any]:
        f = db.get_finding(finding_id)
        if f is None:
            raise HTTPException(404, f"finding '{finding_id}' not found")
        return finding_detail_pp(db, f)

    @app.get("/api/runs")
    def runs(limit: int = Query(default=50, ge=1, le=500)) -> dict[str, Any]:
        rows = db.list_runs(limit)
        return {"runs": rows, "items": [run_to_pp(db, r) for r in rows], "count": len(rows)}

    # ---------------------------------------------------------- event-driven auto-runs (targets / findings)
    def _auto_goal_analysis(target_id: str) -> str:
        return (
            f"Target '{target_id}' was just configured. Autonomously analyse it now: discover it, maintain a shared plan with update_plan, "
            "and spawn a parallel team of service-analysis agents to inspect its running services, technologies, endpoints, source code, "
            "configuration and dependencies; record the facts with record_service_analysis and let the agents define their own knowledge "
            "boards with define_graph_view (max 4 real boards). Record confirmed weaknesses of every class with record_vulnerability + evidence. "
            "If open findings already exist for this target, also run the remediation and independent verification waves to fix what can truly "
            "be fixed with evidence; keep exposure-only or unfixable items honestly open with residual risk, update statuses with verification "
            "evidence and produce the report."
        )

    def _auto_goal_patch(target_id: str, detail: str) -> str:
        return (
            f"New vulnerability details arrived for target '{target_id}' ({detail}). Run the autonomous patch workflow now: maintain a plan "
            "with update_plan, review the open/new findings (list_findings/get_finding), and use or build the service knowledge graphs "
            "(record_service_analysis / define_graph_view if missing). Spawn parallel remediation agents and independent blind verifiers to fix "
            "what can truly be fixed with real evidence (critical/high findings and any mitigated claim need two independent confirmations); keep "
            "exposure-only or unfixable items honestly open with residual risk; update statuses with verification evidence and produce the report."
        )

    def _resolve_trigger_targets(raw_target: Any = None, finding_ids: Any = None, findings_briefs: Any = None) -> list[str]:
        known = {str(t.id) for t in config.targets}
        if not known:
            return []
        ids: set[str] = set()

        def _add(v: Any) -> None:
            s = str(v or "").strip()
            if s in known:
                ids.add(s)

        _add(raw_target)
        for fid in (finding_ids or [])[:500]:
            try:
                row = db.get_finding(str(fid))
            except Exception:
                row = None
            if row:
                _add(row.get("target_id"))
                tgt = row.get("target") if isinstance(row.get("target"), dict) else {}
                _add(tgt.get("targetId"))
        for b in (findings_briefs or [])[:200]:
            if isinstance(b, dict):
                tgt = b.get("target") if isinstance(b.get("target"), dict) else {}
                _add(tgt.get("targetId") or b.get("targetId") or tgt.get("host"))
        if not ids and len(known) == 1:
            ids |= known
        return sorted(ids)

    def enqueue_auto_run(kind: str, reason: str, *, detail: str = "", raw_target: Any = None,
                         finding_ids: Any = None, findings_briefs: Any = None) -> Any:
        """Start an autonomous run immediately when idle; otherwise queue/merge one follow-up per target."""
        if not config.autoRun.enabled:
            return {"skipped": True, "reason": "autoRun.disabled"}
        if kind == "analysis" and not config.autoRun.analyzeOnTargetSave:
            return {"skipped": True, "reason": "autoRun.analyzeOnTargetSave=false"}
        if kind == "patch" and not config.autoRun.patchOnFindings:
            return {"skipped": True, "reason": "autoRun.patchOnFindings=false"}
        targets = _resolve_trigger_targets(raw_target, finding_ids, findings_briefs)
        if not targets:
            db.add_event(None, None, "auto_run.skipped", {"kind": kind, "reason": reason, "detail": detail,
                                                          "error": "no configured target matched the trigger"})
            return {"skipped": True, "reason": "no configured target matched the trigger"}
        out: list[dict[str, Any]] = []
        for tid in targets:
            goal = _auto_goal_analysis(tid) if kind == "analysis" else _auto_goal_patch(tid, detail or reason)
            run_id: str | None = None
            with lock:
                t = state.get("active_thread")
                active_id = state.get("active")
                active_row = db.get_run(active_id) if active_id else None
                active = bool(t is not None and t.is_alive() and active_row and active_row.get("status") in {"queued", "running"})
                if active:
                    pending = state["pending_runs"]
                    existing = next((p for p in pending if p.get("target_id") == tid), None)
                    if existing is not None:
                        merged_reasons = list(dict.fromkeys((existing.get("reasons") or []) + [reason]))
                        existing["reasons"] = merged_reasons
                        if kind == "patch" and existing.get("kind") != "patch":
                            existing["kind"] = "patch"
                            existing["goal"] = _auto_goal_patch(tid, "; ".join(r for r in merged_reasons if r))
                            existing["detail"] = detail
                        db.add_event(None, None, "auto_run.queued", {"targetId": tid, "kind": kind, "reason": reason,
                                                                      "merged": True, "activeRun": active_id})
                        out.append({"targetId": tid, "queued": True, "merged": True, "activeRun": active_id})
                        continue
                    pending.append({"target_id": tid, "kind": kind, "goal": goal, "reason": reason,
                                    "detail": detail, "reasons": [reason]})
                    db.add_event(None, None, "auto_run.queued", {"targetId": tid, "kind": kind, "reason": reason,
                                                                  "merged": False, "activeRun": active_id})
                    out.append({"targetId": tid, "queued": True, "merged": False, "activeRun": active_id})
                    continue
                try:
                    run_id = start_background_run(goal=goal, dry_run=False)
                except HTTPException as exc:
                    db.add_event(None, None, "auto_run.skipped", {"targetId": tid, "kind": kind, "reason": reason,
                                                                  "error": str(exc.detail)[:300]})
                    out.append({"targetId": tid, "skipped": True, "error": str(exc.detail)[:300]})
                    continue
                except Exception as exc:
                    db.add_event(None, None, "auto_run.skipped", {"targetId": tid, "kind": kind, "reason": reason,
                                                                  "error": f"{type(exc).__name__}: {str(exc)[:250]}"})
                    out.append({"targetId": tid, "skipped": True, "error": f"{type(exc).__name__}: {str(exc)[:250]}"})
                    continue
            if run_id:
                db.add_event(run_id, None, "auto_run.started", {"targetId": tid, "kind": kind, "reason": reason,
                                                                "detail": detail, "goal": goal})
                out.append({"targetId": tid, "runId": run_id, "started": True})
        return out[0] if len(out) == 1 else out

    def _drain_pending() -> None:
        """Start the next queued auto-run when the active run finishes (one merged follow-up per target)."""
        while True:
            with lock:
                pending = state.get("pending_runs") or []
                if not pending:
                    return
                active_id = state.get("active")
                active_row = db.get_run(active_id) if active_id else None
                if active_id and active_row and active_row.get("status") in {"queued", "running"}:
                    return
                item = pending.pop(0)
            try:
                run_id = start_background_run(goal=item["goal"], dry_run=False)
            except Exception as exc:
                msg = str(getattr(exc, "detail", exc))[:300]
                db.add_event(None, None, "auto_run.skipped", {"targetId": item.get("target_id"), "kind": item.get("kind"),
                                                              "reason": item.get("reason"), "error": msg})
                continue
            db.add_event(run_id, None, "auto_run.started", {"targetId": item.get("target_id"), "kind": item.get("kind"),
                                                            "reason": item.get("reason"), "reasons": item.get("reasons"),
                                                            "detail": item.get("detail"), "goal": item["goal"], "fromQueue": True})
            return

    def start_background_run(goal: str | None = None, dry_run: bool | None = None,
                             pre_run_id: str | None = None) -> str:
        enabled_ci = any(prov.enabled and prov.repositories for prov in (config.ci.github, config.ci.gitlab))
        if not config.targets and not enabled_ci:
            raise HTTPException(400, "no real targets or enabled CI repositories are configured; add them to your config")
        with lock:
            t: threading.Thread | None = state.get("active_thread")
            active_id = state.get("active")
            if t is not None and t.is_alive():
                active_row = db.get_run(active_id) if active_id else None
                if active_row is not None and active_row.get("status") in {"queued", "running"}:
                    raise HTTPException(409, f"a run is already active: {active_id}")
            try:
                rt = get_runtime()
            except LLMError as exc:
                raise HTTPException(503, str(exc)) from None
            goal_clean = (goal or "").strip() or None
            run_id = pre_run_id or db.create_run(goal_clean or "(default goal)", mode=config.mode,
                                                 dry_run=config.dryRun if dry_run is None else bool(dry_run))
            state["active"] = run_id

            def _worker() -> None:
                try:
                    rt.run_goal(goal_clean, run_id=run_id, dry_run=dry_run)
                except Exception as exc:  # defensive: never leave run in limbo
                    db.update_run(run_id, status="failed", error=f"{type(exc).__name__}: {str(exc)[:1000]}")
                finally:
                    state["active"] = None
                    try:
                        _drain_pending()
                    except Exception:
                        pass

            thread = threading.Thread(target=_worker, name=f"pp-run-{run_id}", daemon=True)
            state["active_thread"] = thread
            thread.start()
            return run_id

    @app.post("/api/runs")
    def start_run(body: RunRequest | None = None) -> dict[str, Any]:
        body = body or RunRequest()
        run_id = start_background_run(goal=body.goal, dry_run=body.dryRun)
        row = db.get_run(run_id) or {"id": run_id, "status": "queued"}
        return {"runId": run_id, "status": "queued", "dryRun": bool(row.get("dryRun")),
                "run": run_to_pp(db, row, percentile=True)}

    @app.post("/api/runs/{run_id}/stop")
    def stop_run(run_id: str) -> dict[str, Any]:
        """Ask the active run to stop at the next safe boundary (before its next LLM/tool batch)."""
        with lock:
            active_id = state.get("active")
            thread: threading.Thread | None = state.get("active_thread")
            if not active_id or active_id != run_id or thread is None or not thread.is_alive():
                raise HTTPException(409, f"run '{run_id}' is not the active run")
            try:
                rt = get_runtime()
            except LLMError as exc:
                raise HTTPException(503, str(exc)) from None
            ok = rt.request_stop(run_id)
        if not ok:
            raise HTTPException(409, f"run '{run_id}' is not accepting stop requests")
        db.add_event(run_id, None, "run.stop_requested", {"requestedBy": "operator"})
        return {"ok": True, "runId": run_id, "stopping": True}

    @app.get("/api/runs/{run_id}")
    def run_detail(run_id: str) -> dict[str, Any]:
        r = db.get_run(run_id)
        if r is None:
            raise HTTPException(404, f"run '{run_id}' not found")
        agents = db.list_agents(run_id, limit=1000)
        tool_calls = db.list_tool_calls(run_id, limit=1000)
        events = db.list_events(run_id, limit=500)
        pp = run_to_pp(db, r)
        compat_extra = {k: v for k, v in pp.items() if k not in {"id", "status", "started_at", "finished_at", "summary", "prose"}}
        run_aug = {**r, **compat_extra}
        agents_aug = []
        for a in agents:
            from .compat import _epoch_ms
            agents_aug.append({**a, "name": a.get("name") or a.get("role"),
                               "durationMs": _epoch_ms(a.get("created_at"), a.get("finished_at"))})
        messages = [event_to_pp(e) for e in events]
        rep = db.get_run_report(run_id)
        return {"run": run_aug, "agents": agents_aug, "toolCalls": tool_calls, "events": events,
                "messages": messages, "agentCount": len(agents), "waves": [],
                "reportSummary": ({"title": rep.get("title"), "source": rep.get("source"),
                                   "generatedAt": rep.get("generated_at"), "model": rep.get("model")} if rep else None)}

    @app.get("/api/runs/{run_id}/trace")
    def run_trace(run_id: str) -> dict[str, Any]:
        data = build_run_trace(db, run_id)
        if data is None:
            raise HTTPException(404, f"run '{run_id}' not found")
        return data

    @app.get("/api/tool-calls/{call_id}")
    def tool_call(call_id: int) -> dict[str, Any]:
        data = tool_call_detail(db, call_id)
        if data is None:
            raise HTTPException(404, f"tool call {call_id} not found")
        return data

    @app.get("/api/runs/{run_id}/messages")
    def agent_messages(run_id: str, agent_id: str) -> dict[str, Any]:
        agent = db.get_agent(agent_id)
        if agent is None or agent.get("run_id") != run_id:
            raise HTTPException(404, "agent not found in run")
        return {"agent": agent, "messages": db.list_messages(agent_id, limit=2000)}

    @app.get("/api/events")
    def events(run_id: str | None = None, after: int = 0, limit: int = Query(default=300, ge=1, le=2000),
               agent_id: str | None = None, type: str | None = None, q: str | None = None,
               failed: bool | None = None, order: str = Query(default="asc", pattern="^(asc|desc)$")) -> dict[str, Any]:
        types = [t.strip() for t in str(type).split(",") if t.strip()] if type else None
        rows = db.list_events(run_id=run_id, after=after, limit=limit, agent_id=agent_id, types=types,
                              q=q, failed=failed, order=order)
        enriched = enrich_events(db, rows)
        return {"events": enriched, "count": len(enriched), "lastId": enriched[-1]["id"] if enriched else None,
                "order": order}

    @app.get("/api/graph")
    def graph(limit: int = Query(default=200, ge=1, le=2000)) -> dict[str, Any]:
        return {"stats": kg.stats(), "nodes": kg.query_nodes(limit=limit), "edges": kg.list_edges(limit=min(limit * 2, 2000))}

    @app.get("/api/graph/stats")
    def graph_stats() -> dict[str, Any]:
        return kg.stats()

    @app.get("/api/graph/neighbors")
    def graph_neighbors(node_id: str | None = None, kind: str | None = None, key: str | None = None,
                        depth: int = Query(default=1, ge=1, le=4), relation: str | None = None) -> dict[str, Any]:
        res = kg.neighbors(node_id=node_id, kind=kind, key=key, depth=depth, relation=relation)
        if res.get("error"):
            raise HTTPException(404, res["error"])
        return res

    register_compat_routes(app, config=config, db=db, kg=kg, state=state, get_runtime=get_runtime,
                           start_background_run=start_background_run)
    return app
