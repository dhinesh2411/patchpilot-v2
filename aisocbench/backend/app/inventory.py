"""Read-only tenant capabilities. No private connector documents cross the API boundary."""
import json
import os
import time
from pathlib import Path

from fastapi import APIRouter, Request

from .cases import iso
from .db import connect
from .research_agent import settings as research_settings


def tenant_settings(variable, tenant):
    file = os.getenv(variable)
    if not file:
        return {}
    try:
        document = json.loads(Path(file).read_text(encoding="utf8"))
        settings = document.get(tenant, {})
        return settings if isinstance(settings, dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def ingest_bound(tenant):
    """True when the backend HTTP ingest token is bound to this tenant (alerts can arrive without an MCP source)."""
    if (os.getenv("SOC_INGEST_TENANT") or "").strip() != tenant:
        return False
    return bool((os.getenv("SOC_INGEST_TOKEN") or "").strip() or (os.getenv("SOC_INGEST_TOKEN_FILE") or "").strip())


def inventory(db, tenant, now):
    db.execute("BEGIN")
    try:
        published = dict(db.execute("SELECT service,published_at FROM runtime_publication"))
        worker = db.execute("SELECT * FROM worker_inventory WHERE tenant_id=?", (tenant,)).fetchone()
        def fresh(service):
            return service in published and 0 <= now - published[service] <= 180

        def value(key, default=0):
            return worker[key] if worker else default

        def worker_state(configured):
            if not fresh("worker"):
                return "unreported"
            return "configured" if configured else "unconfigured"

        routes = {r[0] for r in db.execute("SELECT channel FROM channel_inventory WHERE tenant_id=?", (tenant,))}
        intelligence = tenant_settings("SOC_INTEL_PROVIDERS_FILE", tenant)

        def analyst_policy(key):
            try:
                return "model_selected" if research_settings(tenant, key) else "local_evidence_only"
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                return "configuration_unavailable"

        session_mode = value("session_policy","disabled") if fresh("worker") else "unreported"
        model = worker_state(value("model_bound"))
        intake = worker_state(value("source_count") or ingest_bound(tenant))
        agents = [
            ("supervisor","Supervisor",intake,"Dispatch and checkpoint tenant case work"),
            ("triage","L1 triage",model,"Assess incoming alert evidence"),
            ("deep","L2 investigation",model,"Investigate escalated or contradictory evidence"),
            ("advanced","L3 investigation",model,"Assess critical incidents after L2"),
            ("verification","Verification",worker_state(value("verifier_count")),"Read a separately bound verification source"),
            ("reporting","Reporting",intake,"Persist stage reports and evidence references"),
            ("intel","Threat intelligence",analyst_policy("intel"),"Research scoped indicator sightings"),
            ("assistant","Security assistant",analyst_policy("assistant"),"Answer evidence-grounded questions in the in-app chat"),
            ("voice","Voice",worker_state(value("voice_route")),"Call the configured on-call supervisor"),
            ("threat_hunt","Threat Intel",intake,"Run hypothesis-driven threat intel sweeps against scoped telemetry"),
            ("detection_engineering","Detection Engineering",intake,"Generate evidence-driven CQL correlation rules"),
            ("correlation","Correlation",intake,"Build cross-event entity relationship models"),
            ("risk_assessment","Risk Assessment",intake,"Compute deterministic application risk scores"),
        ]
        def connector(name,state,count=None):
            return {"name":name,"state":state,"bindings":count}
        connectors = [
            connector("MCP alert intake",worker_state(value("source_count")),value("source_count") if fresh("worker") else None),
            connector("HTTP alert ingest","configured" if ingest_bound(tenant) else "unconfigured"),
            connector("Independent verification",worker_state(value("verifier_count")),value("verifier_count") if fresh("worker") else None),
            connector("Vapi / Twilio",worker_state(value("voice_route"))),
            connector("VirusTotal","configuration_unavailable" if intelligence is None else
                      "configured" if intelligence.get("virusTotalEnabled") is True else "unconfigured"),
        ]
        for key,label in (("email","Email"),("jira","Jira"),("slack","Slack"),("teams","Microsoft Teams"),("webhook","Webhook")):
            connectors.append(connector(label,"unreported" if not fresh("notifier") else "configured" if key in routes else "unconfigured"))

        setup = setup_checklist(db, tenant, now, fresh, value, routes)
        return {"agents":[dict(id=k,name=n,state=s,responsibility=r) for k,n,s,r in agents],"connectors":connectors,
                "setup":setup,
                "policy":{"localSessionRevocation":session_mode,
                          "closureRuleBindings":value("closure_rules") if fresh("worker") else None,
                          "voiceScheduleCovered":bool(value("on_call")) if fresh("worker") and value("voice_route") else None},
                "workerReportedAt":iso(published.get("worker")),"notifierReportedAt":iso(published.get("notifier"))}
    finally:
        if db.in_transaction:
            db.rollback()


def setup_checklist(db, tenant, now, fresh, value, routes):
    """What still blocks the alert -> AI investigation -> report -> Slack/Teams loop for this tenant. No secrets."""
    def item(key, label, state, detail):
        return {"id": key, "label": label, "state": state, "detail": detail}

    worker_up = fresh("worker")
    items = [item("worker", "Investigation worker", "ok" if worker_up else "missing",
                  "Reporting normally." if worker_up else "The worker has not reported in the last 3 minutes.")]
    items.append(item("model", "AI model", "ok" if worker_up and value("model_bound") else "missing",
                      "Model and agent credential configured." if worker_up and value("model_bound")
                      else "Set SOC_AI_MODEL, SOC_AGENT_TOKEN and the provider credentials."))
    collectors = db.execute("SELECT source,last_success,last_error,failures FROM collector_state WHERE tenant_id=?",
                            (tenant,)).fetchall()
    sources = value("source_count") if worker_up else 0
    if sources:
        failing = [c for c in collectors if c["failures"]]
        if failing:
            items.append(item("intake", "Alert source", "attention",
                              "Polling is failing for " + ", ".join(c["source"] for c in failing) + "; see the connector log."))
        else:
            ok = [c for c in collectors if c["last_success"]]
            items.append(item("intake", "Alert source", "ok" if ok else "attention",
                              f"{sources} source(s) bound" + (f"; last read {iso(max(c['last_success'] for c in ok))}." if ok
                                                              else "; waiting for the first successful read.")))
    elif ingest_bound(tenant):
        items.append(item("intake", "Alert source", "attention",
                          "Only HTTP ingest is enabled. Add CrowdStrike credentials to read Falcon alerts automatically."))
    else:
        items.append(item("intake", "Alert source", "missing", "Add FALCON_CLIENT_ID, FALCON_CLIENT_SECRET and FALCON_BASE_URL and set CROWDSTRIKE_ENABLED=true (CONNECT.md)."))
    runs = db.execute("SELECT count(*) FROM model_usage WHERE tenant_id=? AND created_at>=?", (tenant, now - 86400)).fetchone()[0]
    failed = db.execute("SELECT count(*) FROM events WHERE tenant_id=? AND kind='recovery_exhausted' AND created_at>=?",
                        (tenant, now - 86400)).fetchone()[0]
    items.append(item("ai_runs", "AI investigations (24h)", "attention" if failed else "ok" if runs else "idle",
                      f"{runs} model run(s); {failed} investigation(s) could not complete." if failed
                      else f"{runs} model run(s)." if runs else "No alerts investigated in the last 24 hours."))
    verifiers = value("verifier_count") if worker_up else 0
    items.append(item("verification", "Independent verification", "ok" if verifiers else "attention",
                      f"{verifiers} verification source(s) bound." if verifiers else
                      "None bound: every investigated case is escalated to an analyst and never auto-closed."))
    chat = sorted(routes & {"slack", "teams"})
    items.append(item("notifications", "Slack / Teams reports",
                      "ok" if chat else "missing" if fresh("notifier") or not routes else "attention",
                      "Full reports go to " + " and ".join(c.title() for c in chat) + "." if chat else
                      "Add SOC_SLACK_WEBHOOK_URL and/or SOC_TEAMS_WEBHOOK_URL (CONNECT.md)."))
    return items


def create_router(path,user):
    router=APIRouter()
    @router.get("/api/inventory")
    def get_inventory(request:Request):
        with connect(path) as db:
            tenant=user(db,request)["tenant_id"]
            return inventory(db,tenant,int(time.time()))
    return router
