import asyncio
import json
import time

import httpx
from fastapi.testclient import TestClient

from app import auth,research
from app.db import connect
from app.main import create_app
from app.research_agent import assess,run_agent,settings


def answer(cite=1):
    return {"summary":"A service restarted.","findings":[{"type":"observation","text":"A restart was observed.","recordIds":[cite]}],
            "gaps":["The maintenance ticket is missing."],"usage":{"inputTokens":40,"outputTokens":18}}


def fixture():
    return {"kind":"intel","prompt":"find restarts","items":[{"id":"observation-"+str(i),"source":"audit","detail":"Restart event"} for i in range(16)]}


def test_snapshot_bounds_citation_mapping_and_usage():
    calls=[]
    def handle(req):
        assert req.url.host=="agent" and req.method=="POST" and req.headers["authorization"]=="Bearer "+"s"*40
        msg=json.loads(req.content)
        assert len(msg["context"]["records"])==12 and msg["context"]["partial"]
        assert "tenant" not in msg and "items" not in msg
        calls.append(1)
        return httpx.Response(200,json=answer(12))
    result=asyncio.run(run_agent(fixture(),("local","s"*40,"http://agent:8081"),httpx.MockTransport(handle)))
    assert len(calls)==1 and result["usage"]["outputTokens"]==18
    assert result["findings"][0]["evidenceIds"]==["observation-11"]


def test_invalid_citation_and_service_outage():
    for status,msg,expected in [(200,answer(13),"invalid_result"),(503,{},"unavailable")]:
        result=asyncio.run(run_agent(fixture(),("local","s"*40,"http://agent:8081"),
                                     httpx.MockTransport(lambda req:httpx.Response(status,json=msg))))
        assert result=={"model":"local","status":expected}


def test_unconfigured_tenant_and_empty_snapshot_do_not_call(tmp_path,monkeypatch):
    config=tmp_path/"settings"
    key=tmp_path/"key"
    key.write_text("s"*40)
    config.write_text(json.dumps({"alpha":{"roles":["intel"],"model":"local","tokenFile":str(key)}}))
    monkeypatch.setenv("SOC_RESEARCH_AGENTS_FILE",str(config))
    assert assess("beta",fixture()) is None
    assert assess("alpha",{**fixture(),"kind":"assistant"}) is None
    assert assess("alpha",{**fixture(),"items":[]})=={"model":"local","status":"no_evidence"}


def test_endpoint_uses_authorized_records_persists_assessment_and_counts_measured_usage(tmp_path,monkeypatch):
    dbpath=tmp_path/"cases.db"
    with TestClient(create_app(dbpath,False)) as client:
        now=int(time.time())
        with connect(dbpath) as db:
            for tenant in ("red","blue"):
                auth.create_user(db,tenant,tenant+"@example.test","test-only-passphrase-long","intelligence_analyst")
                db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",(tenant,tenant,"Restart","low","queued","inconclusive","scope","srv","sensor",now,now,None))
                db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",(tenant,tenant+"-item",tenant,"sensor","alert","restart",now))
        session=client.post("/api/login",json={"email":"red@example.test","password":"test-only-passphrase-long"}).json()
        def fake(tenant,report):
            with connect(dbpath) as db:
                db.execute("PRAGMA busy_timeout=1")
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
            assert tenant=="red" and [i["id"] for i in report["items"]]==["red-item"]
            return asyncio.run(run_agent(report,("local","s"*40,"http://agent:8081"),httpx.MockTransport(lambda req:httpx.Response(200,json=answer()))))
        monkeypatch.setattr(research,"assess",fake)
        res=client.post("/api/research",json={"kind":"intel","prompt":"restart"},headers={"x-csrf-token":session["csrfToken"]})
        assert res.status_code==201 and res.json()["assessment"]["findings"][0]["evidenceIds"]==["red-item"]
        assert client.get("/api/research").json()["items"][0]["assessment"]["usage"]["outputTokens"]==18
        assert client.get("/api/metrics").json()["aiTokens"]==58
        assert client.get("/api/research/"+res.json()["id"]+"/report.pdf").content.startswith(b"%PDF")


def test_env_only_settings_fallback(tmp_path, monkeypatch):
    monkeypatch.delenv("SOC_RESEARCH_AGENTS_FILE", raising=False)
    monkeypatch.delenv("SOC_AGENT_TOKEN_FILE", raising=False)
    monkeypatch.delenv("SOC_RESEARCH_ROLES", raising=False)
    monkeypatch.delenv("SOC_RESEARCH_AGENT_ORIGIN", raising=False)
    monkeypatch.setenv("SOC_AI_MODEL", "provider/generic-model:latest")
    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 40)
    monkeypatch.setenv("SOC_AGENT_ORIGIN", "http://127.0.0.1:8081")

    assert settings("any-tenant", "intel") == ("provider/generic-model:latest", "s" * 40, "http://127.0.0.1:8081")
    assert settings("any-tenant", "intel") == ("provider/generic-model:latest", "s" * 40, "http://127.0.0.1:8081")
    assert settings("any-tenant", "triage") is None

    monkeypatch.setenv("SOC_RESEARCH_ROLES", "")
    assert settings("any-tenant", "intel") is not None
    assert settings("any-tenant", "intel") is not None

    monkeypatch.setenv("SOC_RESEARCH_ROLES", "assistant")
    assert settings("any-tenant", "assistant") is not None
    assert settings("any-tenant", "intel") is None

    monkeypatch.setenv("SOC_RESEARCH_ROLES", "intel")
    token_file = tmp_path / "token"
    token_file.write_text("t" * 40)
    monkeypatch.setenv("SOC_AGENT_TOKEN_FILE", str(token_file))
    assert assess("any-tenant", fixture()) == {"model": "unconfigured", "status": "unavailable"}

    monkeypatch.delenv("SOC_AGENT_TOKEN", raising=False)
    assert settings("any-tenant", "intel") == ("provider/generic-model:latest", "t" * 40, "http://127.0.0.1:8081")

    monkeypatch.delenv("SOC_AGENT_TOKEN_FILE", raising=False)
    monkeypatch.delenv("SOC_AI_MODEL", raising=False)
    assert settings("any-tenant", "intel") is None


def test_file_settings_trims_model_whitespace(tmp_path, monkeypatch):
    cfg = tmp_path / "agents.json"
    cfg.write_text(json.dumps({"blue": {"model": "  provider/generic-model:latest  ", "roles": ["intel"], "token": "s" * 40}}))
    monkeypatch.setenv("SOC_RESEARCH_AGENTS_FILE", str(cfg))
    monkeypatch.setenv("SOC_AGENT_ORIGIN", "http://127.0.0.1:8081")
    assert settings("blue", "intel") == ("provider/generic-model:latest", "s" * 40, "http://127.0.0.1:8081")


def test_rejects_api_key_as_configured_model(monkeypatch):
    monkeypatch.delenv("SOC_RESEARCH_AGENTS_FILE", raising=False)
    monkeypatch.delenv("SOC_AGENT_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 40)
    for bad_model in ("nvapi-testKeyValue1234567890abcd", "sk-proj-testKeyValue1234567890abcd"):
        monkeypatch.setenv("SOC_AI_MODEL", bad_model)
        assert assess("any-tenant", fixture()) == {"model": "unconfigured", "status": "unavailable"}


def test_redacts_api_keys_in_persisted_reports_pdf_and_preserves_sha256(tmp_path, monkeypatch):
    from app.report_pdf import render_research_pdf
    secret = "nvapi-testKeyValue1234567890abcd"
    sha256 = "a" * 64
    dbpath = tmp_path / "cases.db"
    with TestClient(create_app(dbpath, False)) as client:
        now = int(time.time())
        with connect(dbpath) as db:
            auth.create_user(db, "red", "red@example.test", "test-only-passphrase-long", "soc_analyst")
            uid = db.execute("SELECT id FROM users WHERE tenant_id='red' LIMIT 1").fetchone()[0]
            legacy = {
                "id": "legacy-report-1",
                "kind": "intel",
                "prompt": f"intel {secret}",
                "createdAt": "2026-01-01T00:00:00+00:00",
                "windowStart": "2025-12-25T00:00:00+00:00",
                "terms": ["intel"],
                "items": [{"id": "ev-1", "caseId": "case-1", "source": "audit", "detail": f"token {secret}", "observedAt": "2026-01-01T00:00:00+00:00"}],
                "limitations": ["Scope limited."],
                "summary": f"Summary {secret}",
                "assessment": {"model": secret, "status": "no_evidence", "summary": f"Leak {secret}"},
            }
            db.execute("INSERT INTO research_reports VALUES (?,?,?,?,?)", ("red", "legacy-report-1", uid, now, json.dumps(legacy)))
        session = client.post("/api/login", json={"email": "red@example.test", "password": "test-only-passphrase-long"}).json()
        res = client.get("/api/research")
        assert res.status_code == 200
        body_text = json.dumps(res.json())
        assert secret not in body_text
        assert res.json()["items"][0]["assessment"]["model"] == "[redacted]"

        pdf = client.get("/api/research/legacy-report-1/report.pdf")
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
        assert secret.encode() not in pdf.content
        assert secret.encode() not in render_research_pdf(legacy)

        monkeypatch.delenv("SOC_AI_MODEL", raising=False)
        intel = client.post("/api/research", json={"kind": "intel", "prompt": f"check {sha256}"}, headers={"x-csrf-token": session["csrfToken"]})
        assert intel.status_code == 201
        assert sha256 in intel.json()["prompt"]


def test_token_max_length_512_and_akia_case_sensitivity(monkeypatch):
    import pytest
    from app.research_agent import redact

    assert redact("AKIAIOSFODNN7EXAMPLE") == "[redacted]"
    assert redact("AKIAiosfodnn7example") == "AKIAiosfodnn7example"
    assert redact("akiaIOSFODNN7EXAMPLE") == "akiaIOSFODNN7EXAMPLE"

    monkeypatch.delenv("SOC_RESEARCH_AGENTS_FILE", raising=False)
    monkeypatch.delenv("SOC_AGENT_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SOC_AI_MODEL", "provider/generic-model:latest")
    monkeypatch.setenv("SOC_AGENT_ORIGIN", "http://127.0.0.1:8081")
    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 512)
    assert settings("any-tenant", "intel") == ("provider/generic-model:latest", "s" * 512, "http://127.0.0.1:8081")

    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 513)
    with pytest.raises(ValueError, match="Invalid service credential"):
        settings("any-tenant", "intel")


def test_whitespace_token_file_does_not_conflict_with_token_env(monkeypatch):
    monkeypatch.delenv("SOC_RESEARCH_AGENTS_FILE", raising=False)
    monkeypatch.setenv("SOC_AGENT_TOKEN_FILE", "   ")
    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 40)
    monkeypatch.setenv("SOC_AI_MODEL", "provider/generic-model:latest")
    monkeypatch.setenv("SOC_AGENT_ORIGIN", "http://127.0.0.1:8081")
    assert settings("any-tenant", "intel") == ("provider/generic-model:latest", "s" * 40, "http://127.0.0.1:8081")
