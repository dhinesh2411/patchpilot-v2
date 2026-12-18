import asyncio
import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app import auth, research
from app.db import connect
from app.main import create_app
from app.intel_provider import indicators, lookup, enrich


def test_indicator_selection_omits_urls_email_and_private_addresses():
    public_hash="a"*64
    assert indicators(f"https://public.net/a x@example.org 127.0.0.1, internal.local {public_hash} 8.8.8.8 public.net")==[
        ("file",public_hash),("ip","8.8.8.8"),("domain","public.net")]


def test_provider_get_contract_citations_and_no_redirect():
    def handle(request):
        assert request.method=="GET" and request.url.host=="www.virustotal.com"
        assert request.headers["x-apikey"]=="fixture"
        if "ip_addresses" in request.url.path:
            return httpx.Response(429)
        if "domains" in request.url.path:
            return httpx.Response(302,headers={"location":"https://forbidden.example/"})
        return httpx.Response(200,json={"data":{"type":"file","attributes":{
            "last_analysis_stats":dict(malicious=3,suspicious=1,harmless=12,undetected=51),
            "last_analysis_date":1600000000}}})
    entries=asyncio.run(lookup([("file","a"*64),("ip","8.8.8.8"),("domain","public.net")],"fixture",httpx.MockTransport(handle)))
    assert [x["status"] for x in entries]==["found","rate_limited","unavailable"]
    assert entries[0]["counts"]["malicious"]==3 and entries[0]["lastAnalysisAt"].startswith("2020-09")
    assert entries[0]["url"].endswith("files/"+"a"*64)


def test_tenant_without_enablement_makes_no_provider_call(tmp_path,monkeypatch):
    config=tmp_path/"providers.json"
    config.write_text(json.dumps({"other":{"virusTotalEnabled":True,"apiKeyFile":str(tmp_path/"unmounted")}}))
    monkeypatch.setenv("SOC_INTEL_PROVIDERS_FILE",str(config))
    assert enrich("tenant","8.8.8.8")==([],None)
    assert enrich("other","8.8.8.8")[1].startswith("External intelligence configuration")


def test_report_enrichment_outside_write_transaction_and_budget_enforced(tmp_path,monkeypatch):
    path=tmp_path/"test.db"
    calls=[]
    with TestClient(create_app(path,False)) as client:
        with connect(path) as db:
            auth.create_user(db,"a","unit@example.test","test-only-long-passphrase","intelligence_analyst")
        csrf=client.post("/api/login",json={"email":"unit@example.test","password":"test-only-long-passphrase"}).json()["csrfToken"]
        def fake_enrich(tenant,prompt):
            with connect(path) as db:
                db.execute("PRAGMA busy_timeout=1")
                db.execute("BEGIN IMMEDIATE")
                calls.append(db.execute("SELECT count(*) FROM research_reports WHERE tenant_id=?",(tenant,)).fetchone()[0])
                db.rollback()
            return [{"provider":"VirusTotal","indicator":prompt,"kind":"domain","status":"not_found",
                     "url":"https://www.virustotal.com/api/v3/domains/public.net","queriedAt":"2026-11-30T00:00:00Z"}],"No reputation data available."
        monkeypatch.setattr(research,"enrich",fake_enrich)
        req={"headers":{"x-csrf-token":csrf},"json":{"kind":"intel","prompt":"public.net"}}
        result=None
        for _ in range(12):
            result=client.post("/api/research",**req)
            assert result.status_code==201
        assert calls==list(range(1,13))
        assert client.post("/api/research",**req).status_code==429 and len(calls)==12
        assert client.get("/api/research").json()["items"][0]["externalSources"][0]["status"]=="not_found"
        assert client.get("/api/research/"+result.json()["id"]+"/report.pdf").content.startswith(b"%PDF")
