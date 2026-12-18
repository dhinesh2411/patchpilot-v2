from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from app.api import create_app
from app.db import Database
from app.kg import KnowledgeGraph
from app.models import Component, FindingTarget, LLMResponse, NormalizedFinding, stable_id
from app.pricing import PricingService, backfill_usage_costs, effective_multiplier
from app.tools import build_registry
from app.tools.base import ToolContext

from conftest import FakeSSHTransport, FakeWinRMTransport


def _make(cfg, db_path):
    db = Database(db_path)
    kg = KnowledgeGraph(db)
    reg = build_registry(cfg, ssh_transport=FakeSSHTransport(lambda c, k: {}), winrm_transport=FakeWinRMTransport(lambda s, k: {}))
    rid = db.create_run("hardening test", mode=cfg.mode, dry_run=False)
    aid = db.create_agent(rid, None, "verifier-agent", "verify", ["x"], depth=0)
    ctx = ToolContext(run_id=rid, agent_id=aid, config=cfg, db=db, kg=kg, dry_run=False)
    return reg, ctx, db, kg, rid, aid


def _finding(target="lab-docker"):
    fid = stable_id(target, "agent-analysis", "injection", "sql injection login", "juice-shop")
    return NormalizedFinding(
        id=fid, source="agent-analysis", sourceId=None, cveIds=[], title="SQL injection in login", severity="critical",
        component=Component(ecosystem="analysis", packageManager="injection", name="juice-shop"),
        target=FindingTarget(targetId=target, host=target, container="juice-shop"), location="/rest/user/login")


def test_update_finding_status_records_verification_history(tmp_path, cfg):
    reg, ctx, db, kg, rid, aid = _make(cfg, tmp_path / "data" / "patchpilot-v2.db")
    f = _finding()
    db.upsert_findings(rid, [f])
    kg.record_findings([f])
    # implementer proposes a change -> remediating (no verification needed)
    r1 = reg.call("update_finding_status", ctx, {"finding_id": f.id, "status": "remediating", "note": "container bound to loopback only"})
    assert r1.ok and r1.data["warnings"] == []
    # closing WITHOUT verification warns, but records history (honest audit trail)
    r2 = reg.call("update_finding_status", ctx, {"finding_id": f.id, "status": "mitigated", "note": "exposure reduced only"})
    assert r2.ok and r2.data["warnings"] and "verification" in r2.data["warnings"][0].lower()
    # verifier rejects the claim and re-opens with structured evidence
    ver = {"method": "re-run SQLi payload twice after change", "attempts": 2, "retest_passed": False,
           "before": "' OR 1=1-- -> 200 admin JWT", "after": "' OR 1=1-- -> 200 admin JWT (still exploitable on localhost)",
           "verdict": "still_present", "verifier_ids": [aid]}
    r3 = reg.call("update_finding_status", ctx, {"finding_id": f.id, "status": "open", "note": "Still exploitable via localhost; loopback bind is not mitigation.", "verification": ver})
    assert r3.ok and r3.data["verification"]["verdict"] == "still_present"
    hist = db.list_finding_status_history(finding_id=f.id)
    assert [h["to_status"] for h in hist] == ["open", "mitigated", "remediating"]
    latest = hist[0]
    assert latest["from_status"] == "mitigated" and latest["agent_role"] == "verifier-agent"
    assert latest["verification"]["verdict"] == "still_present" and latest["verification"]["attempts"] == 2
    assert db.get_finding(f.id)["status"] == "open"
    # agent tool get_finding returns history + verification evidence
    gf = reg.call("get_finding", ctx, {"finding_id": f.id})
    assert gf.ok and len(gf.data["statusHistory"]) == 3
    assert gf.data["statusHistory"][0]["verification"]["verdict"] == "still_present"
    # bulk closing adds the bulk warning
    f2 = _finding()
    f2.id = stable_id("lab-docker", "agent-analysis", "injection", "sql injection product search", "juice-shop")
    f2.title = "SQL injection in product search"
    db.upsert_findings(rid, [f2])
    rb = reg.call("update_finding_status", ctx, {"finding_ids": [f.id, f2.id], "status": "mitigated", "note": "same exposure claim"})
    assert rb.ok and any("bulk" in w.lower() for w in rb.data["warnings"])
    # API finding detail exposes the verification history
    app = create_app(cfg)
    with TestClient(app) as client:
        d = client.get(f"/api/findings/{f.id}").json()
        assert len(d["statusHistory"]) == 4
        assert d["statusHistory"][0]["to_status"] == "mitigated" and d["statusHistory"][0]["verification"] is None
        assert d["statusHistory"][1]["verification"]["verdict"] == "still_present"


def test_update_finding_status_rejects_invalid_status(tmp_path, cfg):
    reg, ctx, db, kg, rid, aid = _make(cfg, tmp_path / "data" / "t.db")
    f = _finding()
    db.upsert_findings(rid, [f])
    r = reg.call("update_finding_status", ctx, {"finding_id": f.id, "status": "totally-fixed", "note": "nope"})
    assert r.ok is False and "invalid status" in (r.error or "")


def _write_rate_cache(cfg, base_url: str, models: dict):
    path = cfg.data_path() / "pricing-cache.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"baseUrl": base_url, "modelsUrl": base_url + "/models",
                                "fetchedAt": time.time(), "fetchedAtIso": "2026-12-18T00:00:00+00:00",
                                "source": "provider_models_api", "models": models}), encoding="utf-8")
    return path


def test_pricing_rate_card_cost_and_provider_fields(tmp_path, cfg):
    cfg.llm.model = "test-model"
    _write_rate_cache(cfg, cfg.llm.baseUrl, {"test-model": {
        "id": "test-model", "inputPerM": 0.15, "outputPerM": 0.6, "cacheReadPerM": 0.003, "cacheWritePerM": None,
        "multipliers": [{"when": {"utc_days": {"in": ["mon", "tue", "wed", "thu", "fri"]},
                                 "any": [{"all": [{"utc_hours": {"gte": "01:00"}}, {"utc_hours": {"lt": "04:00"}}]}]},
                         "factor": 2}],
    }})
    svc = PricingService(cfg)  # lazy: loaded from cache, no network
    rate = svc.rate_for("test-model")
    assert rate and rate["inputPerM"] == 0.15 and rate["outputPerM"] == 0.6 and rate["source"] == "provider_models_api"
    c1 = svc.compute_cost(model="test-model", prompt_tokens=1_000_000, completion_tokens=500_000, cached_tokens=0,
                          created_at="2026-12-18T12:00:00Z")  # Friday 12:00 UTC -> no multiplier window
    assert abs(c1["list_cost_usd"] - 0.45) < 1e-9
    c2 = svc.compute_cost(model="test-model", prompt_tokens=1_000_000, completion_tokens=500_000, cached_tokens=200_000,
                          created_at="2026-12-18T02:00:00Z")  # inside 01:00-04:00 UTC window -> x2
    base = (800_000 * 0.15 + 200_000 * 0.003 + 500_000 * 0.6) / 1_000_000
    assert abs(c2["list_cost_usd"] - base * 2) < 1e-9
    assert effective_multiplier(rate["multipliers"], "2026-12-19T02:00:00Z") == 1.0  # Saturday -> outside utc_days

    db = Database(tmp_path / "data" / "usage.db")
    # provider-reported OpenCode usage: billed cost 0 under Go plan, exact list_cost + allowance captured
    db.add_llm_usage("run-1", "agent-1", model="test-model", provider="openai", usage={
        "prompt_tokens": 35, "completion_tokens": 14, "total_tokens": 49, "cost": 0,
        "prompt_tokens_details": {"cached_tokens": 0},
        "opencode": {"billing_source": "go", "list_cost": 1.365e-05, "allowance": 8.19e-06,
                     "tokens": {"input": 35, "output": 14, "reasoning": 11, "cache_read": 0}}})
    # legacy row without any cost fields -> backfilled from the rate card, labelled computed
    db.add_llm_usage("run-2", "agent-2", model="test-model", provider="openai",
                     usage={"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500})
    rows = db.llm_usage_for_run("run-1")
    assert rows[0]["cost_usd"] == 0.0 and abs(rows[0]["list_cost_usd"] - 1.365e-05) < 1e-12
    assert rows[0]["allowance_usd"] == 8.19e-06 and rows[0]["cost_source"] == "provider" and rows[0]["billing_source"] == "go"
    s = db.llm_usage_summary(pricing_info=svc.info())
    assert s["total"]["costUsd"] == 0.0 and s["total"]["costKnownCalls"] == 1 and s["total"]["unpricedCalls"] == 1
    res = backfill_usage_costs(cfg, db, service=svc)
    assert res["updated"] == 1 and res["skipped"] == 1
    s2 = db.llm_usage_summary(pricing_info=svc.info())
    assert s2["total"]["costKnownCalls"] == 2 and s2["total"]["costUsd"] > 0
    assert s2["byModel"][0]["billingSource"] == "go" and s2["byModel"][0]["costUsd"] is not None
    assert s2["pricing"]["source"] == "provider_models_api" and s2["pricing"]["rate"]["inputPerM"] == 0.15


def test_pricing_summary_vendor_value_vs_provider_billed(tmp_path, cfg):
    db = Database(tmp_path / "data" / "usage2.db")
    # provider-reported: OpenCode Go => billed $0, exact list_price value from the API
    db.add_llm_usage("run-x", "a1", model="m", provider="opencode", usage={
        "prompt_tokens": 35, "completion_tokens": 14, "total_tokens": 49, "cost": 0,
        "opencode": {"billing_source": "go", "list_cost": 1.5e-05, "allowance": 9e-06, "tokens": {"cache_read": 0}}})
    # computed from the vendor rate card (provider returned no cost for this call)
    db.add_llm_usage("run-x", "a1", model="m", provider="opencode",
                     usage={"prompt_tokens": 1_000_000, "completion_tokens": 500_000, "total_tokens": 1_500_000},
                     cost_usd=0.45, list_cost_usd=0.45, cost_source="computed")
    s = db.llm_usage_summary()
    t = s["total"]
    assert t["calls"] == 2 and t["totalTokens"] == 1_500_049
    assert t["providerBilledUsd"] == 0.0                       # what the provider actually charged
    assert t["computedCostUsd"] == 0.45                        # vendor-rate computed part
    assert abs(t["vendorCostUsd"] - 0.450015) < 1e-9           # headline vendor list value
    assert t["vendorCostUsd"] == t["listCostUsd"]
    assert t["costUsd"] == 0.45                                # legacy recorded value (billed + computed)
    assert t["billingSources"] == ["go"]
    assert t["costSources"] == {"provider": 1, "computed": 1}
    m = s["byModel"][0]
    assert m["providerBilledUsd"] == 0.0 and abs(m["vendorCostUsd"] - 0.450015) < 1e-9
    assert m["costSources"] == {"provider": 1, "computed": 1} and m["billingSources"] == ["go"]
    day = s["byDay"][-1]
    assert abs(day["vendorCostUsd"] - 0.450015) < 1e-9 and day["providerBilledUsd"] == 0.0


def test_pricing_parses_openrouter_and_registry_shapes():
    from app.pricing import _parse_model_entry, _registry_lookup
    import app.pricing as pricing_mod

    or_entry = _parse_model_entry({"id": "deepseek/deepseek-v4.1-flash-1214",
                                   "pricing": {"prompt": "0.000000034", "completion": "0.00000046",
                                               "input_cache_read": "0.000000009"}})
    assert or_entry["inputPerM"] == pytest.approx(0.034) and or_entry["outputPerM"] == pytest.approx(0.46)
    assert or_entry["cacheReadPerM"] == pytest.approx(0.009)
    reg_entry = _parse_model_entry({"id": "m", "cost": {"input": 0.15, "output": 0.6, "cache_read": 0.003}})
    assert reg_entry["inputPerM"] == 0.15 and reg_entry["cacheReadPerM"] == 0.003

    fake = {
        "acme": {"id": "acme", "name": "Acme AI", "api": "https://api.acme.ai/v1",
                 "models": {"acme-large": {"id": "acme-large", "cost": {"input": 1.0, "output": 4.0, "cache_read": 0.1}}}},
        "reseller": {"id": "reseller", "name": "Reseller", "api": "https://reseller.example/v1",
                     "models": {"acme-large": {"id": "acme-large", "cost": {"input": 2.0, "output": 8.0}},
                                "shared-model": {"id": "shared-model", "cost": {"input": 0.5, "output": 1.0}}}},
        "other": {"id": "other", "name": "Other", "api": "https://other.example/v1",
                  "models": {"shared-model": {"id": "shared-model", "cost": {"input": 0.9, "output": 1.8}}}},
    }
    pricing_mod._REGISTRY_CACHE["data"] = fake
    pricing_mod._REGISTRY_CACHE["at"] = 9e18  # keep fake registry cached during this test
    try:
        r = _registry_lookup("https://api.acme.ai/v1", "acme-large")
        assert r and r["inputPerM"] == 1.0 and r["registryProvider"] == "acme"
        # ambiguous model id not tied to the provider host -> refuse to guess
        assert _registry_lookup("https://unknown.example/v1", "shared-model") is None
        # host match resolves ambiguity
        r2 = _registry_lookup("https://reseller.example/v1", "shared-model")
        assert r2 and r2["registryProvider"] == "reseller"
    finally:
        pricing_mod._REGISTRY_CACHE["data"] = None
        pricing_mod._REGISTRY_CACHE["at"] = 0.0


def test_report_draft_endpoint_for_existing_completed_run(tmp_path, cfg):
    db_path = tmp_path / "data" / "patchpilot-v2.db"
    # pre-write an empty/unavailable pricing cache so the fake LLM base URL is never contacted
    path = tmp_path / "data" / "pricing-cache.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"baseUrl": cfg.llm.baseUrl, "models": {}, "fetchedAt": time.time(),
                                "fetchedAtIso": "2026-12-18T00:00:00+00:00", "source": "unavailable"}), encoding="utf-8")
    db = Database(db_path)
    kg = KnowledgeGraph(db)
    rid = db.create_run("historical run", mode="live", dry_run=False)
    db.update_run(rid, status="completed", started_at="2026-12-01T00:00:00Z", finished_at="2026-12-01T00:01:00Z",
                  summary="Old supervisor summary")
    aid = db.create_agent(rid, None, "supervisor", "goal", ["update_finding_status"], depth=0)
    db.update_agent(aid, status="completed", finished_at="2026-12-01T00:01:00Z", steps=1, result_json={"final": "done"})
    f = _finding()
    db.upsert_findings(rid, [f])
    db.update_finding_status(f.id, "open", "Still exploitable; exposure reduced only.", run_id=rid, agent_id=aid,
                             agent_role="supervisor", verification={"verdict": "still_present"})

    class FakeLLM:
        def chat(self, messages, tools=None):
            return LLMResponse(text=json.dumps({
                "title": "Historical run report",
                "sections": [
                    {"heading": "Executive summary", "body": "The SQL injection remains open; no false mitigation."},
                    {"heading": "Open findings & residual risk", "body": "- **Critical** SQL injection in login — still exploitable on localhost."},
                ]}), model="fake-writer", toolCalls=[], usage={"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150})

    from app.harness import AgentRuntime
    reg = build_registry(cfg, ssh_transport=FakeSSHTransport(lambda c, k: {}), winrm_transport=FakeWinRMTransport(lambda s, k: {}))
    rt = AgentRuntime(cfg, db, FakeLLM(), registry=reg, kg=kg)
    app = create_app(cfg, runtime=rt)
    with TestClient(app) as client:
        before = client.get(f"/api/runs/{rid}/report", params={"format": "json"}).json()
        assert before["available"] is False
        drafted = client.post(f"/api/runs/{rid}/report/draft").json()
        assert drafted["ok"] is True and drafted["report"]["title"] == "Historical run report"
        assert drafted["reports"]["html"] and drafted["reports"]["pdf"]
        after = client.get(f"/api/runs/{rid}/report", params={"format": "json"}).json()
        assert after["available"] is True and after["report"]["source"] == "agent_report_writer"
        html = client.get(f"/api/runs/{rid}/report", params={"format": "html"})
        assert html.status_code == 200 and "still exploitable" in html.text and "Historical run report" in html.text
        # the report-writer call is accounted in usage
        s = db.llm_usage_summary()
        assert s["total"]["calls"] == 1 and s["total"]["totalTokens"] == 150
