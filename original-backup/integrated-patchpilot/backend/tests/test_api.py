"""HTTP API tests using FastAPI's TestClient (offline, simulated transport)."""
from __future__ import annotations

import os
import time

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.mark.requires_llm
def test_api_smoke_and_full_flow():
    with TestClient(app) as c:
        assert c.post("/api/lab/reset").json()["ok"] is True

        assert c.get("/api/health").json()["status"] == "ok"
        meta = c.get("/api/meta").json()
        assert meta["name"] == "PatchPilot" and meta["mode"]["execution"] == "simulated"
        assert meta["hitlEnabled"] is False and meta["hitlEnvDefault"] is False
        assert meta["autonomy"]["mode"].startswith("zero-HITL")
        assert c.get("/openapi.json").status_code == 200

        ov = c.get("/api/overview").json()
        assert ov["findings"]["total"] == 25 and ov["assets"]["total"] == 10
        assert ov["findings"]["kevOpen"] >= 1
        assert ov["risk"]["totalRisk"] > 0 and ov["run"]["autopilot"] is False
        assert ov["run"]["hitlEnabled"] is False and ov["mode"]["hitl"].startswith("disabled (zero-HITL")
        settings = c.get("/api/settings").json()
        assert settings == {**settings, "hitlEnabled": False, "autopilot": False}
        assert settings["mode"].startswith("zero-HITL")

        listing = c.get("/api/findings").json()
        assert listing["count"] == 25 and listing["items"][0]["priority"] == "P0"
        filtered = c.get("/api/findings", params={"status": "open", "priority": "P0"}).json()
        assert all(i["priority"] == "P0" for i in filtered["items"])

        detail = c.get("/api/findings/f-001").json()
        assert detail["vuln"]["cve"] == "CVE-2021-44228"
        assert detail["asset"]["hostname"] == "web-prod-01"
        assert len(detail["risk"]["breakdown"]) >= 7 and detail["risk"]["reasons"]
        assert detail["intel"]["available"] is True and detail["intel"]["checks"]
        assert detail["intel"]["commandsPreview"] and detail["policy"]["matched"]["id"] == "pol-prod-critical"
        assert c.get("/api/findings/nope").status_code == 404

        risks = c.get("/api/risks").json()
        assert len(risks["ranked"]) == 15 and risks["sla"]["breached"] + risks["sla"]["due_soon"] + risks["sla"]["ok"] >= 20
        assert risks["byBusinessUnit"]

        rce = c.post("/api/lab/rce/execute", json={"hostname": "web-prod-01", "cve": "CVE-2021-44228"}).json()
        assert rce["ok"] is True and rce["verdict"] == "blocked" and rce["findingId"] == "f-001"
        assert c.post("/api/lab/rce/execute", json={"hostname": "no-such-host"}).status_code == 404

        run = c.post("/api/runs", json={}).json()["run"]
        # Zero-HITL default: all 25 findings handled without any human interaction.
        assert run["findings"] == 25 and run["verified"] == 21 and run["mitigated"] == 3
        assert run["rolled_back"] == 1 and run["awaiting_approval"] == 0 and run["deferred"] == 0 and run["failed"] == 0
        rid = run["run_id"]
        runs = c.get("/api/runs").json()
        assert runs["count"] == 1 and runs["items"][0]["summary"]["findings"] == 25

        run_detail = c.get(f"/api/runs/{rid}").json()
        assert run_detail["agentCount"] > 100 and len(run_detail["messages"]) > 40 and run_detail["waves"]

        agents = c.get("/api/agents", params={"runId": rid, "limit": 1000}).json()
        assert agents["count"] == agents["total"] > 100
        assert c.get("/api/agents", params={"runId": rid, "role": "recruiter"}).json()["count"] == 1

        events = c.get("/api/events", params={"limit": 1000}).json()
        assert events["count"] > 100 and events["latestId"] >= 100
        after = c.get("/api/events", params={"after": events["latestId"]}).json()
        assert after["count"] == 0
        msgs = c.get("/api/events", params={"action": "message.sent", "limit": 500}).json()
        assert msgs["count"] > 30

        jobs = c.get("/api/jobs").json()
        assert jobs["count"] >= 15 and any(j["canary"] for j in jobs["items"])
        assert all(j["execution_mode"] == "simulated" for j in jobs["items"])

        patches = c.get("/api/patches").json()
        assert len(patches["patches"]) > 5 and "unavailable" in patches
        assert any(g["supersedes"] for g in patches["patches"])
        assert patches["superseded"] and all(isinstance(s["cves"], list) and s["cves"] for s in patches["superseded"])
        # the demo finding without a vendor patch carries its compensating-control recommendation
        f011 = c.get("/api/findings/f-011").json()
        assert f011["patchAvailable"] is False and f011["intel"]["alternativeRemediation"]
        assert f011["status"] == "mitigated"

        assets = c.get("/api/assets").json()
        assert assets["count"] == 10 and all("compliancePct" in a for a in assets["items"])

        comp = c.get("/api/compliance").json()
        assert comp["summary"]["findings"] == 25 and comp["summary"]["compliancePct"] > 40
        assert len(comp["frameworks"]) == 4 and comp["incidents"]

        rep = c.get("/api/reports/executive").json()
        assert rep["kpis"]["findings"] == 25 and len(rep["narrative"]) >= 3 and rep["topRisks"]
        assert rep["kpis"]["mttrHours"] is not None

        # Zero-HITL: the full run created no approval requests and nothing is waiting for a human.
        approvals = c.get("/api/approvals").json()
        assert approvals["pending"] == 0 and approvals["hitlEnabled"] is False and approvals["items"] == []
        assert c.get("/api/overview").json()["findings"]["awaitingApproval"] == 0

        # ------- optional human approval gate (configurable) -------------------------------
        # Turn it on at runtime, reset the estate (reset restores the zero-HITL default), then re-enable.
        assert c.post("/api/settings", json={"hitlEnabled": True, "actor": "tester"}).json()["hitlEnabled"] is True
        assert c.get("/api/settings").json()["hitlEnabled"] is True
        c.post("/api/lab/reset")
        assert c.get("/api/settings").json()["hitlEnabled"] is False  # default is zero-HITL again
        assert c.get("/api/policies").json()["hitlEnabled"] is False
        assert c.post("/api/settings", json={"hitlEnabled": True, "actor": "tester"}).json()["hitlEnabled"] is True
        hitl_run = c.post("/api/runs", json={"findingIds": ["f-001", "f-006", "f-007"]}).json()["run"]
        assert hitl_run["awaiting_approval"] == 3 and hitl_run["verified"] == 0
        approvals = c.get("/api/approvals", params={"status": "pending"}).json()
        assert approvals["pending"] == 3 and approvals["hitlEnabled"] is True
        ap = next(a for a in approvals["items"] if a["finding_id"] == "f-001")
        res = c.post(f"/api/approvals/{ap['id']}/approve", json={"actor": "tester"}).json()
        assert res["ok"] is True
        status = None
        for _ in range(400):
            status = c.get("/api/findings/f-001").json()["status"]
            if status in {"verified", "rolled_back", "failed"}:
                break
            time.sleep(0.05)
        assert status == "verified"
        other = next(a for a in approvals["items"] if a["finding_id"] == "f-006")
        assert c.post(f"/api/approvals/{other['id']}/reject", json={"actor": "tester"}).json()["status"] == "rejected"
        assert c.get("/api/findings/f-006").json()["status"] == "deferred"
        assert c.post(f"/api/approvals/{ap['id']}/approve", json={}).status_code == 409  # fail-closed, idempotent
        for _ in range(100):
            if not c.get("/api/overview").json()["run"]["activeRunId"]:
                break
            time.sleep(0.05)

        # Turn the gate OFF: pending approvals are auto-released and executed autonomously.
        off = c.post("/api/settings", json={"hitlEnabled": False, "actor": "tester"}).json()
        assert off["hitlEnabled"] is False and off["released"] == ["f-007"] and off["dispatched"] is True
        assert off["mode"].startswith("zero-HITL")
        for _ in range(400):
            if c.get("/api/findings/f-007").json()["status"] == "verified":
                break
            time.sleep(0.05)
        assert c.get("/api/findings/f-007").json()["status"] == "verified"
        for _ in range(100):
            if not c.get("/api/overview").json()["run"]["activeRunId"]:
                break
            time.sleep(0.05)
        hist = c.get("/api/approvals").json()
        assert hist["pending"] == 0 and hist["hitlEnabled"] is False
        released = next(a for a in hist["items"] if a["finding_id"] == "f-007")
        assert released["status"] == "approved" and released["decided_by"] == "zero-hitl (auto-released)"
        ev_actions = [e["action"] for e in c.get("/api/events", params={"limit": 1500}).json()["events"]]
        assert "approval.auto_released" in ev_actions and "settings.updated" in ev_actions

        # runs recorded for manual, approval-triggered and zero-hitl release executions
        runs_all = c.get("/api/runs").json()
        assert runs_all["count"] >= 3
        kinds = {r["kind"] for r in runs_all["items"]}
        assert {"manual", "approval", "zero-hitl"} <= kinds

        audit = c.get("/api/audit/verify").json()
        assert audit["valid"] is True and audit["events"] > 50
        stats = c.get("/api/audit/stats").json()
        assert stats["chain"]["valid"] is True and stats["byEntity"]
        text = c.get("/api/audit/export", params={"format": "text"})
        assert text.status_code == 200 and "finding.decision" in text.text
        jsonl = c.get("/api/audit/export", params={"format": "jsonl"})
        assert jsonl.status_code == 200 and jsonl.headers["x-audit-chain-valid"] == "true"
        assert len(jsonl.text.strip().splitlines()) == audit["events"]

        policies = c.get("/api/policies").json()
        assert policies["hitlEnabled"] is False
        assert {p["id"] for p in policies["items"]} == {"pol-prod-critical", "pol-dev", "pol-prod-cautious"}
        upd = c.put("/api/policies/pol-prod-critical", json={"min_risk_autonomous": 65, "actor": "tester"}).json()
        assert upd["item"]["min_risk_autonomous"] == 65 and "min_risk_autonomous" in upd["changed"]
        assert c.put("/api/policies/pol-prod-critical", json={"min_risk_autonomous": 400}).status_code == 422
        assert c.put("/api/policies/pol-prod-critical", json={"unknown_field": 1}).status_code == 422
        assert c.put("/api/policies/missing", json={"active": True}).status_code == 404

        integ = c.get("/api/integrations").json()
        ids = {i["id"] for i in integ["items"]}
        assert {"crowdstrike-mcp", "scanners", "aisocbench", "agentic-soc", "autopilot", "policy-engine"} <= ids
        assert integ["neighbours"]["aisocbench"]["connected"] is True
        assert integ["neighbours"]["agenticSoc"]["connected"] is False  # offline in tests

        demo = c.post("/api/lab/ingest-demo", json={"source": "tenable"}).json()
        assert demo["ok"] is True and demo["summary"]["created"] == 2
        assert c.get("/api/findings").json()["count"] == 27
        scanner = c.post("/api/ingest/scanner", json={"source": "rapid7", "payload": {
            "resources": [{"vulnerability": {"cve": "CVE-2024-6387", "title": "regreSSHion", "severity_score": 8.1},
                           "asset": {"host_name": "web-prod-02", "os_name": "Ubuntu 22.04 LTS", "environment": "production", "criticality": "high"},
                           "package": "openssh-server", "installed_version": "1:8.9p1-3ubuntu0.6"}]}}).json()
        assert scanner["ok"] is True and scanner["summary"]["created"] == 1

        pull = c.post("/api/pull/aisocbench").json()
        assert pull["ok"] is True and pull["created"] == 2
        assert c.get("/api/assets").json()["count"] == 14
        agentic = c.post("/api/pull/agentic-soc").json()
        assert agentic["ok"] is False  # unreachable neighbour fails soft


@pytest.mark.requires_llm
def test_advance_single_finding_and_conflicts():
    with TestClient(app) as c:
        c.post("/api/lab/reset")
        res = c.post("/api/findings/f-002/advance", json={"actor": "tester"}).json()
        assert res["run"]["verified"] == 1
        assert c.get("/api/findings/f-002").json()["status"] == "verified"
        res = c.post("/api/findings/f-011/advance", json={"actor": "tester"}).json()
        assert res["run"]["mitigated"] == 1
        ev = c.get("/api/events", params={"entityId": "f-011", "limit": 500}).json()
        assert any(e["action"] == "finding.mitigated" for e in ev["events"])

        # zero-HITL: advancing a low-risk finding executes it immediately (no approval, no defer)
        res = c.post("/api/findings/f-024/advance", json={"actor": "tester"}).json()
        assert res["run"]["verified"] == 1 and res["run"]["awaiting_approval"] == 0 and res["run"]["deferred"] == 0
        assert c.get("/api/findings/f-024").json()["status"] == "verified"

        # approval path only exists when the human approval gate is enabled at runtime
        c.post("/api/lab/reset")
        assert c.post("/api/settings", json={"hitlEnabled": True, "actor": "tester"}).json()["hitlEnabled"] is True
        c.post("/api/runs", json={"findingIds": ["f-001"]})
        assert c.get("/api/findings/f-001").json()["status"] == "awaiting_approval"
        ap = c.get("/api/approvals", params={"status": "pending"}).json()["items"][0]
        assert c.post(f"/api/approvals/{ap['id']}/approve", json={"actor": "tester"}).json()["ok"] is True
        for _ in range(400):
            if c.get("/api/findings/f-001").json()["status"] in {"verified", "rolled_back", "failed"}:
                break
            time.sleep(0.05)
        assert c.get("/api/findings/f-001").json()["status"] == "verified"
        for _ in range(100):
            if not c.get("/api/overview").json()["run"]["activeRunId"]:
                break
            time.sleep(0.05)
        assert c.post("/api/approvals/does-not-exist/approve", json={}).status_code == 404
        # switching the gate off returns the estate to fully automatic behaviour
        c.post("/api/settings", json={"hitlEnabled": False, "actor": "tester"})
        res = c.post("/api/findings/f-002/advance", json={"actor": "tester"}).json()
        assert res["run"]["verified"] == 1 and res["run"]["awaiting_approval"] == 0
        assert c.get("/api/findings/f-002").json()["status"] == "verified"


@pytest.mark.requires_llm
def test_z_autopilot_processes_new_findings_automatically():
    with TestClient(app) as c:
        c.post("/api/lab/reset")
        assert c.post("/api/autopilot", json={"enabled": True}).json()["enabled"] is True
        try:
            deadline = time.time() + 30
            done = False
            while time.time() < deadline:
                runs = c.get("/api/runs").json()["items"]
                if any(r["kind"] == "autopilot" and r["status"] == "finished" for r in runs):
                    done = True
                    break
                time.sleep(0.15)
            assert done, "autopilot did not trigger a run"
            ov = c.get("/api/overview").json()
            # Autopilot picks the fresh estate up on its own and remediates it zero-HITL:
            # 21 verified + 3 mitigated (= 24 remediated, 96% compliance), 1 rolled back, 0 waiting.
            assert ov["findings"]["verified"] == 24 and ov["findings"]["mitigated"] == 3
            assert ov["findings"]["rolledBack"] == 1
            assert ov["findings"]["awaitingApproval"] == 0 and ov["findings"]["deferred"] == 0 and ov["findings"]["open"] == 0
            assert c.get("/api/approvals").json()["items"] == []
        finally:
            assert c.post("/api/autopilot", json={"enabled": False}).json()["enabled"] is False
            for _ in range(150):
                if not c.get("/api/overview").json()["run"]["activeRunId"]:
                    break
                time.sleep(0.1)
            assert c.get("/api/health").json()["autopilot"] is False


def test_z2_trivy_endpoint_and_optional_ingest_token():
    with TestClient(app) as c:
        c.post("/api/lab/reset")
        payload = {
            "source": "trivy",
            "payload": {
                "asset": {"hostname": "scan-node-01", "environment": "production", "criticality": "medium", "exposure": "internal"},
                "report": {"ArtifactName": "scan-node-01", "Results": [{
                    "Target": "ubuntu 22.04", "Class": "os-pkgs", "Type": "ubuntu",
                    "Vulnerabilities": [{
                        "VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server", "InstalledVersion": "1:8.9p1-3ubuntu0.6",
                        "FixedVersion": "1:9.6p1-3ubuntu1", "Severity": "HIGH", "Title": "regreSSHion",
                        "CVSS": {"nvd": {"V3Score": 8.1}},
                    }],
                }]},
            },
        }
        try:
            os.environ["PATCHPILOT_INGEST_TOKEN"] = "test-ingest-token-abc"
            assert c.post("/api/ingest/scanner", json=payload).status_code == 401
            assert c.post("/api/ingest/scanner", json=payload, headers={"X-Ingest-Token": "wrong"}).status_code == 401
            ok = c.post("/api/ingest/scanner", json=payload, headers={"X-Ingest-Token": "test-ingest-token-abc"})
            assert ok.status_code == 200 and ok.json()["summary"]["created"] == 1
            payload2 = {"source": "trivy", "payload": {**payload["payload"], "asset": {"hostname": "scan-node-02", "environment": "production", "criticality": "medium"}}}
            ok2 = c.post("/api/ingest/scanner", json=payload2, headers={"Authorization": "Bearer test-ingest-token-abc"})
            assert ok2.status_code == 200 and ok2.json()["summary"]["created"] == 1
        finally:
            os.environ["PATCHPILOT_INGEST_TOKEN"] = ""  # restore the open default used by the other tests
        # with no token configured the endpoint is open again (loopback default)
        again = c.post("/api/ingest/scanner", json=payload)
        assert again.status_code == 200 and again.json()["summary"]["updated"] == 1
        # lab trivy demo uses an asset-wrapped Trivy report
        demo = c.post("/api/lab/ingest-demo", json={"source": "trivy"}).json()
        assert demo["ok"] is True and demo["summary"]["created"] == 3 and demo["summary"]["assets_created"] == 1
        details = c.get("/api/findings", params={"search": "payment-api-03"}).json()
        assert details["count"] == 3


def test_z3_json_upload_ingest_endpoints():
    with TestClient(app) as c:
        c.post("/api/lab/reset")
        doc = {"filename": "demo-upload.json", "actor": "tester", "data": {"findings": [
            {"cve": "CVE-2024-6387", "hostname": "upload-api-01", "package": "openssh-server",
             "installed_version": "1:8.9p1-3ubuntu0.6", "fixed_version": "1:9.6p1-3ubuntu1", "cvss": 8.1, "title": "regreSSHion",
             "environment": "production", "criticality": "high", "exposure": "internet"}]}}
        r = c.post("/api/lab/ingest-json", json=doc)
        assert r.status_code == 200
        s = r.json()["summary"]
        assert s["detected_source"] == "generic" and s["created"] == 1 and s["filename"] == "demo-upload.json"
        assert c.get("/api/findings", params={"search": "upload-api-01"}).json()["count"] == 1

        trivy_report = {"ArtifactName": "upload-trivy-01", "Results": [{
            "Target": "ubuntu 22.04", "Class": "os-pkgs", "Type": "ubuntu",
            "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-1086", "PkgName": "linux-image-generic",
                                 "InstalledVersion": "6.5.0-27.28", "FixedVersion": "6.5.0-35.35", "Severity": "HIGH",
                                 "Title": "kernel nf_tables", "CVSS": {"nvd": {"V3Score": 7.8}}}]}]}
        r2 = c.post("/api/lab/ingest-json", json={"filename": "trivy.json", "data": trivy_report,
                                                  "asset": {"hostname": "upload-trivy-01", "environment": "production", "criticality": "high"}})
        assert r2.status_code == 200 and r2.json()["summary"]["detected_source"] == "trivy" and r2.json()["summary"]["created"] == 1

        assert c.post("/api/lab/ingest-json", json={"foo": "bar"}).status_code == 422
        assert c.post("/api/lab/ingest-json", json={"findings": []}).status_code == 422
        bad = c.post("/api/lab/ingest-json", content=b"{not json", headers={"Content-Type": "application/json"})
        assert bad.status_code == 400

        payload = {"source": "generic", "payload": {"findings": [
            {"cve": "CVE-2024-6387", "hostname": "upload-auto-01", "package": "openssh-server",
             "installed_version": "1:8.9p1-3ubuntu0.6", "fixed_version": "1:9.6p1-3ubuntu1", "cvss": 8.1}]}}
        try:
            os.environ["PATCHPILOT_INGEST_TOKEN"] = "upload-token-123"
            assert c.post("/api/ingest/auto", json=payload).status_code == 401
            ok = c.post("/api/ingest/auto", json=payload, headers={"X-Ingest-Token": "upload-token-123"})
            assert ok.status_code == 200 and ok.json()["summary"]["created"] == 1
        finally:
            os.environ["PATCHPILOT_INGEST_TOKEN"] = ""
        assert c.post("/api/ingest/auto", json={"findings": [
            {"cve": "CVE-2024-6387", "hostname": "upload-auto-02", "package": "openssh-server",
             "installed_version": "1:8.9p1-3ubuntu0.6", "fixed_version": "1:9.6p1-3ubuntu1", "cvss": 8.1}]}).status_code == 200
