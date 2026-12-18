"""Compatibility API tests for the existing SOCBench Patch Management frontend."""
from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient

from app.api import create_app
from app.db import Database
from app.harness import AgentRuntime
from app.models import Component, FindingTarget, NormalizedFinding
from app.tools.base import ToolRegistry, ToolSpec
from app.models import ToolResult

from conftest import ScriptedLLM, final_response


def _finding(fid, cve, pkg, inst, fixed, sev, eco="npm", target="lab-docker", host="10.0.0.12"):
    return NormalizedFinding(
        id=fid, source="trivy", sourceId=cve, cveIds=[cve], title=f"{pkg} issue", description=f"{pkg} description",
        severity=sev, cvssScore=9.8 if sev == "critical" else 7.5,
        component=Component(ecosystem=eco, packageManager=eco, name=pkg, installedVersion=inst, fixedVersions=fixed),
        target=FindingTarget(targetId=target, host=host, image="juice-shop:old" if target == "lab-docker" else None),
        location="/app/package-lock.json",
    )


def _script(messages, tools):
    system = messages[0].get("content", "") if messages else ""
    if "security analyst" in str(system):
        return final_response("LLM explanation: upgrade lodash to 4.17.21 and re-scan.")
    return final_response("Agentic run completed: findings handled and verified.")


def _setup(cfg, tmp_path):
    db = Database(tmp_path / "data" / "patchpilot-v2.db")
    reg = ToolRegistry()
    reg.register(ToolSpec("ping", "ping", {"type": "object", "properties": {}}, lambda ctx, **kw: ToolResult(ok=True, data={"pong": True})))
    rt = AgentRuntime(cfg, db, ScriptedLLM(_script), registry=reg)
    run_id = db.create_run("compat test goal", mode="live", dry_run=False)
    aid = db.create_agent(run_id, None, "supervisor", "goal", ["ping"], depth=0)
    db.update_agent(aid, status="completed", finished_at=db.get_run(run_id) and None, steps=2, result_json={"final": "done"})
    db.add_tool_call(run_id, aid, "linux_apply_upgrade", {"target_id": "lab-linux", "packages": ["nginx"]}, {"ok": True}, True, False, 12)
    db.add_event(run_id, aid, "run.completed", {"status": "completed"})
    db.add_event(run_id, aid, "tool.completed", {"tool": "linux_apply_upgrade", "ok": True})
    f1 = _finding("f1", "CVE-2024-0001", "lodash", "4.17.15", ["4.17.21"], "critical")
    f2 = _finding("f2", "CVE-2024-0002", "minimist", "1.2.0", [], "high", target="lab-linux", host="10.0.0.11")
    db.upsert_findings(run_id, [f1, f2], raw_ref="snap-x")
    db.update_finding_status("f1", "verified", "rescan clean")
    rt.kg.record_findings([f1, f2])
    db.update_run(run_id, status="completed", started_at="2026-12-17T10:00:00Z", finished_at="2026-12-17T10:01:00Z",
                  summary="Agentic run completed: findings handled and verified.")
    app = create_app(cfg, runtime=rt)
    return app, rt, db, run_id


def _wait(client, run_id, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        r = client.get(f"/api/runs/{run_id}")
        if r.status_code == 200 and r.json()["run"]["status"] in {"completed", "failed"}:
            return r.json()
        time.sleep(0.05)
    raise AssertionError("run timeout")


def test_compat_overview_findings_detail_patches(cfg, tmp_path):
    app, rt, db, run_id = _setup(cfg, tmp_path)
    with TestClient(app) as c:
        r = c.get("/api/overview", headers={"Origin": "http://127.0.0.1:4190"})
        assert r.status_code == 200 and r.headers.get("access-control-allow-origin") == "*"
        ov = r.json()
        assert ov["mode"]["execution"] == "real" and ov["mode"]["realTargets"] == 4 and ov["mode"]["llmConfigured"] is True
        assert ov["findings"]["total"] == 2 and ov["findings"]["verified"] == 1 and ov["findings"]["open"] == 1
        assert ov["findings"]["priorityAll"]["P0"] == 1 and ov["findings"]["priorityAll"]["P1"] == 1
        assert ov["findings"]["kevOpen"] == 0 and isinstance(ov["findings"]["topRisks"], list)
        assert ov["assets"]["total"] >= 2 and ov["risk"]["totalRisk"] > 0
        assert ov["remediation"]["jobs"]["total"] >= 1
        assert ov["agents"]["total"] >= 1
        assert ov["run"]["activeRunId"] is None and ov["run"]["hitlEnabled"] is False
        assert ov["run"]["lastRun"]["id"] == run_id and ov["run"]["lastRun"]["status"] == "finished"

        fl = c.get("/api/findings", params={"limit": 1000, "sort": "priority"}).json()
        assert fl["total"] == 2 and len(fl["items"]) == 2 and len(fl["findings"]) == 2
        item = next(x for x in fl["items"] if x["id"] == "f1")
        for k in ("id", "assetId", "hostname", "environment", "criticality", "cve", "title", "severity", "cvss",
                  "package", "installedVersion", "fixedVersion", "patchAvailable", "status", "riskScore", "priority",
                  "slaStatus", "detectedAt", "decision", "policyId", "autonomous"):
            assert k in item, k
        assert item["status"] == "verified" and item["priority"] == "P0" and item["patchAvailable"] is True
        assert item["package"] == "lodash" and item["fixedVersion"] == "4.17.21"
        item2 = next(x for x in fl["items"] if x["id"] == "f2")
        assert item2["status"] == "open" and item2["patchAvailable"] is False

        det = c.get("/api/findings/f1").json()
        assert det["asset"]["hostname"] and det["vuln"]["cve"] == "CVE-2024-0001"
        assert det["risk"]["score"] > 0 and len(det["risk"]["breakdown"]) == 1 and len(det["risk"]["reasons"]) >= 1
        assert det["intel"]["available"] is True and det["intel"]["targetVersion"] == "4.17.21"
        assert det["intel"]["checks"] and det["intel"]["commandsPreview"] == []
        assert det["policy"]["autonomous"] is True and det["approval"] is None
        assert isinstance(det["jobs"], list) and isinstance(det["agents"], list) and isinstance(det["events"], list)
        assert det["llmNote"]["note"]
        assert c.get("/api/findings/nope").status_code == 404

        p = c.get("/api/patches").json()
        assert p["counts"]["catalog"] == 1 and p["counts"]["applied"] == 1 and p["counts"]["available"] == 0
        assert p["counts"]["unavailableFindings"] == 1
        patch = p["patches"][0]
        assert patch["package"] == "lodash" and patch["fixedVersion"] == "4.17.21" and patch["cves"] == ["CVE-2024-0001"]
        assert patch["findingIds"] == ["f1"] and patch["openFindings"] == 0 and patch["status"] == "applied"
        assert p["unavailable"][0]["package"] == "minimist" and p["unavailable"][0]["cve"] == "CVE-2024-0002"


def test_compat_transport_policies_approvals_settings_audit_runs(cfg, tmp_path):
    app, rt, db, run_id = _setup(cfg, tmp_path)
    with TestClient(app) as c:
        t = c.get("/api/transport").json()
        assert t["mode"] == "real" and len(t["targets"]) == 4
        by_key = {x["key"]: x for x in t["targets"]}
        assert by_key["lab-linux"]["protocol"] == "ssh" and by_key["lab-win"]["protocol"] == "winrm"
        assert by_key["lab-win"]["osFamily"] == "windows" and by_key["lab-linux"]["secretsReady"] is True

        pol = c.get("/api/policies").json()
        assert len(pol["items"]) == 1 and pol["items"][0]["active"] == 1 and pol["hitlEnabled"] is False
        ap = c.get("/api/approvals").json()
        assert ap["items"] == [] and ap["pending"] == 0 and ap["hitlEnabled"] is False
        st = c.get("/api/settings").json()
        assert st["hitlEnabled"] is False and st["autopilot"] is False
        assert c.post("/api/settings", json={"hitlEnabled": True}).json()["hitlEnabled"] is False
        assert c.post("/api/autopilot", json={"enabled": True}).json()["enabled"] is False
        assert c.post("/api/approvals/x/approve", json={}).json()["ok"] is True
        au = c.get("/api/audit/verify").json()
        assert au["valid"] is True and au["events"] >= 2

        runs = c.get("/api/runs", params={"limit": 12}).json()
        assert runs["count"] == 1 and runs["items"][0]["id"] == run_id and runs["items"][0]["status"] == "finished"
        assert runs["items"][0]["kind"] == "agentic" and runs["items"][0]["summary"]["duration_ms"] == 60000
        assert runs["runs"][0]["id"] == run_id

        rd = c.get(f"/api/runs/{run_id}").json()
        assert rd["run"]["status"] == "completed" and rd["run"]["kind"] == "agentic"
        assert rd["agentCount"] == 1 and len(rd["agents"]) == 1 and rd["agents"][0]["name"] == "supervisor"
        assert isinstance(rd["waves"], list) and isinstance(rd["messages"], list) and len(rd["messages"]) >= 2
        assert rd["messages"][0]["action"] in {"run.completed", "tool.completed"}


def test_compat_explain_ingest_and_run_start(cfg, tmp_path):
    app, rt, db, run_id = _setup(cfg, tmp_path)
    with TestClient(app) as c:
        ex = c.post("/api/findings/f1/explain", json={"actor": "aisocbench-console"})
        assert ex.status_code == 200, ex.text
        ej = ex.json()
        assert ej["ok"] is True and "upgrade lodash" in ej["text"] and ej["model"] == "test-model"
        assert db.get_finding("f1")["status_note"].startswith("LLM explanation")

        trivy = {"Results": [{"Target": "Ubuntu", "Class": "os-pkgs", "Type": "ubuntu", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-6387", "PkgName": "openssh-server", "InstalledVersion": "1:8.9p1-3ubuntu0.4",
             "FixedVersion": "1:8.9p1-3ubuntu0.6", "Severity": "critical"}]}]}
        ing = c.post("/api/lab/ingest-json", json={"filename": "trivy.json", "data": trivy, "actor": "aisocbench-console"})
        assert ing.status_code == 200, ing.text
        ij = ing.json()
        assert ij["ok"] is True and ij["summary"]["detected_source"] == "trivy" and ij["summary"]["created"] == 1
        assert len(ij["summary"]["finding_ids"]) == 1
        assert c.get("/api/findings").json()["total"] == 3

        # v1-style run start: body has actor; returns {run: PPRun with prose, runId}
        started = c.post("/api/runs", json={"actor": "aisocbench-console"})
        assert started.status_code == 200, started.text
        sj = started.json()
        assert sj["run"]["id"] == sj["runId"] and sj["run"]["status"] in {"queued", "running", "finished"}
        assert sj["run"]["prose"]
        detail = _wait(c, sj["runId"])
        assert detail["run"]["status"] == "completed" and detail["agents"][0]["status"] == "completed"

        adv = c.post("/api/findings/f2/advance", json={"actor": "aisocbench-console"})
        assert adv.status_code == 200, adv.text
        aj = adv.json()
        assert aj["run"]["prose"] == "Agentic remediation run started." and aj["runId"]
        _wait(c, aj["runId"])
        assert c.get("/api/overview").json()["run"]["lastRun"]["status"] == "finished"
