from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient

from app.api import create_app
from app.db import Database
from app.harness import AgentRuntime
from app.tools.base import ToolRegistry, ToolSpec
from app.models import ToolResult

from conftest import ScriptedLLM, final_response, tool_response


def _runtime_for(cfg, tmp_path, responses=None, script=None):
    db = Database(tmp_path / "data" / "patchpilot-v2.db")
    reg = ToolRegistry()

    def ping(ctx, value="pong", **extra):
        return ToolResult(ok=True, data={"pong": value})

    def set_thing(ctx, value="x", **extra):
        return ToolResult(ok=True, data={"set": value})

    reg.register(ToolSpec("ping", "ping", {"type": "object", "properties": {"value": {"type": "string"}}}, ping))
    reg.register(ToolSpec("set_thing", "mutating", {"type": "object", "properties": {"value": {"type": "string"}}}, set_thing, mutating=True))
    llm = ScriptedLLM(script if script is not None else (responses or [final_response("nothing to do")]))
    return AgentRuntime(cfg, db, llm, registry=reg), db


def _wait(client, run_id, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = client.get(f"/api/runs/{run_id}")
        if r.status_code == 200 and r.json()["run"]["status"] in {"completed", "failed"}:
            return r.json()
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def test_api_status_targets_redaction_and_static(cfg, tmp_path):
    rt, db = _runtime_for(cfg, tmp_path)
    app = create_app(cfg, runtime=rt)
    with TestClient(app) as client:
        assert client.get("/healthz").json()["mode"] == "live"
        st = client.get("/api/status").json()
        assert st["version"] == "2.0.0" and st["mode"] == "live" and st["dryRun"] is False
        assert st["llm"]["configured"] is True and st["llm"]["model"] == "test-model"
        assert len(st["targets"]) == 4
        blob = json.dumps(st)
        for secret in ("sk-test-secret", "ghp_test_token", "glpat_test_token", '"pw"'):
            assert secret not in blob
        t = client.get("/api/targets").json()
        assert [x["id"] for x in t["targets"]] == ["lab-linux", "lab-docker", "lab-k8s", "lab-win"]
        assert t["ciRepositories"][0]["id"] == "lab-gh" and t["ciRepositories"][1]["id"] == "lab-gl"
        t_targets = json.dumps(t)
        for secret in ("sk-test-secret", "ghp_test_token", "glpat_test_token", '"pw"'):
            assert secret not in t_targets
        assert b"PatchPilot" in client.get("/").content
        assert client.get("/api/runs/nope").status_code == 404
        assert client.get("/api/findings/nope").status_code == 404


def test_api_run_lifecycle_events_agents_findings_graph(cfg, tmp_path):
    def script(messages, tools):
        has_tool = any(m["role"] == "tool" for m in messages)
        if not has_tool:
            return tool_response(("ping", {"value": "hello"}))
        return final_response("api run done")

    rt, db = _runtime_for(cfg, tmp_path, script=script)
    # seed one finding so findings endpoint returns something
    from app.models import Component, FindingTarget, NormalizedFinding
    f = NormalizedFinding(id="f-test-1", source="trivy", sourceId="CVE-2024-0001", cveIds=["CVE-2024-0001"],
                          title="test", severity="high", cvssScore=8.0,
                          component=Component(ecosystem="npm", packageManager="npm", name="lodash", installedVersion="4.17.15", fixedVersions=["4.17.21"]),
                          target=FindingTarget(targetId="lab-docker", host="10.0.0.12", image="juice-shop:old"))
    db.upsert_findings(None, [f])
    rt.kg.record_findings([f])
    app = create_app(cfg, runtime=rt)
    with TestClient(app) as client:
        assert client.get("/api/findings").json()["findings"][0]["id"] == "f-test-1"
        assert client.get("/api/findings").json()["findings"][0]["cveIds"] == ["CVE-2024-0001"]
        assert client.get("/api/findings?severity=high").json()["findings"][0]["id"] == "f-test-1"
        assert client.get("/api/findings?severity=low").json()["findings"] == []
        assert client.get("/api/graph/stats").json()["nodes"] >= 4
        g = client.get("/api/graph").json()
        assert any(n["kind"] == "finding" for n in g["nodes"])
        nb = client.get("/api/graph/neighbors", params={"kind": "component", "key": "npm:lodash@4.17.15", "depth": 2}).json()
        assert any(n["kind"] == "target" for n in nb["nodes"])
        assert client.get("/api/graph/neighbors", params={"kind": "x", "key": "y"}).status_code == 404

        resp = client.post("/api/runs", json={"goal": "test api goal"})
        assert resp.status_code == 200
        run_id = resp.json()["runId"]
        detail = _wait(client, run_id)
        assert detail["run"]["status"] == "completed"
        assert "api run done" in detail["run"]["summary"]
        assert len(detail["agents"]) == 1 and detail["agents"][0]["status"] == "completed"
        assert any(c["tool"] == "ping" and c["ok"] for c in detail["toolCalls"])
        assert any(e["type"] == "run.completed" for e in detail["events"])
        evs = client.get("/api/events", params={"run_id": run_id}).json()["events"]
        assert evs and all(e["run_id"] == run_id for e in evs)
        msgs = client.get(f"/api/runs/{run_id}/messages", params={"agent_id": detail["agents"][0]["id"]}).json()
        assert any(m["role"] == "tool" for m in msgs["messages"])
        assert client.get("/api/runs").json()["runs"][0]["id"] == run_id
        # active run conflict: create a slow scripted runtime
        assert client.get("/api/status").json()["activeRun"] is None


def test_api_dry_run_override_and_503_without_runtime(cfg, tmp_path):
    rt, db = _runtime_for(cfg, tmp_path, responses=[
        tool_response(("set_thing", {"value": "nope"})), final_response("dry planned")])
    app = create_app(cfg, runtime=rt)
    with TestClient(app) as client:
        resp = client.post("/api/runs", json={"dryRun": True, "goal": "dry api"})
        assert resp.status_code == 200 and resp.json()["dryRun"] is True
        detail = _wait(client, resp.json()["runId"])
        assert detail["run"]["dryRun"] is True and detail["run"]["status"] == "completed"
        blocked = [c for c in detail["toolCalls"] if c["tool"] == "set_thing"]
        assert blocked and blocked[0]["blocked"] is True

    # no runtime + no API key -> POST /api/runs returns explicit 503, no fake run
    from app.config import load_config
    d = json.loads(json.dumps(cfg.model_dump(mode="json")))
    d["llm"]["apiKey"] = None
    d["llm"]["apiKeyEnv"] = "NONEXISTENT_PP_KEY"
    d["dataDir"] = str(tmp_path / "noauth")
    cfg2 = load_config(data=d, base_dir=tmp_path)
    app2 = create_app(cfg2)
    with TestClient(app2) as client:
        r = client.post("/api/runs", json={})
        assert r.status_code == 503 and "API key is not configured" in r.json()["detail"]
