from __future__ import annotations

import copy
import json
import threading
import time

from fastapi.testclient import TestClient

from app.api import create_app
from app.config import load_config
from app.models import LLMResponse


TRIVY_SAMPLE = {
    "SchemaVersion": 2,
    "ArtifactName": "bkimminich/juice-shop:latest",
    "ArtifactType": "container_image",
    "Results": [{
        "Target": "app/package-lock.json", "Class": "lang-pkgs", "Type": "npm",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2024-0001", "PkgName": "lodash", "InstalledVersion": "4.17.15",
            "FixedVersion": "4.17.21", "Severity": "HIGH", "Title": "lodash test vulnerability",
            "Description": "test",
        }],
    }],
}


class _FinalLLM:
    """Minimal test LLM: finishes any agent/report prompt immediately with real-looking usage."""

    def __init__(self):
        self.calls = 0

    def chat(self, messages, tools=None):
        self.calls += 1
        return LLMResponse(text="done", toolCalls=[], model="fake-llm",
                           usage={"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})


class _GateLLM(_FinalLLM):
    """Blocks the first LLM call until released so another trigger arrives while the run is active."""

    def __init__(self):
        super().__init__()
        self.gate = threading.Event()
        self.started = threading.Event()
        self._lock = threading.Lock()
        self._first = True

    def chat(self, messages, tools=None):
        with self._lock:
            first = self._first
            self._first = False
        if first:
            self.started.set()
            self.gate.wait(10)
        return super().chat(messages, tools)


def _cfg(tmp_path, config_data):
    data = copy.deepcopy(config_data)
    data["autoRun"] = {"enabled": True, "analyzeOnTargetSave": True, "patchOnFindings": True}
    return load_config(data=data, base_dir=tmp_path)


def _wait_run(client, run_id, timeout=12.0):
    deadline = time.time() + timeout
    row = None
    while time.time() < deadline:
        row = client.get(f"/api/runs/{run_id}").json()["run"]
        if row.get("status") in ("completed", "failed", "stopped"):
            return row
        time.sleep(0.05)
    return row


def test_auto_run_on_target_save_then_auto_patch_on_import(tmp_path, config_data):
    cfg = _cfg(tmp_path, config_data)
    llm = _FinalLLM()
    app = create_app(cfg, llm=llm)
    with TestClient(app) as c:
        # 1) saving a new target automatically starts the discovery / service-analysis run
        r = c.post("/api/config/targets", json={
            "id": "new-linux", "kind": "linux", "host": "10.0.0.50", "description": "new host",
            "ssh": {"username": "patchpilot", "port": 2222, "authMode": "generate", "useSudo": True,
                    "knownHostsFile": "secrets/known_hosts"},
        })
        assert r.status_code == 200, r.text
        auto = r.json()["autoRun"]
        assert auto.get("started") is True and auto.get("targetId") == "new-linux" and auto.get("runId")
        run1 = _wait_run(c, auto["runId"])
        assert run1["status"] == "completed", run1
        assert "new-linux" in (run1.get("goal") or "") and "analyse" in (run1.get("goal") or "").lower()

        st = c.get("/api/status").json()
        assert st["autoRun"]["enabled"] is True and st["queuedAutoRuns"] == []

        # 2) importing vulnerability details automatically starts the patch workflow for that target
        r2 = c.post("/api/import-scan", json={"scanner": "trivy", "targetId": "lab-docker", "text": json.dumps(TRIVY_SAMPLE)})
        assert r2.status_code == 200, r2.text
        auto2 = r2.json().get("autoRun")
        assert auto2 and auto2.get("started") is True and auto2.get("targetId") == "lab-docker"
        run2 = _wait_run(c, auto2["runId"])
        assert run2["status"] == "completed", run2
        goal2 = run2.get("goal") or ""
        assert "New vulnerability details" in goal2 and "lab-docker" in goal2
        assert "remediation" in goal2.lower() and "verif" in goal2.lower()


def test_auto_run_queues_and_merges_while_a_run_is_active(tmp_path, config_data):
    cfg = _cfg(tmp_path, config_data)
    llm = _GateLLM()
    app = create_app(cfg, llm=llm)
    with TestClient(app) as c:
        # start a manual run that blocks in its LLM call
        r = c.post("/api/runs", json={"goal": "manual active run"})
        active_id = r.json()["runId"]
        assert llm.started.wait(5), "manual run did not start its LLM call"

        # two imports for the same target while active -> one queued follow-up, second merged
        r2 = c.post("/api/import-scan", json={"scanner": "trivy", "targetId": "lab-docker", "text": json.dumps(TRIVY_SAMPLE)})
        a1 = r2.json()["autoRun"]
        assert a1.get("queued") is True and a1.get("merged") is False and a1.get("targetId") == "lab-docker"
        r3 = c.post("/api/import-scan", json={"scanner": "trivy", "targetId": "lab-docker", "text": json.dumps(TRIVY_SAMPLE)})
        a2 = r3.json()["autoRun"]
        assert a2.get("queued") is True and a2.get("merged") is True
        st = c.get("/api/status").json()
        assert len(st["queuedAutoRuns"]) == 1 and st["queuedAutoRuns"][0]["targetId"] == "lab-docker"

        # release the active run -> the queued auto-run starts automatically and finishes
        llm.gate.set()
        assert _wait_run(c, active_id)["status"] == "completed"

        deadline = time.time() + 12
        auto_items = []
        while time.time() < deadline:
            items = c.get("/api/runs?limit=20").json()["items"]
            auto_items = [x for x in items if x["id"] != active_id and "New vulnerability details" in (x.get("goal") or "")]
            if auto_items and auto_items[0]["status"] in ("completed", "finished", "failed", "stopped"):
                break
            time.sleep(0.05)
        assert len(auto_items) == 1, auto_items
        assert auto_items[0]["status"] in ("completed", "finished"), auto_items[0]
        assert "lab-docker" in (auto_items[0].get("goal") or "")
        assert c.get("/api/status").json()["queuedAutoRuns"] == []

        ev = c.get("/api/events", params={"limit": 500, "order": "asc", "q": "auto_run"}).json()["events"]
        types = [e["type"] for e in ev]
        assert "auto_run.queued" in types and "auto_run.started" in types
        assert any(e["type"] == "auto_run.queued" and e["payload"].get("merged") is True for e in ev)
        assert any(e["type"] == "auto_run.started" and e["payload"].get("fromQueue") is True for e in ev)


def test_auto_run_disabled_skips(tmp_path, cfg):
    # conftest cfg has autoRun disabled -> import-scan still ingests but starts no run
    app = create_app(cfg, llm=_FinalLLM())
    with TestClient(app) as c:
        r = c.post("/api/import-scan", json={"scanner": "trivy", "targetId": "lab-docker", "text": json.dumps(TRIVY_SAMPLE)})
        assert r.status_code == 200
        auto = r.json().get("autoRun")
        assert auto and auto.get("skipped") is True and "autoRun.disabled" in auto.get("reason", "")
        assert c.get("/api/status").json()["autoRun"]["enabled"] is False
        assert c.get("/api/runs?limit=10").json()["count"] == 0
