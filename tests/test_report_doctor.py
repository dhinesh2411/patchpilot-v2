from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app.api import create_app
from app.cli import main as cli_main
from app.db import Database
from app.doctor import format_doctor_text, run_doctor
from app.harness import AgentRuntime
from app.import_scan import import_scan_report
from app.kg import KnowledgeGraph
from app.models import LLMResponse, ToolResult
from app.tools.base import ToolRegistry, ToolSpec
from app.tools.ssh import _load_private_key, generate_ssh_keypair, known_hosts_entry_present

from conftest import ScriptedLLM, final_response, tool_response


def _action_registry():
    reg = ToolRegistry()

    def linux_apply_upgrade(ctx, target_id="", packages=None, versions=None, restart_services=None, **kw):
        return ToolResult(ok=True, data={
            "targetId": target_id, "manager": "apt", "packages": packages or [], "before": {"nginx": "1.18.0-6ubuntu14.3"},
            "after": {"nginx": "1.18.0-6ubuntu14.4"}, "changed": packages or [], "success": True,
            "restartedServices": [{"service": "nginx", "activeState": "active"}],
        })

    def http_probe(ctx, url="", **kw):
        return ToolResult(ok=True, data={"url": url, "statusCode": 200, "statusMatches": True, "elapsedMs": 12})

    reg.register(ToolSpec("linux_apply_upgrade", "upgrade", {"type": "object", "properties": {}}, linux_apply_upgrade, mutating=False))
    reg.register(ToolSpec("http_probe", "probe", {"type": "object", "properties": {}}, http_probe, mutating=False))
    return reg


def test_run_reports_html_and_pdf_and_api_endpoints(cfg, tmp_path):
    """Completed runs get an agent-drafted human report (no tool-call/event dumps) with clean HTML/PDF export."""
    db = Database(tmp_path / "data" / "patchpilot-v2.db")
    report_json = json.dumps({
        "title": "Nginx security update report",
        "sections": [
            {"heading": "Executive summary", "body": "nginx on lab-linux was upgraded and verified healthy with HTTP 200."},
            {"heading": "Verified outcomes", "body": "- **Fixed**: nginx upgraded from 1.18.0-6ubuntu14.3 to 1.18.0-6ubuntu14.4; HTTP 200 confirmed."},
            {"heading": "Open findings & residual risk", "body": "- No open findings."},
            {"heading": "Changes made & rollback", "body": "- Upgraded nginx package and restarted the service; rollback available."},
            {"heading": "Cost & effort", "body": "Small single-agent run."},
        ],
    })
    llm = ScriptedLLM([
        tool_response(("linux_apply_upgrade", {"target_id": "lab-linux", "packages": ["nginx"], "restart_services": ["nginx"]})),
        tool_response(("http_probe", {"url": "http://10.0.0.11/", "expect_status": 200})),
        final_response("Patched nginx on lab-linux and verified HTTP 200; service nginx active."),
        LLMResponse(text=report_json, model="report-writer-test", toolCalls=[], usage={"prompt_tokens": 500, "completion_tokens": 200, "total_tokens": 700}),
    ])
    rt = AgentRuntime(cfg, db, llm, registry=_action_registry())
    res = rt.run_goal("live report test")
    assert res["status"] == "completed"
    reports = res["result"]["reports"]
    assert reports["html"] and Path(reports["html"]).is_file()
    assert reports["pdf"] and Path(reports["pdf"]).is_file()
    html = Path(reports["html"]).read_text(encoding="utf-8")
    run_id = res["id"]
    for needle in (run_id, "PatchPilot", "Nginx security update report", "nginx", "1.18.0-6ubuntu14.4",
                   "HTTP 200 confirmed", "report-writer-test"):
        assert needle in html, needle
    # the report is human-written prose; raw tool calls / event audit tables are NOT embedded
    for forbidden in ("linux_apply_upgrade", "http_probe", "tool.completed", "Recent events / audit trail", "Event Payload"):
        assert forbidden not in html, forbidden
    pdf_bytes = Path(reports["pdf"]).read_bytes()
    assert pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 1500
    events = [e["type"] for e in db.list_events(run_id)]
    assert "report.drafted" in events and "report.generated" in events

    app = create_app(cfg, runtime=rt)
    with TestClient(app) as client:
        r_json = client.get(f"/api/runs/{run_id}/report", params={"format": "json"})
        assert r_json.status_code == 200 and r_json.json()["available"] is True
        assert r_json.json()["report"]["title"] == "Nginx security update report"
        assert len(r_json.json()["report"]["sections"]) >= 5
        r_html = client.get(f"/api/runs/{run_id}/report", params={"format": "html"})
        assert r_html.status_code == 200 and "text/html" in r_html.headers["content-type"]
        assert run_id in r_html.text and "Nginx security update report" in r_html.text
        assert "linux_apply_upgrade" not in r_html.text
        r_pdf = client.get(f"/api/runs/{run_id}/report", params={"format": "pdf"})
        assert r_pdf.status_code == 200 and r_pdf.headers["content-type"].startswith("application/pdf")
        assert r_pdf.content.startswith(b"%PDF-") and len(r_pdf.content) > 1500
        assert client.get("/api/runs/nope/report").status_code == 404
        # trace + tool-call detail + activity events expose the real actions and exact outputs
        tr = client.get(f"/api/runs/{run_id}/trace").json()
        assert tr["run"]["id"] == run_id and len(tr["agents"]) == 1
        agent = tr["agents"][0]
        assert agent["usage"]["calls"] == 3 and agent["usage"]["unreportedCalls"] == 3
        # the report-writer LLM call is run-level usage (not attributed to an agent) but counted in run totals
        assert tr["totals"]["unattributedUsage"]["calls"] == 1
        assert tr["totals"]["unattributedUsage"]["totalTokens"] == 700
        assert tr["totals"]["totalTokens"] == 700 and tr["totals"]["calls"] == 4
        tool_steps = [s for s in agent["steps"] if s["toolCalls"]]
        assert tool_steps and tool_steps[0]["toolCalls"][0]["tool"] == "linux_apply_upgrade"
        cid = tool_steps[0]["toolCalls"][0]["callId"]
        assert isinstance(cid, int)
        detail = client.get(f"/api/tool-calls/{cid}").json()
        assert detail["tool"] == "linux_apply_upgrade" and detail["arguments"]["packages"] == ["nginx"]
        assert detail["result"]["ok"] is True
        ev = client.get("/api/events", params={"run_id": run_id, "type": "tool.completed", "order": "desc"}).json()
        assert ev["count"] >= 2 and any(e["payload"].get("toolCallId") == cid for e in ev["events"])
        ev_fail = client.get("/api/events", params={"run_id": run_id, "failed": "true"}).json()
        assert ev_fail["count"] == 0
        # step-by-step floating onboarding guide API + SVG image + dashboard hooks
        guide = client.get("/api/guide").json()
        assert guide["title"] == "Welcome to PatchPilot" and len(guide["steps"]) >= 5
        assert guide["image"] == "/assets/setup-guide.svg"
        guide_blob = json.dumps(guide).lower()
        assert "config.yaml" not in guide_blob and "v2" not in guide_blob
        assert all("title" in s and "body" in s for s in guide["steps"])
        svg = client.get("/assets/setup-guide.svg")
        assert svg.status_code == 200 and "image/svg+xml" in svg.headers["content-type"]
        assert b"<svg" in svg.content and b"PatchPilot" in svg.content
        svg_low = svg.content.decode("utf-8").lower()
        assert "patchpilot v2" not in svg_low and "config.yaml" not in svg_low
        html_low = html.lower()
        assert "patchpilot v2" not in html_low
        assert "config.yaml" not in html_low


def test_reports_only_for_completed_runs(cfg, tmp_path):
    """Failed runs never get a polished report; report endpoints answer honestly."""
    db = Database(tmp_path / "data" / "patchpilot-v2.db")
    kg = KnowledgeGraph(db)
    rid = db.create_run("failed run", mode="live", dry_run=False)
    db.update_run(rid, status="failed", started_at="2026-01-01T00:00:00Z", finished_at="2026-01-01T00:00:05Z", error="boom")
    app = create_app(cfg)
    with TestClient(app) as client:
        j = client.get(f"/api/runs/{rid}/report", params={"format": "json"}).json()
        assert j["available"] is False and "completed" in j["reason"]
        assert client.get(f"/api/runs/{rid}/report", params={"format": "html"}).status_code == 409
        assert client.post(f"/api/runs/{rid}/report/draft").status_code == 400
    from app.report import generate_run_reports
    reports = generate_run_reports(cfg, db, kg, rid)
    assert reports["html"] is None and reports["pdf"] is None and "completed" in (reports.get("error") or "")


def test_doctor_config_only_and_missing_secret(cfg, tmp_path, monkeypatch):
    res = run_doctor(cfg, check_network=False)
    text = format_doctor_text(res)
    assert "Summary:" in text
    checks = {c["name"]: c for c in res["checks"]}
    assert checks["llm.config"]["ok"] is True
    assert checks["target.auth"]["ok"] is True
    assert checks["ci.lab-gh.token"]["ok"] is True and checks["ci.lab-gl.token"]["ok"] is True
    assert res["summary"]["requiredFailed"] == 0
    assert any(n.startswith("scanner.") for n in checks)
    # missing LLM key detected as required failure
    cfg.llm.apiKey = None
    cfg.llm.apiKeyEnv = "DEFINITELY_MISSING_PP_KEY"
    res2 = run_doctor(cfg, check_network=False)
    assert res2["ok"] is False
    assert any(c["name"] == "llm.config" and not c["ok"] and c["required"] for c in res2["checks"])


def test_doctor_network_and_fix_known_hosts(cfg, tmp_path, config_data, monkeypatch):
    import app.doctor as doctor_mod

    class DocSSH:
        def __init__(self, config):
            pass

        def exec(self, target, command, timeout=None, sudo=False, stdin=None):
            if "hostname; echo '---'" in command:
                return {"exitCode": 0, "stdout": f"{target.id}\n---\nNAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 22.04\"\n", "stderr": ""}
            if "for c in apt-get" in command:
                return {"exitCode": 0, "stdout": "/usr/bin/apt-get\n/usr/bin/trivy\n/usr/bin/grype\n/usr/bin/docker\n/usr/bin/kubectl\n", "stderr": ""}
            if "docker ps" in command:
                return {"exitCode": 0, "stdout": "juice-shop\n", "stderr": ""}
            if "kubectl get nodes" in command:
                return {"exitCode": 0, "stdout": "node/lab-k8s\n", "stderr": ""}
            return {"exitCode": 0, "stdout": "", "stderr": ""}

    class DocWin:
        def __init__(self, config):
            pass

        def run_ps_retry(self, target, script, retries=0, timeout=None):
            return {"exitCode": 0, "stdout": "LAB-WIN | Microsoft Windows Server 2022\r\n", "stderr": ""}

    class DocCI:
        def __init__(self, repo, prov, token, api_url, **kw):
            self.repo = repo

        def get_branch_sha(self, branch):
            return "0123456789abcdef"

    monkeypatch.setattr(doctor_mod, "SSHTransport", DocSSH)
    monkeypatch.setattr(doctor_mod, "WinRMTransport", DocWin)
    monkeypatch.setattr(doctor_mod, "GitHubClient", DocCI)
    monkeypatch.setattr(doctor_mod, "GitLabClient", DocCI)
    for t in cfg.targets:
        t.services = []
    res = run_doctor(cfg, check_network=True)
    checks = {c["name"] + (":" + c["targetId"] if c["targetId"] else ""): c for c in res["checks"]}
    assert checks["target.connectivity:lab-linux"]["ok"] is True
    assert checks["target.docker:lab-docker"]["ok"] is True and "juice-shop" in checks["target.docker:lab-docker"]["detail"]
    assert checks["target.kubernetes:lab-k8s"]["ok"] is True and "node/lab-k8s" in checks["target.kubernetes:lab-k8s"]["detail"]
    assert checks["target.connectivity:lab-win"]["ok"] is True and "Windows Server 2022" in checks["target.connectivity:lab-win"]["detail"]
    assert checks["ci.lab-gh.repo"]["ok"] is True and "0123456789ab" in checks["ci.lab-gh.repo"]["detail"]
    assert checks["ci.lab-gl.repo"]["ok"] is True

    # --fix fetches and writes the missing host key
    cfg.targets[0].ssh.knownHostsFile = "secrets/known_hosts"
    monkeypatch.setattr(doctor_mod, "scan_host_key", lambda target: f"{target.host} ssh-ed25519 AAAAC3NzaTEST\n")
    res_fix = run_doctor(cfg, fix=True, check_network=False)
    kh = tmp_path / "secrets" / "known_hosts"
    assert kh.is_file() and "10.0.0.11 ssh-ed25519 AAAAC3NzaTEST" in kh.read_text(encoding="utf-8")
    assert known_hosts_entry_present(kh, "10.0.0.11", 22) is True
    assert any(c["name"] == "target.knownHosts" and c["ok"] and c["targetId"] == "lab-linux" for c in res_fix["checks"])


def test_init_keys_cli_and_key_loading(tmp_path, config_data):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(config_data), encoding="utf-8")
    rc = cli_main(["init-keys", "-c", str(cfg_path), "--target", "lab-linux"])
    assert rc == 0
    key_file = tmp_path / "secrets" / "lab-linux_ed25519"
    assert key_file.is_file() and (tmp_path / "secrets" / "lab-linux_ed25519.pub").is_file()
    pub = (tmp_path / "secrets" / "lab-linux_ed25519.pub").read_text(encoding="ascii")
    assert pub.startswith("ssh-ed25519 ")
    loaded = _load_private_key(str(key_file), None, None)
    assert loaded is not None
    # direct helper
    info = generate_ssh_keypair(tmp_path / "secrets" / "x_ed25519", comment="c1")
    assert Path(info["privateKeyFile"]).is_file() and info["publicKey"].startswith("ssh-ed25519 ")
    # init-keys --json existing reports not recreated
    rc2 = cli_main(["init-keys", "-c", str(cfg_path), "--target", "lab-linux", "--json"])
    assert rc2 == 0


def test_import_scan_report(cfg, tmp_path):
    from test_multi_scanner import GRYPE_SAMPLE, NUCLEI_SAMPLE
    db = Database(tmp_path / "data" / "import.db")
    kg = KnowledgeGraph(db)
    r1 = import_scan_report(cfg, db, kg, scanner="grype", text=json.dumps(GRYPE_SAMPLE), target_id="lab-docker")
    assert r1["ok"] and r1["total"] == 1 and r1["scanner"] == "grype"
    r2 = import_scan_report(cfg, db, kg, scanner="nuclei", text=NUCLEI_SAMPLE, target_id="lab-web")
    assert r2["ok"] and r2["total"] == 2
    assert len(db.list_findings(limit=10)) == 3
    bad = import_scan_report(cfg, db, kg, scanner="nope", text="{}")
    assert bad["ok"] is False
