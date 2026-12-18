from __future__ import annotations

import json

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app.api import create_app
from app.config import load_config
from app.db import Database
from app.doctor import run_doctor
from app.harness import AgentRuntime
from app.import_scan import import_scan_report, detect_scanner
from app.kg import KnowledgeGraph
from app.models import LLMResponse
from app.tools import build_registry
from app.tools.base import ToolContext
from app.tools.platforms import (CrowdStrikeClient, QualysClient, Rapid7Client, TenableClient,
                                 normalize_crowdstrike, normalize_qualys, normalize_rapid7, normalize_tenable)

from conftest import FakeSSHTransport, FakeWinRMTransport, ScriptedLLM, final_response, tool_response

CS_SAMPLE = {"resources": [{"id": "r1", "domain": "web-01", "device_id": "dev-1", "severity": "critical", "status": "open",
                            "cve": {"id": "CVE-2024-0001", "severity": "critical", "cvss_score": 9.8,
                                    "description": "lodash RCE", "reference": ["https://example/CVE-2024-0001"]},
                            "apps": [{"product_name_version": "lodash 4.17.15"}]}],
             "meta": {"pagination": {"offset": 0, "limit": 100, "total": 1}}}

TENABLE_SAMPLE = [{"pluginID": "12345", "pluginName": "Apache HTTP Server RCE", "severity": "critical",
                   "vulnerability": {"name": "Apache HTTP Server RCE", "description": "desc", "cvssv3_base_score": 9.8,
                                     "cve": ["CVE-2021-41773"], "solution": "Upgrade to 2.4.51"},
                   "asset": {"hostname": "web-01", "ipAddress": "10.0.0.12"}, "port": "443", "protocol": "tcp"}]

RAPID7_SAMPLE = {"assets": [{"id": 123, "hostname": "web-01", "ipAddress": "10.0.0.12", "vulnerabilities": [
    {"id": "CVE-2024-0002", "cveId": "CVE-2024-0002", "title": "OpenSSL overflow", "severity": "SEVERE",
     "severityScore": 8.1, "riskScore": 91.0, "description": "desc", "package": "openssl", "installedVersion": "3.0.2"}]}]}

QUALYS_SAMPLE = """<RESPONSE has_more="0"><HOST_LIST><HOST><IP>10.0.0.11</IP><DNS>web-01.example.com</DNS><OPERATING_SYSTEM>Ubuntu 22.04 LTS</OPERATING_SYSTEM><DETECTION_LIST><DETECTION><QID>19584</QID><SEVERITY>5</SEVERITY><STATUS>Active</STATUS><RESULT>Apache 2.4.49 vulnerable</RESULT><VULN_INFO><TITLE>Apache HTTP Server RCE</TITLE><CVE_ID>CVE-2021-41773</CVE_ID></VULN_INFO></DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE>"""


def test_platform_normalizers():
    cs = normalize_crowdstrike(CS_SAMPLE, target_id="lab-docker")
    assert len(cs.findings) == 1
    f = cs.findings[0]
    assert f.cveIds == ["CVE-2024-0001"] and f.severity == "critical" and f.cvssScore == 9.8
    assert f.component.name == "lodash" and f.component.installedVersion == "4.17.15" and f.component.ecosystem == "app"
    assert f.target.host == "web-01" and f.target.targetId == "lab-docker"

    tn = normalize_tenable(TENABLE_SAMPLE, target_id="lab-docker")
    assert len(tn.findings) == 1
    f = tn.findings[0]
    assert f.sourceId == "12345" and f.cveIds == ["CVE-2021-41773"] and f.cvssScore == 9.8
    assert f.component.fixedVersions == []  # solution is text, not a version

    r7 = normalize_rapid7(RAPID7_SAMPLE, target_id="lab-k8s")
    assert len(r7.findings) == 1
    f = r7.findings[0]
    assert f.component.name == "openssl" and f.component.installedVersion == "3.0.2" and f.cvssScore == 8.1
    assert f.severity == "high"  # SEVERE label -> band from exact CVSS score 8.1
    assert f.target.host == "web-01"

    q = normalize_qualys(QUALYS_SAMPLE, target_id="lab-linux")
    assert len(q.findings) == 1
    f = q.findings[0]
    assert f.severity == "critical" and f.cveIds == ["CVE-2021-41773"] and f.sourceId == "19584"
    assert f.target.host == "web-01.example.com"
    for bad in (None, 42, "not xml", {"x": 1}):
        # garbage never crashes; qualys non-XML falls back to CVE text scan (none here)
        assert isinstance(normalize_qualys(bad).findings, list)


def test_platform_clients_with_mock_transport():
    # CrowdStrike: token then spotlight
    seen = []

    def cs_handler(req):
        seen.append((req.method, str(req.url)))
        if req.url.path.endswith("/oauth2/token"):
            return httpx.Response(200, json={"access_token": "tok-1"})
        assert req.headers["Authorization"] == "Bearer tok-1"
        return httpx.Response(200, json=CS_SAMPLE)

    cs = CrowdStrikeClient("https://api.crowdstrike.com", "cid", "secret", transport=httpx.MockTransport(cs_handler))
    out = cs.fetch()
    assert len(out["resources"]) == 1 and out["resources"][0]["cve"]["id"] == "CVE-2024-0001"
    assert any(p.endswith("/oauth2/token") for _, p in seen)

    # Tenable export flow
    def tn_handler(req):
        path = req.url.path
        if path.endswith("/vulns/export") and req.method == "POST":
            return httpx.Response(200, json={"export_uuid": "uuid-1"})
        if path.endswith("/status"):
            return httpx.Response(200, json={"status": "finished"})
        if path.endswith("/download"):
            assert req.headers["X-ApiKeys"].startswith("accessKey=AK;")
            return httpx.Response(200, json=TENABLE_SAMPLE)
        return httpx.Response(404, json={})

    tn = TenableClient("https://cloud.tenable.com", "AK", "SK", transport=httpx.MockTransport(tn_handler), poll_timeout=5)
    got = tn.fetch()
    assert got == TENABLE_SAMPLE

    # Rapid7 assets + per-asset vulnerabilities
    def r7_handler(req):
        if req.url.path == "/api/3/assets":
            return httpx.Response(200, json={"resources": [{"id": 7, "hostname": "web-01"}], "page": {"totalResources": 1}})
        if req.url.path == "/api/3/assets/7/vulnerabilities":
            return httpx.Response(200, json={"resources": [{"id": "CVE-2024-0002", "title": "OpenSSL overflow", "severityScore": 8.1}]})
        return httpx.Response(404, json={})

    r7 = Rapid7Client("https://insightvm.example.com:3780", "user", "pass", transport=httpx.MockTransport(r7_handler))
    out = r7.fetch()
    assert out["assets"][0]["vulnerabilities"][0]["id"] == "CVE-2024-0002"

    # Qualys XML (single page via has_more=0)
    def ql_handler(req):
        assert req.url.path == "/api/2/vm/detection/"
        return httpx.Response(200, text=QUALYS_SAMPLE, headers={"Content-Type": "text/xml"})

    ql = QualysClient("https://qualysapi.qualys.com", "u", "p", transport=httpx.MockTransport(ql_handler))
    xml_text = ql.fetch()
    assert xml_text.count("<DETECTION>") == 1


def test_import_scan_detect_and_platforms(tmp_path, cfg):
    db = Database(tmp_path / "data" / "import.db")
    kg = KnowledgeGraph(db)
    assert detect_scanner(CS_SAMPLE) == "crowdstrike"
    assert detect_scanner(QUALYS_SAMPLE) == "qualys"
    assert detect_scanner(TENABLE_SAMPLE) == "tenable"
    r = import_scan_report(cfg, db, kg, scanner="auto", text=json.dumps(CS_SAMPLE), target_id="lab-docker")
    assert r["ok"] and r["scanner"] == "crowdstrike" and r["total"] == 1
    r = import_scan_report(cfg, db, kg, scanner="auto", text=QUALYS_SAMPLE, target_id="lab-linux")
    assert r["ok"] and r["scanner"] == "qualys" and r["total"] == 1
    r = import_scan_report(cfg, db, kg, scanner="bogus", text="{}")
    assert r["ok"] is False
    assert len(db.list_findings(limit=50)) == 2
    assert kg.stats()["byKind"]["finding"] == 2


def test_usage_recording_and_summary_exact(tmp_path, cfg):
    db = Database(tmp_path / "data" / "usage.db")
    db.add_llm_usage("run-1", "agent-1", model="m1", provider="openai",
                     usage={"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150,
                            "completion_tokens_details": {"reasoning_tokens": 20}})
    db.add_llm_usage("run-1", "agent-1", model="m1", provider="openai", usage={"prompt_tokens": 10, "completion_tokens": 5})
    db.add_llm_usage("run-2", "agent-2", model="m2", provider="openai", usage=None)  # unreported, never estimated
    s = db.llm_usage_summary(pricing_prompt_per_m=2.0, pricing_completion_per_m=8.0)
    assert s["total"]["calls"] == 3 and s["total"]["reportedCalls"] == 2 and s["total"]["unreportedCalls"] == 1
    assert s["total"]["promptTokens"] == 110 and s["total"]["completionTokens"] == 55 and s["total"]["totalTokens"] == 165
    assert s["total"]["reasoningTokens"] == 20
    assert s["total"]["promptCostUsd"] == round(110 / 1e6 * 2.0, 6)
    assert s["total"]["completionCostUsd"] == round(55 / 1e6 * 8.0, 6)
    assert s["total"]["costUsd"] == round(110 / 1e6 * 2.0 + 55 / 1e6 * 8.0, 6)
    assert s["byModel"][0]["model"] == "m1" and s["byModel"][0]["totalTokens"] == 165
    assert len(s["byWeekday"]) == 7 and sum(d["calls"] for d in s["byWeekday"]) == 3
    assert s["today"]["totalTokens"] == 165 and s["last7Days"]["totalTokens"] == 165
    # without pricing, cost stays null (no fake pricing)
    s2 = db.llm_usage_summary()
    assert s2["total"]["costUsd"] is None and s2["pricingConfigured"] is False


def test_harness_records_usage(tmp_path, cfg):
    cfg.agent.maxSteps = 3
    db = Database(tmp_path / "data" / "harness-usage.db")
    from app.tools.base import ToolRegistry, ToolSpec
    from app.models import AgentToolCall, ToolResult
    reg = ToolRegistry()
    reg.register(ToolSpec("ping", "ping", {"type": "object", "properties": {}}, lambda ctx, **kw: ToolResult(ok=True, data={"pong": True})))
    responses = [
        LLMResponse(text="", toolCalls=[AgentToolCall(id="c1", name="ping", arguments={})],
                    usage={"prompt_tokens": 111, "completion_tokens": 22, "total_tokens": 133}, model="test-model"),
        LLMResponse(text="done", toolCalls=[], usage={"prompt_tokens": 7, "completion_tokens": 3, "total_tokens": 10}, model="test-model"),
    ]
    rt = AgentRuntime(cfg, db, ScriptedLLM(responses), registry=reg)
    res = rt.run_goal("usage recording test")
    assert res["status"] == "completed"
    s = db.llm_usage_summary()
    # two agent calls + one run-level report-writer call (scripted LLM gives no usage -> counted unreported, never estimated)
    assert s["total"]["calls"] == 3 and s["total"]["reportedCalls"] == 2 and s["total"]["unreportedCalls"] == 1
    assert s["total"]["promptTokens"] == 118 and s["total"]["totalTokens"] == 143
    assert s["byModel"][0]["model"] == "test-model"


def test_scanner_execution_locations(tmp_path, cfg, monkeypatch):
    import app.tools.scanner as scanner_mod

    class Completed:
        def __init__(self, out):
            self.returncode, self.stdout, self.stderr = 0, out, ""

    trivy_out = json.dumps({"Results": [{"Target": "img", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": []}]})
    calls = []
    monkeypatch.setattr(scanner_mod.subprocess, "run", lambda args, **kw: (calls.append(args), Completed(trivy_out))[1])
    db = Database(tmp_path / "data" / "exec.db")
    kg = KnowledgeGraph(db)
    ssh = FakeSSHTransport(lambda c, k: {"stdout": trivy_out})
    winrm = FakeWinRMTransport(lambda s, k: {})
    ctx = ToolContext(run_id=db.create_run("exec test", mode="live"), agent_id=None, config=cfg, db=db, kg=kg)

    reg_auto = build_registry(cfg, ssh_transport=ssh, winrm_transport=winrm)
    r = reg_auto.call("trivy_scan_image", ctx, {"image": "nginx:1", "target_id": "lab-docker"})
    assert r.ok and ssh.calls and not calls  # auto + target -> remote
    ssh.calls.clear()

    cfg.scanner.execution = {"trivy": "local"}
    reg_local = build_registry(cfg, ssh_transport=ssh, winrm_transport=winrm)
    r = reg_local.call("trivy_scan_image", ctx, {"image": "nginx:1", "target_id": "lab-docker"})
    assert r.ok and calls and not ssh.calls  # local forces this host despite target

    cfg.scanner.execution = {"trivy": "remote"}
    reg_remote = build_registry(cfg, ssh_transport=ssh, winrm_transport=winrm)
    r = reg_remote.call("trivy_scan_image", ctx, {"image": "nginx:1"})
    assert not r.ok and "configured to run on the target" in r.error


def test_platform_tools_with_fake_clients(tmp_path, cfg, monkeypatch):
    import app.tools.platforms as pf

    class FakeCS:
        def __init__(self, *a, **kw):
            pass

        def fetch(self):
            return CS_SAMPLE

    monkeypatch.setattr(pf, "CrowdStrikeClient", FakeCS)
    cfg.platforms.crowdstrike.enabled = True
    cfg.platforms.crowdstrike.clientId = "cid"
    cfg.platforms.crowdstrike.clientSecret = "secret"
    db = Database(tmp_path / "data" / "pf.db")
    kg = KnowledgeGraph(db)
    reg = build_registry(cfg, ssh_transport=FakeSSHTransport(lambda c, k: {}), winrm_transport=FakeWinRMTransport(lambda s, k: {}))
    ctx = ToolContext(run_id=db.create_run("pf test", mode="live"), agent_id=None, config=cfg, db=db, kg=kg)
    r = reg.call("crowdstrike_pull_vulnerabilities", ctx, {"target_id": "lab-docker"})
    assert r.ok, r.error
    assert r.data["total"] == 1 and r.data["platform"] == "crowdstrike" and r.data["rawRef"]
    assert len(db.list_findings()) == 1
    # disabled platform -> explicit tool error
    cfg.platforms.tenable.enabled = False
    r2 = reg.call("tenable_pull_vulnerabilities", ctx, {})
    assert not r2.ok and "disabled" in r2.error


def test_settings_platforms_ci_repo_access_and_usage_api(tmp_path, config_data):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config_data, sort_keys=False), encoding="utf-8")
    cfg = load_config(path)
    app = create_app(cfg, llm=ScriptedLLM([final_response("ok")]))
    with TestClient(app) as c:
        # platforms save (write-only secrets)
        r = c.put("/api/config/platforms", json={"platforms": {
            "crowdstrike": {"enabled": True, "baseUrl": "https://api.crowdstrike.com", "clientId": "cid", "clientSecret": "cs-secret-value"},
            "tenable": {"enabled": True, "baseUrl": "https://cloud.tenable.com", "accessKey": "ak-value", "secretKey": "sk-value"},
            "rapid7": {"enabled": True, "baseUrl": "https://insight.example.com:3780", "username": "svc", "password": "r7-pass-value"},
            "qualys": {"enabled": False, "baseUrl": "https://qualysapi.qualys.com", "username": "quser", "password": "q-pass-value"},
        }})
        assert r.status_code == 200, r.text
        saved = path.read_text(encoding="utf-8")
        for secret in ("cs-secret-value", "ak-value", "sk-value", "r7-pass-value", "q-pass-value"):
            assert secret not in saved
        assert (tmp_path / "secrets" / "crowdstrike.secret").read_text(encoding="utf-8").strip() == "cs-secret-value"
        got = c.get("/api/config").json()
        blob = json.dumps(got)
        assert "cs-secret-value" not in blob and "r7-pass-value" not in blob
        assert got["platforms"]["crowdstrike"]["clientSecretConfigured"] is True
        assert got["platforms"]["tenable"]["accessKeyConfigured"] is True
        assert got["platforms"]["rapid7"]["passwordConfigured"] is True
        assert got["platforms"]["qualys"]["enabled"] is False

        # doctor: platform config required check
        d = run_doctor(cfg, check_network=False) if False else None  # cfg object was mutated in place by settings save
        checks = {x["name"]: x for x in run_doctor(cfg, check_network=False)["checks"]}
        assert checks["platform.crowdstrike.config"]["ok"] is True
        assert "platform.tenable.config" in checks and checks["platform.tenable.config"]["ok"] is True

        # per-repo CI access + token + enabled + apiUrl
        r = c.put("/api/config/ci", json={
            "github": {"enabled": True, "apiUrl": "https://api.github.com", "repositories": [
                {"id": "gh-ro", "owner": "acme", "name": "ro-repo", "defaultBranch": "main", "enabled": True,
                 "access": "read", "apiUrl": "https://api.github.com", "token": "ghp-repo-ro-token"},
                {"id": "gh-off", "owner": "acme", "name": "off-repo", "enabled": False, "access": "write"},
            ]},
            "gitlab": {"enabled": True, "apiUrl": "https://gitlab.com/api/v4", "repositories": [
                {"id": "gl-rw", "projectPath": "acme/juice", "enabled": True, "access": "write", "token": "glpat-repo-token"}]},
        })
        assert r.status_code == 200, r.text
        assert (tmp_path / "secrets" / "github-gh-ro.token").read_text(encoding="utf-8").strip() == "ghp-repo-ro-token"
        assert "ghp-repo-ro-token" not in path.read_text(encoding="utf-8")
        cij = c.get("/api/config").json()["ci"]
        ro = next(x for x in cij["github"]["repositories"] if x["id"] == "gh-ro")
        assert ro["access"] == "read" and ro["enabled"] is True and ro["tokenConfigured"] is True
        off = next(x for x in cij["github"]["repositories"] if x["id"] == "gh-off")
        assert off["enabled"] is False

        # read-only enforcement + disabled exclusion via real tool registry
        reg = build_registry(cfg)
        ctx_db = Database(path.parent / "data" / "patchpilot-v2.db")
        ctx = ToolContext(run_id=None, agent_id=None, config=cfg, db=ctx_db, kg=KnowledgeGraph(ctx_db))
        r = reg.call("ci_create_branch", ctx, {"repo_id": "gh-ro", "branch": "fix/test"})
        assert not r.ok and "read-only" in r.error
        r = reg.call("ci_create_branch", ctx, {"repo_id": "gh-off", "branch": "fix/test"})
        assert not r.ok and "disabled" in r.error
        # provider-level tools still see only enabled repos
        repos = reg.call("ci_repositories", ctx, {})
        ids = [x["id"] for x in repos.data["repositories"]]
        assert "gh-ro" in ids and "gh-off" not in ids

        # scanner execution save
        r = c.put("/api/config/scanner", json={"enabled": ["trivy"], "execution": {"trivy": "local", "grype": "remote"}})
        assert r.status_code == 200, r.text
        assert c.get("/api/config").json()["scanner"]["execution"] == {"trivy": "local", "grype": "remote"}
        assert c.put("/api/config/scanner", json={"execution": {"trivy": "sometimes"}}).status_code == 422

        # import-scan endpoint (auto-detect + explicit)
        r = c.post("/api/import-scan", json={"scanner": "auto", "text": json.dumps(CS_SAMPLE), "targetId": "lab-docker"})
        assert r.status_code == 200, r.text
        assert r.json()["scanner"] == "crowdstrike" and r.json()["total"] == 1
        r = c.post("/api/import-scan", json={"scanner": "auto", "text": QUALYS_SAMPLE})
        assert r.status_code == 200 and r.json()["scanner"] == "qualys" and r.json()["total"] == 1
        assert c.post("/api/import-scan", json={"scanner": "nope", "text": "{}"}).status_code == 422

        # LLM pricing + usage endpoint (real recorded rows)
        r = c.put("/api/config/llm", json={"provider": "openai", "baseUrl": cfg.llm.baseUrl, "model": cfg.llm.model,
                                           "pricingPromptPerM": 2.0, "pricingCompletionPerM": 8.0})
        assert r.status_code == 200, r.text
        assert c.get("/api/config").json()["llm"]["pricingPromptPerM"] == 2.0
        r = c.get("/api/usage/summary?days=30")
        assert r.status_code == 200
        uj = r.json()
        assert "total" in uj and "byWeekday" in uj and len(uj["byWeekday"]) == 7 and uj["pricingConfigured"] is True
