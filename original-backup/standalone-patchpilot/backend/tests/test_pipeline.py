"""Unit and orchestration tests for PatchPilot (deterministic, offline, simulated transport)."""
from __future__ import annotations

import time

import pytest

from app import adapters, collector, db, patch_intel, policy_engine, seed, transport
from app.orchestrator import orchestrator


def _decide(fid: str, hitl: bool | None = None):
    f = db.one("SELECT * FROM findings WHERE id=?", (fid,))
    a = db.one("SELECT * FROM assets WHERE id=?", (f["asset_id"],))
    v = db.one("SELECT * FROM vulns WHERE id=?", (f["cve"],))
    pol = policy_engine.match_policy(a, db.rows("SELECT * FROM policies"))
    intel = patch_intel.resolve(f, a)
    return policy_engine.decide(a, f, v, intel, pol, hitl_enabled=hitl), intel


def test_seed_priorities_and_risk_ranges():
    seed.reset()
    findings = db.rows("SELECT * FROM findings")
    assert len(findings) == 25
    assert len(db.rows("SELECT * FROM assets")) == 10
    first = db.one("SELECT * FROM findings WHERE id='f-001'")
    assert first["priority"] == "P0"
    assert first["risk_score"] >= 85
    low = db.one("SELECT * FROM findings WHERE id='f-024'")
    assert low["priority"] == "P3" and low["risk_score"] < 55
    assert all(0 <= f["risk_score"] <= 100 for f in findings)
    assert all(f["sla_due"] for f in findings)
    # KEV high-risk finding on a critical internet-facing asset is escalated to P0
    vuln = db.one("SELECT * FROM vulns WHERE id='CVE-2021-44228'")
    assert vuln["kev"] == 1 and vuln["epss"] > 0.9


def test_policy_engine_zero_hitl_and_approval_gate_modes():
    seed.reset()
    # Default mode is zero-HITL: the human approval gate is OFF.
    assert policy_engine.hitl_enabled() is False
    assert db.get_setting("hitl_enabled") == "0"
    # Zero-HITL: every compatible finding is pre-authorised — including high risk, reboot and low risk.
    for fid in ("f-001", "f-006", "f-007", "f-002", "f-024", "f-003", "f-005", "f-009"):
        d = _decide(fid)[0]
        assert d["decision"] == "auto_remediate" and d["autonomous"] == 1, (fid, d)
        assert "Zero-HITL" in d["rationale"]
    assert _decide("f-011")[0]["decision"] == "mitigate"  # still needs compensating controls
    # Zero-HITL hard boundaries remain: reboot not allowed / outside enforced maintenance window defer.
    db.execute("UPDATE policies SET reboot_allowed=0 WHERE id='pol-prod-critical'")
    d = _decide("f-009")[0]
    assert d["decision"] == "defer" and "reboot" in d["rationale"]
    db.execute("UPDATE policies SET reboot_allowed=1 WHERE id='pol-prod-critical'")
    from datetime import datetime, timezone
    h = (datetime.now(timezone.utc).hour + 3) % 24
    db.execute("UPDATE policies SET enforce_window=1, window_start=?, window_end=? WHERE id='pol-prod-critical'", (f"{h:02d}:00", f"{h:02d}:01"))
    assert _decide("f-002")[0]["decision"] == "defer"
    db.execute("UPDATE policies SET enforce_window=0 WHERE id='pol-prod-critical'")

    # Human approval gate ON: classic thresholds apply.
    assert _decide("f-001", hitl=True)[0]["decision"] == "needs_approval"
    assert _decide("f-007", hitl=True)[0]["decision"] == "needs_approval"
    assert _decide("f-002", hitl=True)[0]["decision"] == "auto_remediate"
    assert _decide("f-024", hitl=True)[0]["decision"] == "defer"
    assert _decide("f-011", hitl=True)[0]["decision"] == "mitigate"
    assert _decide("f-006", hitl=True)[0]["decision"] == "needs_approval"
    a = db.one("SELECT * FROM assets WHERE id='asset-001'")
    f = db.one("SELECT * FROM findings WHERE id='f-002'")
    v = db.one("SELECT * FROM vulns WHERE id=?", (f["cve"],))
    intel = _decide("f-002", hitl=True)[1]
    assert policy_engine.decide(a, f, v, intel, None, hitl_enabled=True)["decision"] == "defer"
    assert policy_engine.decide(a, f, v, intel, None, hitl_enabled=False)["decision"] == "defer"  # no policy = no authority


def test_patch_intelligence_compatibility_and_supersedence():
    seed.reset()
    _, intel = _decide("f-011")
    assert intel["available"] is False
    assert any(c["name"] == "patch_availability" and c["status"] == "blocked" for c in intel["checks"])
    assert intel["alternative"]
    _, intel = _decide("f-009")
    assert intel["available"] is True and intel["reboot_required"] == 1
    assert any(c["name"] == "snapshot" and c["status"] == "ok" for c in intel["checks"])
    _, intel = _decide("f-003")
    assert intel["target_version"] == "2.4.59-1ubuntu4"


@pytest.mark.requires_llm
def test_rollback_when_auto_rollback_disabled_fails_instead():
    seed.reset()
    db.execute("UPDATE policies SET auto_rollback=0 WHERE id='pol-prod-critical'")
    summary = orchestrator.run(kind="manual", finding_ids=["f-004"])
    assert summary["failed"] == 1 and summary["rolled_back"] == 0
    assert db.one("SELECT status FROM findings WHERE id='f-004'")["status"] == "failed"


@pytest.mark.requires_llm
def test_full_orchestration_run():
    seed.reset()
    summary = orchestrator.run(kind="manual")
    assert summary["findings"] == 25
    total = sum(summary[k] for k in ("verified", "awaiting_approval", "deferred", "mitigated", "failed", "rolled_back"))
    assert total == 25
    # Zero-HITL (default): nothing waits for a human — previously gated approvals and low-risk
    # findings are all executed automatically under policy.
    assert summary["verified"] == 21
    assert summary["mitigated"] == 3
    assert summary["rolled_back"] == 1
    assert summary["awaiting_approval"] == 0
    assert summary["deferred"] == 0
    assert summary["failed"] == 0
    assert db.rows("SELECT * FROM approvals") == []  # no approval requests are ever created
    assert db.rows("SELECT * FROM findings WHERE status='awaiting_approval'") == []

    # deterministic outcomes (high-risk P0s that needed approval in HITL mode now auto-execute)
    assert db.one("SELECT status FROM findings WHERE id='f-001'")["status"] == "verified"
    assert db.one("SELECT status FROM findings WHERE id='f-006'")["status"] == "verified"
    assert db.one("SELECT status FROM findings WHERE id='f-007'")["status"] == "verified"
    assert db.one("SELECT decision FROM findings WHERE id='f-007'")["decision"] == "auto_remediate"
    for fid in ("f-002", "f-003", "f-005", "f-024", "f-012", "f-015", "f-017"):
        assert db.one("SELECT status FROM findings WHERE id=?", (fid,))["status"] == "verified", fid
    assert db.one("SELECT status FROM findings WHERE id='f-011'")["status"] == "mitigated"
    assert db.one("SELECT status FROM findings WHERE id='f-004'")["status"] == "rolled_back"

    # flaky finding was retried exactly once and then verified
    jobs = db.rows("SELECT * FROM jobs WHERE finding_id='f-015'")
    assert len(jobs) == 1 and jobs[0]["attempt"] == 2 and jobs[0]["status"] == "succeeded"

    # rollback job recorded snapshot restore + incident brief
    job4 = db.one("SELECT * FROM jobs WHERE finding_id='f-004'")
    assert job4["status"] == "rolled_back"
    assert "service_health_regression" in (job4["error"] or "")
    actions = {e["action"] for e in db.rows("SELECT action FROM events")}
    assert {"job.rollback", "incident.created", "finding.rolled_back", "jit.lease_issued", "jit.lease_revoked"} <= actions

    # agent hierarchy: recruiter -> 25 managers -> self-spawned specialist children
    agents = db.rows("SELECT * FROM agents")
    roles = {a["role"] for a in agents}
    assert {"supervisor", "recruiter", "manager", "analyst", "provisioner", "executor", "verifier", "recovery",
            "mitigator", "risk-reassessment", "governance", "patch-intel", "scheduler", "risk-scout", "threat-intel",
            "policy-revalidation", "incident-manager"} <= roles
    assert sum(1 for a in agents if a["role"] == "manager") == 25
    recruiter = next(a for a in agents if a["role"] == "recruiter")
    managers = [a for a in agents if a["role"] == "manager"]
    assert all(m["parent_id"] == recruiter["id"] for m in managers)
    assert all(m["depth"] == 2 for m in managers)
    # agents spawn agents dynamically: every executor's parent is its finding manager
    for ex in (a for a in agents if a["role"] == "executor"):
        parent = next(a for a in agents if a["id"] == ex["parent_id"])
        assert parent["role"] == "manager" and parent["finding_id"] == ex["finding_id"]
    assert all(a["status"] in {"done", "waiting", "failed"} for a in agents), "no agent left running"
    assert sum(1 for a in agents if a["role"] == "recovery") == 1  # only the failing finding recruited a recovery agent

    # agent-to-agent messages were exchanged
    msgs = db.rows("SELECT COUNT(*) AS n FROM events WHERE action='message.sent'")
    assert msgs[0]["n"] > 60
    msg = db.one("SELECT detail FROM events WHERE action='message.sent' AND actor='executor-f-002'")
    assert msg is None or "f-002" in msg["detail"]

    # canary marking: exactly one job per run is marked canary
    assert sum(1 for j in db.rows("SELECT canary FROM jobs") if j["canary"] == 1) == 1

    # parallel execution actually overlapped (agents created in different managers interleave)
    ordered = [a["finding_id"] for a in db.rows("SELECT finding_id FROM agents WHERE role='executor' ORDER BY created_at, id")]
    interleaved = any(ordered[i] != ordered[i + 1] for i in range(len(ordered) - 1))
    assert interleaved or len(ordered) <= 1

    # audit chain integrity
    valid, count, error = db.verify_audit_chain()
    assert valid is True and error is None and count > 100

    # run record finalised
    run = db.one("SELECT * FROM runs WHERE id=?", (summary["run_id"],))
    assert run["status"] == "finished" and run["findings_processed"] == 25 and run["verified"] == summary["verified"]


@pytest.mark.requires_llm
def test_approval_gate_approve_and_reject_when_enabled():
    seed.reset()
    orchestrator.set_hitl_enabled(True, actor="tester")  # opt back into human approvals
    assert _decide("f-001")[0]["decision"] == "needs_approval"
    orchestrator.run(kind="manual")
    pending = db.rows("SELECT * FROM approvals WHERE status='pending' ORDER BY finding_id")
    assert len(pending) == 3
    target = next(p for p in pending if p["finding_id"] == "f-001")
    res = orchestrator.decide_approval(target["id"], True, actor="tester")
    assert res["ok"] is True
    deadline = time.time() + 20
    status = None
    while time.time() < deadline:
        status = db.one("SELECT status FROM findings WHERE id='f-001'")["status"]
        if status in {"verified", "rolled_back", "failed"}:
            break
        time.sleep(0.05)
    assert status == "verified"
    row = db.one("SELECT * FROM findings WHERE id='f-001'")
    assert row["decision"] == "human_approved" and row["decision_autonomous"] == 0
    # approval cannot be decided twice
    assert "already" in orchestrator.decide_approval(target["id"], True, actor="tester").get("error", "")

    other = next(p for p in pending if p["finding_id"] == "f-006")
    res = orchestrator.decide_approval(other["id"], False, actor="tester")
    assert res["status"] == "rejected"
    row = db.one("SELECT * FROM findings WHERE id='f-006'")
    assert row["status"] == "deferred" and row["decision"] == "rejected_by_human"


@pytest.mark.requires_llm
def test_zero_hitl_switch_releases_pending_approvals_automatically():
    seed.reset()
    orchestrator.set_hitl_enabled(True, actor="tester")
    first = orchestrator.run(kind="manual")
    assert first["awaiting_approval"] == 3 and first["deferred"] == 3
    assert len(db.rows("SELECT * FROM approvals WHERE status='pending'")) == 3

    # Turn the approval gate off -> zero-HITL: pending approvals are auto-released and executed.
    res = orchestrator.set_hitl_enabled(False, actor="tester")
    assert res["hitlEnabled"] is False and res["dispatched"] is True
    assert sorted(res["released"]) == ["f-001", "f-006", "f-007"]
    deadline = time.time() + 25
    while time.time() < deadline:
        statuses = {f["id"]: f["status"] for f in db.rows("SELECT id, status FROM findings WHERE id IN ('f-001','f-006','f-007')")}
        if all(s == "verified" for s in statuses.values()):
            break
        time.sleep(0.05)
    assert statuses == {"f-001": "verified", "f-006": "verified", "f-007": "verified"}
    approvals = db.rows("SELECT * FROM approvals ORDER BY id")
    assert approvals and all(a["status"] == "approved" and a["decided_by"] == "zero-hitl (auto-released)" for a in approvals)
    actions = [e["action"] for e in db.rows("SELECT action FROM events")]
    assert actions.count("approval.auto_released") == 3
    assert "settings.updated" in actions
    # released findings are marked fully autonomous
    rel = db.rows("SELECT decision, decision_autonomous FROM findings WHERE id IN ('f-001','f-006','f-007')")
    assert all(r["decision_autonomous"] == 1 for r in rel)
    # a following zero-HITL run resolves the remaining low-risk deferrals automatically
    second = orchestrator.run(kind="manual", finding_ids=["f-003", "f-005", "f-024"])
    assert second["verified"] == 3 and second["deferred"] == 0


@pytest.mark.requires_llm
def test_policy_change_forces_reboot_approval_in_hitl_mode():
    seed.reset()
    orchestrator.set_hitl_enabled(True, actor="tester")
    db.execute("UPDATE policies SET require_approval_on_reboot=1 WHERE id='pol-prod-critical'")
    summary = orchestrator.run(kind="manual")
    # reboot-requiring production findings (libc6 on db-prod-01, kernel on k8s-node-01, Windows cumulative) now wait for approval
    statuses = {f["id"]: f for f in db.rows("SELECT id, status FROM findings")}
    for fid in ("f-009", "f-012", "f-013", "f-014", "f-017"):
        assert statuses[fid]["status"] == "awaiting_approval", fid
    assert summary["awaiting_approval"] > 3


def test_scanner_ingestion_normalises_and_rescores():
    seed.reset()
    summary = collector.ingest_scanner("tenable", adapters.demo_tenable_payload())
    assert summary["created"] == 2 and summary["assets_created"] == 2
    assert summary["finding_ids"] == ["f-026", "f-027"]
    new = db.one("SELECT f.*, a.hostname FROM findings f JOIN assets a ON a.id=f.asset_id WHERE a.hostname='reporting-portal'")
    assert new["cve"] == "CVE-2021-44228" and new["priority"] == "P0" and new["fixed_version"] == "2.17.1"
    # re-ingesting the same scan is idempotent (dedupe by asset + CVE + package)
    again = collector.ingest_scanner("tenable", adapters.demo_tenable_payload())
    assert again["created"] == 0 and again["updated"] == 2
    # Rapid7 and CrowdStrike Spotlight shapes normalise too
    r7 = collector.ingest_scanner("rapid7", adapters.demo_rapid7_payload())
    assert r7["created"] == 1 and r7["updated"] == 0
    cs = adapters.normalize("crowdstrike", {"resources": [{
        "cve": {"id": "CVE-2024-38063", "base_score": 9.8, "severity": "critical", "description": "Windows IPv6 RCE"},
        "host_info": {"hostname": "win-app-02", "os_version": "Windows Server 2022"},
        "apps": [{"product_name_version": "windows-cumulative KB5039212", "installed_version": "KB5039212"}]}]})
    assert cs[0]["cve"] == "CVE-2024-38063" and cs[0]["os_family"] == "windows" and cs[0]["package_manager"] == "windows"


@pytest.mark.requires_llm
def test_ingested_findings_flow_through_the_agent_pipeline():
    seed.reset()
    collector.ingest_scanner("tenable", adapters.demo_tenable_payload())
    summary = orchestrator.run(kind="manual", finding_ids=["f-026", "f-027"])
    assert summary["findings"] == 2
    assert db.one("SELECT status FROM findings WHERE id='f-026'")["status"] == "verified"
    assert db.one("SELECT status FROM findings WHERE id='f-027'")["status"] == "verified"


def test_trivy_ingestion_normalises_and_creates_patch_intelligence():
    seed.reset()
    payload = adapters.demo_trivy_payload()
    records = adapters.normalize("trivy", payload)
    assert len(records) == 3
    os_rec = next(r for r in records if r["cve"] == "CVE-2024-6387")
    assert os_rec["package"] == "openssh-server" and os_rec["fixed_version"] == "1:9.6p1-3ubuntu1"
    assert os_rec["cvss"] == 8.1 and os_rec["package_manager"] == "apt" and os_rec["hostname"] == "payment-api-03"
    assert os_rec["severity"] == "high"
    lang_rec = next(r for r in records if r["cve"] == "CVE-2024-29041")
    assert lang_rec["package"] == "express" and lang_rec["fixed_version"] == "4.19.2" and lang_rec["package_manager"] == "app"
    # a raw (unwrapped) trivy report uses ArtifactName as hostname
    raw = adapters.normalize("trivy", payload["report"])
    assert len(raw) == 3 and raw[0]["hostname"] == "payment-api-03"
    # non-CVE ids are skipped
    junk = {"Results": [{"Class": "os-pkgs", "Type": "ubuntu", "Vulnerabilities": [{"VulnerabilityID": "GHSA-xxxx-yyyy-zzzz", "PkgName": "x"}]}]}
    assert adapters.normalize("trivy", junk) == []

    summary = collector.ingest_scanner("trivy", payload)
    assert summary["created"] == 3 and summary["assets_created"] == 1 and summary["updated"] == 0
    asset = db.one("SELECT * FROM assets WHERE hostname='payment-api-03'")
    assert asset["os"] == "Ubuntu 22.04 LTS" and asset["environment"] == "production" and asset["exposure"] == "internet"
    # express is not in the demo catalog -> Trivy's FixedVersion becomes a dynamic patch-intel entry
    express = db.one("SELECT * FROM findings WHERE cve='CVE-2024-29041'")
    assert express["patch_available"] == 1 and express["fixed_version"] == "4.19.2" and express["package_manager"] == "app"
    auto_patch = db.one("SELECT * FROM patches WHERE cve='CVE-2024-29041' AND package='express'")
    assert auto_patch and auto_patch["fixed_version"] == "4.19.2" and auto_patch["source"] == "scanner:trivy"
    # the new vulnerability was created from the report (CVE-2024-29041 is not in the seed intelligence)
    assert db.one("SELECT * FROM vulns WHERE id='CVE-2024-29041'")["cvss"] == 6.1
    # re-ingest is idempotent and does not duplicate dynamic patches
    again = collector.ingest_scanner("trivy", payload)
    assert again["created"] == 0 and again["updated"] == 3
    assert len(db.rows("SELECT id FROM patches WHERE cve='CVE-2024-29041' AND package='express'")) == 1


def test_upload_json_auto_detection_and_ingest():
    seed.reset()
    generic_doc = {"findings": [
        {"cve": "CVE-2023-46604", "hostname": "upload-demo-01", "package": "activemq", "installed_version": "5.17.3",
         "fixed_version": "5.18.3", "cvss": 9.8, "title": "ActiveMQ RCE", "environment": "production", "criticality": "high", "exposure": "internet"},
        {"cve": "CVE-2024-6387", "hostname": "upload-demo-01", "package": "openssh-server", "installed_version": "1:8.9p1-3ubuntu0.6",
         "fixed_version": "1:9.6p1-3ubuntu1", "cvss": 8.1, "title": "regreSSHion", "environment": "production", "criticality": "high",
         "exposure": "internet", "package_manager": "apt"},
    ]}
    assert adapters.detect_shape(generic_doc)[0] == "generic"
    s = collector.ingest_auto(generic_doc, filename="findings.json", actor="tester")
    assert s["detected_source"] == "generic" and s["created"] == 2 and s["assets_created"] == 1
    assert s["filename"] == "findings.json" and len(s["finding_ids"]) == 2
    new = db.one("SELECT * FROM findings WHERE cve='CVE-2023-46604' AND asset_id=(SELECT id FROM assets WHERE hostname='upload-demo-01')")
    assert new["patch_available"] == 1 and new["fixed_version"] == "5.18.3"
    ev = db.one("SELECT * FROM events WHERE action='ingest.uploaded' ORDER BY id DESC LIMIT 1")
    assert '"filename": "findings.json"' in ev["detail"]

    # raw Trivy report + asset hints -> wrapped envelope with the given hostname
    report = adapters.demo_trivy_payload()["report"]
    assert adapters.detect_shape(report)[0] == "trivy"
    assert adapters.detect_shape(adapters.demo_trivy_payload())[0] == "trivy"
    s2 = collector.ingest_auto(report, filename="trivy.json", actor="tester",
                               asset={"hostname": "upload-trivy-02", "environment": "production", "criticality": "high", "exposure": "internet"})
    assert s2["detected_source"] == "trivy" and s2["created"] == 3 and s2["assets_created"] == 1
    trivy_asset = db.one("SELECT * FROM assets WHERE hostname='upload-trivy-02'")
    assert trivy_asset and trivy_asset["exposure"] == "internet"

    # explicit PatchPilot envelope (rapid7)
    r7 = {"source": "rapid7", "payload": adapters.demo_rapid7_payload()}
    assert adapters.detect_shape(r7)[0] == "rapid7"
    s3 = collector.ingest_auto(r7, filename="rapid7.json", actor="tester")
    assert s3["detected_source"] == "rapid7" and s3["created"] == 1

    # unknown shape rejected with a helpful message
    try:
        collector.ingest_auto({"hello": "world"})
        raise AssertionError("expected ValueError")
    except ValueError as exc:
        assert "Supported shapes" in str(exc)


@pytest.mark.requires_llm
def test_trivy_ingested_findings_flow_through_the_agent_pipeline():
    seed.reset()
    summary = collector.ingest_scanner("trivy", adapters.demo_trivy_payload())
    run = orchestrator.run(kind="manual", finding_ids=summary["finding_ids"])
    assert run["findings"] == 3 and run["verified"] == 3 and run["failed"] == 0
    for fid in summary["finding_ids"]:
        assert db.one("SELECT status FROM findings WHERE id=?", (fid,))["status"] == "verified"


@pytest.mark.requires_llm
def test_uploaded_findings_flow_through_the_agent_pipeline():
    seed.reset()
    generic_doc = {"findings": [
        {"cve": "CVE-2023-46604", "hostname": "upload-demo-01", "package": "activemq", "installed_version": "5.17.3",
         "fixed_version": "5.18.3", "cvss": 9.8, "title": "ActiveMQ RCE", "environment": "production", "criticality": "high", "exposure": "internet"},
        {"cve": "CVE-2024-6387", "hostname": "upload-demo-01", "package": "openssh-server", "installed_version": "1:8.9p1-3ubuntu0.6",
         "fixed_version": "1:9.6p1-3ubuntu1", "cvss": 8.1, "title": "regreSSHion", "environment": "production", "criticality": "high",
         "exposure": "internet", "package_manager": "apt"},
    ]}
    s = collector.ingest_auto(generic_doc, filename="findings.json", actor="tester")
    run = orchestrator.run(kind="manual", finding_ids=s["finding_ids"])
    assert run["findings"] == 2 and run["failed"] == 0
    assert db.one("SELECT status FROM findings WHERE cve='CVE-2024-6387' AND asset_id=(SELECT id FROM assets WHERE hostname='upload-demo-01')")["status"] == "verified"


def test_aisocbench_ingestion_is_read_only():
    seed.reset()
    before = collector.aisocbench_status()
    assert before["connected"] is True and len(before["applications"]) == 2
    summary = collector.pull_aisocbench()
    assert summary["ok"] is True and summary["created"] == 2
    assets = db.rows("SELECT * FROM assets WHERE source='aisocbench'")
    assert {a["id"] for a in assets} == {"app-local-beh", "app-local-upg"}
    assert all("aisocbench" in a["tags"] for a in assets)
    again = collector.pull_aisocbench()
    assert again["created"] == 0 and again["updated"] == 2


def test_transport_precheck_and_verify_contract():
    seed.reset()
    f = db.one("SELECT * FROM findings WHERE id='f-002'")
    a = db.one("SELECT * FROM assets WHERE id=?", (f["asset_id"],))
    intel = patch_intel.resolve(f, a)
    pre = transport.execute_stage("simulated", "precheck", None, 1, f, intel, a)
    assert pre["status"] == "ok" and len(pre["checks"]) >= 8
    ver = transport.execute_stage("simulated", "verify", None, 1, f, intel, a)
    assert ver["status"] == "ok" and all(c["ok"] for c in ver["verification"])
    rb = transport.execute_stage("simulated", "rollback", None, 1, f, intel, a)
    assert rb["status"] == "ok" and rb["restored_version"] == f["installed_version"]
