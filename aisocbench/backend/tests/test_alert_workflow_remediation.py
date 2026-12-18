import json
import time

from fastapi.testclient import TestClient

from app import auth
from app.db import connect
from app.main import create_app

PWD = "temporary-test-passphrase-only"
SECRET = "sk-99887766554433221100abcdef"


def _login(client: TestClient, email: str) -> str:
    res = client.post("/api/login", json={"email": email, "password": PWD})
    assert res.status_code == 200
    return res.json()["csrfToken"]


def test_end_to_end_simulation_remediation_verification_and_closure(tmp_path):
    path = tmp_path / "workflow.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "red", "analyst@red.test", PWD, "soc_analyst")
            auth.create_user(db, "red", "viewer@red.test", PWD, "viewer")
            auth.create_user(db, "blue", "analyst@blue.test", PWD, "soc_analyst")

        # Unauthenticated calls fail closed
        assert client.get("/api/workflow/overview").status_code == 401
        assert client.get("/api/ingest/events").status_code == 401

        # Viewer is strictly read-only
        viewer_csrf = _login(client, "viewer@red.test")
        ov = client.get("/api/workflow/overview").json()
        assert ov["canOperate"] is False
        assert len(ov["stages"]) == 8
        assert (
            client.post(
                "/api/workflow/simulate",
                headers={"X-CSRF-Token": viewer_csrf},
                json={"scenario": "lsass_credential_dump"},
            ).status_code
            == 403
        )

        # Analyst simulates critical LSASS attack in step-by-step queued mode
        csrf = _login(client, "analyst@red.test")
        assert client.post("/api/workflow/simulate", json={"scenario": "lsass_credential_dump"}).status_code == 403
        sim = client.post(
            "/api/workflow/simulate",
            headers={"X-CSRF-Token": csrf},
            json={"scenario": "lsass_credential_dump", "advanceMode": "queued"},
        )
        assert sim.status_code == 200
        sim_body = sim.json()
        cid = sim_body["caseId"]
        assert cid
        assert sim_body["promoted"] >= 1
        assert sim_body["workflow"]["case"]["status"] == "queued"
        assert sim_body["workflow"]["aiPipeline"]["activeWork"]["stage"] == "triage"

        # Step through L1 -> L2 -> L3 -> Verify -> Escalated
        step1 = client.post(f"/api/cases/{cid}/workflow/advance", headers={"X-CSRF-Token": csrf}, json={"runAll": False}).json()
        assert step1["aiPipeline"]["activeWork"]["stage"] == "deep"
        step_rest = client.post(f"/api/cases/{cid}/workflow/advance", headers={"X-CSRF-Token": csrf}, json={"runAll": True}).json()
        assert step_rest["case"]["status"] == "escalated"
        assert step_rest["verificationGate"]["outcome"] == "blocked_escalated"
        assert len(step_rest["escalation"]["deliveries"]) >= 2
        assert len(step_rest["escalation"]["voiceCalls"]) == 1
        assert step_rest["escalation"]["jira"]["issueKey"].startswith("SOC-")

        # Cross-tenant isolation check
        blue_csrf = _login(client, "analyst@blue.test")
        assert client.get(f"/api/cases/{cid}/workflow").status_code == 404
        assert (
            client.post(
                f"/api/cases/{cid}/resolve",
                headers={"X-CSRF-Token": blue_csrf},
                json={"action": "resolve", "verdict": "true_positive", "note": "cross tenant attempt"},
            ).status_code
            == 404
        )

        # Switch back to red analyst and test governed remediation guardrails
        csrf = _login(client, "analyst@red.test")
        recs = step_rest["remediation"]["recommendations"]
        assert len(recs) >= 1
        high_rec = recs[0]
        assert high_rec["highImpactContainment"] is True

        # High-impact containment without explicit confirmation fails validation
        blocked = client.post(
            f"/api/cases/{cid}/remediate",
            headers={"X-CSRF-Token": csrf},
            json={
                "recommendationId": high_rec["id"],
                "note": "Contain host now",
                "confirmHighImpact": False,
            },
        )
        assert blocked.status_code == 422

        # Execute governed containment with explicit confirmation and secret redaction check
        executed = client.post(
            f"/api/cases/{cid}/remediate",
            headers={"X-CSRF-Token": csrf},
            json={
                "recommendationId": high_rec["id"],
                "executionMode": "session_revocation",
                "note": f"Confirmed with Finance owner; token={SECRET} rotated and host isolated.",
                "confirmHighImpact": True,
            },
        )
        assert executed.status_code == 200
        wf = executed.json()
        assert SECRET not in json.dumps(wf)
        assert wf["remediation"]["completedCount"] == 1
        assert wf["remediation"]["verifiedCount"] == 0
        assert len(wf["remediation"]["sessionRemediations"]) == 1
        action_id = wf["remediation"]["actions"][0]["id"]

        # Verify containment
        verified = client.post(
            f"/api/cases/{cid}/remediate/{action_id}/verify",
            headers={"X-CSRF-Token": csrf},
            json={"note": "EDR heartbeat clean; zero outbound C2 sockets."},
        )
        assert verified.status_code == 200
        assert verified.json()["remediation"]["verifiedCount"] == 1

        # Assign and resolve case -> updates closed_at & MTTR & PDF
        assigned = client.post(
            f"/api/cases/{cid}/assign",
            headers={"X-CSRF-Token": csrf},
            json={"assignee": "analyst@red.test"},
        )
        assert assigned.status_code == 200
        assert assigned.json()["case"]["assignedTo"] == "analyst@red.test"

        resolved = client.post(
            f"/api/cases/{cid}/resolve",
            headers={"X-CSRF-Token": csrf},
            json={
                "action": "resolve",
                "verdict": "true_positive",
                "note": "Host isolated, sessions revoked, and credential dump contained.",
            },
        )
        assert resolved.status_code == 200
        res_wf = resolved.json()
        assert res_wf["case"]["status"] == "closed"
        assert res_wf["case"]["verdict"] == "true_positive"
        assert res_wf["closure"]["resolvedBy"] == "analyst@red.test"

        # Case detail includes actor-attributed timeline and remediations
        case_detail = client.get(f"/api/cases/{cid}").json()
        assert any(t["actor"] == "analyst@red.test" for t in case_detail["timeline"])
        assert len(case_detail["remediations"]) == 1

        # Full investigation PDF and Case PDF render with remediation audit and zero leaked secrets
        for pdf_url in (f"/api/cases/{cid}/report.pdf", f"/api/cases/{cid}/investigation-report.pdf"):
            pdf = client.get(pdf_url)
            assert pdf.status_code == 200
            assert pdf.content.startswith(b"%PDF-")
            assert SECRET.encode() not in pdf.content

        # Reopen and verify rollback
        reopened = client.post(
            f"/api/cases/{cid}/resolve",
            headers={"X-CSRF-Token": csrf},
            json={"action": "reopen", "verdict": "true_positive", "note": "Reopening for post-incident hunt check."},
        )
        assert reopened.status_code == 200
        assert reopened.json()["case"]["status"] == "escalated"

        rolled = client.post(
            f"/api/cases/{cid}/remediate/{action_id}/rollback",
            headers={"X-CSRF-Token": csrf},
            json={"note": "Maintenance window completed; releasing host isolation."},
        )
        assert rolled.status_code == 200
        assert rolled.json()["remediation"]["actions"][0]["status"] == "rolled_back"


def test_noise_suppression_contradiction_gate_and_verified_auto_close(tmp_path):
    path = tmp_path / "branches.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "soc@acme.test", PWD, "soc_manager")

        csrf = _login(client, "soc@acme.test")

        # 1. Noise suppression + behavioral burst promotion
        burst = client.post(
            "/api/workflow/simulate",
            headers={"X-CSRF-Token": csrf},
            json={"scenario": "sqli_auth_burst", "advanceMode": "full"},
        ).json()
        assert burst["suppressed"] >= 2
        assert burst["promoted"] >= 1
        assert burst["workflow"]["detection"]["burstTriggered"] is True

        suppressed_feed = client.get("/api/ingest/events?promoted=false").json()
        promoted_feed = client.get("/api/ingest/events?promoted=true").json()
        assert suppressed_feed["suppressedTotal"] >= 2
        assert len(suppressed_feed["items"]) >= 2
        assert all(item["promoted"] is False for item in suppressed_feed["items"])
        assert all(item["promoted"] is True for item in promoted_feed["items"])

        # 2. Contradiction blocks auto-closure on medium alert and forces L2 deep stage
        conflict = client.post(
            "/api/workflow/simulate",
            headers={"X-CSRF-Token": csrf},
            json={"scenario": "contradiction_escalation", "advanceMode": "full"},
        ).json()
        c_wf = conflict["workflow"]
        assert c_wf["case"]["severity"] == "medium"
        assert c_wf["case"]["status"] == "escalated"
        assert c_wf["verificationGate"]["noContradictions"] is False
        assert c_wf["verificationGate"]["outcome"] == "blocked_escalated"
        assert any(s["stage"] == "deep" and s["status"] == "completed" for s in c_wf["aiPipeline"]["stages"])

        # 3. Authorized change auto-closes as benign_positive via 2nd-source verification
        benign = client.post(
            "/api/workflow/simulate",
            headers={"X-CSRF-Token": csrf},
            json={"scenario": "authorized_change_benign", "advanceMode": "full"},
        ).json()
        b_wf = benign["workflow"]
        assert b_wf["case"]["status"] == "closed"
        assert b_wf["case"]["verdict"] == "benign_positive"
        assert b_wf["verificationGate"]["independentSourceMatched"] is True
        assert b_wf["verificationGate"]["outcome"] == "auto_closed_benign"

        # 4. Detection rule error auto-closes as false_positive
        fp = client.post(
            "/api/workflow/simulate",
            headers={"X-CSRF-Token": csrf},
            json={"scenario": "false_positive_tuning", "advanceMode": "full"},
        ).json()
        assert fp["workflow"]["case"]["status"] == "closed"
        assert fp["workflow"]["case"]["verdict"] == "false_positive"
        assert fp["workflow"]["verificationGate"]["outcome"] == "auto_closed_fp"

        # 5. Active worker lease blocks manual advance/close collision
        custom = client.post(
            "/api/workflow/simulate",
            headers={"X-CSRF-Token": csrf},
            json={
                "scenario": "custom",
                "advanceMode": "queued",
                "customSourceType": "website",
                "customEntity": "API-GW-09",
                "customMessage": "GET /v1/users?id=1 UNION SELECT password FROM accounts",
            },
        ).json()
        leased_cid = custom["caseId"]
        with connect(path) as db:
            db.execute(
                "UPDATE work SET lease='worker-lease-1', due=? WHERE tenant_id='acme' AND case_id=?",
                (int(time.time()) + 60, leased_cid),
            )
        assert (
            client.post(
                f"/api/cases/{leased_cid}/workflow/advance",
                headers={"X-CSRF-Token": csrf},
                json={"runAll": False},
            ).status_code
            == 409
        )
        assert (
            client.post(
                f"/api/cases/{leased_cid}/resolve",
                headers={"X-CSRF-Token": csrf},
                json={"action": "resolve", "verdict": "true_positive", "note": "Attempt close during active lease"},
            ).status_code
            == 409
        )
