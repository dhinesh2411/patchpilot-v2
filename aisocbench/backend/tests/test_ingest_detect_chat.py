import os
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app import auth, detection
from app.db import connect, migrate
from app.main import create_app


def test_migration_013_and_detection_scoring_and_promotion(tmp_path, monkeypatch):
    path = tmp_path / "detect.db"
    migrate(path)
    with connect(path) as db:
        auth.create_user(db, "acme", "analyst@acme.test", "temporary-test-passphrase-only", "soc_analyst")
        tables = {
            r[0]
            for r in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert {"ingested_events", "defense_recommendations", "chat_messages"} <= tables

        benign = detection.evaluate_event(
            db,
            "acme",
            {
                "sourceType": "website",
                "source": "nginx",
                "entity": "192.0.2.10",
                "message": "GET /healthz 200 OK",
                "observedAt": 1000,
            },
        )
        assert benign["riskScore"] < 40
        assert benign["severityLevel"] == 1
        assert benign["promote"] is False

        sqli = detection.evaluate_event(
            db,
            "acme",
            {
                "sourceType": "website",
                "source": "waf",
                "entity": "198.51.100.77",
                "message": "GET /search?q=1' UNION SELECT password FROM users--",
                "observedAt": 1001,
            },
        )
        assert sqli["riskScore"] >= 40
        assert 3 <= sqli["severityLevel"] <= 5
        assert "T1190" in sqli["mitreTechniques"]
        assert sqli["promote"] is True

        monkeypatch.setenv("SOC_DETECTION_THRESHOLD", "95")
        not_promoted = detection.evaluate_event(
            db,
            "acme",
            {
                "sourceType": "website",
                "source": "waf",
                "entity": "198.51.100.78",
                "message": "GET /search?q=1' UNION SELECT 1--",
                "observedAt": 1002,
            },
        )
        assert not_promoted["riskScore"] < 95
        assert not_promoted["promote"] is False
        monkeypatch.delenv("SOC_DETECTION_THRESHOLD", raising=False)

        case_id = detection.promote_event(
            db,
            "acme",
            {
                "id": "evt-sqli-1",
                "sourceType": "website",
                "source": "waf",
                "entity": "198.51.100.77",
                "message": "GET /search?q=1' UNION SELECT password FROM users--",
                "observedAt": 1001,
            },
            sqli,
        )
        assert case_id
        case = db.execute(
            "SELECT * FROM cases WHERE tenant_id='acme' AND id=?", (case_id,)
        ).fetchone()
        assert case is not None
        assert case["status"] == "queued"
        work = db.execute(
            "SELECT * FROM work WHERE tenant_id='acme' AND case_id=?", (case_id,)
        ).fetchone()
        assert work is not None and work["stage"] == "triage"
        ev_count = db.execute(
            "SELECT count(*) FROM evidence WHERE tenant_id='acme' AND case_id=?",
            (case_id,),
        ).fetchone()[0]
        assert ev_count == 1
        techs = db.execute(
            "SELECT technique_id FROM evidence_techniques WHERE tenant_id='acme'"
        ).fetchall()
        assert any(r[0] == "T1190" for r in techs)


def test_ingest_api_auth_batch_redaction_dedup_and_status(tmp_path, monkeypatch):
    path = tmp_path / "ingest.db"
    token_file = tmp_path / "ingest.token"
    token_file.write_text("ingest-secret-token-0123456789abcdef", encoding="utf-8")

    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "red", "red@example.test", "temporary-test-passphrase-only", "soc_analyst")
            auth.create_user(db, "blue", "blue@example.test", "temporary-test-passphrase-only", "soc_analyst")

        assert client.post("/api/ingest", json={"events": [{"sourceType": "website", "message": "hi"}]}).status_code == 401
        assert client.get("/api/ingest/status").status_code == 401

        monkeypatch.setenv("SOC_INGEST_TOKEN_FILE", str(token_file))
        monkeypatch.setenv("SOC_INGEST_TENANT", "red")
        monkeypatch.delenv("SOC_INGEST_TOKEN", raising=False)
        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer wrong-token", "X-SOC-Tenant": "red"},
            json={"events": [{"sourceType": "website", "message": "hi"}]},
        ).status_code == 401

        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer ingest-secret-token-0123456789abcdef", "X-SOC-Tenant": "red"},
            json={"events": []},
        ).status_code in (400, 422)
        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer ingest-secret-token-0123456789abcdef", "X-SOC-Tenant": "red"},
            json={"events": [{"sourceType": "website", "message": f"ev-{i}"} for i in range(101)]},
        ).status_code in (400, 422)

        secret_msg = "GET /login?token=Bearer supersecrettoken1234567890&k=AKIA1234567890ABCDEF UNION SELECT 1"
        ev = {
            "id": "ext-100",
            "sourceType": "website",
            "source": "nginx-edge",
            "entity": "203.0.113.5",
            "message": secret_msg,
            "observedAt": 1700000000,
        }
        res = client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer ingest-secret-token-0123456789abcdef", "X-SOC-Tenant": "red"},
            json={"events": [ev, ev]},
        )
        assert res.status_code == 200
        body = res.json()
        assert body["ingested"] == 1
        assert body["deduplicated"] == 1
        assert body["promoted"] == 1

        with connect(path) as db:
            row = db.execute("SELECT message, raw_payload, case_id FROM ingested_events WHERE tenant_id='red'").fetchone()
            assert "supersecrettoken1234567890" not in row["message"]
            assert "AKIA1234567890ABCDEF" not in row["message"]
            assert "[redacted]" in row["message"]
            assert "AKIA1234567890ABCDEF" not in row["raw_payload"]
            assert row["case_id"] is not None

        monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)
        login_res = client.post("/api/login", json={"email": "blue@example.test", "password": "temporary-test-passphrase-only"})
        csrf = login_res.json()["csrfToken"]
        assert client.post("/api/ingest", json={"sourceType": "auth", "message": "ok"}).status_code == 403
        single_res = client.post(
            "/api/ingest",
            headers={"X-CSRF-Token": csrf},
            json={"sourceType": "auth", "source": "sshd", "entity": "alice", "message": "Accepted publickey for alice"},
        )
        assert single_res.status_code == 200
        assert single_res.json()["ingested"] == 1
        assert single_res.json()["promoted"] == 0

        status_res = client.get("/api/ingest/status")
        assert status_res.status_code == 200
        status_body = status_res.json()
        assert status_body["totalEvents"] == 1
        assert status_body["promotedCases"] == 0
        assert status_body["bySourceType"]["auth"] == 1


def test_defense_recommendations_in_cases_reports_and_pdf(tmp_path):
    from app import cases

    path = tmp_path / "recs.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "red", "red@example.test", "temporary-test-passphrase-only", "soc_analyst")
            db.execute(
                "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("red", "case-1", "C2 Beacon", "critical", "investigating", "confirmed",
                 "Outbound C2", "srv-01", "firewall", 100, 101, None),
            )
            db.execute(
                "INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
                ("red", "ev-1", "case-1", "firewall", "firewall", "C2 beacon to 198.51.100.99", 100),
            )
            db.execute(
                "INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
                ("red", "rep-1", "case-1", "triage", "Triage", "C2 detected", '["ev-1"]', 100),
            )
            cases.store_recommendations(
                db,
                "red",
                "case-1",
                [
                    {
                        "category": "containment",
                        "priority": "critical",
                        "actionType": "isolate_workload",
                        "target": "srv-01",
                        "rationale": "Isolate srv-01 using token sk-1234567890abcdef123456",
                        "highImpactContainment": True,
                    }
                ],
            )

        client.post("/api/login", json={"email": "red@example.test", "password": "temporary-test-passphrase-only"})
        detail = client.get("/api/cases/case-1")
        assert detail.status_code == 200
        recs = detail.json()["recommendations"]
        assert len(recs) == 1
        assert recs[0]["actionType"] == "isolate_workload"
        assert recs[0]["highImpactContainment"] is True
        assert recs[0]["status"] == "recommended"
        assert "sk-1234567890abcdef123456" not in recs[0]["rationale"]
        assert "[redacted]" in recs[0]["rationale"]

        reports_res = client.get("/api/reports")
        assert reports_res.status_code == 200
        assert reports_res.json()["items"][0]["recommendations"][0]["actionType"] == "isolate_workload"

        pdf_res = client.get("/api/cases/case-1/report.pdf")
        assert pdf_res.status_code == 200
        assert pdf_res.content.startswith(b"%PDF-")
        assert b"sk-1234567890abcdef123456" not in pdf_res.content


def test_chat_messages_qa_redaction_and_sse_stream(tmp_path, monkeypatch):
    import json
    import httpx

    path = tmp_path / "chat.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "red", "red@example.test", "temporary-test-passphrase-only", "soc_analyst")
            auth.create_user(db, "blue", "blue@example.test", "temporary-test-passphrase-only", "soc_analyst")
            db.execute(
                "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("red", "red-case", "Red Critical", "critical", "investigating", "confirmed",
                 "Critical alert", "db-01", "cloud", 100, 101, None),
            )
            db.execute(
                "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("blue", "blue-case", "Blue High", "high", "investigating", "inconclusive",
                 "High alert", "web-01", "website", 100, 101, None),
            )
            db.execute(
                "INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
                ("blue", "blue-ev-1", "blue-case", "waf", "website",
                 "SQLi attempt with key AKIA1234567890ABCDEF", 100),
            )
            db.execute(
                """INSERT INTO defense_recommendations
                   (tenant_id,id,case_id,category,priority,action_type,target,rationale,high_impact_containment,status,created_at)
                   VALUES ('blue','rec-b1','blue-case','network','high','block_ip','198.51.100.5','Block attacker IP',0,'recommended',102)"""
            )

        assert client.get("/api/chat/messages").status_code == 401
        assert client.post("/api/chat", json={"message": "hi"}).status_code == 401
        assert client.get("/api/chat/stream").status_code == 401

        csrf = client.post(
            "/api/login",
            json={"email": "blue@example.test", "password": "temporary-test-passphrase-only"},
        ).json()["csrfToken"]

        msgs = client.get("/api/chat/messages")
        assert msgs.status_code == 200
        alerts = msgs.json()["alerts"]
        assert any(a["caseId"] == "blue-case" for a in alerts)
        assert not any(a["caseId"] == "red-case" for a in alerts)

        assert client.post("/api/chat", json={"message": "status?"}).status_code == 403
        assert client.post(
            "/api/chat",
            headers={"X-CSRF-Token": csrf},
            json={"message": "status?", "caseId": "red-case"},
        ).status_code == 404

        captured = {}

        def handler(request):
            captured["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "summary": "Observed SQLi against web-01; recommend blocking 198.51.100.5.",
                    "findings": [{"type": "observation", "text": "WAF logged SQLi.", "recordIds": [1]}],
                    "gaps": [],
                },
            )

        monkeypatch.setenv("SOC_AI_MODEL", "test-model")
        monkeypatch.setenv("SOC_AGENT_TOKEN", "x" * 32)
        monkeypatch.setenv("SOC_RESEARCH_ROLES", "assistant")
        monkeypatch.setattr("app.chat._transport", lambda: httpx.MockTransport(handler))

        chat_res = client.post(
            "/api/chat",
            headers={"X-CSRF-Token": csrf},
            json={"message": "What happened with Bearer secret-token-1234567890?", "caseId": "blue-case"},
        )
        assert chat_res.status_code == 200
        reply = chat_res.json()
        assert reply["assistant"]["role"] == "assistant"
        assert "blue-ev-1" in reply["assistant"]["evidenceIds"]
        assert "secret-token-1234567890" not in reply["user"]["content"]
        assert "AKIA1234567890ABCDEF" not in json.dumps(captured["body"])
        assert captured["body"]["role"] == "assistant"

        async def fast_sleep(_):
            return None

        monkeypatch.setattr("app.chat.asyncio.sleep", fast_sleep)
        with client.stream("GET", "/api/chat/stream") as stream:
            assert stream.status_code == 200
            lines = []
            for line in stream.iter_lines():
                if line:
                    lines.append(line)
                if any(l.startswith("data:") for l in lines):
                    break
            joined = "\n".join(lines)
            assert "blue-case" in joined
            assert "red-case" not in joined
            assert "rec-b1" in joined

        monkeypatch.delenv("SOC_AI_MODEL", raising=False)
        monkeypatch.delenv("SOC_AGENT_TOKEN", raising=False)
        fallback_res = client.post(
            "/api/chat",
            headers={"X-CSRF-Token": csrf},
            json={"message": "Summarize active recommendations", "caseId": "blue-case"},
        )
        assert fallback_res.status_code == 200
        assert "blue-ev-1" in fallback_res.json()["assistant"]["evidenceIds"]
        assert "block_ip" in fallback_res.json()["assistant"]["content"]


def test_behavioral_burst_and_ingest_validation_boundaries(tmp_path, monkeypatch):
    path = tmp_path / "burst.db"
    monkeypatch.setenv("SOC_INGEST_TOKEN", "burst-token-0123456789abcdef0123456789")
    monkeypatch.setenv("SOC_INGEST_TENANT", "acme")
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "viewer@acme.test", "temporary-test-passphrase-only", "viewer")

        csrf = client.post(
            "/api/login",
            json={"email": "viewer@acme.test", "password": "temporary-test-passphrase-only"},
        ).json()["csrfToken"]
        assert client.post(
            "/api/ingest",
            headers={"X-CSRF-Token": csrf},
            json={"sourceType": "auth", "message": "login ok"},
        ).status_code == 403

        hdrs = {"Authorization": "Bearer burst-token-0123456789abcdef0123456789", "X-SOC-Tenant": "acme"}
        assert client.post("/api/ingest", headers=hdrs, json={"sourceType": "unknown", "message": "x"}).status_code == 422
        assert client.post("/api/ingest", headers=hdrs, json={"sourceType": "auth", "message": "   "}).status_code == 422
        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer burst-token-0123456789abcdef0123456789", "X-SOC-Tenant": "missing"},
            json={"sourceType": "auth", "message": "x"},
        ).status_code == 403

        now = int(time.time())
        batch = [
            {"id": f"b-{i}", "sourceType": "auth", "source": "sshd", "entity": "198.51.100.88", "message": f"attempt {i}", "observedAt": now}
            for i in range(5)
        ]
        assert client.post("/api/ingest", headers=hdrs, json={"events": batch}).json()["promoted"] == 0

        res = client.post(
            "/api/ingest",
            headers=hdrs,
            json={"id": "b-5", "sourceType": "auth", "source": "sshd", "entity": "198.51.100.88", "message": "failed login", "observedAt": now},
        )
        assert res.status_code == 200
        assert res.json()["promoted"] == 1
        with connect(path) as db:
            row = db.execute("SELECT risk_score, matched_rules FROM ingested_events WHERE tenant_id='acme' AND message='failed login'").fetchone()
            assert row["risk_score"] == 70
            assert "behavioral_burst" in row["matched_rules"]


def test_regressions_iso_timestamp_missing_token_file_rec_dedup_and_chat_pagination(tmp_path, monkeypatch):
    import json
    import httpx

    path = tmp_path / "regressions.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "analyst@acme.test", "temporary-test-passphrase-only", "soc_analyst")

        monkeypatch.setenv("SOC_INGEST_TOKEN_FILE", str(tmp_path / "does-not-exist.token"))
        monkeypatch.delenv("SOC_INGEST_TOKEN", raising=False)
        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer any", "X-SOC-Tenant": "acme"},
            json={"sourceType": "bad-type", "message": "x"},
        ).status_code == 500
        assert client.post("/api/ingest", json={"sourceType": "bad-type", "message": "x"}).status_code == 401

        monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)
        monkeypatch.setenv("SOC_INGEST_TOKEN", "reg-token-0123456789abcdef0123456789ab")
        monkeypatch.setenv("SOC_INGEST_TENANT", "acme")
        hdrs = {"Authorization": "Bearer reg-token-0123456789abcdef0123456789ab", "X-SOC-Tenant": "acme"}
        r = client.post(
            "/api/ingest",
            headers=hdrs,
            json={
                "events": [
                    {"id": "iso-1", "sourceType": "website", "source": "waf", "entity": "203.0.113.9",
                     "message": "GET /?q=1 UNION SELECT 1", "observedAt": "2026-12-09T05:59:46Z"},
                    {"id": "iso-2", "sourceType": "website", "source": "waf", "entity": "203.0.113.9",
                     "message": "GET /?q=2 UNION SELECT 2", "observedAt": "2026-12-09T05:59:50Z"},
                ]
            },
        )
        assert r.status_code == 200
        assert len(r.json()["caseIds"]) == 1
        cid = r.json()["caseIds"][0]
        with connect(path) as db:
            obs = db.execute("SELECT observed_at FROM ingested_events WHERE tenant_id='acme' ORDER BY observed_at").fetchall()
            assert [row["observed_at"] for row in obs] == [1796795986, 1796795990]
            rec_count = db.execute("SELECT count(*) FROM defense_recommendations WHERE tenant_id='acme' AND case_id=?", (cid,)).fetchone()[0]
            assert rec_count == 1

        csrf = client.post(
            "/api/login",
            json={"email": "analyst@acme.test", "password": "temporary-test-passphrase-only"},
        ).json()["csrfToken"]
        captured = {}

        def handler(request):
            captured["body"] = json.loads(request.content)
            return httpx.Response(
                200,
                json={
                    "summary": "Case and recommendation context reviewed.",
                    "findings": [{"type": "observation", "text": "Recommendation present.", "recordIds": [1]}],
                    "gaps": [],
                },
            )

        monkeypatch.setenv("SOC_AI_MODEL", "test-model")
        monkeypatch.setenv("SOC_AGENT_TOKEN", "x" * 32)
        monkeypatch.setenv("SOC_RESEARCH_ROLES", "assistant")
        monkeypatch.setattr("app.chat._transport", lambda: httpx.MockTransport(handler))

        for idx in range(3):
            res = client.post(
                "/api/chat",
                headers={"X-CSRF-Token": csrf},
                json={"message": f"Question {idx}", "caseId": cid},
            )
            assert res.status_code == 200
            time.sleep(0.01)

        titles = [rec["title"] for rec in captured["body"]["context"]["records"]]
        assert any(t.startswith("recommendation:") for t in titles)
        assert any(t.startswith("case:") for t in titles)

        paged = client.get(f"/api/chat/messages?caseId={cid}&limit=2").json()["messages"]
        assert len(paged) == 2
        assert "Question 2" in paged[0]["content"]
        assert paged[1]["role"] == "assistant"


def test_redact_expanded_patterns_and_recursive_obj():
    from app.research_agent import redact, redact_obj

    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    sample = {
        "auth": "Basic dXNlcjpwYXNzd29yZA==",
        "jwt": jwt,
        "pem": pem,
        "url": "https://alice:s3cr3tPass@db.internal:5432/app",
        "kv": 'password=mysecret123 api_key="k-12345" token: tokval',
        "nested": [{"secret": "secret=topsecret"}],
    }
    cleaned = redact_obj(sample)
    assert cleaned["auth"] == "[redacted]"
    assert cleaned["jwt"] == "[redacted]"
    assert cleaned["pem"] == "[redacted]"
    assert cleaned["url"] == "https://[redacted]@db.internal:5432/app"
    assert "mysecret123" not in cleaned["kv"]
    assert "k-12345" not in cleaned["kv"]
    assert "tokval" not in cleaned["kv"]
    assert "password=[redacted]" in cleaned["kv"]
    assert 'api_key="[redacted]"' in cleaned["kv"]
    assert "token:[redacted]" in cleaned["kv"]
    assert cleaned["nested"][0]["secret"] == "secret=[redacted]"
    assert redact("Bearer abcdef1234567890") == "[redacted]"


def test_ingest_observed_at_nan_inf_clamping_short_token_and_large_batch(tmp_path, monkeypatch):
    from app.ingest import _parse_observed_at

    now = 1796800000
    assert _parse_observed_at(float("nan"), now) == now
    assert _parse_observed_at(float("inf"), now) == now
    assert _parse_observed_at("nan", now) == now
    assert _parse_observed_at("inf", now) == now
    assert _parse_observed_at("-inf", now) == now
    assert _parse_observed_at(now - 86400 * 120, now) == now - 86400 * 90
    assert _parse_observed_at(now + 3600, now) == now + 60

    path = tmp_path / "limits.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "analyst@acme.test", "temporary-test-passphrase-only", "soc_analyst")

        monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)
        monkeypatch.setenv("SOC_INGEST_TOKEN", "too-short-token")
        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer too-short-token", "X-SOC-Tenant": "acme"},
            json={"sourceType": "auth", "message": "ok"},
        ).status_code == 500

        monkeypatch.delenv("SOC_INGEST_TOKEN", raising=False)
        short_file = tmp_path / "short-token.txt"
        short_file.write_text("too-short-file-token\n", encoding="utf-8")
        monkeypatch.setenv("SOC_INGEST_TOKEN_FILE", str(short_file))
        assert client.post(
            "/api/ingest",
            headers={"Authorization": "Bearer too-short-file-token", "X-SOC-Tenant": "acme"},
            json={"sourceType": "auth", "message": "ok"},
        ).status_code == 500
        monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)

        token = "valid-ingest-token-0123456789abcdef"
        monkeypatch.setenv("SOC_INGEST_TOKEN", token)
        monkeypatch.setenv("SOC_INGEST_TENANT", "acme")
        events = [
            {
                "id": f"big-{i}",
                "sourceType": "server",
                "source": "syslog",
                "entity": f"srv-{i}",
                "message": f"event {i} " + ("a" * 900),
            }
            for i in range(100)
        ]
        res = client.post(
            "/api/ingest",
            headers={"Authorization": f"Bearer {token}", "X-SOC-Tenant": "acme"},
            json={"events": events},
        )
        assert res.status_code == 200
        assert res.json()["ingested"] == 100


def test_detection_reuses_active_case_by_tenant_entity_and_source_type(tmp_path):
    path = tmp_path / "reuse.db"
    migrate(path)
    with connect(path) as db:
        auth.create_user(db, "acme", "analyst@acme.test", "temporary-test-passphrase-only", "soc_analyst")
        ev1 = {
            "id": "e1",
            "sourceType": "website",
            "source": "waf-edge-1",
            "entity": "198.51.100.90",
            "message": "GET /?q=1 UNION SELECT 1",
            "observedAt": 1796800000,
        }
        ev2 = {
            "id": "e2",
            "sourceType": "website",
            "source": "waf-edge-2",
            "entity": "198.51.100.90",
            "message": "GET /?q=2 UNION SELECT 2",
            "observedAt": 1796800005,
        }
        ev3 = {
            "id": "e3",
            "sourceType": "firewall",
            "source": "fw-core",
            "entity": "198.51.100.90",
            "message": "c2 beacon detected outbound",
            "observedAt": 1796800010,
        }
        c1 = detection.promote_event(db, "acme", ev1, detection.evaluate_event(db, "acme", ev1))
        c2 = detection.promote_event(db, "acme", ev2, detection.evaluate_event(db, "acme", ev2))
        c3 = detection.promote_event(db, "acme", ev3, detection.evaluate_event(db, "acme", ev3))
        assert c1 == c2
        assert c3 != c1


def test_chat_viewer_forbidden(tmp_path):
    path = tmp_path / "chat_rbac.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "viewer@acme.test", "temporary-test-passphrase-only", "viewer")
        csrf = client.post(
            "/api/login",
            json={"email": "viewer@acme.test", "password": "temporary-test-passphrase-only"},
        ).json()["csrfToken"]
        res = client.post(
            "/api/chat",
            headers={"X-CSRF-Token": csrf},
            json={"message": "hello"},
        )
        assert res.status_code == 403


def test_indexes_inventory_transaction_cleanup_and_case_stream(tmp_path, monkeypatch):
    from app.inventory import inventory

    path = tmp_path / "indexes_tx.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            indexes = {
                r[0]
                for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            assert "defense_recommendations_recent" in indexes
            assert "cases_entity_source_status" in indexes
            assert "cases_queue" in indexes

            auth.create_user(db, "acme", "analyst@acme.test", "temporary-test-passphrase-only", "soc_analyst")
            inventory(db, "acme", int(time.time()))
            assert db.in_transaction is False

            db.execute(
                "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                ("acme", "case-stream-1", "Stream Case", "high", "investigating", "inconclusive",
                 "Alert", "web-01", "website", 100, 101, None),
            )
            db.execute(
                "INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
                ("acme", "case-stream-1", "triage", "Started", 100),
            )

        client.post(
            "/api/login",
            json={"email": "analyst@acme.test", "password": "temporary-test-passphrase-only"},
        )

        async def fast_sleep(_):
            return None

        monkeypatch.setattr("app.main.asyncio.sleep", fast_sleep)
        with client.stream("GET", "/api/cases/case-stream-1/stream") as stream:
            assert stream.status_code == 200
            lines = []
            for line in stream.iter_lines():
                if line:
                    lines.append(line)
                if any(l.startswith("data:") for l in lines):
                    break
            joined = "\n".join(lines)
            assert "event: update" in joined
            assert '"version": 1' in joined

        empty_case_res = client.post(
            "/api/chat",
            headers={"X-CSRF-Token": client.post("/api/login", json={"email": "analyst@acme.test", "password": "temporary-test-passphrase-only"}).json()["csrfToken"]},
            json={"message": "General status?", "caseId": ""},
        )
        assert empty_case_res.status_code == 200
        assert empty_case_res.json()["user"]["caseId"] is None
        assert empty_case_res.json()["assistant"]["caseId"] is None

        assert client.get("/api/cases/missing-case").status_code == 404

        expired_calls = {"n": 0}

        async def expire_on_second_poll(_):
            expired_calls["n"] += 1
            if expired_calls["n"] == 1:
                with connect(path) as db:
                    db.execute("DELETE FROM sessions")
            return None

        monkeypatch.setattr("app.main.asyncio.sleep", expire_on_second_poll)
        with client.stream("GET", "/api/cases/case-stream-1/stream") as stream:
            assert stream.status_code == 200
            case_lines = [line for line in stream.iter_lines() if line]
            assert any("event: expired" in line for line in case_lines)

        client.post(
            "/api/login",
            json={"email": "analyst@acme.test", "password": "temporary-test-passphrase-only"},
        )
        chat_calls = {"n": 0}

        async def expire_chat_on_second_poll(_):
            chat_calls["n"] += 1
            if chat_calls["n"] == 1:
                with connect(path) as db:
                    db.execute("DELETE FROM sessions")
            return None

        monkeypatch.setattr("app.chat.asyncio.sleep", expire_chat_on_second_poll)
        with client.stream("GET", "/api/chat/stream") as stream:
            assert stream.status_code == 200
            chat_lines = [line for line in stream.iter_lines() if line]
            assert any("event: expired" in line for line in chat_lines)




def test_ingest_token_is_bound_to_one_tenant(tmp_path, monkeypatch):
    path = tmp_path / "binding.db"
    token = "binding-token-0123456789abcdef0123456789"
    event = {"sourceType": "website", "source": "waf", "entity": "203.0.113.7", "message": "GET /?q=1 UNION SELECT 1"}
    monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SOC_INGEST_TOKEN", token)
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "red", "red@example.test", "temporary-test-passphrase-only", "soc_analyst")
            auth.create_user(db, "blue", "blue@example.test", "temporary-test-passphrase-only", "soc_analyst")
        bearer = {"Authorization": f"Bearer {token}"}

        monkeypatch.delenv("SOC_INGEST_TENANT", raising=False)
        assert client.post("/api/ingest", headers={**bearer, "X-SOC-Tenant": "blue"}, json=event).status_code == 500

        monkeypatch.setenv("SOC_INGEST_TENANT", "red")
        assert client.post("/api/ingest", headers={**bearer, "X-SOC-Tenant": "blue"}, json=event).status_code == 403
        assert client.post("/api/ingest", headers={**bearer, "X-SOC-Tenant": "red"}, json=event).status_code == 200
        assert client.post("/api/ingest", headers=bearer, json={**event, "id": "no-header"}).status_code == 200

        monkeypatch.setenv("SOC_INGEST_TENANT", "missing")
        assert client.post("/api/ingest", headers=bearer, json=event).status_code == 500

        with connect(path) as db:
            assert db.execute("SELECT COUNT(*) FROM ingested_events WHERE tenant_id='blue'").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM ingested_events WHERE tenant_id='red'").fetchone()[0] == 2


def test_chat_is_rate_limited_per_analyst(tmp_path, monkeypatch):
    from app import chat

    monkeypatch.setattr(chat, "CHAT_USER_PER_MINUTE", 3)
    monkeypatch.delenv("SOC_AI_MODEL", raising=False)
    path = tmp_path / "chat_budget.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "a1@acme.test", "temporary-test-passphrase-only", "soc_analyst")
            auth.create_user(db, "acme", "a2@acme.test", "temporary-test-passphrase-only", "soc_analyst")
        csrf = client.post("/api/login", json={"email": "a1@acme.test", "password": "temporary-test-passphrase-only"}).json()["csrfToken"]
        codes = [client.post("/api/chat", headers={"X-CSRF-Token": csrf}, json={"message": f"q{i}"}).status_code for i in range(4)]
        assert codes == [200, 200, 200, 429]
        csrf = client.post("/api/login", json={"email": "a2@acme.test", "password": "temporary-test-passphrase-only"}).json()["csrfToken"]
        assert client.post("/api/chat", headers={"X-CSRF-Token": csrf}, json={"message": "other analyst"}).status_code == 200
