import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.db import connect, migrate
from app.main import create_app

PWD = "temporary-test-passphrase-only"


@pytest.fixture
def setup(tmp_path):
    path = tmp_path / "unit.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            for tenant, role in [("red", "tenant_admin"), ("blue", "viewer")]:
                auth.create_user(db, tenant, tenant + "@example.test", PWD, role)
                db.execute(
                    "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        tenant,
                        tenant,
                        "Incident " + tenant,
                        "medium",
                        "investigating",
                        "inconclusive",
                        "Triage in progress",
                        "host",
                        "sensor",
                        100,
                        101,
                        None,
                    ),
                )
                db.execute(
                    "INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
                    (
                        tenant,
                        "source-1",
                        tenant,
                        "sensor",
                        "alert",
                        "Observation for " + tenant,
                        100,
                    ),
                )
                db.execute(
                    "INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
                    (
                        tenant,
                        "report-1",
                        tenant,
                        "triage",
                        "Triage",
                        "Recorded observation",
                        '["source-1"]',
                        100,
                    ),
                )
        yield client, path


def login(client, tenant):
    response = client.post(
        "/api/login", json={"email": tenant + "@example.test", "password": PWD}
    )
    assert response.status_code == 200
    return response.json()["csrfToken"]


def test_sessions_rbac_and_isolation(setup):
    client, path = setup
    assert client.get("/api/cases").status_code == 401
    assert (
        client.post(
            "/api/login", json={"email": "red@example.test", "password": "wrong"}
        ).status_code
        == 401
    )
    token = login(client, "blue")
    assert client.get("/api/session").json()["user"]["role"] == "viewer"
    assert client.get("/api/cases?q=red").json()["total"] == 0
    assert client.get("/api/cases").json()["total"] == 1
    for tail in ["", "/report.pdf", "/reports/report-1.pdf", "/stream"]:
        assert client.get("/api/cases/red" + tail).status_code == 404
    assert client.get("/api/audit").status_code == 403
    assert client.get("/api/users").status_code == 403
    assert client.get("/api/overview").json()["total"] == 1
    assert client.get("/api/cases/blue").json()["reports"][0]["evidenceIds"] == [
        "source-1"
    ]
    assert client.get("/api/cases/blue/report.pdf").content.startswith(b"%PDF-")
    assert client.post("/api/logout").status_code == 403
    cookie = client.cookies.get(auth.COOKIE)
    assert (
        client.post("/api/logout", headers={"X-CSRF-Token": token}).status_code == 204
    )
    client.cookies.set(auth.COOKIE, cookie)
    assert client.get("/api/session").status_code == 401


def test_password_change_invalidates_sessions(setup):
    client, path = setup
    token = login(client, "red")
    assert client.get("/api/audit").status_code == 200
    data = {"currentPassword": PWD, "newPassword": PWD + "-new"}
    assert (
        client.post(
            "/api/account/password", json=data, headers={"X-CSRF-Token": token}
        ).status_code
        == 204
    )
    assert client.get("/api/session").status_code == 401


def test_idle_expiry_and_rate_limit(setup):
    client, path = setup
    login(client, "red")
    with connect(path) as db:
        db.execute(
            "UPDATE sessions SET last_seen=?", (int(time.time()) - auth.IDLE - 2,)
        )
    assert client.get("/api/session").status_code == 401
    for _ in range(10):
        assert (
            client.post(
                "/api/login",
                json={"email": "red@example.test", "password": "incorrect"},
            ).status_code
            == 401
        )
    assert (
        client.post(
            "/api/login", json={"email": "red@example.test", "password": PWD}
        ).status_code
        == 429
    )


def test_unrelated_database_is_preserved(tmp_path):
    path = tmp_path / "previous.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE original(value TEXT)")
    db.close()
    with pytest.raises(RuntimeError, match="another application"):
        migrate(path)
    with sqlite3.connect(path) as db:
        assert db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table'"
        ).fetchall() == [("original",)]


def test_invite_and_reset_links_verified_once(setup, monkeypatch):
    from app import links

    client, path = setup
    sent = []
    monkeypatch.setattr(
        links,
        "mail_settings",
        lambda: ("https://console.invalid", "mail.invalid", "ops@example.test"),
    )
    monkeypatch.setattr(
        links,
        "deliver",
        lambda path, settings, email, token, purpose: sent.append(
            (email, token, purpose)
        ),
    )
    token = login(client, "red")
    assert (
        client.post(
            "/api/users/invite",
            json={"email": "new@example.test", "role": "viewer"},
            headers={"X-CSRF-Token": token},
        ).status_code
        == 202
    )
    link = sent[-1][1]
    assert (
        client.post(
            "/api/password/redeem", json={"token": link, "password": PWD}
        ).status_code
        == 204
    )
    assert (
        client.post(
            "/api/password/redeem", json={"token": link, "password": PWD}
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/login", json={"email": "new@example.test", "password": PWD}
        ).json()["user"]["tenant"]
        == "red"
    )
    assert (
        client.post(
            "/api/password/forgot", json={"email": "new@example.test"}
        ).status_code
        == 202
    )
    assert (
        client.post(
            "/api/password/redeem", json={"token": sent[-1][1], "password": PWD + "2"}
        ).status_code
        == 204
    )
    assert client.get("/api/session").status_code == 401


def test_operations_and_reports_ignore_other_tenants(setup):
    client, path = setup
    with connect(path) as db:
        db.execute(
            "INSERT INTO collector_state(tenant_id,source) VALUES('red','red-sensor')"
        )
        db.execute(
            "INSERT INTO collector_state(tenant_id,source) VALUES('blue','blue-sensor')"
        )
    login(client, "blue")
    assert [
        c["source"] for c in client.get("/api/operations").json()["collectors"]
    ] == ["blue-sensor"]
    result = client.get("/api/reports").json()
    assert result["total"] == 1 and result["items"][0]["caseId"] == "blue"
    assert client.get("/api/reports?q=Incident%20red").json()["total"] == 0


def test_body_limit_and_login_origin(setup):
    client, _ = setup
    assert client.post("/api/login", content=b"X" * 65537).status_code == 413
    assert (
        client.post(
            "/api/login",
            headers={"Origin": "https://foreign.example"},
            json={"email": "red@example.test", "password": PWD},
        ).status_code
        == 403
    )

def test_attack_mapping_requires_evidence_in_the_current_tenant(setup):
    client, path = setup
    with connect(path) as db:
        db.execute("INSERT INTO evidence_techniques VALUES ('red','source-1','T1078')")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO evidence_techniques VALUES ('blue','source-1','T9999')")
    login(client, "blue")
    assert client.get("/api/cases/blue").json()["techniques"] == []
    assert client.get("/api/cases/red").status_code == 404
    login(client, "red")
    mapping = client.get("/api/cases/red").json()["techniques"]
    assert mapping == [{
        "id":"T1078","name":"Valid Accounts","url":"https://attack.mitre.org/techniques/T1078","evidenceId":"source-1"
    }]

def test_inventory_returns_only_tenant_safe_bindings_and_audited_role_ids(setup, tmp_path, monkeypatch):
    import json
    import runpy
    from pathlib import Path

    client, path = setup
    now = int(time.time())
    config = tmp_path / "matcher.json"
    token_file = tmp_path / "agent-token"
    token_file.write_text("t" * 40)
    config.write_text(json.dumps({
        "red": {"roles": ["assistant"], "tokenFile": "do-not-reveal"},
        "blue": {
            "roles": ["intel"],
            "model": "provider/generic-model:latest",
            "tokenFile": str(token_file),
            "endpoint": "https://private.example.test/secret",
        },
    }))
    monkeypatch.setenv("SOC_RESEARCH_AGENTS_FILE", str(config))
    with connect(path) as db:
        db.executemany("INSERT INTO runtime_publication VALUES (?,?)",[("worker",now),("notifier",now)])
        db.execute("INSERT INTO worker_inventory VALUES ('red',3,1,2,1,1,0,'dry_run')")
        db.execute("INSERT INTO channel_inventory VALUES ('red','slack')")
    assert client.get("/api/inventory").status_code == 401
    login(client, "blue")
    response = client.get("/api/inventory")
    assert "do-not-reveal" not in response.text and "https://" not in response.text
    states = {a["id"]:a["state"] for a in response.json()["agents"]}
    assert states["triage"] == "unconfigured" and "remediation" not in states
    assert states["intel"] == "model_selected" and states["assistant"] == "local_evidence_only"
    registry = Path(__file__).resolve().parents[2]/"ai-agents"/"registry.py"
    assert set(states) == {r.key for r in runpy.run_path(str(registry))["ROLES"]}
    assert response.json()["connectors"][0]["bindings"] == 0
    login(client, "red")
    snapshot = client.get("/api/inventory").json()
    assert snapshot["connectors"][0]["bindings"] == 3
    assert snapshot["policy"]["localSessionRevocation"] == "dry_run"
    with connect(path) as db:
        db.execute("UPDATE runtime_publication SET published_at=?", (now-600,))
    stale = client.get("/api/inventory").json()
    assert stale["policy"]["localSessionRevocation"] == "unreported"
    assert stale["connectors"][0]["bindings"] is None


def test_inventory_supports_env_only_research_policy(setup, tmp_path, monkeypatch):
    client, _ = setup
    monkeypatch.delenv("SOC_RESEARCH_AGENTS_FILE", raising=False)
    monkeypatch.delenv("SOC_AGENT_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SOC_AI_MODEL", "provider/generic-model:latest")
    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 40)
    monkeypatch.setenv("SOC_RESEARCH_ROLES", "")
    login(client, "blue")
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["assistant"] == "model_selected"
    assert states["intel"] == "model_selected"
    monkeypatch.setenv("SOC_RESEARCH_ROLES", "assistant")
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["assistant"] == "model_selected"
    assert states["intel"] == "local_evidence_only"

    token_file = tmp_path / "token"
    token_file.write_text("t" * 40)
    monkeypatch.setenv("SOC_AGENT_TOKEN_FILE", str(token_file))
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["assistant"] == "configuration_unavailable"
    assert states["intel"] == "configuration_unavailable"

    monkeypatch.delenv("SOC_AGENT_TOKEN_FILE", raising=False)
    monkeypatch.setenv("SOC_AGENT_TOKEN", "too-short")
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["assistant"] == "configuration_unavailable"

    monkeypatch.setenv("SOC_AGENT_TOKEN", "s" * 40)
    monkeypatch.setenv("SOC_AI_MODEL", "bad model!")
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["assistant"] == "configuration_unavailable"

    monkeypatch.setenv("SOC_AI_MODEL", "provider/generic-model:latest")
    monkeypatch.setenv("SOC_AGENT_ORIGIN", "http://remote.example")
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["assistant"] == "configuration_unavailable"


def test_cases_and_case_detail_redact_secrets(setup):
    client, path = setup
    secret = "nvapi-testKeyValue1234567890abcd"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    bearer = "Bearer secretToken123456"
    with connect(path) as db:
        db.execute(
            "UPDATE cases SET title=?, entity=?, source=?, summary=? WHERE tenant_id='blue' AND id='blue'",
            (f"Alert {secret}", f"host-{aws_key}", f"sensor-{bearer}", f"Summary {secret}"),
        )
        db.execute(
            "UPDATE evidence SET source=?, detail=? WHERE tenant_id='blue' AND id='source-1'",
            (f"src {bearer}", f"Detail {aws_key}"),
        )
        db.execute(
            "INSERT INTO events(tenant_id, case_id, kind, message, created_at) VALUES (?,?,?,?,?)",
            ("blue", "blue", "note", f"Event {secret}", 102),
        )
        db.execute(
            "UPDATE reports SET title=?, summary=? WHERE tenant_id='blue' AND id='report-1'",
            (f"Report {aws_key}", f"Body {bearer}"),
        )
    login(client, "blue")
    list_res = client.get("/api/cases")
    assert list_res.status_code == 200
    list_text = list_res.text
    for leaked in (secret, aws_key, bearer):
        assert leaked not in list_text

    detail_res = client.get("/api/cases/blue")
    assert detail_res.status_code == 200
    detail_text = detail_res.text
    for leaked in (secret, aws_key, bearer):
        assert leaked not in detail_text
    payload = detail_res.json()
    assert payload["case"]["title"] == "Alert [redacted]"
    assert payload["evidence"][0]["summary"] == "Detail [redacted]"
    assert payload["timeline"][0]["summary"] == "Event [redacted]"
    assert payload["reports"][0]["summary"] == "Body [redacted]"


def test_inventory_validates_research_agents_file(setup, tmp_path, monkeypatch):
    import json

    client, _ = setup
    login(client, "blue")
    token_file = tmp_path / "token"
    token_file.write_text("t" * 40)
    config = tmp_path / "agents.json"
    monkeypatch.setenv("SOC_RESEARCH_AGENTS_FILE", str(config))

    config.write_text(json.dumps({"blue": {"roles": ["intel"], "model": "bad model!", "tokenFile": str(token_file)}}))
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["intel"] == "configuration_unavailable"

    config.write_text(json.dumps({"blue": {"roles": ["intel"], "model": "provider/generic-model:latest", "tokenFile": str(tmp_path / "missing")}}))
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["intel"] == "configuration_unavailable"

    config.write_text(json.dumps({"blue": {"roles": "intel", "model": "provider/generic-model:latest", "tokenFile": str(token_file)}}))
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["intel"] == "configuration_unavailable"

    config.write_text(json.dumps({"blue": {"roles": ["intel"], "model": "provider/generic-model:latest", "tokenFile": str(token_file)}}))
    monkeypatch.setenv("SOC_AGENT_ORIGIN", "http://remote.example")
    states = {a["id"]: a["state"] for a in client.get("/api/inventory").json()["agents"]}
    assert states["intel"] == "configuration_unavailable"


def test_operations_and_reports_redact_secrets(setup):
    client, path = setup
    secret = "nvapi-testKeyValue1234567890abcd"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    bearer = "Bearer secretToken123456"
    with connect(path) as db:
        db.execute(
            "INSERT INTO collector_state(tenant_id, source, cursor, last_success, last_error, failures, next_at) VALUES (?,?,?,?,?,?,?)",
            ("blue", "siem", "1", 100, f"Auth failed: {secret}", 1, 200),
        )
        db.execute(
            "INSERT INTO model_usage(tenant_id, case_id, stage, model, input_tokens, output_tokens, created_at) VALUES (?,?,?,?,?,?,?)",
            ("blue", "blue", "triage", f"model-{bearer}", 10, 5, 100),
        )
        db.execute(
            "UPDATE cases SET title=? WHERE tenant_id='blue' AND id='blue'",
            (f"Case {secret}",),
        )
        db.execute(
            "UPDATE reports SET title=?, summary=? WHERE tenant_id='blue' AND id='report-1'",
            (f"Report {aws_key}", f"Summary {secret} {bearer}"),
        )
    login(client, "blue")

    ops_res = client.get("/api/operations")
    assert ops_res.status_code == 200
    for leaked in (secret, aws_key, bearer):
        assert leaked not in ops_res.text
    ops = ops_res.json()
    assert ops["collectors"][0]["lastError"] == "Auth failed: [redacted]"
    assert ops["models"][0]["model"] == "model-[redacted]"

    rep_res = client.get("/api/reports")
    assert rep_res.status_code == 200
    for leaked in (secret, aws_key, bearer):
        assert leaked not in rep_res.text
    rep = rep_res.json()["items"][0]
    assert rep["caseTitle"] == "Case [redacted]"
    assert rep["title"] == "Report [redacted]"
    assert rep["summary"] == "Summary [redacted] [redacted]"


def test_user_suspension_rbac_and_password_validation(setup):
    client, path = setup
    with connect(path) as db:
        auth.create_user(db, "red", "red-viewer@example.test", PWD, "viewer")
        auth.create_user(db, "red", "platform@example.test", PWD, "super_admin")
        users_by_email = {
            r["email"]: r["id"]
            for r in db.execute("SELECT id, email FROM users").fetchall()
        }

    blue_csrf = login(client, "blue")
    assert client.get("/api/users").status_code == 403
    assert (
        client.patch(
            f"/api/users/{users_by_email['blue@example.test']}/active",
            json={"active": False},
            headers={"X-CSRF-Token": blue_csrf},
        ).status_code
        == 403
    )

    red_csrf = login(client, "red")
    red_users = client.get("/api/users").json()["items"]
    assert {u["email"] for u in red_users} == {
        "red@example.test",
        "red-viewer@example.test",
        "platform@example.test",
    }
    assert (
        client.patch(
            f"/api/users/{users_by_email['red@example.test']}/active",
            json={"active": False},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/users/{users_by_email['blue@example.test']}/active",
            json={"active": False},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/users/{users_by_email['platform@example.test']}/active",
            json={"active": False},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 403
    )

    target_id = users_by_email["red-viewer@example.test"]
    viewer_client = TestClient(create_app(path, False))
    assert (
        viewer_client.post(
            "/api/login", json={"email": "red-viewer@example.test", "password": PWD}
        ).status_code
        == 200
    )
    assert viewer_client.get("/api/session").status_code == 200
    assert (
        client.patch(
            f"/api/users/{target_id}/active",
            json={"active": False},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 204
    )
    assert viewer_client.get("/api/session").status_code == 401
    assert (
        viewer_client.post(
            "/api/login", json={"email": "red-viewer@example.test", "password": PWD}
        ).status_code
        == 401
    )

    assert (
        client.patch(
            f"/api/users/{target_id}/active",
            json={"active": True},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 204
    )
    assert (
        viewer_client.post(
            "/api/login", json={"email": "red-viewer@example.test", "password": PWD}
        ).status_code
        == 200
    )

    assert (
        client.post(
            "/api/account/password",
            json={"currentPassword": "wrong", "newPassword": PWD + "-new"},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/account/password",
            json={"currentPassword": PWD, "newPassword": "short"},
            headers={"X-CSRF-Token": red_csrf},
        ).status_code
        == 422
    )

    actions = [item["action"] for item in client.get("/api/account/history").json()["items"]]
    assert f"suspended:{target_id}" in actions
    viewer_actions = [
        item["action"] for item in viewer_client.get("/api/account/history").json()["items"]
    ]
    assert f"suspended:{target_id}" not in viewer_actions


def test_cases_filtering_pagination_overview_and_report_pdf_lookup(setup):
    client, path = setup
    with connect(path) as db:
        db.execute(
            "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("blue", "blue-2", "Critical escalation", "critical", "escalated", "true_positive", "Escalated", "db-1", "edr", 200, 205, None),
        )
        db.execute(
            "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            ("blue", "blue-3", "Closed false positive", "low", "closed", "benign_positive", "Closed", "ws-1", "edr", 150, 160, 160),
        )
    login(client, "blue")

    overview = client.get("/api/overview").json()
    assert overview["total"] == 3
    assert overview["open"] == 2
    assert overview["closed"] == 1
    assert overview["critical"] == 1
    assert overview["escalated"] == 1
    assert overview["severity"] == {"low": 1, "medium": 1, "high": 0, "critical": 1}

    assert [c["id"] for c in client.get("/api/cases?severity=critical").json()["items"]] == ["blue-2"]
    assert [c["id"] for c in client.get("/api/cases?status=closed").json()["items"]] == ["blue-3"]
    assert [c["id"] for c in client.get("/api/cases?q=db-1").json()["items"]] == ["blue-2"]
    page = client.get("/api/cases?limit=1&offset=1").json()
    assert page["total"] == 3 and len(page["items"]) == 1 and page["items"][0]["id"] == "blue-3"

    assert client.get("/api/cases/blue/reports/report-1.pdf").content.startswith(b"%PDF-")
    assert client.get("/api/cases/blue/reports/nonexistent.pdf").status_code == 404


def test_internal_metrics_auth_and_gauges(setup, tmp_path, monkeypatch):
    client, path = setup
    monkeypatch.delenv("SOC_METRICS_TOKEN_FILE", raising=False)
    assert client.get("/internal/metrics").status_code == 404

    token_file = tmp_path / "metrics.token"
    token_file.write_text("short")
    monkeypatch.setenv("SOC_METRICS_TOKEN_FILE", str(token_file))
    assert client.get("/internal/metrics", headers={"Authorization": "Bearer short"}).status_code == 403

    secret = "m" * 40
    token_file.write_text(secret)
    assert client.get("/internal/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 403

    with connect(path) as db:
        db.execute("INSERT INTO collector_state(tenant_id, source, failures) VALUES ('blue', 'siem', 2)")
    res = client.get("/internal/metrics", headers={"Authorization": f"Bearer {secret}"})
    assert res.status_code == 200
    assert "soc_collector_errors 1" in res.text
    assert "soc_investigation_dead_jobs 0" in res.text
    assert "soc_investigation_recovery_exhausted_24h 0" in res.text and "soc_model_tokens_24h 0" in res.text


def test_cross_site_guard_chunked_limit_and_case_stream(setup, monkeypatch):
    import asyncio
    import app.main as main_mod
    from app.limits import RequestSizeLimit

    async def fast_sleep(_):
        return None

    monkeypatch.setattr(main_mod.asyncio, "sleep", fast_sleep)

    client, path = setup
    assert client.get("/api/cases/blue/stream").status_code == 401

    csrf = login(client, "blue")
    assert (
        client.post(
            "/api/logout",
            headers={"X-CSRF-Token": csrf, "Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )
    assert client.get("/api/cases/red/stream").status_code == 404

    with client.stream("GET", "/api/cases/blue/stream") as stream:
        assert stream.status_code == 200
        lines = []
        for line in stream.iter_lines():
            lines.append(line)
            if line.startswith("data: "):
                break
        assert "event: update" in lines

    async def run_limit(req_path, chunks):
        sent = []
        idx = 0

        async def ok_app(_scope, receive, send):
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.end", "body": b""})

        async def receive():
            nonlocal idx
            chunk = chunks[idx]
            idx += 1
            return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}

        async def send(msg):
            sent.append(msg)

        await RequestSizeLimit(ok_app)(
            {"type": "http", "method": "POST", "path": req_path}, receive, send
        )
        return sent[0]["status"]

    assert asyncio.run(run_limit("/api/login", [b"x" * 40000, b"y" * 30000])) == 413
    assert asyncio.run(run_limit("/api/integrations/vapi/call", [b"x" * 70000])) == 200
    assert asyncio.run(run_limit("/api/ingest", [b"x" * 100000])) == 200
    assert asyncio.run(run_limit("/api/ingest", [b"x" * (512 * 1024 + 1)])) == 413
