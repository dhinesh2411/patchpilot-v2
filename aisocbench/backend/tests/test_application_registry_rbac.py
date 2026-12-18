import time

from fastapi.testclient import TestClient

from app import auth
from app.db import connect
from app.main import create_app

PWD = "temporary-test-passphrase-only"
ALL_CONSOLE_ROLES = (
    "super_admin",
    "tenant_admin",
    "soc_manager",
    "soc_analyst",
    "threat_hunter",
    "intelligence_analyst",
    "security_engineer",
    "viewer",
)
EXPECTED_APP_IDS = ["beh", "chaos-game", "upg", "chaos-game-gitlab"]


def _login(client: TestClient, email: str) -> str:
    res = client.post("/api/login", json={"email": email, "password": PWD})
    assert res.status_code == 200
    return res.json()["csrfToken"]


def test_applications_enforces_four_endpoints_enriches_counts_and_allows_all_read_roles(tmp_path):
    path = tmp_path / "apps.db"
    now = int(time.time())
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            for idx, role in enumerate(ALL_CONSOLE_ROLES):
                auth.create_user(db, "acme", f"u{idx}@acme.test", PWD, role)
            # Inject stale/unapproved endpoint and legacy BEH name to verify self-healing prune/upsert.
            db.execute(
                """INSERT INTO application_assets
                   (tenant_id, application_id, name, cloud_provider, criticality, environment,
                    authorized_agent_ids, authorized_host_groups, host_identifiers,
                    aws_account_ids, azure_subscription_ids, cloud_resource_ids,
                    authorized_log_connectors, created_at, updated_at)
                   VALUES ('acme', 'clashgame', 'Clash Game', 'aws', 'high', 'production',
                           '[]', '[]', '[]', '[]', '[]', '[]', '["clashgame"]', ?, ?)""",
                (now, now),
            )
            db.execute(
                """INSERT INTO application_assets
                   (tenant_id, application_id, name, cloud_provider, criticality, environment,
                    authorized_agent_ids, authorized_host_groups, host_identifiers,
                    aws_account_ids, azure_subscription_ids, cloud_resource_ids,
                    authorized_log_connectors, created_at, updated_at)
                   VALUES ('acme', 'beh', 'BEH', 'multi', 'critical', 'production',
                           '[]', '[]', '[]', '[]', '[]', '[]', '["crowdstrike"]', ?, ?)""",
                (now, now),
            )
            db.execute(
                """INSERT INTO cases
                   (tenant_id, id, title, severity, status, verdict, summary, entity, source,
                    created_at, updated_at, closed_at, application_id)
                   VALUES ('acme', 'c-beh-open', 'Open BEH case', 'high', 'investigating', 'inconclusive',
                           'summary', 'beh-host-1', 'crowdstrike', ?, ?, NULL, 'beh')""",
                (now, now),
            )
            db.execute(
                """INSERT INTO cases
                   (tenant_id, id, title, severity, status, verdict, summary, entity, source,
                    created_at, updated_at, closed_at, application_id)
                   VALUES ('acme', 'c-beh-closed', 'Closed BEH case', 'low', 'closed', 'benign_positive',
                           'summary', 'beh-host-1', 'crowdstrike', ?, ?, ?, 'beh')""",
                (now, now, now),
            )
            db.execute(
                """INSERT INTO ingested_events
                   (tenant_id, id, application_id, source_type, source, raw, ingested_at, observed_at)
                   VALUES ('acme', 'ev-upg-1', 'upg', 'cloud', 'upg-collector', '{}', ?, ?)""",
                (now, now),
            )

        for idx, role in enumerate(ALL_CONSOLE_ROLES):
            csrf = _login(client, f"u{idx}@acme.test")
            res = client.get("/api/applications")
            assert res.status_code == 200, f"GET /api/applications failed for {role}"
            items = res.json()["items"]
            assert [item["applicationId"] for item in items] == EXPECTED_APP_IDS
            by_id = {item["applicationId"]: item for item in items}
            assert by_id["beh"]["name"] == "BEH from CrowdStrike"
            assert by_id["beh"]["openCases"] == 1
            assert by_id["beh"]["totalCases"] == 2
            assert by_id["upg"]["ingestedEvents"] == 1
            assert by_id["upg"]["connectorState"] == "healthy"
            assert by_id["chaos-game"]["name"] == "Chaos Game"
            assert by_id["chaos-game-gitlab"]["name"] == "GitLab Server for Chaos Game"
            assert by_id["chaos-game-gitlab"]["cloudProvider"] == "on-prem"

            single = client.get("/api/applications/chaos-game-gitlab")
            assert single.status_code == 200
            assert single.json()["authorizedLogConnectors"] == ["gitlab"]
            assert client.get("/api/applications/clashgame").status_code == 404
            assert client.get("/api/applications/clashgame/quarantine").status_code == 404

            # Write RBAC: only super_admin and tenant_admin may PUT; unsupported IDs return 404 for admins
            put_clash = client.put(
                "/api/applications/clashgame",
                headers={"X-CSRF-Token": csrf},
                json={"name": "Clash Game", "cloud_provider": "aws", "criticality": "high", "environment": "production"},
            )
            if role in ("super_admin", "tenant_admin"):
                assert put_clash.status_code == 404
            else:
                assert put_clash.status_code == 403

        # Admin update succeeds for supported endpoint
        admin_csrf = _login(client, "u1@acme.test")
        updated = client.put(
            "/api/applications/beh",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "name": "BEH from CrowdStrike",
                "cloud_provider": "multi",
                "criticality": "critical",
                "environment": "production",
                "business_owner": "secops@acme.test",
                "authorized_log_connectors": ["crowdstrike"],
                "max_alerts_per_hour": 50,
            },
        )
        assert updated.status_code == 200
        assert updated.json()["businessOwner"] == "secops@acme.test"
        assert updated.json()["maxAlertsPerHour"] == 50


def test_detection_engineering_get_endpoints_allow_all_console_roles_and_workflow_strips_scenarios(tmp_path):
    path = tmp_path / "det.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            for idx, role in enumerate(ALL_CONSOLE_ROLES):
                auth.create_user(db, "acme", f"d{idx}@acme.test", PWD, role)

        for idx, role in enumerate(ALL_CONSOLE_ROLES):
            _login(client, f"d{idx}@acme.test")
            for endpoint in (
                "/api/detection/opportunities",
                "/api/detection/candidates",
                "/api/detection/deployments",
                "/api/detection/hunts",
                "/api/detection/risk",
            ):
                res = client.get(endpoint)
                assert res.status_code == 200, f"{endpoint} failed for {role}"
                assert res.json()["items"] == []

            ov = client.get("/api/workflow/overview")
            assert ov.status_code == 200
            assert ov.json()["scenarios"] == []


def test_push_ingest_enforces_strict_4_endpoint_scope_and_counts_alert_receipts(tmp_path, monkeypatch):
    monkeypatch.setenv("STRICT_APPLICATION_SCOPE", "true")
    monkeypatch.setenv("QUARANTINE_UNMAPPED_ALERTS", "true")
    path = tmp_path / "scope_ingest.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "admin@acme.test", PWD, "tenant_admin")
        csrf = _login(client, "admin@acme.test")
        # Bootstrap the 4 supported endpoints for tenant acme
        assert client.get("/api/applications").status_code == 200
        # Add an explicit host identifier for BEH
        put_beh = client.put(
            "/api/applications/beh",
            headers={"X-CSRF-Token": csrf},
            json={
                "name": "BEH from CrowdStrike",
                "cloud_provider": "multi",
                "criticality": "critical",
                "environment": "production",
                "host_identifiers": ["beh-app-01"],
                "authorized_log_connectors": ["crowdstrike"],
            },
        )
        assert put_beh.status_code == 200

        # Ingest 1 BEH event (matching host_identifier), 1 GitLab event (matching connector), and 1 unrelated event
        res = client.post(
            "/api/ingest",
            headers={"X-CSRF-Token": csrf},
            json={
                "events": [
                    {
                        "id": "beh-ev-1",
                        "sourceType": "website",
                        "source": "crowdstrike",
                        "entity": "beh-app-01.prod",
                        "message": "GET /login?q=' UNION SELECT 1--",
                    },
                    {
                        "id": "gitlab-ev-1",
                        "sourceType": "auth",
                        "source": "gitlab",
                        "entity": "runner-01",
                        "message": "Accepted publickey for git",
                    },
                    {
                        "id": "unrelated-ev-1",
                        "sourceType": "server",
                        "source": "crowdstrike",
                        "entity": "unrelated-host.othercorp.internal",
                        "message": "Normal syslog line",
                    },
                ]
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["ingested"] == 2
        assert body["quarantined"] == 1
        assert body["promoted"] == 1

        # Verify application_id on ingested_events, cases, and quarantine entry
        with connect(path) as db:
            ev_apps = sorted(
                r["application_id"]
                for r in db.execute("SELECT application_id FROM ingested_events WHERE tenant_id='acme'").fetchall()
            )
            assert ev_apps == ["beh", "chaos-game-gitlab"]
            case_row = db.execute("SELECT id, application_id FROM cases WHERE tenant_id='acme'").fetchone()
            assert case_row["application_id"] == "beh"
            q_rows = db.execute("SELECT raw_entity, reason FROM alert_quarantine WHERE tenant_id='acme'").fetchall()
            assert len(q_rows) == 1
            assert q_rows[0]["raw_entity"] == "unrelated-host.othercorp.internal"
            assert q_rows[0]["reason"] == "unmapped_application"
            # Add a polled CrowdStrike alert_receipt linked to BEH case and verify /api/applications counts it
            db.execute(
                "INSERT INTO alert_receipts (tenant_id, source, external_id, case_id, rule, observed_at) VALUES ('acme', 'crowdstrike', 'ext-beh-1', ?, 'r1', ?)",
                (case_row["id"], int(time.time())),
            )

        apps = {a["applicationId"]: a for a in client.get("/api/applications").json()["items"]}
        assert apps["beh"]["openCases"] == 1
        assert apps["beh"]["totalCases"] == 1
        assert apps["beh"]["ingestedEvents"] == 2  # 1 ingested_event + 1 polled alert_receipt
        assert apps["chaos-game-gitlab"]["ingestedEvents"] == 1
        assert apps["upg"]["ingestedEvents"] == 0


def test_push_ingest_multi_field_wildcard_cidr_and_match_all(tmp_path, monkeypatch):
    monkeypatch.setenv("STRICT_APPLICATION_SCOPE", "true")
    monkeypatch.setenv("QUARANTINE_UNMAPPED_ALERTS", "true")
    monkeypatch.setenv("ENDPOINT_KEYWORD_FALLBACK", "false")
    monkeypatch.setenv("BEH_TAGS", "FalconGroupingTags/app:beh*")
    monkeypatch.setenv("CHAOS_GAME_IPS", "10.20.4.0/24")
    monkeypatch.setenv("UPG_RULES", "AISOCBENCH-UPG-*")
    monkeypatch.setenv("CHAOS_GAME_GITLAB_HOSTS", "*.shared.corp")
    monkeypatch.setenv("CHAOS_GAME_GITLAB_SOURCE_PRODUCTS", "*gitlab*")
    monkeypatch.setenv("CHAOS_GAME_GITLAB_MATCH_ALL", "true")

    path = tmp_path / "wildcard_ingest.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "acme", "admin@acme.test", PWD, "tenant_admin")
        csrf = _login(client, "admin@acme.test")
        assert client.get("/api/applications").status_code == 200

        res = client.post(
            "/api/ingest",
            headers={"X-CSRF-Token": csrf},
            json={
                "events": [
                    {
                        "id": "w1",
                        "sourceType": "server",
                        "source": "crowdstrike",
                        "entity": "vm-01",
                        "tags": ["FalconGroupingTags/app:beh-prod"],
                        "message": "Sensor heartbeat",
                    },
                    {
                        "id": "w2",
                        "sourceType": "firewall",
                        "source": "crowdstrike",
                        "entity": "node-11",
                        "ip": "10.20.4.88",
                        "message": "Allowed egress flow",
                    },
                    {
                        "id": "w3",
                        "sourceType": "website",
                        "source": "crowdstrike",
                        "entity": "app-03",
                        "rule": "AISOCBENCH-UPG-T1190",
                        "message": "Normal request",
                    },
                    {
                        "id": "w4",
                        "sourceType": "auth",
                        "source": "crowdstrike",
                        "entity": "git01.shared.corp",
                        "sourceProducts": ["GitLab CE"],
                        "message": "SSH auth accepted",
                    },
                    {
                        "id": "w5",
                        "sourceType": "server",
                        "source": "crowdstrike",
                        "entity": "hr01.shared.corp",
                        "sourceProducts": ["Microsoft Windows"],
                        "message": "Should be quarantined because MATCH_ALL requires gitlab product",
                    },
                ]
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["ingested"] == 4
        assert body["quarantined"] == 1

        with connect(path) as db:
            got = sorted(
                (r["entity"], r["application_id"])
                for r in db.execute("SELECT entity, application_id FROM ingested_events WHERE tenant_id='acme'").fetchall()
            )
            assert got == [
                ("app-03", "upg"),
                ("git01.shared.corp", "chaos-game-gitlab"),
                ("node-11", "chaos-game"),
                ("vm-01", "beh"),
            ]
