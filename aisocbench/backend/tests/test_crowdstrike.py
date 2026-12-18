import json
import time

import pytest
from fastapi.testclient import TestClient

from app import auth, ciso
from app.crowdstrike import health
from app.db import connect
from app.main import create_app

PWD = "temporary-test-passphrase-only"


def report(api_ok=True, mcp=None, last_error=None):
    return {"api": {"reachable": api_ok, "api": {"lastSuccessAt": "2026-12-10T08:00:00Z", "lastErrorAt": last_error},
                    "eventStream": {"enabled": False}},
            "mcp": mcp or {"enabled": False}}


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "d.db"
    with TestClient(create_app(path, False)) as c:
        now = int(time.time())
        with connect(path) as db:
            auth.create_user(db, "red", "admin@red.test", PWD, "tenant_admin")
            auth.create_user(db, "red", "viewer@red.test", PWD, "viewer")
            auth.create_user(db, "blue", "a@blue.test", PWD, "tenant_admin")
            db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES ('red','c1','LSASS','critical','escalated','inconclusive','s','FIN-WS-042',"
                       "'crowdstrike',?,?,NULL)", (now - 60, now - 60))
            db.execute("INSERT INTO alert_receipts VALUES ('red','crowdstrike','cid:ind:1','c1','51234',?)", (now - 120,))
            db.execute("INSERT INTO evidence VALUES ('red','e1','c1','crowdstrike-mcp','falcon_host','Falcon host record',?)", (now,))
            db.execute("INSERT INTO integration_status VALUES ('red','crowdstrike',?,?)", (json.dumps(report()), now))
            db.execute("INSERT INTO runtime_publication VALUES ('worker',?)", (now,))
        c.path = path
        yield c


def login(c, email):
    res = c.post("/api/login", json={"email": email, "password": PWD})
    assert res.status_code == 200
    return res.json()["csrfToken"]


def test_health_rules():
    assert health(report(), None) == "healthy"
    assert health(report(api_ok=False), None) == "down"
    assert health(report(last_error="2026-12-10T09:00:00Z"), None) == "degraded"
    assert health(report(), {"failures": 2}) == "degraded"
    tools = [{"name": "falcon_search_hosts", "state": "missing"}]
    assert health(report(mcp={"enabled": True, "reachable": True, "tools": tools}), None) == "degraded"


def test_status_counts_and_tenant_isolation(client):
    login(client, "viewer@red.test")
    s = client.get("/api/integrations/crowdstrike").json()
    assert s["state"] == "healthy"
    assert s["alerts"]["total"] == 1 and s["alerts"]["openCases"] == 1 and s["alerts"]["casesWithFalconContext"] == 1
    login(client, "a@blue.test")
    other = client.get("/api/integrations/crowdstrike").json()
    assert other["state"] == "not_configured" and other["alerts"]["total"] == 0


def test_connection_test_requires_admin_csrf_and_is_audited(client):
    csrf = login(client, "viewer@red.test")
    assert client.post("/api/integrations/crowdstrike/test", headers={"X-CSRF-Token": csrf}).status_code == 403
    csrf = login(client, "admin@red.test")
    assert client.post("/api/integrations/crowdstrike/test").status_code == 403  # no CSRF token
    res = client.post("/api/integrations/crowdstrike/test", headers={"X-CSRF-Token": csrf})
    assert res.status_code == 202
    test_id = res.json()["id"]
    again = client.post("/api/integrations/crowdstrike/test", headers={"X-CSRF-Token": csrf}).json()["id"]
    assert again == test_id, "a pending test is reused instead of queueing another"
    assert client.get(f"/api/integrations/crowdstrike/test/{test_id}").json()["state"] == "pending"
    with connect(client.path) as db:
        db.execute("UPDATE integration_tests SET completed_at=1,ok=1,result=? WHERE id=?",
                   (json.dumps({"api": {"probe": {"ok": True}}}), test_id))
        assert db.execute("SELECT count(*) FROM access_log WHERE action='crowdstrike_connection_test'").fetchone()[0] == 1
    done = client.get(f"/api/integrations/crowdstrike/test/{test_id}").json()
    assert done["state"] == "done" and done["ok"] is True
    login(client, "a@blue.test")
    assert client.get(f"/api/integrations/crowdstrike/test/{test_id}").status_code == 404


def test_connection_test_needs_running_worker(client):
    with connect(client.path) as db:
        db.execute("DELETE FROM runtime_publication")
    csrf = login(client, "admin@red.test")
    assert client.post("/api/integrations/crowdstrike/test", headers={"X-CSRF-Token": csrf}).status_code == 409


def test_ciso_overview_includes_crowdstrike_coverage(client):
    with connect(client.path) as db:
        cs = ciso.overview(db, "red", 7)["crowdstrike"]
        assert cs == {"alerts": 1, "cases": 1, "highOrCritical": 1, "casesWithFalconContext": 1, "state": "healthy"}
        assert ciso.overview(db, "blue", 7)["crowdstrike"] is None
