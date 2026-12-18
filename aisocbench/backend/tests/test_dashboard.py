import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.dashboard import department_of, parse_range, rating, DEFAULT_DEPARTMENTS
from app.db import connect
from app.main import create_app

PWD = "temporary-test-passphrase-only"


def seed(db, tenant, now):
    def case(cid, sev, status, entity, source, age):
        db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (tenant, cid, f"Case {cid}", sev, status, "inconclusive", "s", entity, source,
                    now - age, now - age + 10, now if status == "closed" else None))

    case("c1", "critical", "escalated", "FIN-WS-042", "crowdstrike", 3600)          # last 24h
    case("c2", "high", "investigating", "HR-LT-008", "crowdstrike", 2 * 3600)      # last 24h
    case("c3", "medium", "escalated", "web-prd-03", "ingest", 30 * 3600)            # previous 24h
    case("c4", "low", "closed", "laptop-9", "ingest", 3 * 86400)
    case("c5", "high", "escalated", "FIN-DB-007", "crowdstrike", 40 * 3600)         # previous 24h
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)", (tenant, "e1", "c1", "crowdstrike", "alert", "x", now - 3600))
    db.execute("INSERT INTO evidence_techniques VALUES (?,?,?)", (tenant, "e1", "T1003.001"))
    db.execute("INSERT INTO alert_receipts VALUES (?,?,?,?,?,?)", (tenant, "crowdstrike", "a2", "c2", "SuspiciousLogon", now - 7300))


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "d.db"
    with TestClient(create_app(path, False)) as c:
        with connect(path) as db:
            auth.create_user(db, "red", "admin@red.test", PWD, "tenant_admin")
            auth.create_user(db, "red", "viewer@red.test", PWD, "viewer")
            auth.create_user(db, "blue", "a@blue.test", PWD, "tenant_admin")
            seed(db, "red", int(time.time()))
        c.path = path
        yield c


def login(c, email):
    res = c.post("/api/login", json={"email": email, "password": PWD})
    assert res.status_code == 200
    return res.json()["csrfToken"]


def test_helpers():
    assert rating(0) == 900 and rating(100) == 0 and rating(None) is None
    assert department_of("fin-ws-1", DEFAULT_DEPARTMENTS) == "Finance"
    assert department_of("x", DEFAULT_DEPARTMENTS) == "Unassigned"
    rules = [{"prefix": "F", "department": "F"}, {"prefix": "FIN", "department": "Finance"}]
    assert department_of("FIN-1", rules) == "Finance"  # longest prefix wins
    frm, to, lo, hi = parse_range(None, "2026-12-10")
    assert (to - frm).days == 6 and hi - lo == 7 * 86400


def test_dashboard_summary(client):
    assert client.get("/api/dashboard").status_code == 401
    login(client, "admin@red.test")
    d = client.get("/api/dashboard").json()
    assert d["refreshSeconds"] == 300 and d["rating"]["max"] == 900
    r = d["rating"]
    assert r["score"] == round((100 - r["riskScore"]) * 9) and r["band"] in ("poor", "fair", "good", "excellent")
    assert r["history"] and r["history"][-1]["score"] == r["score"]
    ind = d["indicators"]
    assert ind["high"]["count"] == 3 and ind["mid"]["count"] == 1 and ind["low"]["count"] == 0 and ind["total"] == 4
    assert ind["high"]["new24h"] == 2 and ind["high"]["previous"] == 1 and ind["high"]["changePct"] == 100.0
    assert ind["mid"]["new24h"] == 0 and ind["mid"]["previous"] == 1 and ind["mid"]["changePct"] == -100.0
    assert ind["low"]["changePct"] is None
    assert d["sources"][0] == {"key": "crowdstrike", "count": 3}
    deps = {x["key"]: x for x in d["departments"]}
    assert deps["Finance"]["count"] == 2 and deps["Finance"]["high"] == 2
    assert deps["Web Services"]["mid"] == 1 and deps["Unassigned"]["low"] == 1
    for bad in ("from=2026-01-01&to=2026-06-01", "from=2026-02-02&to=2026-02-01", "from=nope"):
        assert client.get("/api/dashboard?" + bad).status_code == 422


def test_dashboard_is_tenant_scoped(client):
    login(client, "a@blue.test")
    d = client.get("/api/dashboard").json()
    assert d["indicators"]["total"] == 0 and d["sources"] == [] and d["departments"] == []
    assert client.get("/api/risks").json()["total"] == 0


def test_risks_list_filters_facets_and_types(client):
    login(client, "admin@red.test")
    page = client.get("/api/risks").json()
    assert page["total"] == 5
    by = {i["id"]: i for i in page["items"]}
    assert by["c1"]["riskType"] == "Credential Access" and by["c1"]["indicator"] == "high"
    assert by["c2"]["riskType"] == "SuspiciousLogon" and by["c4"]["riskType"] == "Uncategorised"
    assert by["c1"]["department"] == "Finance" and by["c4"]["department"] == "Unassigned"
    f = client.get("/api/risks?department=Finance").json()
    assert {i["id"] for i in f["items"]} == {"c1", "c5"}
    # the department facet ignores its own filter, the others apply it
    assert {x["key"] for x in f["facets"]["departments"]} >= {"Finance", "Human Resources"}
    assert f["facets"]["indicators"] == [{"key": "high", "count": 2}]
    assert [i["id"] for i in client.get("/api/risks?q=t1003.001").json()["items"]] == ["c1"]
    assert client.get("/api/risks?indicator=mid").json()["total"] == 1
    assert client.get("/api/risks?source=ingest&indicator=low").json()["total"] == 1
    today = datetime.now(timezone.utc).date()
    assert client.get(f"/api/risks?from={today - timedelta(days=1)}&to={today}").json()["total"] >= 3
    assert client.get("/api/risks?indicator=extreme").status_code == 422
    assert client.get("/api/risks?limit=2&offset=4").json()["items"].__len__() == 1


def test_kpi_metrics_never_invent_values(client):
    login(client, "admin@red.test")
    items = {m["key"]: m for m in client.get("/api/kpis/metrics").json()}
    assert set(items) == {"intrusions", "security_intrusions", "vulnerabilities", "mttd", "mttr",
                          "access_management", "inventory_hardware", "inventory_software"}
    assert items["intrusions"]["value"] == 3 and items["intrusions"]["status"] == "measured"
    assert items["security_intrusions"]["value"] == 2
    for key in ("vulnerabilities", "mttr", "access_management", "inventory_hardware", "inventory_software"):
        assert items[key]["status"] == "not_measured" and items[key]["value"] is None and items[key]["method"]


def test_kpi_definitions_crud_validation_and_audit(client):
    csrf = login(client, "admin@red.test")
    first = client.get("/api/kpis/definitions").json()
    assert len(first["items"]) == 8 and first["version"] == 1
    h = {"X-CSRF-Token": csrf}
    assert client.post("/api/kpis/definitions", json={"metric": "mttd", "low": 1, "mid": 2, "high": 3}).status_code == 403
    assert client.post("/api/kpis/definitions", json={"metric": "nope", "low": 1, "mid": 2, "high": 3},
                       headers=h).status_code == 422
    assert client.post("/api/kpis/definitions", json={"metric": "mttd", "low": 3, "mid": 2, "high": 1},
                       headers=h).status_code == 422
    made = client.post("/api/kpis/definitions", json={"metric": "mttd", "label": "MTTD (SLA)", "low": 60, "mid": 120,
                                                      "high": 240}, headers=h)
    assert made.status_code == 201 and made.json()["item"]["position"] == 8
    items = client.get("/api/kpis/definitions").json()["items"]
    reordered = [dict(id=i["id"], metric=i["metric"], label=i["label"], enabled=not i["enabled"], low=i["low"],
                      mid=i["mid"], high=i["high"]) for i in reversed(items)]
    out = client.put("/api/kpis/definitions", json={"items": reordered}, headers=h).json()
    assert [i["id"] for i in out["items"]] == [i["id"] for i in reversed(items)]
    assert [i["position"] for i in out["items"]] == list(range(9))
    assert out["items"][0]["label"] == "MTTD (SLA)"
    kid = out["items"][0]["id"]
    assert client.delete(f"/api/kpis/definitions/{kid}", headers=h).status_code == 204
    assert client.delete(f"/api/kpis/definitions/{kid}", headers=h).status_code == 404
    assert len(client.get("/api/kpis/definitions").json()["items"]) == 8
    with connect(client.path) as db:
        actions = [r[0] for r in db.execute("SELECT action FROM access_log WHERE tenant_id='red'")]
    assert any(a.startswith("kpi_created:") for a in actions)
    assert any(a.startswith("kpi_definitions_replaced:") for a in actions)
    assert any(a.startswith("kpi_deleted:") for a in actions)


def test_viewer_cannot_write_settings(client):
    csrf = login(client, "viewer@red.test")
    h = {"X-CSRF-Token": csrf}
    assert client.post("/api/kpis/definitions", json={"metric": "mttd", "low": 1, "mid": 2, "high": 3},
                       headers=h).status_code == 403
    assert client.put("/api/settings/departments", json={"rules": []}, headers=h).status_code == 403


def test_department_rules_and_settings_summary(client):
    csrf = login(client, "admin@red.test")
    h = {"X-CSRF-Token": csrf}
    got = client.get("/api/settings/departments").json()
    assert got["default"] is True and {"prefix": "FIN", "department": "Finance"} in got["rules"]
    assert client.put("/api/settings/departments", json={"rules": [{"prefix": "fin", "department": "Treasury"}]}
                      ).status_code == 403
    assert client.put("/api/settings/departments", json={"rules": [{"prefix": "a b", "department": "x"}]},
                      headers=h).status_code == 422
    assert client.put("/api/settings/departments", json={"rules": [{"prefix": "FIN", "department": "a"},
                                                                   {"prefix": "fin", "department": "b"}]},
                      headers=h).status_code == 422
    saved = client.put("/api/settings/departments", json={"rules": [{"prefix": "fin", "department": "Treasury"}]},
                       headers=h).json()
    assert saved["version"] == 1 and saved["default"] is False
    deps = {x["key"] for x in client.get("/api/dashboard").json()["departments"]}
    assert "Treasury" in deps and "Finance" not in deps
    s = client.get("/api/settings/summary").json()
    assert s["account"] == {"role": "tenant_admin", "email": "admin@red.test"}
    assert s["riskLogic"]["policyVersion"] == 0 and s["kpis"]["count"] == 8
    assert isinstance(s["sources"]["configured"], bool) and isinstance(s["sources"]["items"], list)
    assert s["notifications"]["channels"] == []
    with connect(client.path) as db:
        assert db.execute("SELECT count(*) FROM access_log WHERE action='department_rules_updated:v1'").fetchone()[0] == 1
