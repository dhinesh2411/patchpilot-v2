import json
import time

import pytest
from fastapi.testclient import TestClient

from app import auth, ciso
from app.db import connect
from app.main import create_app

PWD = "temporary-test-passphrase-only"


def login(client, email):
    res = client.post("/api/login", json={"email": email, "password": PWD})
    assert res.status_code == 200
    return res.json()["csrfToken"]


def seed(db, tenant, now):
    created = now - 3600

    def case(cid, severity, status, verdict="inconclusive", closed=None):
        db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (tenant, cid, f"Case {cid}", severity, status, verdict, "summary", f"host-{cid}", "siem",
                    created, created + 10, closed))

    case("c1", "critical", "investigating")
    case("c2", "high", "escalated")
    case("c3", "low", "closed", "false_positive", created + 600)
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)", (tenant, "e1", "c1", "siem", "alert", "x", created))
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
               (tenant, "e3", "c3", "cmdb", "independent_verification", "Approved change", created))
    for tech in ("T1190", "T1003"):
        db.execute("INSERT INTO evidence_techniques VALUES (?,?,?)", (tenant, "e1", tech))
    db.execute("INSERT INTO alert_receipts VALUES (?,?,?,?,?,?)", (tenant, "siem", "a1", "c1", "r1", created - 120))
    db.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
               (tenant, "r1", "c1", "triage", "Triage", "s", "[]", created + 300))
    db.execute("INSERT INTO model_usage VALUES (?,?,?,?,?,?,?)", (tenant, "c1", "triage", "m", 10, 5, created + 300))
    db.execute("INSERT INTO collector_state VALUES (?,?,?,?,?,?,?)", (tenant, "siem", None, 0, 0, now - 60, None))
    for rid, status in (("rec1", "recommended"), ("rec2", "dismissed")):
        db.execute("""INSERT INTO defense_recommendations(tenant_id,id,case_id,category,priority,action_type,target,
                      rationale,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)""",
                   (tenant, rid, "c1", "network", "high", "review_access", "host-c1", "Lateral risk", status, created))


@pytest.fixture
def env(tmp_path):
    path = tmp_path / "ciso.db"
    with TestClient(create_app(path, False)) as client:
        with connect(path) as db:
            auth.create_user(db, "red", "admin@red.test", PWD, "tenant_admin")
            auth.create_user(db, "red", "viewer@red.test", PWD, "viewer")
            auth.create_user(db, "blue", "admin@blue.test", PWD, "tenant_admin")
        yield client, path


def test_requires_session(env):
    client, _ = env
    assert client.get("/api/ciso/overview").status_code == 401
    assert client.get("/api/ciso/risk-policy").status_code == 401


def test_empty_tenant_reports_insufficient_data_not_zero_risk(env):
    client, _ = env
    login(client, "admin@blue.test")
    body = client.get("/api/ciso/overview").json()
    assert body["risk"]["score"] is None
    assert body["risk"]["classification"] is None
    assert body["risk"]["coverage"] == 0
    assert all(not f["available"] for f in body["risk"]["factors"])
    kpis = {k["key"]: k for k in body["kpis"]}
    assert kpis["risk_score"]["status"] == "insufficient_data"
    assert kpis["mttd"]["status"] == "insufficient_data"
    assert kpis["posture_score"]["status"] == "not_measured"
    assert kpis["mttr"]["status"] == "not_measured"
    assert body["pulse"]["threat"] is None
    assert all(p["source"] == "coverage" for p in body["pulse"]["priorities"])
    assert body["freshness"]["latestDataAt"] is None


def test_risk_score_is_deterministic_partial_and_tenant_scoped(env):
    client, path = env
    now = int(time.time())
    with connect(path) as db:
        seed(db, "red", now)
    login(client, "admin@red.test")
    body = client.get("/api/ciso/overview?days=7").json()
    risk = body["risk"]
    factors = {f["key"]: f for f in risk["factors"]}
    assert factors["active_incidents"]["score"] == 60
    assert factors["threat_activity"]["score"] == 59.2
    assert factors["detection_gaps"]["score"] == 50
    assert [e["id"] for e in factors["detection_gaps"]["evidence"]] == ["T1003"]
    assert factors["open_findings"]["score"] == 12
    assert not factors["asset_exposure"]["available"] and not factors["control_gaps"]["available"]
    assert risk["score"] == 50.8 and risk["classification"] == "elevated"
    assert risk["coverage"] == 0.7 and risk["confidence"] == "medium" and risk["partial"]
    assert round(sum(f["contribution"] for f in risk["factors"] if f["available"]), 0) == round(risk["score"], 0)

    kpis = {k["key"]: k for k in body["kpis"]}
    assert kpis["active_critical"]["value"] == 1 and kpis["active_high"]["value"] == 1
    assert kpis["verified_benign"]["value"] == 1
    assert kpis["investigated"]["value"] == 1
    assert kpis["mttd"]["value"] == 120 and kpis["mtti"]["value"] == 300
    assert kpis["ai_coverage"]["value"] == pytest.approx(33.3)
    assert kpis["detection_coverage"]["value"] == 50
    assert kpis["source_health"]["value"] == 100
    assert kpis["confirmed_incidents"]["status"] == "not_measured"

    pulse = body["pulse"]
    assert pulse["threat"]["id"] == "c1" and pulse["threat"]["confirmed"] is False
    assert {t["id"] for t in pulse["threat"]["techniques"]} == {"T1190", "T1003"}
    assert pulse["exposure"]["count"] == 2
    assert pulse["priorities"][0]["id"] == "rec1"
    assert [p["source"] for p in pulse["priorities"]] == ["recommendation", "coverage", "coverage"]
    assert pulse["comparison"]["status"] == "no_history"

    client.post("/api/logout", headers={"X-CSRF-Token": login(client, "admin@red.test")})
    login(client, "admin@blue.test")
    blue = client.get("/api/ciso/overview").json()
    assert blue["risk"]["score"] is None and blue["pulse"]["threat"] is None


def test_comparison_uses_only_comparable_snapshots(env):
    client, path = env
    now = int(time.time())
    with connect(path) as db:
        seed(db, "red", now)
        risk = ciso.compute_risk(db, "red", now)
        old = now - 8 * 86400
        factors = [dict(f, contribution=(f["contribution"] - 5 if f["key"] == "active_incidents" else f["contribution"]))
                   for f in ciso._snapshot_factors(risk)]
        db.execute("INSERT INTO risk_snapshots VALUES (?,?,?,?,?,?,?,?,?)",
                   ("red", old // 3600, old, ciso.CALC_VERSION, 0, risk["score"] - 5, "elevated", 0.7,
                    json.dumps(factors)))
    login(client, "admin@red.test")
    comparison = client.get("/api/ciso/overview").json()["risk"]["comparison"]
    assert comparison["status"] == "comparable"
    assert comparison["delta"] == 5.0
    assert comparison["drivers"][0]["key"] == "active_incidents"
    assert comparison["drivers"][0]["direction"] == "increased"

    with connect(path) as db:
        db.execute("UPDATE risk_snapshots SET coverage=0.5, factors=? WHERE tenant_id='red' AND computed_at=?",
                   (json.dumps([dict(f, available=False) if f["key"] == "detection_gaps" else f for f in factors]),
                    old))
    comparison = client.get("/api/ciso/overview").json()["risk"]["comparison"]
    assert comparison["status"] == "not_comparable"

    history = client.get("/api/ciso/risk/history?days=30").json()["items"]
    assert len(history) == 2


def test_risk_policy_is_role_gated_validated_versioned_and_audited(env):
    client, path = env
    weights = {"active_incidents": 40, "threat_activity": 20, "asset_exposure": 10, "detection_gaps": 10,
               "open_findings": 10, "control_gaps": 10}
    csrf = login(client, "viewer@red.test")
    assert client.get("/api/ciso/risk-policy").json()["canEdit"] is False
    assert client.put("/api/ciso/risk-policy", headers={"X-CSRF-Token": csrf},
                      json={"weights": weights, "windowDays": 7}).status_code == 403
    client.post("/api/logout", headers={"X-CSRF-Token": csrf})

    csrf = login(client, "admin@red.test")
    policy = client.get("/api/ciso/risk-policy").json()
    assert policy["canEdit"] is True and policy["policy"]["default"] is True
    assert client.put("/api/ciso/risk-policy", json={"weights": weights, "windowDays": 7}).status_code == 403
    bad = dict(weights, active_incidents=50)
    assert client.put("/api/ciso/risk-policy", headers={"X-CSRF-Token": csrf},
                      json={"weights": bad, "windowDays": 7}).status_code == 422
    missing = {k: v for k, v in weights.items() if k != "control_gaps"}
    assert client.put("/api/ciso/risk-policy", headers={"X-CSRF-Token": csrf},
                      json={"weights": missing, "windowDays": 7}).status_code == 422
    assert client.put("/api/ciso/risk-policy", headers={"X-CSRF-Token": csrf},
                      json={"weights": weights, "windowDays": 0}).status_code == 422
    res = client.put("/api/ciso/risk-policy", headers={"X-CSRF-Token": csrf},
                     json={"weights": weights, "windowDays": 14})
    assert res.status_code == 200
    assert res.json()["policy"]["version"] == 1 and res.json()["policy"]["windowDays"] == 14
    assert client.get("/api/ciso/overview").json()["risk"]["policyVersion"] == 1
    with connect(path) as db:
        actions = [r[0] for r in db.execute("SELECT action FROM access_log WHERE tenant_id='red'")]
        assert "risk_policy_updated:v1" in actions
        assert db.execute("SELECT count(*) FROM risk_policies WHERE tenant_id='blue'").fetchone()[0] == 0


def test_rejects_unsupported_period(env):
    client, _ = env
    login(client, "admin@red.test")
    assert client.get("/api/ciso/overview?days=5").status_code == 422
    assert client.get("/api/ciso/risk/history?days=365").status_code == 422


def test_briefing_threats_tactics_and_summary_are_derived_from_records(env):
    client, path = env
    with connect(path) as db:
        seed(db, "red", int(time.time()))
    login(client, "viewer@red.test")
    body = client.get("/api/ciso/overview?days=7").json()
    assert [t["id"] for t in body["threats"]] == ["c1", "c2"]
    assert body["threats"][0]["techniques"][0]["id"] in {"T1003", "T1190"} and body["threats"][0]["age"] == "1h"
    tactics = {t["key"]: t for t in body["tactics"]["items"]}
    assert tactics["initial-access"]["cases"] == 1 and tactics["credential-access"]["techniques"] == ["T1003"]
    assert body["tactics"]["observed"] == 2 and tactics["impact"]["cases"] == 0
    summary = " ".join(body["summary"])
    assert "50.8" in summary and "Elevated" in summary
    assert "1 critical and 1 high-severity incidents are open" in summary
    assert "not measured" in summary
    login(client, "admin@blue.test")
    blue = client.get("/api/ciso/overview").json()
    assert blue["threats"] == [] and blue["tactics"]["observed"] == 0
    assert "not enough security data" in blue["summary"][0]


def test_ciso_pdf_report_is_tenant_scoped_validated_and_audited(env):
    client, path = env
    with connect(path) as db:
        seed(db, "red", int(time.time()))
    assert client.get("/api/ciso/report.pdf").status_code == 401
    login(client, "viewer@red.test")
    res = client.get("/api/ciso/report.pdf?days=30")
    assert res.status_code == 200 and res.headers["content-type"] == "application/pdf"
    assert res.content.startswith(b"%PDF") and len(res.content) > 3000
    assert "ciso-briefing-30d.pdf" in res.headers["content-disposition"]
    assert client.get("/api/ciso/report.pdf?days=3").status_code == 422
    login(client, "admin@blue.test")
    assert client.get("/api/ciso/report.pdf").status_code == 200
    with connect(path) as db:
        actions = [r[0] for r in db.execute("SELECT tenant_id||':'||action FROM access_log WHERE action LIKE "
                                            "'ciso_report_downloaded%' ORDER BY id")]
    assert actions == ["red:ciso_report_downloaded:30d", "blue:ciso_report_downloaded:7d"]
