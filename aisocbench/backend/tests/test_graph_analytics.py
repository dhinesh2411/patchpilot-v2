import json
import time

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.attack_graph import indicators
from app.db import connect
from app.main import create_app

PWD = "temporary-test-passphrase-only"


def seed(db, tenant, now):
    def case(cid, sev, entity, status="escalated"):
        db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (tenant, cid, f"Case {cid}", sev, status, "inconclusive", "s", entity, "crowdstrike",
                    now - 3600, now - 3500, None))

    case("c1", "critical", "FIN-WS-042")
    case("c2", "high", "FIN-DB-007")
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
               (tenant, "e1", "c1", "crowdstrike", "alert",
                "procdump.exe -ma lsass.exe; User: jdoe; beacon to 203.0.113.50 and evil-c2.xyz", now - 3600))
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
               (tenant, "e2", "c2", "crowdstrike", "alert", "SMB logon from 203.0.113.50 for user jdoe", now - 3000))
    db.execute("INSERT INTO evidence_techniques VALUES (?,?,?)", (tenant, "e1", "T1003"))
    db.execute("INSERT INTO stage_investigations VALUES (?,?,?,?,?)",
               (tenant, "c1", "deep", json.dumps({"targetedAsset": "FIN-WS-042", "affectedAssets": ["FIN-FS-001"],
                                                  "technique": "T1021 lateral movement"}), now - 3400))
    db.execute("INSERT INTO alert_receipts VALUES (?,?,?,?,?,?)", (tenant, "crowdstrike", "a1", "c1", "r", now - 3700))
    db.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)", (tenant, "r1", "c1", "triage", "t", "s", "[]", now - 3300))
    db.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)", (tenant, "r2", "c1", "deep", "t", "s", "[]", now - 3200))
    db.execute("INSERT INTO model_usage VALUES (?,?,?,?,?,?,?)", (tenant, "c1", "triage", "m", 100, 50, now - 3300))


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "g.db"
    with TestClient(create_app(path, False)) as c:
        with connect(path) as db:
            auth.create_user(db, "red", "a@red.test", PWD, "soc_analyst")
            auth.create_user(db, "blue", "a@blue.test", PWD, "viewer")
            seed(db, "red", int(time.time()))
        yield c


def login(c, email):
    assert c.post("/api/login", json={"email": email, "password": PWD}).status_code == 200


def test_indicator_extraction():
    found = indicators("procdump.exe -ma lsass.exe; User: jdoe; 203.0.113.50 evil-c2.xyz /tmp/x.sh")
    assert ("process", "procdump.exe") in found and ("process", "lsass.exe") in found
    assert ("ip", "203.0.113.50") in found and ("domain", "evil-c2.xyz") in found
    assert ("user", "jdoe") in found and ("file", "/tmp/x.sh") in found
    assert not any(kind == "domain" and value.endswith(".exe") for kind, value in found)


def test_graph_marks_observed_and_inferred_edges_and_shared_nodes(client):
    assert client.get("/api/attack-graph").status_code == 401
    login(client, "a@red.test")
    g = client.get("/api/attack-graph?days=7").json()
    ids = {n["id"]: n for n in g["nodes"]}
    for key in ("case:c1", "host:fin-ws-042", "process:procdump.exe", "ip:203.0.113.50", "user:jdoe", "technique:t1003"):
        assert key in ids, key
    assert ids["host:fin-ws-042"]["severity"] == "critical"
    assert set(g["sharedNodeIds"]) >= {"ip:203.0.113.50", "user:jdoe"}
    inferred = [e for e in g["edges"] if e["kind"] == "inferred"]
    assert {(e["target"], e["relation"]) for e in inferred} >= {("host:fin-fs-001", "ai_affected_asset"),
                                                               ("technique:t1021", "ai_technique")}
    observed = [e for e in g["edges"] if e["kind"] == "observed"]
    assert all(e["evidenceIds"] or e["relation"] == "case_entity" for e in observed)
    assert g["stats"]["inferredEdges"] == len(inferred)
    path = next(p for p in g["paths"] if p["caseId"] == "c1")
    assert [s["kind"] for s in path["steps"]] == ["alert", "alert"] and path["steps"][1]["techniques"] == ["T1003"]

    single = client.get("/api/attack-graph?caseId=c2").json()
    assert {p["caseId"] for p in single["paths"]} == {"c2"}
    assert client.get("/api/attack-graph?caseId=nope").status_code == 404
    assert client.get("/api/attack-graph?days=3").status_code == 422


def test_graph_and_analytics_are_tenant_scoped(client):
    login(client, "a@blue.test")
    assert client.get("/api/attack-graph").json()["nodes"] == []
    assert client.get("/api/attack-graph?caseId=c1").status_code == 404
    assert client.get("/api/analytics").json()["pipeline"][0]["count"] == 0


def test_analytics_series(client):
    login(client, "a@red.test")
    a = client.get("/api/analytics?days=7").json()
    assert len(a["severityTrend"]) == 7 and len(a["alertTrend"]) == 7
    assert sum(d["critical"] for d in a["severityTrend"]) == 1 and sum(d["high"] for d in a["severityTrend"]) == 1
    assert sum(d["count"] for d in a["alertTrend"]) == 1
    assert sum(d["tokens"] for d in a["tokenTrend"]) == 150
    assert [p["count"] for p in a["pipeline"]] == [2, 1, 1, 0, 0]
    assert a["techniques"][0]["id"] == "T1003"
    seen = [t for t in a["tactics"]["items"] if t["cases"]]
    assert [(t["key"], t["techniques"]) for t in seen] == [("credential-access", ["T1003"])]
    assert a["sources"] == [{"key": "crowdstrike", "count": 2}]
    assert a["status"]["escalated"] == 2
    assert {e["entity"] for e in a["entities"]} == {"FIN-WS-042", "FIN-DB-007"}
    assert client.get("/api/analytics?days=2").status_code == 422


def test_analytics_automation(client, tmp_path):
    login(client, "a@red.test")
    a = client.get("/api/analytics?days=7").json()["automation"]
    assert a["autoClosed"] == 0 and a["escalated"] == 2 and a["autonomyRate"] == 0
    assert a["meanDecisionSeconds"] is None and a["actions"] == []
    now = int(time.time())
    with connect(tmp_path / "g.db") as db:
        db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   ("red", "c3", "Case c3", "low", "closed", "benign_positive", "s", "HR-WS-1", "crowdstrike",
                    now - 600, now - 300, now - 300))
        for cid, kind, at in (("c3", "stage_started", now - 550), ("c3", "case_closed", now - 300),
                              ("c1", "case_escalated", now - 2600)):
            db.execute("INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
                       ("red", cid, kind, "m", at))
    a = client.get("/api/analytics?days=7").json()["automation"]
    assert a["autoClosed"] == 1 and a["decided"] == 3 and a["autonomyRate"] == round(1 / 3, 4)
    assert a["meanAutoCloseSeconds"] == 300 and a["meanDecisionSeconds"] == round((300 + 1000) / 2)
    assert sum(d["autoClosed"] for d in a["decisionTrend"]) == 1 and sum(d["escalated"] for d in a["decisionTrend"]) == 1
    assert [x["kind"] for x in a["actions"]] == ["case_closed", "stage_started", "case_escalated"]
    login(client, "a@blue.test")
    assert client.get("/api/analytics").json()["automation"]["actions"] == []


def test_case_search_matches_attack_technique(client):
    login(client, "a@red.test")
    items = client.get("/api/cases?q=t1003").json()["items"]
    assert [c["id"] for c in items] == ["c1"]


def test_tactics_are_attached_to_techniques_and_steps(client):
    from app.attack_graph import step_tactic, tactic
    assert tactic("T1003.001") == "credential-access" and tactic("t1486") == "impact" and tactic("T9999") is None
    assert step_tactic(["T1078", "T1021.002"]) == "lateral-movement" and step_tactic([]) is None
    login(client, "a@red.test")
    g = client.get("/api/attack-graph?days=7").json()
    ids = {n["id"]: n for n in g["nodes"]}
    assert ids["technique:t1003"]["tactic"] == "credential-access"
    assert ids["technique:t1021"]["tactic"] == "lateral-movement"
    assert g["tactics"][0] == "reconnaissance" and g["tactics"][-1] == "impact"
    path = next(p for p in g["paths"] if p["caseId"] == "c1")
    first, second = path["steps"]
    assert first["tactic"] is None and first["nodeIds"] == ["host:fin-ws-042"]
    assert second["tactic"] == "credential-access"
    assert {"process:procdump.exe", "ip:203.0.113.50", "user:jdoe"} <= set(second["nodeIds"])



def test_ai_affected_user_reuses_observed_user_node(tmp_path):
    path = tmp_path / "u.db"
    with TestClient(create_app(path, False)) as c:
        with connect(path) as db:
            auth.create_user(db, "red", "a@red.test", PWD, "soc_analyst")
            now = int(time.time())
            seed(db, "red", now)
            db.execute("INSERT INTO stage_investigations VALUES (?,?,?,?,?)",
                       ("red", "c2", "deep", json.dumps({"affectedAssets": ["jdoe"]}), now - 3000))
        login(c, "a@red.test")
        g = c.get("/api/attack-graph?days=7").json()
        ids = {n["id"] for n in g["nodes"]}
        assert "user:jdoe" in ids and "host:jdoe" not in ids
        assert any(e["target"] == "user:jdoe" and e["kind"] == "inferred" for e in g["edges"])
