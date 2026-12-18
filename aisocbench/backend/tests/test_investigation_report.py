import json
import time

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.db import connect
from app.main import create_app
from app.report_pdf import render_investigation_pdf

PWD = "temporary-test-passphrase-only"
SECRET = "sk-1234567890abcdef123456"


def seed(db, tenant, now):
    db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               (tenant, "c1", "Credential dumping on FIN-WS-042", "critical", "escalated", "inconclusive",
                "LSASS memory was read", "FIN-WS-042", "crowdstrike", now - 3600, now - 600, None))
    db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
               (tenant, "c2", "No report yet", "low", "queued", "inconclusive", "s", "HOST-2", "crowdstrike",
                now - 100, now - 100, None))
    db.execute("INSERT INTO evidence VALUES (?,?,?,?,?,?,?)",
               (tenant, "e1", "c1", "crowdstrike", "alert",
                f"procdump.exe -ma lsass.exe; User: jdoe; beacon to 203.0.113.50 token={SECRET}", now - 3600))
    db.execute("INSERT INTO evidence_techniques VALUES (?,?,?)", (tenant, "e1", "T1003"))
    db.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
               (tenant, "r1", "c1", "triage", "triage · x",
                "Credential access is likely.\nobservation · procdump read LSASS [e1]\n"
                "hypothesis · attacker reused jdoe credentials [e1]\nUncertainty · No logon telemetry after dump",
                json.dumps(["e1"]), now - 3000))
    db.execute("INSERT INTO model_usage VALUES (?,?,?,?,?,?,?)", (tenant, "c1", "triage", "google/gemini", 100, 40, now - 3000))
    db.execute("INSERT INTO stage_investigations VALUES (?,?,?,?,?)",
               (tenant, "c1", "triage", json.dumps({"whatHappened": "procdump dumped LSASS", "targetedAsset": "FIN-WS-042",
                                                    "technique": "T1003 and T1078", "impact": "Credential exposure",
                                                    "affectedAssets": ["FIN-FS-001"]}), now - 3000))
    db.execute("""INSERT INTO defense_recommendations(tenant_id,id,case_id,category,priority,action_type,target,rationale,
                  high_impact_containment,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
               (tenant, "rec-1", "c1", "containment", "critical", "isolate_host", "FIN-WS-042", "Stop spread", 1,
                "recommended", now - 2900))
    db.execute("""INSERT INTO defense_recommendations(tenant_id,id,case_id,category,priority,action_type,target,rationale,
                  high_impact_containment,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
               (tenant, "rec-2", "c1", "identity", "low", "review_logons", "jdoe", "Check reuse", 0, "recommended", now - 2900))
    db.execute("INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
               (tenant, "c1", "case_escalated", "Escalated for review.", now - 700))
    body = dict(version=1, id="ir1", caseId="c1", outcome="escalated", summary="Credential access is likely.",
                investigation={"whatHappened": "procdump dumped LSASS", "targetedAsset": "FIN-WS-042",
                               "technique": "T1003 and T1078", "impact": "Credential exposure",
                               "affectedAssets": ["FIN-FS-001"]},
                stages=[], techniques=[], recommendations=[], verification={"verified": False, "detail": ""},
                models=["google/gemini"], tokens={"input": 100, "output": 40}, generatedAt=now - 600)
    db.execute("INSERT INTO investigation_reports VALUES (?,?,?,?,?,?)",
               (tenant, "ir1", "c1", "escalated", json.dumps(body), now - 600))


@pytest.fixture
def client(tmp_path):
    path = tmp_path / "r.db"
    with TestClient(create_app(path, False)) as c:
        with connect(path) as db:
            auth.create_user(db, "red", "a@red.test", PWD, "soc_analyst")
            auth.create_user(db, "blue", "a@blue.test", PWD, "viewer")
            seed(db, "red", int(time.time()))
        yield c


def login(c, email):
    assert c.post("/api/login", json={"email": email, "password": PWD}).status_code == 200


def test_investigation_report_view_is_complete_and_cited(client):
    assert client.get("/api/cases/c1/investigation-report").status_code == 401
    login(client, "a@red.test")
    r = client.get("/api/cases/c1/investigation-report").json()
    assert r["outcome"] == "escalated" and r["outcomeHeadline"].startswith("Escalated")
    assert r["summary"] == "Credential access is likely." and r["impact"] == "Credential exposure"
    stage = r["stages"][0]
    assert stage["label"] == "L1 triage" and stage["model"] == "google/gemini" and stage["tokens"] == 140
    assert stage["findings"][0] == {"type": "observation", "text": "procdump read LSASS", "evidenceIds": ["e1"]}
    assert stage["uncertainty"] == ["No logon telemetry after dump"]
    assert r["findingCounts"] == {"observation": 1, "hypothesis": 1, "contradiction": 0}
    techniques = {t["id"]: t for t in r["techniques"]}
    assert techniques["T1003"]["source"] == "alert" and techniques["T1003"]["evidenceIds"] == ["e1"]
    assert techniques["T1078"]["source"] == "ai_inferred"
    assert [x["priority"] for x in r["recommendations"]] == ["critical", "low"]
    assert {("ip", "203.0.113.50"), ("process", "lsass.exe")} <= {(i["type"], i["value"]) for i in r["iocs"]}
    assert r["affectedAssets"][:2] == ["FIN-WS-042", "FIN-FS-001"]
    assert r["durationSeconds"] == 3000 and r["timeline"][0]["kind"] == "case_escalated"
    assert SECRET not in json.dumps(r)


def test_investigation_report_missing_and_tenant_scoped(client):
    login(client, "a@red.test")
    assert client.get("/api/cases/c2/investigation-report").status_code == 404
    assert client.get("/api/cases/nope/investigation-report").status_code == 404
    client.post("/api/logout", headers={"x-csrf-token": ""})
    login(client, "a@blue.test")
    assert client.get("/api/cases/c1/investigation-report").status_code == 404
    assert client.get("/api/cases/c1/investigation-report.pdf").status_code == 404


def test_investigation_pdfs_render(client):
    login(client, "a@red.test")
    full = client.get("/api/cases/c1/investigation-report.pdf")
    assert full.status_code == 200 and full.content.startswith(b"%PDF-")
    case_pdf = client.get("/api/cases/c1/report.pdf")
    assert case_pdf.status_code == 200 and case_pdf.content.startswith(b"%PDF-")
    assert SECRET.encode() not in full.content and SECRET.encode() not in case_pdf.content
    stage_pdf = client.get("/api/cases/c1/reports/r1.pdf")
    assert stage_pdf.status_code == 200 and stage_pdf.content.startswith(b"%PDF-")


def test_render_handles_sparse_view():
    assert render_investigation_pdf({"caseId": "x", "title": "Sparse"}).startswith(b"%PDF-")


def test_old_reports_get_a_synthesized_structured_v2(client):
    login(client, "a@red.test")
    s = client.get("/api/cases/c1/investigation-report").json()["structured"]
    assert s["version"] == 2 and s["alert"]["caseId"] == "c1" and s["alert"]["ageDays"] == 0
    assert [a["key"] for a in s["analyses"]] == ["historical", "threat_intel", "primary_activity", "vulnerability", "identity", "mitre"]
    by = {a["key"]: a for a in s["analyses"]}
    assert by["historical"]["status"] == "skipped"
    assert by["historical"]["justification"] == "No historical alert data available; section skipped."
    assert by["primary_activity"]["status"] == "completed" and "e1" in by["primary_activity"]["citations"]
    assert by["mitre"]["status"] == "completed" and by["mitre"]["citations"] == ["e1"]
    mitre = {m["technique"]: m for m in s["mitre"]}
    assert mitre["T1003"]["tactic"] == "Credential Access" and mitre["T1003"]["tacticId"] == "TA0006"
    assert mitre["T1078"]["inferred"] is True
    assert s["triage"] is None and s["investigation"] is None
    assert s["recommendations"][0] == {"action": "Isolate host FIN-WS-042", "howTo": "", "justification": "Stop spread",
                                       "priority": "high", "highImpact": True}
    assert s["verification"]["status"] == "not_met" and "AI-assisted" in s["disclaimer"]
    assert SECRET not in json.dumps(s)


def test_stored_structured_report_is_returned_redacted(client, tmp_path):
    stored = {"version": 2, "alert": {"id": "a1", "eventSummary": f"token={SECRET}"}, "mitre": [],
              "triage": {"assessment": "true_positive", "confidence": 0.83, "justification": "j"}, "investigation": None,
              "findingSummary": "f", "description": "d", "analyses": [], "recommendations": [], "outcome": "escalated",
              "verification": None, "disclaimer": "x"}
    with connect(tmp_path / "r.db") as db:
        row = db.execute("SELECT body FROM investigation_reports WHERE id='ir1'").fetchone()
        body = {**json.loads(row["body"]), "structured": stored}
        db.execute("UPDATE investigation_reports SET body=? WHERE id='ir1'", (json.dumps(body),))
    login(client, "a@red.test")
    s = client.get("/api/cases/c1/investigation-report").json()["structured"]
    assert s["triage"] == stored["triage"] and s["findingSummary"] == "f"
    assert SECRET not in s["alert"]["eventSummary"]


def test_near_identical_details_are_deduplicated():
    from app.investigation import dedupe_analysis
    out = dedupe_analysis({"key": "primary_activity", "status": "completed", "citations": ["e9"],
                           "details": ["Credential access is likely on FIN-WS-042.", "credential access is likely on FIN-WS-042 [e1]",
                                       "Outbound TLS to 203.0.113.50."],
                           "detailCitations": [["e1"], ["e2"], ["e3"]]})
    assert out["details"] == ["Credential access is likely on FIN-WS-042.", "Outbound TLS to 203.0.113.50."]
    assert out["detailCitations"] == [["e1", "e2"], ["e3"]]
    assert out["citations"] == ["e9", "e1", "e2", "e3"]


def test_primary_activity_repeats_collapse_in_synthesized_report(client, tmp_path):
    with connect(tmp_path / "r.db") as db:
        db.execute("INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)",
                   ("red", "r2", "c1", "deep", "deep · x",
                    "Credential access is likely.\nobservation · procdump read LSASS [e1]\nobservation · Procdump read LSASS. [e1]",
                    json.dumps(["e1"]), int(time.time()) - 2000))
    login(client, "a@red.test")
    s = client.get("/api/cases/c1/investigation-report").json()["structured"]
    primary = next(a for a in s["analyses"] if a["key"] == "primary_activity")
    assert primary["details"] == ["Credential access is likely.", "procdump read LSASS"]
