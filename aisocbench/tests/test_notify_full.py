import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "integrations"))
from app.db import connect, migrate
from notifications import routes, slack_report, teams_report, tick

REPORT = {
    "version": 1, "id": "rep-1", "caseId": "case-1", "title": "Credential dumping via LSASS memory access",
    "severity": "critical", "status": "escalated", "verdict": "inconclusive", "outcome": "escalated",
    "entity": "FIN-WS-042", "source": "crowdstrike",
    "alert": {"rule": "51234", "externalId": "cid:ind:1", "observedAt": 1},
    "summary": "LSASS memory was read by procdump.",
    "investigation": {"whatHappened": "procdump accessed LSASS.", "targetedAsset": "FIN-WS-042",
                      "technique": "T1003.001", "impact": "Credential theft.", "affectedAssets": ["FIN-WS-042", "jdoe"]},
    "stages": [{"stage": "triage", "summary": "Credential access observed.", "findings": [], "uncertainty": []}],
    "techniques": [{"id": "T1003.001", "name": "LSASS Memory", "url": "https://attack.mitre.org/techniques/T1003/001"}],
    "recommendations": [{"priority": "critical", "category": "identity", "actionType": "reset_credentials",
                         "target": "jdoe", "rationale": "Exposed credentials.", "highImpactContainment": False}],
    "verification": {"verified": False, "detail": "Independent verification criteria were not met."},
    "advisory": "Recommendations are advisory. No remediation or containment action was executed.",
}


def route(channel, detail):
    return {"tenant": "acme", "channel": channel, "endpoint": "https://hooks.example.test/x",
            "console": "https://soc.example.test", "events": ["investigation_report"], "fromEvent": 0, "detail": detail}


class FullReportDeliveryTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "n.db"
        migrate(self.path)
        with connect(self.path) as db:
            db.execute("INSERT INTO tenants VALUES ('acme','Acme')")
            db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES ('acme','case-1','t','critical','escalated','inconclusive','s','e','crowdstrike',1,1,NULL)")
            db.execute("INSERT INTO investigation_reports VALUES ('acme','rep-1','case-1','escalated',?,5)", (json.dumps(REPORT),))
            db.execute("INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES "
                       "('acme','case-1','investigation_report','Investigation report rep-1 generated (escalated).',5)")

    def tearDown(self):
        self.dir.cleanup()

    def deliver(self, cfg):
        sent = []
        with connect(self.path) as db:
            tick(db, cfg, 10, sender=lambda c, row: sent.append(row) or 200)
            state = db.execute("SELECT state FROM notification_deliveries").fetchone()[0]
        return sent, state

    def test_full_route_attaches_the_report_and_records_acceptance(self):
        sent, state = self.deliver(route("slack", "full"))
        self.assertEqual(state, "accepted")
        self.assertEqual(sent[0]["report"]["id"], "rep-1")

    def test_reference_route_keeps_minimal_payload(self):
        sent, _ = self.deliver(route("slack", "reference"))
        self.assertNotIn("report", sent[0])

    def test_critical_ping_sends_alert_received_only_for_critical_cases(self):
        with connect(self.path) as db:
            db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES ('acme','case-2','t','high','investigating','inconclusive','s','e','crowdstrike',1,1,NULL)")
            db.execute("INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES "
                       "('acme','case-1','alert_received','r',1),('acme','case-2','alert_received','r',1)")
        cfg = {**route("slack", "full"), "criticalPing": True}
        sent = []
        with connect(self.path) as db:
            for _ in range(4):
                tick(db, cfg, 10, sender=lambda c, row: sent.append(row) or 200)
        kinds = sorted((r["case_id"], r["kind"]) for r in sent)
        self.assertEqual(kinds, [("case-1", "alert_received"), ("case-1", "investigation_report")])
        sent.clear()
        with connect(self.path) as db:
            db.execute("DELETE FROM notification_deliveries")
            for _ in range(3):
                tick(db, route("slack", "full"), 10, sender=lambda c, row: sent.append(row) or 200)
        self.assertEqual([r["kind"] for r in sent], ["investigation_report"])

    def test_routes_default_and_validate_detail(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, dir=self.dir.name) as f:
            cfg = route("teams", "full")
            del cfg["detail"]
            json.dump([cfg], f)
        self.assertEqual(routes(f.name)[0]["detail"], "reference")
        bad = Path(self.dir.name) / "bad.json"
        bad.write_text(json.dumps([route("teams", "everything")]), encoding="utf-8")
        with self.assertRaises(ValueError):
            routes(str(bad))

    def test_slack_blocks_carry_the_full_report(self):
        body = slack_report(REPORT, "https://soc.example.test/#/cases/case-1")
        text = json.dumps(body, ensure_ascii=False)
        blocks = body["blocks"] + body["attachments"][0]["blocks"]
        self.assertLessEqual(len(blocks), 50)
        self.assertEqual(body["attachments"][0]["color"], "#DC2626")
        for expected in ("LSASS memory was read", "procdump accessed LSASS", "T1003.001", "Reset credentials",
                         "Escalated for analyst review", "No remediation", "Open full report", "Credential theft"):
            self.assertIn(expected, text)
        self.assertTrue(all(len(b.get("text", {}).get("text", "")) <= 3000 for b in blocks))
        button = blocks[-1]["elements"][0]
        self.assertEqual(button["url"], "https://soc.example.test/#/cases/case-1")

    def test_teams_card_carries_the_full_report(self):
        card = teams_report(REPORT, "https://soc.example.test/#/cases/case-1")["attachments"][0]["content"]
        text = json.dumps(card, ensure_ascii=False)
        self.assertEqual(card["type"], "AdaptiveCard")
        self.assertEqual(card["body"][0]["style"], "warning")
        self.assertEqual(card["actions"][0]["url"], "https://soc.example.test/#/cases/case-1")
        for expected in ("Credential dumping", "Finding summary", "Triage agent assessment", "Potential impact", "MITRE ATT&CK", "Reset credentials",
                         "Verification", "Open full report"):
            self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()


class StructuredReportCards(unittest.TestCase):
    STRUCTURED = dict(REPORT, structured={
        "version": 2,
        "mitre": [{"technique": "T1078.004", "name": "Valid Accounts: Cloud Accounts", "tactic": "Privilege Escalation",
                   "tacticId": "TA0004"}],
        "triage": {"assessment": "true_positive", "confidence": 0.83, "justification": "Clear finding."},
        "investigation": {"assessment": "true_positive", "confidence": 0.92, "justification": "Confirmed scope."},
        "findingSummary": "The deploy role can escalate privileges by creating resources.",
        "recommendations": [{"action": "Restrict role permissions", "howTo": "Open IAM. Remove broad Allow statements.",
                             "justification": "Least privilege.", "priority": "high", "highImpact": False}],
        "disclaimer": "AI-assisted; analyst review required.",
    })

    def test_slack_uses_structured_assessments_and_how_to(self):
        text = json.dumps(slack_report(self.STRUCTURED, "https://soc.example.test/#/cases/case-1"), ensure_ascii=False)
        for expected in ("Triage agent assessment", "True positive · confidence 83%", "confidence 92%",
                         "The deploy role can escalate", "T1078.004", "TA0004", "Restrict role permissions",
                         "How: Open IAM.", "AI-assisted; analyst review required."):
            self.assertIn(expected, text)

    def test_teams_uses_structured_assessments(self):
        card = teams_report(self.STRUCTURED, "https://soc.example.test/#/cases/case-1")["attachments"][0]["content"]
        text = json.dumps(card, ensure_ascii=False)
        for expected in ("Investigation assessment", "confidence 92%", "Finding summary", "TA0004 Privilege Escalation",
                         "How: Open IAM."):
            self.assertIn(expected, text)

    def test_v1_report_never_invents_confidence(self):
        text = json.dumps(slack_report(REPORT, "https://soc.example.test/#/cases/case-1"), ensure_ascii=False)
        self.assertIn("Inconclusive · confidence not measured", text)
        self.assertNotIn("%", text.replace("%20", ""))
