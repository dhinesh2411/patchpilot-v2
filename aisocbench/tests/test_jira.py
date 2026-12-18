import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations"))
sys.path.insert(0, str(ROOT / "backend"))
from app.db import migrate, connect
import jira


class JiraAcceptance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "db.sqlite"
        migrate(self.path)
        self.cm = connect(self.path)
        self.db = self.cm.__enter__()
        self.addCleanup(self.cm.__exit__, None, None, None)
        self.cfg = {
            "tenant": "alpha",
            "caseId": "c",
            "origin": "https://controlled.atlassian.net",
            "project": "SOC",
            "issue": "SOC-123",
            "email": "integration@example.invalid",
            "tokenFile": str(Path(self.tmp.name) / "token"),
            "targets": {"closed": {"status": "3", "transition": "33", "from": ["1"]}},
        }
        for tenant in ("alpha", "beta"):
            self.db.execute("INSERT INTO tenants VALUES (?,?)", (tenant, tenant))
            self.db.execute(
                "INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    tenant,
                    "c",
                    "Case",
                    "low",
                    "closed",
                    "benign_positive",
                    "Evidence reviewed",
                    "host",
                    "sensor",
                    10,
                    20,
                    20,
                ),
            )
        self.status = "1"
        self.transitions = []
        self.reads = []

    def evidence(self, tenant="alpha", independent="authority"):
        for pk, kind, source in [
            ("a", "alert", "sensor"),
            ("v", "independent_verification", independent),
        ]:
            self.db.execute(
                "INSERT INTO evidence VALUES(?,?,?,?,?,?,?)",
                (tenant, pk, "c", source, kind, "Verified row", 15),
            )
        self.db.execute(
            "INSERT INTO reports VALUES(?,?,?,?,?,?,?,?)",
            (tenant, "r", "c", "final", "Final", "Final report", '["a","v"]', 20),
        )
        self.db.execute(
            "INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)",
            (tenant, "c", "case_closed", "Closure verified", 20),
        )

    def send(self, cfg, method, suffix, body=None):
        if method == "POST":
            self.transitions.append(body)
            self.status = "3"
        elif suffix == "/transitions":
            return {"transitions": [{"id": "33", "to": {"id": "3"}}]}
        else:
            self.reads.append(self.status)
            return {
                "key": cfg["issue"],
                "fields": {
                    "project": {"key": cfg["project"]},
                    "status": {"id": self.status},
                },
            }

    def test_verified_closure(self):
        self.evidence()
        self.assertTrue(jira.tick(self.db, self.cfg, 100, self.send))
        self.assertFalse(jira.tick(self.db, self.cfg, 200, self.send))
        self.assertEqual(self.transitions, [{"transition": {"id": "33"}}])
        self.assertEqual(self.reads, ["1", "3"])
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM events WHERE kind='jira_verified'"
            ).fetchone()[0],
            1,
        )

    def test_network_loss_after_write_reconciles_without_duplicate(self):
        self.evidence()

        def lossy(cfg, method, suffix, body=None):
            result = self.send(cfg, method, suffix, body)
            if method == "POST":
                raise TimeoutError()
            return result

        jira.tick(self.db, self.cfg, 100, lossy)
        self.assertEqual(
            self.db.execute("SELECT state FROM jira_sync").fetchone()[0], "queued"
        )
        jira.tick(self.db, self.cfg, 200, self.send)
        self.assertEqual(len(self.transitions), 1)
        self.assertEqual(
            self.db.execute("SELECT state FROM jira_sync").fetchone()[0], "verified"
        )

    def test_same_source_or_cross_tenant_proof_and_disabled_closure(self):
        self.evidence("beta")
        self.assertFalse(jira.tick(self.db, self.cfg, 100, self.send))
        self.evidence(independent="sensor")
        self.assertFalse(jira.tick(self.db, self.cfg, 100, self.send))
        cfg = {
            **self.cfg,
            "targets": {"open": {"status": "1", "transition": "11", "from": ["3"]}},
        }
        self.db.execute(
            "UPDATE evidence SET source='authority' WHERE kind='independent_verification'"
        )
        self.assertFalse(jira.tick(self.db, cfg, 100, self.send))
        self.assertFalse(self.reads)

    def test_provider_mismatch_exhausts_budget_without_transition(self):
        self.evidence()

        def wrong(cfg, method, suffix, body=None):
            result = self.send(cfg, method, suffix, body)
            if "key" in result:
                result["key"] = "OTHER-9"
            return result

        for i in range(7):
            jira.tick(self.db, self.cfg, 1000 * i, wrong)
        row = self.db.execute("SELECT * FROM jira_sync").fetchone()
        self.assertEqual(row["attempts"], 6)
        self.assertEqual(row["state"], "failed")
        self.assertEqual(row["last_error"], "issue_scope_mismatch")
        self.assertFalse(self.transitions)

    def test_routes_reject_offsite_api_and_reused_issue(self):
        path = Path(self.tmp.name) / "bindings.json"
        for payload in [
            [{**self.cfg, "origin": "https://127.0.0.1"}],
            [self.cfg, {**self.cfg, "tenant": "beta", "caseId": "q"}],
        ]:
            path.write_text(json.dumps(payload))
            with self.assertRaises(ValueError):
                jira.routes(path)
        self.assertEqual(jira.routes(None), [])

    def test_transition_destination_allowlist(self):
        self.evidence()

        def moved(cfg, method, suffix, body=None):
            if suffix == "/transitions":
                return {"transitions": [{"id": "33", "to": {"id": "99"}}]}
            return self.send(cfg, method, suffix, body)

        jira.tick(self.db, self.cfg, 100, moved)
        self.assertEqual(
            self.db.execute("SELECT last_error FROM jira_sync").fetchone()[0],
            "transition_not_authorized",
        )
        self.assertFalse(self.transitions)
