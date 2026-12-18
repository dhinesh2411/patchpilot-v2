"""
Integration test for application scope isolation.
Tests the SQL schema and Python scope resolution logic without requiring the Node.js worker.
"""
import json
import pathlib
import sqlite3
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "backend"))
from app.application_registry import SUPPORTED_ENDPOINTS, ensure_supported_endpoints


def apply_migrations(db):
    migrations_dir = pathlib.Path(__file__).parent.parent / "backend" / "app" / "migrations"
    for path in sorted(migrations_dir.glob("*.sql")):
        db.executescript(path.read_text())


def resolve_application_id(db, tenant, agent_id, entity):
    """Mirror of engine.mjs resolveApplicationId for testing."""
    apps = db.execute(
        "SELECT application_id, authorized_agent_ids, host_identifiers FROM application_assets WHERE tenant_id=?",
        (tenant,),
    ).fetchall()
    for app in apps:
        agent_ids = json.loads(app[1] or "[]")
        host_ids = json.loads(app[2] or "[]")
        if agent_id and agent_id in agent_ids:
            return app[0]
        if entity and any(h.lower() in entity.lower() for h in host_ids):
            return app[0]
    return None


class TestApplicationScopeIsolation(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        apply_migrations(self.db)
        self.db.execute("INSERT OR IGNORE INTO tenants (id, name) VALUES ('local', 'local')")
        ensure_supported_endpoints(self.db, "local")
        self.db.execute(
            """UPDATE application_assets
               SET authorized_agent_ids='["agent-beh-001"]',
                   host_identifiers='["beh-host"]'
               WHERE tenant_id='local' AND application_id='beh'"""
        )
        self.db.execute(
            """UPDATE application_assets
               SET authorized_agent_ids='["agent-cg-001"]',
                   host_identifiers='["chaos-game-host"]'
               WHERE tenant_id='local' AND application_id='chaos-game'"""
        )
        self.db.execute(
            """UPDATE application_assets
               SET authorized_agent_ids='["agent-upg-001"]',
                   host_identifiers='["upg-host"]'
               WHERE tenant_id='local' AND application_id='upg'"""
        )
        self.db.execute(
            """UPDATE application_assets
               SET authorized_agent_ids='["agent-gitlab-001"]',
                   host_identifiers='["gitlab-cg-host"]'
               WHERE tenant_id='local' AND application_id='chaos-game-gitlab'"""
        )
        self.db.commit()

    def tearDown(self):
        self.db.close()

    def test_only_four_supported_endpoints_present(self):
        rows = self.db.execute(
            "SELECT application_id, name, cloud_provider, criticality, authorized_log_connectors FROM application_assets WHERE tenant_id='local'"
        ).fetchall()
        ids = {r["application_id"] for r in rows}
        self.assertEqual(ids, set(SUPPORTED_ENDPOINTS.keys()))
        self.assertEqual(ids, {"beh", "chaos-game", "upg", "chaos-game-gitlab"})
        self.assertNotIn("clashgame", ids)

    def test_authorized_agent_resolves_all_supported_endpoints(self):
        for app_id, agent in (
            ("beh", "agent-beh-001"),
            ("chaos-game", "agent-cg-001"),
            ("upg", "agent-upg-001"),
            ("chaos-game-gitlab", "agent-gitlab-001"),
        ):
            self.assertEqual(resolve_application_id(self.db, "local", agent, "some-host"), app_id)

    def test_unknown_agent_returns_none(self):
        result = resolve_application_id(self.db, "local", "agent-unknown-999", "other-host")
        self.assertIsNone(result)

    def test_host_identifier_fallback(self):
        result = resolve_application_id(self.db, "local", None, "beh-host.prod.internal")
        self.assertEqual(result, "beh")
        result_gitlab = resolve_application_id(self.db, "local", None, "gitlab-cg-host.corp")
        self.assertEqual(result_gitlab, "chaos-game-gitlab")

    def test_quarantine_insert(self):
        self.db.execute(
            """INSERT INTO alert_quarantine
               (tenant_id, id, source, external_id, raw_entity, reason, quarantined_at)
               VALUES ('local','q1','crowdstrike','ext-999','other-host','unmapped_application',0)"""
        )
        self.db.commit()
        row = self.db.execute(
            "SELECT * FROM alert_quarantine WHERE tenant_id='local' AND external_id='ext-999'"
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["reason"], "unmapped_application")

    def test_cross_tenant_isolation(self):
        result = resolve_application_id(self.db, "other-tenant", "agent-beh-001", "beh-host")
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
