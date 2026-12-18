import os
import pathlib
import sqlite3
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
TMP = pathlib.Path(tempfile.mkdtemp(prefix="patchpilot-test-"))

os.environ.setdefault("PATCHPILOT_DATA_DIR", str(TMP))
os.environ.setdefault("PATCHPILOT_AGENT_DELAY", "0.001")
os.environ.setdefault("PATCHPILOT_AUTOPILOT_INTERVAL", "0.4")
os.environ.setdefault("PATCHPILOT_AUTOPILOT", "0")   # tests enable autopilot explicitly
os.environ.setdefault("PATCHPILOT_HITL", "0")         # zero-HITL (fully automatic) default
os.environ.setdefault("PATCHPILOT_TRANSPORT", "auto")  # real only for assets with a configured target
os.environ.setdefault("PATCHPILOT_TARGETS_FILE", str(TMP / "targets.json"))
os.environ.setdefault("PATCHPILOT_INGEST_TOKEN", "")  # do not inherit a token from a local .env during tests
os.environ.setdefault("AGENTIC_SOC_API", "http://127.0.0.1:1")

# Build a tiny read-only fixture shaped like the aisocbench SQLite database.
FAKE_AISOC = TMP / "fake-aisocbench.db"
conn = sqlite3.connect(str(FAKE_AISOC))
conn.executescript(
    """
    CREATE TABLE cases (tenant_id TEXT, id TEXT, title TEXT, severity TEXT, status TEXT, entity TEXT, source TEXT, created_at TEXT, closed_at TEXT);
    CREATE TABLE evidence (tenant_id TEXT, id TEXT, case_id TEXT, source TEXT, kind TEXT, detail TEXT, observed_at TEXT);
    CREATE TABLE application_assets (tenant_id TEXT, application_id TEXT, name TEXT, falcon_cid TEXT, cloud_provider TEXT,
        criticality TEXT, environment TEXT, business_owner TEXT, authorized_agent_ids TEXT, authorized_host_groups TEXT,
        host_identifiers TEXT, aws_account_ids TEXT, azure_subscription_ids TEXT, cloud_resource_ids TEXT);
    INSERT INTO cases VALUES ('local','c-1','Suspicious PowerShell','high','open','wkstn-042','crowdstrike','2026-12-16T00:00:00Z',NULL);
    INSERT INTO application_assets VALUES ('local','beh','BEH from CrowdStrike','','','critical','production',NULL,'[]','[]','[]','[]','[]','[]');
    INSERT INTO application_assets VALUES ('local','upg','UPG Payments','','','high','production',NULL,'[]','[]','[]','[]','[]','[]');
    """
)
conn.commit()
conn.close()
os.environ["AISOCBENCH_DB"] = str(FAKE_AISOC)

if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

import pytest  # noqa: E402


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "requires_llm: full agent run requires a configured live LLM provider (PATCHPILOT_LLM_*); "
        "this project has no fake/mock LLM",
    )


def pytest_collection_modifyitems(config, items):
    """Skip full-flow tests unless a real LLM provider is configured (never use a fake/mock)."""
    from app import llm  # imported here so config/.env is loaded first

    if llm.status()["configured"]:
        return
    skip = pytest.mark.skip(
        reason="requires a configured live LLM provider (PATCHPILOT_LLM_*); no fake/mock LLM in this project"
    )
    for item in items:
        if "requires_llm" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _autopilot_off_between_tests():
    """Keep the process-wide autopilot thread idle around every test (tests opt in explicitly)."""
    try:
        from app.orchestrator import orchestrator
    except Exception:
        orchestrator = None
    if orchestrator is not None:
        orchestrator._autopilot_enabled = False
    yield
    if orchestrator is not None:
        orchestrator._autopilot_enabled = False
