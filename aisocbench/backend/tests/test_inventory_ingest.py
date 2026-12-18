import time

from app.db import connect, migrate
from app.inventory import inventory


def test_http_ingest_tenant_reports_pipeline_agents_configured(tmp_path, monkeypatch):
    path = tmp_path / "i.db"
    migrate(path)
    now = int(time.time())
    monkeypatch.setenv("SOC_INGEST_TENANT", "red")
    monkeypatch.setenv("SOC_INGEST_TOKEN", "x" * 40)
    monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)
    with connect(path) as db:
        db.execute("INSERT INTO tenants VALUES ('red','Red')")
        db.execute("INSERT INTO tenants VALUES ('blue','Blue')")
        db.execute("INSERT INTO runtime_publication VALUES ('worker',?)", (now,))
        # Worker published an ingest-only tenant: no MCP sources, model bound.
        db.execute("INSERT INTO worker_inventory VALUES ('red',0,0,0,1,0,0,'disabled')")
    with connect(path) as db:
        red = inventory(db, "red", now)
        blue = inventory(db, "blue", now)
    states = {a["id"]: a["state"] for a in red["agents"]}
    assert states["triage"] == states["deep"] == states["advanced"] == "configured"
    assert states["supervisor"] == states["reporting"] == "configured"
    assert states["verification"] == "unconfigured"
    connectors = {c["name"]: c["state"] for c in red["connectors"]}
    assert connectors["HTTP alert ingest"] == "configured" and connectors["MCP alert intake"] == "unconfigured"
    blue_states = {a["id"]: a["state"] for a in blue["agents"]}
    assert blue_states["supervisor"] == "unconfigured" and blue_states["triage"] == "unconfigured"
    assert {c["name"]: c["state"] for c in blue["connectors"]}["HTTP alert ingest"] == "unconfigured"
