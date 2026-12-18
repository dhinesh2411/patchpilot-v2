import time

from app.db import connect, migrate
from app.inventory import inventory


def states(result):
    return {i["id"]: i["state"] for i in result["setup"]}


def test_setup_checklist_tracks_the_connect_and_go_loop(tmp_path, monkeypatch):
    path = tmp_path / "s.db"
    migrate(path)
    now = int(time.time())
    monkeypatch.delenv("SOC_INGEST_TENANT", raising=False)
    monkeypatch.delenv("SOC_INGEST_TOKEN", raising=False)
    monkeypatch.delenv("SOC_INGEST_TOKEN_FILE", raising=False)
    with connect(path) as db:
        db.execute("INSERT INTO tenants VALUES ('red','Red')")
    with connect(path) as db:
        empty = states(inventory(db, "red", now))
    assert empty["worker"] == empty["model"] == empty["intake"] == "missing"
    assert empty["notifications"] == "missing" and empty["verification"] == "attention"

    with connect(path) as db:
        db.execute("INSERT INTO runtime_publication VALUES ('worker',?),('notifier',?)", (now, now))
        db.execute("INSERT INTO worker_inventory VALUES ('red',1,0,0,1,0,0,'disabled')")
        db.execute("INSERT INTO collector_state(tenant_id,source,last_success,failures) VALUES ('red','crowdstrike',?,0)", (now,))
        db.execute("INSERT INTO channel_inventory VALUES ('red','teams')")
    with connect(path) as db:
        ready = inventory(db, "red", now)
    got = states(ready)
    assert got["worker"] == got["model"] == got["intake"] == got["notifications"] == "ok"
    assert got["ai_runs"] == "idle" and got["verification"] == "attention"
    assert "Teams" in next(i["detail"] for i in ready["setup"] if i["id"] == "notifications")

    with connect(path) as db:
        db.execute("UPDATE collector_state SET failures=3 WHERE tenant_id='red'")
    with connect(path) as db:
        failing = inventory(db, "red", now)
    assert states(failing)["intake"] == "attention"
    assert "crowdstrike" in next(i["detail"] for i in failing["setup"] if i["id"] == "intake")
    serialized = str(failing)
    assert "token" not in serialized.lower() or "SOC_AGENT_TOKEN" in serialized
