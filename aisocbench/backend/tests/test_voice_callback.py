import json
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.db import migrate,connect
from app.voice_callback import mount_voice_callback


def test_callback_is_tenant_scoped_bounded_and_replay_safe(tmp_path,monkeypatch):
    path = tmp_path/"voice.db"
    migrate(path)
    with connect(path) as db:
        db.execute("INSERT INTO tenants VALUES ('x','Training')")
        db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES ('x','c','Training','critical','investigating','inconclusive','triage','host','sensor',1,1,NULL)")
        db.execute("INSERT INTO events(id,tenant_id,case_id,kind,message,created_at) VALUES (1,'x','c','alert_received','private',1)")
        db.execute("INSERT INTO voice_calls(tenant_id,case_id,event_id,state,provider_id,due) VALUES ('x','c',1,'accepted','call-1',1)")
    secret = tmp_path/"key"
    secret.write_text("s"*48)
    config = tmp_path/"routes"
    config.write_text(json.dumps({"x":{"tokenFile":str(secret)},"y":{"tokenFile":str(secret)}}))
    monkeypatch.setenv("SOC_VOICE_CALLBACKS_FILE",str(config))
    app = FastAPI()
    mount_voice_callback(app,path)
    headers = {"Authorization":"Bearer "+"s"*48}
    data = {"message":{"type":"end-of-call-report","call":{"id":"call-1"},"endedReason":"customer-did-not-answer","artifact":{"transcript":"private words"}}}
    with TestClient(app) as client:
        url = "/api/integrations/vapi/x/callback"
        assert client.post(url,json=data).status_code==403
        assert client.post(url.replace("/x/","/y/"),json=data,headers=headers).status_code==404
        assert client.post(url,content=b"X"*262145,headers=headers).status_code==413
        assert client.post(url,json=data,headers=headers).json()=={"accepted":True,"duplicate":False}
        assert client.post(url,json=data,headers=headers).json()["duplicate"] is True
    with connect(path) as db:
        item = db.execute("SELECT * FROM voice_calls").fetchone()
        assert item["state"]=="unanswered" and item["transcript"] is None
        assert db.execute("SELECT count(*) FROM events WHERE kind='voice_unanswered'").fetchone()[0]==1


def test_callback_redacts_api_keys_and_bearer_in_retained_transcript(tmp_path, monkeypatch):
    path = tmp_path / "voice-redact.db"
    migrate(path)
    with connect(path) as db:
        db.execute("INSERT INTO tenants VALUES ('x','Training')")
        db.execute("INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES ('x','c','Training','critical','investigating','inconclusive','triage','host','sensor',1,1,NULL)")
        db.execute("INSERT INTO events(id,tenant_id,case_id,kind,message,created_at) VALUES (1,'x','c','alert_received','private',1)")
        db.execute("INSERT INTO voice_calls(tenant_id,case_id,event_id,state,provider_id,due) VALUES ('x','c',1,'accepted','call-2',1)")
    secret = tmp_path / "key"
    secret.write_text("s" * 48)
    config = tmp_path / "routes"
    config.write_text(json.dumps({"x": {"tokenFile": str(secret), "retainTranscript": True}}))
    monkeypatch.setenv("SOC_VOICE_CALLBACKS_FILE", str(config))
    app = FastAPI()
    mount_voice_callback(app, path)
    headers = {"Authorization": "Bearer " + "s" * 48}
    api_key = "nvapi-testKeyValue1234567890abcd"
    data = {"message": {"type": "end-of-call-report", "call": {"id": "call-2"}, "endedReason": "customer-ended-call",
                        "artifact": {"transcript": f"Token Bearer abc123 and key {api_key}"}}}
    with TestClient(app) as client:
        assert client.post("/api/integrations/vapi/x/callback", json=data, headers=headers).status_code == 200
    with connect(path) as db:
        transcript = db.execute("SELECT transcript FROM voice_calls WHERE provider_id='call-2'").fetchone()["transcript"]
        assert api_key not in transcript
        assert "abc123" not in transcript
        assert transcript == "Token [redacted] and key [redacted]"
