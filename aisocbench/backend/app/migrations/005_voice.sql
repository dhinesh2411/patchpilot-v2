CREATE TABLE voice_calls (
 tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, event_id INTEGER NOT NULL REFERENCES events(id),
 state TEXT NOT NULL, provider_id TEXT, attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL,
 ended_reason TEXT, transcript TEXT, completed_at INTEGER,
 PRIMARY KEY(tenant_id,event_id), UNIQUE(tenant_id,provider_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE INDEX voice_due ON voice_calls(tenant_id,state,due);
CREATE INDEX case_entity_source ON cases(tenant_id,entity,source);
CREATE INDEX receipt_case ON alert_receipts(tenant_id,case_id);
