CREATE TABLE notification_deliveries (
 tenant_id TEXT NOT NULL, event_id INTEGER NOT NULL REFERENCES events(id), channel TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL, state TEXT NOT NULL,
 lease TEXT, last_code INTEGER, PRIMARY KEY(tenant_id,event_id,channel)
);
CREATE INDEX notification_due ON notification_deliveries(state,due);
