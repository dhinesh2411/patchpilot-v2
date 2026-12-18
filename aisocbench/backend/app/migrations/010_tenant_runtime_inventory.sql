CREATE TABLE runtime_publication (
  service TEXT PRIMARY KEY CHECK(service IN ('worker','notifier')), published_at INTEGER NOT NULL
);
CREATE TABLE worker_inventory (
  tenant_id TEXT PRIMARY KEY REFERENCES tenants(id),
  source_count INTEGER NOT NULL, verifier_count INTEGER NOT NULL, closure_rules INTEGER NOT NULL,
  model_bound INTEGER NOT NULL, voice_route INTEGER NOT NULL, on_call INTEGER NOT NULL,
  session_policy TEXT NOT NULL CHECK(session_policy IN ('disabled','dry_run','execute'))
);
CREATE TABLE channel_inventory (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  channel TEXT NOT NULL CHECK(channel IN ('slack','teams','webhook')),
  PRIMARY KEY (tenant_id,channel)
);
