CREATE TABLE cases (
  tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT NOT NULL,
  title TEXT NOT NULL, severity TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status TEXT NOT NULL CHECK (status IN ('queued','investigating','escalated','closed')),
  verdict TEXT NOT NULL, summary TEXT NOT NULL, entity TEXT NOT NULL, source TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, closed_at INTEGER,
  PRIMARY KEY (tenant_id,id)
);
CREATE INDEX cases_queue ON cases(tenant_id,updated_at DESC,id);
CREATE TABLE evidence (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, case_id TEXT NOT NULL, source TEXT NOT NULL,
  kind TEXT NOT NULL, detail TEXT NOT NULL, observed_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id,id), FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE INDEX evidence_case ON evidence(tenant_id,case_id,observed_at);
CREATE TABLE events (
  id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, case_id TEXT NOT NULL,
  kind TEXT NOT NULL, message TEXT NOT NULL, created_at INTEGER NOT NULL,
  FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE INDEX events_case ON events(tenant_id,case_id,id);
CREATE TABLE reports (
  tenant_id TEXT NOT NULL,id TEXT NOT NULL,case_id TEXT NOT NULL,kind TEXT NOT NULL,
  title TEXT NOT NULL,summary TEXT NOT NULL,evidence_ids TEXT NOT NULL CHECK(json_valid(evidence_ids)),
  created_at INTEGER NOT NULL, PRIMARY KEY(tenant_id,id),
  FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE INDEX reports_case ON reports(tenant_id,case_id,created_at);
CREATE TABLE collector_state (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),source TEXT NOT NULL,cursor TEXT,
  next_at INTEGER NOT NULL DEFAULT 0,failures INTEGER NOT NULL DEFAULT 0,last_success INTEGER,last_error TEXT,
  PRIMARY KEY(tenant_id,source)
);
CREATE TABLE alert_receipts (
  tenant_id TEXT NOT NULL,source TEXT NOT NULL,external_id TEXT NOT NULL,case_id TEXT NOT NULL,
  rule TEXT NOT NULL, observed_at INTEGER NOT NULL, PRIMARY KEY(tenant_id,source,external_id),
  FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE TABLE work (
  tenant_id TEXT NOT NULL,case_id TEXT NOT NULL,stage TEXT NOT NULL,attempt INTEGER NOT NULL DEFAULT 0,
  due INTEGER NOT NULL,lease TEXT, PRIMARY KEY(tenant_id,case_id),
  FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE INDEX work_due ON work(due);
CREATE TABLE model_usage (
  tenant_id TEXT NOT NULL,case_id TEXT NOT NULL,stage TEXT NOT NULL,model TEXT NOT NULL,
  input_tokens INTEGER,output_tokens INTEGER,created_at INTEGER NOT NULL,
  FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
