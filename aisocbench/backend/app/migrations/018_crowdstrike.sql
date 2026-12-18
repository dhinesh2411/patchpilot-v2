-- CrowdStrike connection health published by the worker (no credentials), and Test Connection requests it answers.
CREATE TABLE integration_status (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  integration TEXT NOT NULL,
  status TEXT NOT NULL CHECK (json_valid(status)),
  reported_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, integration)
);

CREATE TABLE integration_tests (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  integration TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  requested_at INTEGER NOT NULL,
  completed_at INTEGER,
  ok INTEGER CHECK (ok IN (0,1)),
  result TEXT CHECK (result IS NULL OR json_valid(result)),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX integration_tests_pending ON integration_tests(integration, completed_at);
