CREATE TABLE risk_policies (
  tenant_id TEXT NOT NULL PRIMARY KEY REFERENCES tenants(id),
  version INTEGER NOT NULL CHECK (version >= 1),
  weights TEXT NOT NULL CHECK (json_valid(weights)),
  window_days INTEGER NOT NULL CHECK (window_days BETWEEN 1 AND 90),
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE risk_snapshots (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  bucket INTEGER NOT NULL,
  computed_at INTEGER NOT NULL,
  calc_version TEXT NOT NULL,
  policy_version INTEGER NOT NULL,
  score REAL,
  classification TEXT,
  coverage REAL NOT NULL CHECK (coverage BETWEEN 0 AND 1),
  factors TEXT NOT NULL CHECK (json_valid(factors)),
  PRIMARY KEY (tenant_id, bucket)
);
CREATE INDEX risk_snapshots_recent ON risk_snapshots(tenant_id, computed_at DESC);
