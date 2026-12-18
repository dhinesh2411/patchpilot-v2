CREATE TABLE stage_investigations (
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  stage TEXT NOT NULL,
  detail TEXT NOT NULL CHECK (json_valid(detail)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, case_id, stage),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);

CREATE TABLE investigation_reports (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('closed_verified','escalated','recovery_exhausted')),
  body TEXT NOT NULL CHECK (json_valid(body)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);
CREATE INDEX investigation_reports_case ON investigation_reports(tenant_id, case_id, created_at DESC);
CREATE INDEX investigation_reports_recent ON investigation_reports(tenant_id, created_at DESC);
