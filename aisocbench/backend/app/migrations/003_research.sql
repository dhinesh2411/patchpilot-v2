CREATE TABLE research_reports (
 tenant_id TEXT NOT NULL REFERENCES tenants(id), id TEXT NOT NULL,
 actor TEXT NOT NULL REFERENCES users(id), created_at INTEGER NOT NULL,
 snapshot TEXT NOT NULL CHECK(json_valid(snapshot)),
 PRIMARY KEY(tenant_id,id)
);
CREATE INDEX research_recent ON research_reports(tenant_id,created_at DESC);
CREATE INDEX tenant_evidence_time ON evidence(tenant_id,observed_at DESC);
