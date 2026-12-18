CREATE TABLE session_remediations (
 tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, outcome TEXT NOT NULL,
 reason TEXT NOT NULL, policy_version TEXT, sessions_revoked INTEGER NOT NULL,
 verified INTEGER NOT NULL, evidence_id TEXT, created_at INTEGER NOT NULL,
 PRIMARY KEY(tenant_id,case_id), FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
CREATE INDEX remediation_budget ON session_remediations(tenant_id,outcome,created_at);
