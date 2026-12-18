CREATE TABLE jira_sync (
 tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, origin TEXT NOT NULL, issue_key TEXT NOT NULL,
 policy_hash TEXT NOT NULL, desired TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('queued','running','verified','failed')),
 attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL, lease TEXT, last_error TEXT,
 PRIMARY KEY(tenant_id,case_id), UNIQUE(origin,issue_key),
 FOREIGN KEY(tenant_id,case_id) REFERENCES cases(tenant_id,id)
);
