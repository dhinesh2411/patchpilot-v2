CREATE TABLE research_jobs (
 tenant_id TEXT NOT NULL, report_id TEXT NOT NULL, state TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, due INTEGER NOT NULL, lease TEXT,
 source TEXT, tool TEXT, error TEXT, observations TEXT NOT NULL DEFAULT '[]',
 updated_at INTEGER NOT NULL, PRIMARY KEY(tenant_id,report_id),
 FOREIGN KEY(tenant_id,report_id) REFERENCES research_reports(tenant_id,id)
);
CREATE INDEX research_due ON research_jobs(state,due);
CREATE TABLE research_job_history (
 id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL,report_id TEXT NOT NULL,at INTEGER NOT NULL,phase TEXT NOT NULL,
 FOREIGN KEY(tenant_id,report_id) REFERENCES research_jobs(tenant_id,report_id)
);
CREATE INDEX research_run_history ON research_job_history(tenant_id,report_id,id);
