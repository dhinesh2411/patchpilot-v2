-- Period-windowed dashboard queries (CISO risk, analytics, attack graph) filter by tenant and creation time.
CREATE INDEX IF NOT EXISTS cases_created ON cases(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS model_usage_recent ON model_usage(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS alert_receipts_recent ON alert_receipts(tenant_id, observed_at);
CREATE INDEX IF NOT EXISTS reports_kind_case ON reports(tenant_id, kind, case_id);
-- Tenant-wide assistant budget counts recent user prompts.
CREATE INDEX IF NOT EXISTS chat_messages_tenant_recent ON chat_messages(tenant_id, role, created_at);
