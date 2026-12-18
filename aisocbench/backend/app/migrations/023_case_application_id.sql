-- Add application_id to cases for per-application filtering and risk computation.
ALTER TABLE cases ADD COLUMN application_id TEXT;
CREATE INDEX cases_app_id ON cases(tenant_id, application_id, created_at DESC) WHERE application_id IS NOT NULL;
