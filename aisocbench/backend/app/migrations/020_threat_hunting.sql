-- Threat hunt jobs: hypothesis-driven proactive searches against scoped telemetry.
CREATE TABLE threat_hunts (
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  id              TEXT NOT NULL,
  application_id  TEXT NOT NULL,
  hypothesis      TEXT NOT NULL,
  hunt_type       TEXT NOT NULL CHECK (hunt_type IN ('scheduled','ioc','mitre','behavioural','hypothesis','emerging_threat','investigation_triggered')),
  mitre_techniques TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(mitre_techniques)),
  data_sources    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(data_sources)),
  query_executed  TEXT,
  time_window_start INTEGER,
  time_window_end   INTEGER,
  status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','completed','failed','cancelled')),
  findings        TEXT CHECK (findings IS NULL OR json_valid(findings)),
  evidence_refs   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(evidence_refs)),
  confidence      TEXT CHECK (confidence IN ('high','medium','low','insufficient_data')),
  confidence_notes TEXT,
  recommended_next TEXT,
  detection_opportunity_id TEXT,
  model_used      TEXT,
  input_tokens    INTEGER,
  output_tokens   INTEGER,
  triggered_by    TEXT NOT NULL DEFAULT 'schedule' CHECK (triggered_by IN ('schedule','ioc','investigation','manual','detection_engineering')),
  triggered_case_id TEXT,
  created_at      INTEGER NOT NULL,
  started_at      INTEGER,
  completed_at    INTEGER,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX threat_hunts_pending ON threat_hunts(tenant_id, status, created_at) WHERE status IN ('queued','running');
CREATE INDEX threat_hunts_by_app ON threat_hunts(tenant_id, application_id, created_at DESC);

-- Field catalogue: maps actual available fields per source, prevents LLM hallucination of field names.
CREATE TABLE field_catalogue (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  source_type    TEXT NOT NULL,
  field_name     TEXT NOT NULL,
  field_type     TEXT NOT NULL CHECK (field_type IN ('string','integer','float','boolean','timestamp','json','array')),
  description    TEXT,
  coverage_pct   REAL,
  sample_values  TEXT CHECK (sample_values IS NULL OR json_valid(sample_values)),
  cql_supported  INTEGER NOT NULL DEFAULT 0 CHECK (cql_supported IN (0,1)),
  updated_at     INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, source_type, field_name)
);

-- Relax the ingested_events source_type constraint to support additional telemetry sources.
-- SQLite does not support ALTER COLUMN, so we recreate the table without the CHECK.
CREATE TABLE ingested_events_v2 (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  id             TEXT NOT NULL,
  application_id TEXT,
  event_id       TEXT,
  source_type    TEXT NOT NULL,
  source         TEXT NOT NULL,
  event_category TEXT,
  asset_id       TEXT,
  user_identity  TEXT,
  src_ip         TEXT,
  dst_ip         TEXT,
  process_name   TEXT,
  http_method    TEXT,
  http_path      TEXT,
  http_status    INTEGER,
  security_indicators TEXT CHECK (security_indicators IS NULL OR json_valid(security_indicators)),
  raw            TEXT NOT NULL CHECK (json_valid(raw)),
  provenance     TEXT CHECK (provenance IS NULL OR json_valid(provenance)),
  ingested_at    INTEGER NOT NULL,
  observed_at    INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX ingested_events_v2_app ON ingested_events_v2(tenant_id, application_id, observed_at DESC);
CREATE INDEX ingested_events_v2_source ON ingested_events_v2(tenant_id, source_type, observed_at DESC);

-- Migrate existing rows (preserving data, losing the old type constraint).
-- Old schema used raw_payload; new schema uses raw. Map them here.
INSERT OR IGNORE INTO ingested_events_v2 (tenant_id, id, source_type, source, raw, ingested_at, observed_at)
SELECT tenant_id, id, source_type, source,
  COALESCE(raw_payload, '{}'), created_at, observed_at
FROM ingested_events;

DROP TABLE ingested_events;
ALTER TABLE ingested_events_v2 RENAME TO ingested_events;
