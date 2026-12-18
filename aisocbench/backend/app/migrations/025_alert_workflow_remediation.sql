CREATE TABLE case_workflow_meta (
  tenant_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  assigned_to TEXT,
  resolution_note TEXT,
  resolved_by TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, case_id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);

CREATE TABLE event_actors (
  tenant_id TEXT NOT NULL,
  event_id INTEGER NOT NULL REFERENCES events(id),
  actor TEXT NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);
CREATE INDEX event_actors_lookup ON event_actors(tenant_id, event_id);

CREATE TABLE remediation_actions (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  recommendation_id TEXT,
  action_type TEXT NOT NULL,
  category TEXT NOT NULL,
  target TEXT NOT NULL,
  priority TEXT NOT NULL CHECK (priority IN ('critical','high','medium','low')),
  high_impact INTEGER NOT NULL DEFAULT 0 CHECK (high_impact IN (0,1)),
  status TEXT NOT NULL CHECK (status IN ('executing','remediated','verified','rolled_back','failed')),
  execution_mode TEXT NOT NULL CHECK (execution_mode IN ('governed_playbook','session_revocation','manual_runbook')),
  blast_radius TEXT NOT NULL,
  rollback_plan TEXT NOT NULL,
  operator_note TEXT NOT NULL,
  requested_by TEXT NOT NULL,
  approved_by TEXT NOT NULL,
  evidence_id TEXT,
  verification_evidence_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  completed_at INTEGER,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);
CREATE INDEX remediation_actions_case ON remediation_actions(tenant_id, case_id, created_at DESC);
CREATE INDEX remediation_actions_recent ON remediation_actions(tenant_id, created_at DESC, id);

-- Reconcile ingested_events columns dropped by migration 020 with 013/020 superset schema.
CREATE TABLE ingested_events_v3 (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  dedup_key TEXT,
  application_id TEXT,
  event_id TEXT,
  source_type TEXT NOT NULL,
  source TEXT NOT NULL,
  event_category TEXT,
  asset_id TEXT,
  user_identity TEXT,
  src_ip TEXT,
  dst_ip TEXT,
  process_name TEXT,
  http_method TEXT,
  http_path TEXT,
  http_status INTEGER,
  entity TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  raw_payload TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(raw_payload)),
  raw TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(raw)),
  security_indicators TEXT CHECK (security_indicators IS NULL OR json_valid(security_indicators)),
  provenance TEXT CHECK (provenance IS NULL OR json_valid(provenance)),
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
  severity_level INTEGER NOT NULL DEFAULT 1 CHECK (severity_level BETWEEN 1 AND 5),
  matched_rules TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(matched_rules)),
  mitre_techniques TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(mitre_techniques)),
  case_id TEXT,
  observed_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT 0,
  ingested_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);

INSERT INTO ingested_events_v3 (
  tenant_id, id, application_id, event_id, source_type, source, event_category,
  asset_id, user_identity, src_ip, dst_ip, process_name, http_method, http_path, http_status,
  security_indicators, raw, raw_payload, provenance, ingested_at, observed_at, created_at
)
SELECT
  tenant_id, id, application_id, event_id, source_type, source, event_category,
  asset_id, user_identity, src_ip, dst_ip, process_name, http_method, http_path, http_status,
  security_indicators, raw, COALESCE(NULLIF(raw, ''), '{}'), provenance, ingested_at, observed_at, ingested_at
FROM ingested_events;

DROP TABLE ingested_events;
ALTER TABLE ingested_events_v3 RENAME TO ingested_events;

CREATE UNIQUE INDEX ingested_events_dedup ON ingested_events(tenant_id, dedup_key) WHERE dedup_key IS NOT NULL;
CREATE INDEX ingested_events_recent ON ingested_events(tenant_id, created_at DESC, id);
CREATE INDEX ingested_events_entity ON ingested_events(tenant_id, entity, observed_at DESC);
CREATE INDEX ingested_events_case ON ingested_events(tenant_id, case_id, observed_at DESC) WHERE case_id IS NOT NULL;
CREATE INDEX ingested_events_app ON ingested_events(tenant_id, application_id, observed_at DESC);
CREATE INDEX ingested_events_source ON ingested_events(tenant_id, source_type, observed_at DESC);
