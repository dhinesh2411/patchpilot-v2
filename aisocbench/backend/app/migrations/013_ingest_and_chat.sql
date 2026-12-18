CREATE TABLE ingested_events (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  source_type TEXT NOT NULL CHECK (source_type IN ('website','server','auth','cloud','firewall')),
  source TEXT NOT NULL,
  entity TEXT NOT NULL,
  message TEXT NOT NULL,
  raw_payload TEXT NOT NULL CHECK (json_valid(raw_payload)),
  risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  severity_level INTEGER NOT NULL CHECK (severity_level BETWEEN 1 AND 5),
  matched_rules TEXT NOT NULL CHECK (json_valid(matched_rules)),
  mitre_techniques TEXT NOT NULL CHECK (json_valid(mitre_techniques)),
  case_id TEXT,
  observed_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, dedup_key),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);
CREATE INDEX ingested_events_recent ON ingested_events(tenant_id, created_at DESC, id);
CREATE INDEX ingested_events_entity ON ingested_events(tenant_id, entity, observed_at DESC);

CREATE TABLE defense_recommendations (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  category TEXT NOT NULL,
  priority TEXT NOT NULL CHECK (priority IN ('critical','high','medium','low')),
  action_type TEXT NOT NULL,
  target TEXT NOT NULL,
  rationale TEXT NOT NULL,
  high_impact_containment INTEGER NOT NULL DEFAULT 0 CHECK (high_impact_containment IN (0,1)),
  status TEXT NOT NULL DEFAULT 'recommended' CHECK (status IN ('recommended','acknowledged','dismissed')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);
CREATE INDEX defense_recommendations_case ON defense_recommendations(tenant_id, case_id, created_at DESC);
CREATE INDEX defense_recommendations_recent ON defense_recommendations(tenant_id, created_at DESC, id);
CREATE INDEX cases_entity_source_status ON cases(tenant_id, entity, source, status, updated_at DESC);

CREATE TABLE chat_messages (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  case_id TEXT,
  role TEXT NOT NULL CHECK (role IN ('user','assistant','system')),
  content TEXT NOT NULL,
  evidence_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(evidence_ids)),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases(tenant_id, id)
);
CREATE INDEX chat_messages_recent ON chat_messages(tenant_id, user_id, created_at DESC, id);
