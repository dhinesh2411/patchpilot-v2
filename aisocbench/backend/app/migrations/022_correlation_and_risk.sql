-- Correlation: entity relationship graph, incident clusters, and risk assessment records.

-- Entity nodes: deduplicated entities observed across sources.
CREATE TABLE correlation_entities (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  id             TEXT NOT NULL,
  application_id TEXT,
  entity_type    TEXT NOT NULL CHECK (entity_type IN ('user','host','ip','domain','process','file','cloud_resource','session','certificate')),
  entity_value   TEXT NOT NULL,
  first_seen     INTEGER NOT NULL,
  last_seen      INTEGER NOT NULL,
  risk_score     REAL,
  tags           TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(tags)),
  metadata       TEXT CHECK (metadata IS NULL OR json_valid(metadata)),
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX correlation_entities_lookup ON correlation_entities(tenant_id, entity_type, entity_value);
CREATE INDEX correlation_entities_app ON correlation_entities(tenant_id, application_id, last_seen DESC);

-- Relationships between entities (observed, not inferred).
CREATE TABLE entity_relationships (
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  id              TEXT NOT NULL,
  src_entity_id   TEXT NOT NULL REFERENCES correlation_entities(id),
  dst_entity_id   TEXT NOT NULL REFERENCES correlation_entities(id),
  relationship    TEXT NOT NULL CHECK (relationship IN ('authenticates_as','executes','connects_to','resolves_to','accesses','lateral_move_to','associated_with')),
  confidence      TEXT NOT NULL DEFAULT 'observed' CHECK (confidence IN ('observed','correlated','inferred')),
  evidence_refs   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(evidence_refs)),
  first_seen      INTEGER NOT NULL,
  last_seen       INTEGER NOT NULL,
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX entity_relationships_src ON entity_relationships(tenant_id, src_entity_id);
CREATE INDEX entity_relationships_dst ON entity_relationships(tenant_id, dst_entity_id);

-- Correlated incident clusters: groups of events forming a potential attack chain.
CREATE TABLE incident_clusters (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  id             TEXT NOT NULL,
  application_id TEXT NOT NULL,
  title          TEXT NOT NULL,
  description    TEXT,
  attack_stages  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(attack_stages)),
  entity_ids     TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(entity_ids)),
  case_ids       TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(case_ids)),
  hunt_ids       TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(hunt_ids)),
  mitre_techniques TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(mitre_techniques)),
  confidence     TEXT NOT NULL DEFAULT 'low' CHECK (confidence IN ('high','medium','low')),
  severity       TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical','high','medium','low')),
  status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','investigating','resolved','false_positive')),
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX incident_clusters_app ON incident_clusters(tenant_id, application_id, status, severity);

-- Application-scoped risk snapshots (extends existing risk_snapshots with app-level granularity).
CREATE TABLE application_risk_scores (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  application_id TEXT NOT NULL,
  score          REAL NOT NULL CHECK (score BETWEEN 0 AND 100),
  classification TEXT NOT NULL CHECK (classification IN ('critical','high','medium','low','informational')),
  threat_severity_component    REAL,
  evidence_confidence_component REAL,
  asset_criticality_component  REAL,
  detection_coverage_component REAL,
  telemetry_completeness_component REAL,
  contributing_factors TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(contributing_factors)),
  confirmed_incidents INTEGER NOT NULL DEFAULT 0,
  open_cases         INTEGER NOT NULL DEFAULT 0,
  active_hunts       INTEGER NOT NULL DEFAULT 0,
  missing_telemetry_sources TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(missing_telemetry_sources)),
  computed_at    INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, application_id, computed_at)
);
CREATE INDEX application_risk_scores_latest ON application_risk_scores(tenant_id, application_id, computed_at DESC);
