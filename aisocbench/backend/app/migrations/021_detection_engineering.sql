-- Detection Engineering: opportunities, candidates, validation, and deployment records.

-- Discovered detection gaps and improvement opportunities.
CREATE TABLE detection_opportunities (
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  id               TEXT NOT NULL,
  application_id   TEXT NOT NULL,
  hypothesis       TEXT NOT NULL,
  supporting_event_refs TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(supporting_event_refs)),
  existing_coverage TEXT NOT NULL DEFAULT 'none' CHECK (existing_coverage IN ('none','partial','adequate','unknown')),
  threat_relevance TEXT CHECK (threat_relevance IN ('critical','high','medium','low')),
  estimated_priority INTEGER NOT NULL DEFAULT 50,
  required_telemetry TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(required_telemetry)),
  potential_fp_sources TEXT,
  discovery_source TEXT NOT NULL CHECK (discovery_source IN ('proactive_detection','threat_hunt','correlation','investigation','intel','manual')),
  related_case_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(related_case_ids)),
  related_hunt_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(related_hunt_ids)),
  mitre_techniques TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(mitre_techniques)),
  status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_progress','rule_created','dismissed','duplicate')),
  rule_candidate_id TEXT,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX detection_opportunities_open ON detection_opportunities(tenant_id, application_id, estimated_priority DESC) WHERE status='open';

-- Generated CQL rule candidates awaiting review and validation.
CREATE TABLE rule_candidates (
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  id               TEXT NOT NULL,
  application_id   TEXT NOT NULL,
  opportunity_id   TEXT,
  name             TEXT NOT NULL,
  description      TEXT NOT NULL,
  detection_objective TEXT NOT NULL,
  attack_hypothesis TEXT NOT NULL,
  cql_query        TEXT NOT NULL,
  severity         TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','informational')),
  mitre_techniques TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(mitre_techniques)),
  search_window_seconds INTEGER NOT NULL DEFAULT 3600,
  schedule_cron    TEXT,
  grouping_fields  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(grouping_fields)),
  threshold_count  INTEGER NOT NULL DEFAULT 1,
  suppression_seconds INTEGER NOT NULL DEFAULT 0,
  expected_alert_volume TEXT,
  potential_fp_sources TEXT,
  required_fields  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(required_fields)),
  evidence_refs    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(evidence_refs)),
  author_model     TEXT,
  reviewer_model   TEXT,
  rule_version     INTEGER NOT NULL DEFAULT 1,
  fingerprint      TEXT NOT NULL,
  status           TEXT NOT NULL DEFAULT 'draft' CHECK (status IN (
    'draft','reviewing','validating','backtesting','shadow','canary','active',
    'monitoring','validation_failed','rejected','awaiting_approval',
    'deployment_failed','degraded','quarantined','rolled_back','retired'
  )),
  falcon_rule_id   TEXT,
  falcon_rule_version INTEGER,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, opportunity_id) REFERENCES detection_opportunities(tenant_id, id)
);
CREATE UNIQUE INDEX rule_candidates_fingerprint ON rule_candidates(tenant_id, application_id, fingerprint);
CREATE INDEX rule_candidates_active ON rule_candidates(tenant_id, application_id, status);

-- Validation gate results for each rule candidate (one row per gate attempt).
CREATE TABLE rule_validation_results (
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  id               TEXT NOT NULL,
  rule_candidate_id TEXT NOT NULL,
  gate             TEXT NOT NULL CHECK (gate IN (
    'schema','query','positive_cases','negative_cases','backtest','operational','isolation','policy'
  )),
  passed           INTEGER NOT NULL CHECK (passed IN (0,1)),
  detail           TEXT NOT NULL CHECK (json_valid(detail)),
  backtested_window_days INTEGER,
  tp_count         INTEGER,
  fp_count         INTEGER,
  tn_count         INTEGER,
  fn_count         INTEGER,
  precision_score  REAL,
  recall_score     REAL,
  f1_score         REAL,
  alerts_per_hour  REAL,
  query_duration_ms INTEGER,
  validated_at     INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX rule_validation_results_rule ON rule_validation_results(tenant_id, rule_candidate_id, gate);

-- Deployment records: immutable audit trail for every Falcon API operation.
CREATE TABLE rule_deployments (
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  id               TEXT NOT NULL,
  rule_candidate_id TEXT NOT NULL,
  application_id   TEXT NOT NULL,
  operation        TEXT NOT NULL CHECK (operation IN ('create','update','disable','delete','rollback')),
  falcon_rule_id   TEXT,
  falcon_rule_name TEXT,
  falcon_rule_version INTEGER,
  policy_snapshot  TEXT NOT NULL CHECK (json_valid(policy_snapshot)),
  authorized_by    TEXT NOT NULL,
  deployed_at      INTEGER NOT NULL,
  confirmed_at     INTEGER,
  rollback_at      INTEGER,
  rollback_reason  TEXT,
  status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','confirmed','failed','rolled_back')),
  api_response     TEXT CHECK (api_response IS NULL OR json_valid(api_response)),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX rule_deployments_rule ON rule_deployments(tenant_id, rule_candidate_id, deployed_at DESC);
CREATE INDEX rule_deployments_active ON rule_deployments(tenant_id, application_id, status) WHERE status='confirmed';

-- Behavioural baselines per application and event category (for anomaly detection).
CREATE TABLE behavioural_baselines (
  tenant_id        TEXT NOT NULL REFERENCES tenants(id),
  application_id   TEXT NOT NULL,
  baseline_key     TEXT NOT NULL,
  metric           TEXT NOT NULL,
  window_type      TEXT NOT NULL CHECK (window_type IN ('hourly','daily','weekly')),
  mean             REAL,
  stddev           REAL,
  ewma             REAL,
  p50              REAL,
  p95              REAL,
  p99              REAL,
  sample_count     INTEGER NOT NULL DEFAULT 0,
  last_updated     INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, application_id, baseline_key, metric, window_type)
);
