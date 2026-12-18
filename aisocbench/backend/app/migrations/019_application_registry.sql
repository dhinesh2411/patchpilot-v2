-- Application Asset Registry: trusted scope boundary for all telemetry, alert ingestion, and rule deployment.
-- Agents must reject events whose application_id is not in this table.
CREATE TABLE application_assets (
  tenant_id         TEXT NOT NULL REFERENCES tenants(id),
  application_id    TEXT NOT NULL,
  name              TEXT NOT NULL,
  falcon_cid        TEXT,
  cloud_provider    TEXT CHECK (cloud_provider IN ('aws','azure','gcp','on-prem','multi')),
  criticality       TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('critical','high','medium','low')),
  environment       TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production','staging','development','test')),
  business_owner    TEXT,
  authorized_agent_ids  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(authorized_agent_ids)),
  authorized_host_groups TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(authorized_host_groups)),
  host_identifiers  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(host_identifiers)),
  aws_account_ids   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(aws_account_ids)),
  azure_subscription_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(azure_subscription_ids)),
  cloud_resource_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cloud_resource_ids)),
  authorized_log_connectors TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(authorized_log_connectors)),
  auto_deploy_rules INTEGER NOT NULL DEFAULT 0 CHECK (auto_deploy_rules IN (0,1)),
  max_alerts_per_hour INTEGER NOT NULL DEFAULT 20,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  PRIMARY KEY (tenant_id, application_id)
);

-- Pre-configure the four supported applications. Credentials and scope identifiers may be updated by administrators.
INSERT INTO application_assets (tenant_id, application_id, name, cloud_provider, criticality, environment, authorized_agent_ids, authorized_host_groups, host_identifiers, aws_account_ids, azure_subscription_ids, cloud_resource_ids, authorized_log_connectors, created_at, updated_at)
SELECT id, 'beh', 'BEH from CrowdStrike', 'multi', 'critical', 'production', '[]', '[]', '[]', '[]', '[]', '[]', '["crowdstrike"]', strftime('%s','now'), strftime('%s','now') FROM tenants WHERE id='local'
ON CONFLICT DO NOTHING;

INSERT INTO application_assets (tenant_id, application_id, name, cloud_provider, criticality, environment, authorized_agent_ids, authorized_host_groups, host_identifiers, aws_account_ids, azure_subscription_ids, cloud_resource_ids, authorized_log_connectors, created_at, updated_at)
SELECT id, 'chaos-game', 'Chaos Game', 'multi', 'high', 'production', '[]', '[]', '[]', '[]', '[]', '[]', '["chaos-game"]', strftime('%s','now'), strftime('%s','now') FROM tenants WHERE id='local'
ON CONFLICT DO NOTHING;

INSERT INTO application_assets (tenant_id, application_id, name, cloud_provider, criticality, environment, authorized_agent_ids, authorized_host_groups, host_identifiers, aws_account_ids, azure_subscription_ids, cloud_resource_ids, authorized_log_connectors, created_at, updated_at)
SELECT id, 'upg', 'UPG', 'multi', 'high', 'production', '[]', '[]', '[]', '[]', '[]', '[]', '["upg"]', strftime('%s','now'), strftime('%s','now') FROM tenants WHERE id='local'
ON CONFLICT DO NOTHING;

INSERT INTO application_assets (tenant_id, application_id, name, cloud_provider, criticality, environment, authorized_agent_ids, authorized_host_groups, host_identifiers, aws_account_ids, azure_subscription_ids, cloud_resource_ids, authorized_log_connectors, created_at, updated_at)
SELECT id, 'chaos-game-gitlab', 'GitLab Server for Chaos Game', 'on-prem', 'high', 'production', '[]', '[]', '[]', '[]', '[]', '[]', '["gitlab"]', strftime('%s','now'), strftime('%s','now') FROM tenants WHERE id='local'
ON CONFLICT DO NOTHING;

-- Unmapped alerts quarantine log
CREATE TABLE alert_quarantine (
  tenant_id      TEXT NOT NULL REFERENCES tenants(id),
  id             TEXT NOT NULL,
  source         TEXT NOT NULL,
  external_id    TEXT NOT NULL,
  raw_entity     TEXT,
  raw_hostname   TEXT,
  reason         TEXT NOT NULL,
  quarantined_at INTEGER NOT NULL,
  resolved_at    INTEGER,
  resolved_by    TEXT,
  resolution     TEXT,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX alert_quarantine_unresolved ON alert_quarantine(tenant_id, resolved_at) WHERE resolved_at IS NULL;
