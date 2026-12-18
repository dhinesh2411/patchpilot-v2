# CrowdStrike Integration Guide

**Version:** 1.0  
**Updated:** 2026-12-11

---

## Integration Overview

AISOCBench uses three separate CrowdStrike credential sets with different OAuth2 scopes:

| Credential Set | Purpose | Required Scopes |
|----------------|---------|-----------------|
| Investigation | Alert ingestion, L1/L2/L3 investigation | Alerts:Read, Detections:Read, Hosts:Read, Devices:Read |
| Telemetry Search | NGSIEM telemetry queries for threat hunting and detection engineering | Saved Searches:Execute, LogScale:Read (verify against your license) |
| Rule Deployment | Writing CQL correlation rules | Correlation Rules:Write |

---

## Official API References

Before configuring any integration, verify against official documentation:

- NGSIEM API: https://developer.crowdstrike.com/ngsiem/
- Correlation Rules: https://developer.crowdstrike.com/ngsiem/correlation-rules/
- Correlation Rules API Reference: https://developer.crowdstrike.com/api-reference/collections/correlation-rules/
- NGSIEM API Reference: https://developer.crowdstrike.com/api-reference/collections/ngsiem/
- NGSIEM Limits: https://developer.crowdstrike.com/ngsiem/limits/
- FalconPy SDK: https://github.com/CrowdStrike/falconpy
- Falcon MCP Server: https://github.com/CrowdStrike/falcon-mcp

**Verify your organization's specific Falcon licensing, regional endpoint, and enabled API scopes before implementing any integration.** Some NGSIEM features require specific licensing tiers.

---

## Regional Endpoints

| Region | Base URL |
|--------|----------|
| US-1 (default) | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |
| US-GOV-2 | `https://api.us-gov-2.crowdstrike.mil` |

Configure via `FALCON_BASE_URL` in `.env`.

---

## Investigation Integration (Existing)

**What it does:** Polls Falcon Alerts API for new detections, ingests scoped alerts into the investigation pipeline.

**Configuration:**
```env
CROWDSTRIKE_ENABLED=true
FALCON_CLIENT_ID=<investigation-client-id>
FALCON_CLIENT_SECRET=<investigation-client-secret>
FALCON_BASE_URL=https://api.crowdstrike.com
```

**MCP server (optional):** `CROWDSTRIKE_MCP_ENABLED=true` enables the official `falcon-mcp` server for richer L1/L2/L3 investigation context (read-only). Requires `CROWDSTRIKE_MCP_URL` or the managed container.

**Current limitation:** All alerts go to the `local` tenant without application-level scope filtering. Migration 019 adds the Application Asset Registry. The alert ingestion path must be updated to enforce scope before case creation.

---

## Telemetry Search Integration (New — Phase 2)

**Purpose:** Enables threat hunting and detection engineering against NGSIEM telemetry.

**Configuration:**
```env
FALCON_SEARCH_CLIENT_ID=<search-client-id>
FALCON_SEARCH_CLIENT_SECRET=<search-client-secret>
```

**Key API endpoints (verify against current documentation):**
- Execute a saved search: requires NGSIEM-specific endpoints
- Field discovery: enumerate available CQL fields for the field catalogue

**Important:** Do not share `FALCON_SEARCH_CLIENT_ID` with investigation credentials. The search credential should have no alert-write or rule-write scope.

**Field Catalogue:** Before generating any CQL query, the field catalogue must be populated from actual NGSIEM field metadata. Never hallucinate field names. The `field_catalogue` table (migration 020) stores discovered fields with their types and CQL support status.

---

## Rule Deployment Integration (New — Phase 4)

**Purpose:** Creates and manages CQL correlation rules in Falcon NGSIEM.

**Configuration:**
```env
FALCON_RULE_DEPLOYMENT_ENABLED=false  # Set true only after pilot validation
FALCON_RULE_CLIENT_ID=<rule-client-id>
FALCON_RULE_CLIENT_SECRET=<rule-client-secret>
```

**API Operations (verify endpoints against current API reference):**

```
# Create a correlation rule
POST /correlation-rules/entities/rules/v1
  Body: {
    "name": "AISOCBENCH-BEH-T1110-001",
    "description": "...",
    "status": "enabled",
    "pattern": "<CQL query>",
    "severity": 70,
    "outcome": "detection",
    ...
  }

# Update (disable for rollback)
PATCH /correlation-rules/entities/rules/v1
  Body: { "id": "<falcon_rule_id>", "enabled": false }

# Query existing rules (to avoid duplicates)
GET /correlation-rules/queries/rules/v1
```

**Verify:** The exact request/response schema, severity scale (numeric vs string), and required fields against the current API reference. API schemas change between versions.

---

## Application Scope Enforcement

The Application Asset Registry (migration 019) defines authorized scope per application:

- `authorized_agent_ids`: Falcon Agent IDs whose events belong to this application.
- `authorized_host_groups`: Falcon host group names.
- `falcon_cid`: Falcon Customer ID for MSSP/Flight Control scenarios.
- `aws_account_ids`, `azure_subscription_ids`: Cloud identity verification.

Alert ingestion must check the incoming alert's entity (hostname, IP, Falcon agent ID) against the authorized lists before creating a case. Unmapped alerts go to `alert_quarantine`.

---

## Read-Only Enforcement

The existing `CROWDSTRIKE_READ_ONLY=true` guard applies only to the investigation integration. The rule deployment integration has explicit write scope by design.

**Separation of write access:**
- Investigation service: `CROWDSTRIKE_READ_ONLY=true` (enforced at startup).
- Rule Deployment Service: separate process, separate credential, write scope is intentional and audited.
- LLM agents: never have access to any write credential.

---

## MCP Integration

The official `falcon-mcp` server provides read-only MCP tools for investigation context:
- `search_hosts`
- `get_detection_details`
- `search_detections`
- `search_indicators`
- `search_vulnerabilities`

The MCP server is started as a managed container (compose profile `crowdstrike-mcp`) or pointed at an existing deployment via `CROWDSTRIKE_MCP_URL`.

**MCP and direct API do not constitute independent evidence.** Both access the same underlying Falcon data. Independent verification requires genuinely independent sources (WAF logs, cloud audit logs, change management records).

---

## Licensing Requirements

Before enabling any capability, verify with your CrowdStrike account team:

- [ ] Falcon NGSIEM license includes correlation rule creation.
- [ ] API rate limits for your tier (see https://developer.crowdstrike.com/ngsiem/limits/).
- [ ] Data retention period (affects backtest window).
- [ ] MSSP Flight Control configuration if managing multiple CIDs.
- [ ] Event Streams scope if enabling `CROWDSTRIKE_EVENT_STREAM_ENABLED=true`.
