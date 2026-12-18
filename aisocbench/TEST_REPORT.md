# Test Report

**Version:** 1.0  
**Date:** 2026-12-11  
**Status:** Baseline established; new component tests pending

---

## Baseline Test Status

Existing test suites were not executed in this session (no test runner was invoked). The following describes the test infrastructure discovered during repository inspection.

### ai-agents/ tests

**Test files found:**
- `ai-agents/tests/test_agent.py`
- `ai-agents/tests/test_registry.py`
- `ai-agents/tests/test_structured.py`
- `ai-agents/tests/test_vertex.py`

**Pytest cache present:** `.pytest_cache/` exists, indicating tests have been run previously.

**Coverage:** Tests cover analyst, registry, structured output validation, and Vertex AI endpoint. Workers (Node.js) are not covered by the Python test suite.

### workers/ tests

**No test files found** in `workers/`. The investigation pipeline (engine.mjs, falcon.mjs, report.mjs) is untested by automated tests.

### detections/ tests

**New:** `detections/tests/test_rule_schema.py` added in this session. Tests:
- Rule JSON schema validation.
- Prohibited capabilities (remediation=false, containment=false).
- Evidence references non-empty.
- Application scope (application_id must be beh/upg/clashgame).

**Status:** Tests pass trivially (no rule files in candidates/validated/deployed yet — parametrized tests collect 0 cases).

---

## Changes Made in This Session

### Registry (ai-agents/registry.py)
**Change:** Added 4 new agent roles: `threat_hunt`, `detection_engineering`, `correlation`, `risk_assessment`.  
**Test coverage:** `test_registry.py` should cover this — verify it asserts on ROLES length or specific keys.  
**Manual verification needed:** Run `python -m pytest ai-agents/tests/test_registry.py -v`.

### Database Migrations (019-022)
**Change:** 4 new migrations adding:
- application_assets, alert_quarantine (019)
- threat_hunts, field_catalogue, ingested_events relaxed constraint (020)
- detection_opportunities, rule_candidates, rule_validation_results, rule_deployments, behavioural_baselines (021)
- correlation_entities, entity_relationships, incident_clusters, application_risk_scores (022)

**Migration 020 risk:** Recreates `ingested_events` table without the type CHECK constraint. If existing rows have source_type values outside the old enum, they will pass through without error. Verify before running in production: `SELECT DISTINCT source_type FROM ingested_events;`

**Test coverage:** No automated migration tests exist. Required: a migration test that runs all migrations against a fresh SQLite database and verifies the schema.

### .env.example
**Change:** Added detection engineering, threat hunting, correlation, risk assessment, and rule deployment configuration variables.  
**Test coverage:** None. Manual review required.

### detections/ directory
**Change:** Created detection-as-code directory structure with schema, templates, policies, app subdirectories, and schema validation test.

---

## Tests Required (Not Yet Implemented)

| Test | Priority | Why |
|------|----------|-----|
| Migration runner: apply all 22 migrations to empty DB | P1 | Verifies migration 020 (table recreation) is safe |
| Application scope: alert from unauthorized entity is quarantined | P1 | Core safety control |
| Application scope: alert from authorized entity creates case | P1 | Core function |
| Cross-application isolation: BEH event cannot appear in UPG investigation | P1 | Tenant safety |
| Kill switch: detection engineering halts when DETECTION_ENGINEERING_KILL_SWITCH=true | P1 | Safety control |
| Deployment budget: 6th rule rejected when daily limit is 5 | P1 | Safety control |
| Gate 7 isolation: rule matching cross-app events fails gate | P1 | Safety control |
| Registry: all 13 roles present with correct runtime types | P2 | Regression |
| Backtest self-validation prohibition: rule's own alerts excluded | P2 | Data integrity |

---

## How to Run Existing Tests

```bash
# Python ai-agents tests
cd ai-agents
python -m pytest tests/ -v

# Detection rule schema tests
cd detections
python -m pytest tests/ -v
```

---

## Integration Testing Requirements

Integration tests require actual CrowdStrike credentials and must run against a Falcon sandbox or development environment:

- Alert ingestion with application scope filtering.
- MCP investigation context gathering.
- CQL query execution (gate 2 validation).
- Rule creation and rollback (requires rule-deployment credential with Correlation Rules:Write scope).

**Do not run integration tests against production Falcon without explicit administrator authorization.**
