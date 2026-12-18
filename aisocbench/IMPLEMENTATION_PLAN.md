# Implementation Plan — AISOCBench Autonomous Cyber Defence Platform

**Version:** 1.0  
**Date:** 2026-12-11  
**Status:** Phase 1 complete; Phase 2 in progress

---

## Phase 1 — Architecture and Scope ✅ COMPLETE

### Completed in this session

| Deliverable | File(s) | Status |
|-------------|---------|--------|
| CEO Advisor assessment | CEO_ADVISOR_REVIEW.md | ✅ |
| CTO Advisor assessment | CTO_ADVISOR_REVIEW.md | ✅ |
| Agent architecture | AGENT_ARCHITECTURE.md | ✅ |
| Detection engineering architecture | DETECTION_ENGINEERING_ARCHITECTURE.md | ✅ |
| Detection validation methodology | DETECTION_VALIDATION_METHODOLOGY.md | ✅ |
| CrowdStrike integration guide | CROWDSTRIKE_INTEGRATION_GUIDE.md | ✅ |
| Rule deployment policy | RULE_DEPLOYMENT_POLICY.md | ✅ |
| Security review | SECURITY_REVIEW.md | ✅ |
| Test report baseline | TEST_REPORT.md | ✅ |
| 4 new agent roles | ai-agents/registry.py | ✅ |
| Application Asset Registry (DB + API) | migration 019, application_registry.py | ✅ |
| Detection Engineering DB schema | migration 021 | ✅ |
| Threat hunting DB schema | migration 020 | ✅ |
| Correlation and risk DB schema | migration 022 | ✅ |
| ingested_events type constraint relaxed | migration 020 | ✅ |
| .env.example updated | .env.example | ✅ |
| Detection-as-code directory | detections/ | ✅ |
| Backend API — application registry | application_registry.py | ✅ |
| Backend API — detection engineering | detection_engineering.py | ✅ |
| Threat hunt worker | workers/hunt.mjs | ✅ |
| Detection engineering worker | workers/detect_eng.mjs | ✅ |
| Risk assessment worker | workers/risk.mjs | ✅ |

### Still needed in Phase 1

- [ ] Alert ingestion scope filtering in `engine.mjs:ingestAlert` — check entity against `application_assets` before creating case; quarantine unmapped alerts.
- [ ] Application scope filtering on CrowdStrike poll — filter alerts by authorized Falcon agent IDs at source.
- [ ] Run existing test suite (`ai-agents/tests/`) and confirm no regressions.

---

## Phase 2 — Proactive Intelligence

### Required work

- [ ] Integrate threat hunt worker into main.mjs or start as separate process.
- [ ] Populate `field_catalogue` from actual Falcon NGSIEM field metadata API.
- [ ] Implement CrowdStrike NGSIEM telemetry search client (requires `FALCON_SEARCH_CLIENT_ID`).
- [ ] Wire hunt results → `detection_opportunities` automatically.
- [ ] Implement correlation entity extraction from existing evidence records.
- [ ] Implement correlation agent worker (`workers/correlation.mjs`) — entity resolution, relationship graph, cluster detection.
- [ ] Extend `intel` agent role to integrate VirusTotal, CISA KEV, MITRE ATT&CK enrichment.
- [ ] Risk assessment worker integrated into main loop or separate process.

### Schema changes needed

- [ ] Add `application_id` column to `cases` table (migration 023) for per-app filtering.

---

## Phase 3 — Detection Engineering

### Required work

- [ ] Integrate detect_eng.mjs into main process or separate worker process.
- [ ] Implement Gate 2 (query execution) using Falcon NGSIEM search API.
- [ ] Implement Gate 5 (historical backtest) with configurable lookback window.
- [ ] Implement Gate 6 (operational validation — alert volume estimation).
- [ ] Create labelled test telemetry fixtures for Gates 3 and 4 (requires security analyst input).
- [ ] Implement multi-model review: author → reviewer using configured `DETECTION_REVIEW_MODEL`.
- [ ] Generate rule files in `detections/{app}/candidates/` on successful Gate 1-2 pass.
- [ ] Schema/fingerprint validation test coverage.

---

## Phase 4 — Falcon Rule Deployment

### Required work

- [ ] Implement `workers/rule_deploy.mjs` — Rule Deployment Service (isolated process).
  - Loads `FALCON_RULE_CLIENT_ID/SECRET` only (not shared with other workers).
  - Deterministic policy check before every Falcon API call.
  - `POST /correlation-rules/entities/rules/v1` for creation.
  - `PATCH /correlation-rules/entities/rules/v1` for update/disable.
  - Idempotency: query existing rules by name before creating.
  - Confirm rule after creation by reading back from Falcon.
  - Persist `rule_deployments` record.
- [ ] Shadow testing: execute query without generating production detections.
- [ ] Canary deployment: enable on limited scope.
- [ ] Rollback: `PATCH` to `enabled=false` when rollback conditions met.
- [ ] Alert-volume monitoring for deployed rules.

**Prerequisite:** Verify Falcon NGSIEM license includes correlation rule creation. Test in development/sandbox environment before production.

---

## Phase 5 — Closed-Loop Improvement

### Required work

- [ ] Wire Falcon alert ingestion → application scope check → case creation.
- [ ] Wire investigation outcome (verdict=malicious_positive) → rule quality registry update.
- [ ] Self-validation prohibition: exclude rule's own alerts from gate 5 backtest.
- [ ] Rule quality metrics dashboard: precision, recall, F1 by rule, by application.
- [ ] Detection opportunity prioritization improved by investigation feedback.

---

## Phase 6 — Risk and Reporting

### Required work

- [ ] Wire risk.mjs into main loop (compute every hour per application).
- [ ] Generate automated CISO reports (weekly): extend workers/report.mjs.
- [ ] Detection Engineering Command Center frontend:
  - Active rules, candidate queue, validation pipeline, shadow/canary results.
  - MITRE ATT&CK coverage map per application.
  - Live security intelligence stream.
- [ ] AI Agent Command Center frontend:
  - All 13 agent roles with actual status, task, model, token consumption.
  - Interactive workflow visualization.
- [ ] CISO dashboard enhancements: detection coverage growth, mean time to detect.
- [ ] Automated threat hunting, detection engineering, and risk reports.

---

## Phase 7 — Production Readiness

### Required work

- [ ] Load testing at 10x pilot event volume.
- [ ] Security pen test on backend API and agent service.
- [ ] Integration test suite for application scope isolation.
- [ ] CI/CD pipeline (GitHub Actions or equivalent).
- [ ] PostgreSQL migration plan if SQLite concurrency limits are reached.
- [ ] SOC 2 audit trail review for rule deployment decisions.
- [ ] Deployment documentation (Docker Compose, Kubernetes).
- [ ] Operational monitoring: alerting on agent failures, detection quality degradation.
- [ ] Final CEO/CTO review with real pilot metrics.

---

## Architecture Decision Records

### ADR-001: SQLite for pilot phase
**Decision:** Keep SQLite with WAL mode for Phase 1-2.  
**Rationale:** Existing infrastructure; acceptable for 3 applications, low event volume.  
**Migration threshold:** Move to PostgreSQL when any background worker causes P95 write latency > 500ms or more than 5 concurrent workers share the DB.  
**Status:** Accepted.

### ADR-002: Separate credential sets for Falcon
**Decision:** Three separate CrowdStrike API client credential pairs.  
**Rationale:** Least-privilege; write credentials must never reach LLM context.  
**Status:** Accepted; implementation pending credential provisioning.

### ADR-003: Deterministic deployment service
**Decision:** Rule Deployment Service makes no LLM calls; all authorization is deterministic code.  
**Rationale:** LLM cannot be trusted to decide whether safety gates have passed.  
**Status:** Accepted; implementation in Phase 4.

### ADR-004: Detection-as-Code file registry
**Decision:** Rules stored in `detections/{app}/{stage}/` as JSON files in addition to DB records.  
**Rationale:** Version control, drift detection, human review, rollback history.  
**Status:** Accepted; structure created.
