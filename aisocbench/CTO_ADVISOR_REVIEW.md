# CTO Advisor Review — AISOCBench Technical Architecture

**Reviewed:** 2026-12-11  
**Reviewer role:** CTO Advisor (c-level-skills:cto-advisor)  
**Confidence:** 🟢 verified — based on direct codebase inspection (all 18 migrations, engine.mjs, registry.py, analyst.py, source.mjs, falcon.mjs, config.mjs, .env.example).

---

## Bottom Line

The existing investigation pipeline is well-engineered: durable SQLite work queue with WAL, independent verification with strict evidence citation, model-agnostic AI gateway, audit trail. The architecture can support Phase 1-2 of the roadmap without changes. **SQLite WAL mode will constrain multi-agent concurrency at pilot scale** — this is the primary technical risk. The detection engineering pipeline does not exist yet; building it correctly is a 3–4 month engineering effort.

---

## Existing Architecture Assessment

### 🟢 What is working well

| Component | Assessment |
|-----------|------------|
| SQLite WAL + PRAGMA foreign_keys + busy_timeout | Correct configuration for single-writer multi-reader |
| Durable work queue with lease, retry, dead-letter | Production-grade; prevents lost jobs on crash |
| Model-agnostic analyst (OpenAI, Vertex, Ollama) | Correct — avoids vendor lock-in |
| Citation enforcement in model output validation | Critical safety control; correctly implemented |
| Independent verification before case closure | Correctly prevents AI self-closing cases |
| Secret redaction in analyst.py | Present; verify completeness against new telemetry sources |
| CrowdStrike integration: read-only with explicit guard | `CROWDSTRIKE_READ_ONLY=true` enforced at startup |
| Multi-tenant design from day 1 | `tenant_id` on every table; correct |

### 🟡 Concerns

**1. Single credential set for CrowdStrike**  
Currently one `FALCON_CLIENT_ID/SECRET` pair for everything. The spec requires three: investigation (existing), telemetry search (new), rule deployment (new). Rule-writing credentials must be isolated to the deployment service only — never passed to any LLM-accessible tool.

**2. `ingested_events.source_type` CHECK constraint**  
Blocks `IN ('website','server','auth','cloud','firewall')`. AWS CloudTrail, GuardDuty, Azure Activity Logs, and Docker telemetry will be rejected. Migration 020 recreates this table without the constraint. **Risk:** any existing data with types outside the old enum will pass through; verify before running in production.

**3. No application asset registry**  
BEH, UPG, ClashGame are not configured anywhere in the codebase. All alerts currently go to the `local` tenant with no application-level scope enforcement. Migration 019 adds the registry. The alert ingestion path (`engine.mjs:ingestAlert`) must be updated to reject alerts from unauthorized applications before case creation.

**4. Risk tables exist without a worker**  
`risk_policies` and `risk_snapshots` tables are present (migration 014) but no worker computes risk scores. Migration 022 adds `application_risk_scores`. The risk assessment worker is missing.

---

## Engineering Maturity Assessment

| Dimension | Rating | Evidence |
|-----------|--------|----------|
| Backend correctness | High | Atomic transactions, optimistic concurrency (lease check before commit) |
| AI safety controls | High | Citation enforcement, disposition never sets case verdict, independent verification |
| Test coverage | Low | No test runner output available; test files exist for ai-agents but not for workers |
| Observability | Medium | JSON structured logging per request; no metrics endpoint or alerting |
| Documentation | Medium | CONNECT.md referenced but not read; README likely describes working features |
| CI/CD | Unknown | No CI config found in repository root |
| Security | Medium | HMAC token auth on agent service; no rate limiting visible on backend routes |

---

## SQLite Concurrency and Workload Limitations

**Current load:** Single background poll + investigation worker. WAL mode handles this fine.

**Planned load (Phase 2):** Add threat hunting (every 15 min), correlation (continuous), detection engineering (every 30 min), risk assessment (every hour). This creates 4+ concurrent writers.

SQLite WAL allows multiple readers but **one writer at a time**. With `busy_timeout=10000ms`, short bursts are handled. The risk is:

- A long-running threat hunt query (minutes) holds the write lock while inserting findings.
- Investigation steps are delayed past the 90-second lease window.
- Cases enter retry loops unnecessarily.

**Recommendation:** For the pilot phase (3 applications, low event volume), WAL + busy_timeout is acceptable **if** we:
1. Keep threat hunt writes small (insert summary, not raw telemetry rows).
2. Run each background worker in its own Node.js process (not shared SQLite connection).
3. Instrument write contention with `PRAGMA wal_checkpoint` statistics.

**Migration threshold:** Move to PostgreSQL when any of:
- P95 write latency exceeds 500ms.
- More than 5 background worker processes share the database.
- Event volume exceeds ~10,000 ingested events/day.

A PostgreSQL migration plan is included in IMPLEMENTATION_PLAN.md.

---

## Detection Engineering Technical Architecture

The detection engineering pipeline does not exist. What must be built:

### Required components (in dependency order)

1. **Field catalogue service** — discovers actual CQL-queryable fields from Falcon NGSIEM. Without this, LLM-generated queries will reference non-existent fields. Migration 020 adds the `field_catalogue` table.

2. **Telemetry search credential** — isolated `FALCON_SEARCH_CLIENT_ID` for read-only NGSIEM queries. Must never be passed to LLMs.

3. **Detection opportunity registry** — identifies gaps from investigation outcomes, hunt findings, and correlation results. Migration 021 adds `detection_opportunities`.

4. **CQL generation service** — takes an opportunity + field catalogue + evidence refs and generates a structured rule spec before the CQL query. The spec validates field existence, application scope, and prohibited operations.

5. **Multi-agent review** — author model generates; reviewer model (preferably different family) critiques. Currently analyst.py uses one model. Need to route generation and review to configurable separate models.

6. **8-gate validation engine** — gates 1 (schema), 2 (query execution), 5 (backtest), 7 (isolation) are deterministic. Gates 3 (positive cases), 4 (negative cases) require labelled test telemetry. Gate 6 (operational) measures alert volume.

7. **Rule deployment service** — the only component with write credentials. Deterministic Python wrapper around FalconPy or direct REST. Never calls the LLM. Validates policy before every API call.

### Critical safety controls

- **No LLM access to write credentials.** The deployment service is a deterministic service; the LLM submits a rule candidate ID, not a Falcon API call.
- **Fingerprinting prevents duplicate rules.** `rule_candidates.fingerprint` unique index (migration 021).
- **Self-validation prohibition.** A rule's own Falcon alerts must not be used as positive test cases for that rule during its validation lifecycle.

---

## Model Selection Guidance

| Task | Recommended approach |
|------|---------------------|
| CQL rule generation | Strongest available model (spec: `DETECTION_ENGINEERING_MODEL`). High stakes; pay for quality. |
| Rule review | Different model family from author (`DETECTION_REVIEW_MODEL`). Reduces correlated errors. |
| Threat hunting | Medium capability model sufficient (`THREAT_HUNTING_MODEL`). |
| Risk explanation | Medium capability model (`RISK_ASSESSMENT_MODEL`). Score is deterministic; explanation is AI. |
| L1/L2/L3 investigation | Existing analyst.py handles this; no change needed. |

Do not hardcode model versions. Use the `SOC_AI_MODEL` environment variable pattern already in place.

---

## Infrastructure Requirements for Pilot

| Requirement | Status |
|-------------|--------|
| CrowdStrike investigation credentials | Existing |
| CrowdStrike telemetry search credentials | Missing — must provision |
| CrowdStrike rule deployment credentials | Missing — must provision |
| Falcon NGSIEM license | Required for CQL rule execution — verify |
| Labelled test telemetry for positive/negative gate | Missing — must create development fixtures |
| SQLite WAL-mode concurrency monitoring | Not instrumented |
| Kill switch for autonomous actions | Added to .env.example |

---

## Technical Debt Inventory

| Item | Severity | Cost to fix |
|------|----------|-------------|
| No application scope enforcement in ingestAlert() | P1 | 1 day |
| Single CrowdStrike credential set | P1 | 1 day (config) + 1 day (service separation) |
| ingested_events type constraint | P1 | Fixed in migration 020 |
| No backend tests for workers | P2 | 3 days |
| No CI/CD pipeline | P2 | 2 days |
| SQLite concurrency under multi-agent load | P2 | Acceptable for pilot; PostgreSQL in Phase 7 |
| No rate limiting on backend API routes | P2 | 1 day |
| No metrics endpoint (Prometheus/OpenTelemetry) | P3 | 2 days |

**Debt ratio estimate:** ~20% of engineering capacity currently goes to maintenance. Acceptable for pre-production.

---

## Production Readiness Assessment

**Current state:** Pre-production pilot ready.  
**Production ready criteria:**
- [ ] Application scope enforced at all 12 layers (spec §4).
- [ ] Dedicated credential sets for search and rule deployment.
- [ ] PostgreSQL migration or confirmed SQLite capacity budget.
- [ ] Load testing at 10x pilot event volume.
- [ ] Security pen test on backend API and agent service.
- [ ] Rule deployment tested in Falcon sandbox/dev environment first.
- [ ] Rollback procedure tested end-to-end.
- [ ] SOC 2 audit trail for rule deployment decisions.
