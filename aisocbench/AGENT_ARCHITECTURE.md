# Agent Architecture

**Version:** 1.0  
**Updated:** 2026-12-11

---

## Agent Inventory

| Agent | Key | Runtime | Status | Permitted Tools |
|-------|-----|---------|--------|-----------------|
| Supervisor | `supervisor` | worker | ✅ Existing | lease, checkpoint |
| L1 Triage | `triage` | model | ✅ Existing | (model context only) |
| L2 Investigation | `deep` | model | ✅ Existing | (model context only) |
| L3 Investigation | `advanced` | model | ✅ Existing | (model context only) |
| Verification | `verification` | worker | ✅ Existing | approved_verifier_read |
| Reporting | `reporting` | worker | ✅ Existing | persist_report |
| Threat Intelligence | `intel` | model | ✅ Existing | (model context only) |
| Security Assistant | `assistant` | model | ✅ Existing | (model context only) |
| Voice | `voice` | provider | ✅ Existing | configured_critical_call |
| Threat Hunting | `threat_hunt` | worker | 🔨 New — Phase 2 | scoped_telemetry_read, hunt_persist |
| Detection Engineering | `detection_engineering` | worker | 🔨 New — Phase 3 | scoped_telemetry_read, rule_candidate_persist, rule_read |
| Correlation | `correlation` | worker | 🔨 New — Phase 2 | scoped_telemetry_read, correlation_persist |
| Risk Assessment | `risk_assessment` | worker | 🔨 New — Phase 6 | risk_read, risk_persist |

---

## Runtime Types

| Runtime | Meaning |
|---------|---------|
| `model` | LLM-backed; receives evidence context; produces cited structured output |
| `worker` | Deterministic Node.js process; may call LLMs for explanation only |
| `provider` | External service (Vapi, MCP server); configuration-driven |

**Security rule:** Only `worker` runtime agents may perform write operations. `model` runtime agents receive evidence records and produce structured JSON — they cannot call external APIs.

---

## Orchestration Flow

```
CrowdStrike alert / proactive detection
         │
         ▼
   [Supervisor] ─── scope check ──► quarantine (if unmapped)
         │
   application_id assigned
         │
    ┌────┴────────────────────────┐
    ▼                             ▼
[L1 Triage]              [Threat Hunt] (async, scheduled)
    │                             │
    ▼                             ▼
[L2 Deep]              [Correlation Agent]
    │                             │
    ▼                             ▼
[L3 Advanced]        [Detection Engineering]
    │                             │
    ▼                        (CQL candidate)
[Verification]                    │
    │                        (8-gate validation)
    ▼                             │
[Reporting]              [Rule Deployment Service]
    │                             │
    ▼                             ▼
[Risk Assessment] ◄──── Falcon correlation rule active
    │
    ▼
[CISO Dashboard / Reports]
```

---

## Application Scope Enforcement

Every agent enforces application scope at every layer:

1. **Supervisor:** Checks `application_assets` table before creating a case. Unknown entities → quarantine.
2. **Model agents (triage/deep/advanced/intel):** Evidence records include `application_id`. Agents must cite only records from the authorized application.
3. **Threat Hunt:** Queries include explicit `application_id` filter. Bounded time windows. No cross-application joins.
4. **Correlation:** Entity graph is partitioned by `application_id`. Cross-application entity matching requires explicit administrator configuration.
5. **Detection Engineering:** Generated CQL queries must include the application's authorized Falcon CID or agent ID filter. Gate 7 (isolation validation) verifies this.
6. **Rule Deployment:** Deployment service validates `application_id` on the rule candidate before making any Falcon API call.
7. **Risk Assessment:** Scores are computed and stored per `application_id`. No cross-application aggregation exposes unrelated data.

---

## Credential Separation

| Capability | Credential | Scope |
|------------|-----------|-------|
| Alert ingestion and investigation | `FALCON_CLIENT_ID/SECRET` | Alerts:Read, Detections:Read, Hosts:Read |
| Telemetry search (NGSIEM) | `FALCON_SEARCH_CLIENT_ID/SECRET` | Saved Searches: Execute, LogScale: Read |
| Rule deployment | `FALCON_RULE_CLIENT_ID/SECRET` | Correlation Rules: Write |

The rule-deployment credential is loaded only by the Rule Deployment Service. It is never passed to any LLM prompt, MCP tool, or investigation agent.

---

## Token and Budget Controls

| Limit | Default | Config |
|-------|---------|--------|
| Max LLM calls per investigation stage | 1 | execution_limit in registry |
| Max evidence records per model call | 20 | engine.mjs: `records.slice(-12)` + 8 context |
| Threat hunt max window | 24h | `time_window_end - time_window_start` |
| Detection engineering interval | 1800s | `DETECTION_ENGINEERING_INTERVAL_SECONDS` |
| New rule deployments per day | 5 | `RULE_MAX_NEW_DEPLOYMENTS_PER_DAY` |
| Alert budget per rule per hour | 20 | `RULE_MAX_ALERTS_PER_HOUR` |

---

## Prompt Injection Protection

All agents treat incoming telemetry, alert fields, and threat intelligence as untrusted data:

- Evidence records are passed as structured JSON, not interpolated into prompt text.
- Model instructions come from the registry only — not from alert content.
- LLM output is validated against a strict JSON schema before any value is persisted.
- Instructions in security telemetry cannot change agent roles, permitted tools, or deployment policies.
- The deployment service is deterministic: it validates policy in code, not by asking a model.
