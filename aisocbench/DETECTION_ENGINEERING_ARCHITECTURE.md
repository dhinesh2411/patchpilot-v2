# Detection Engineering Architecture

**Version:** 1.0  
**Updated:** 2026-12-11

---

## Overview

The Detection Engineering Agent implements a continuous, evidence-driven pipeline that discovers detection gaps, generates CQL correlation rules, validates them through 8 deterministic gates, and deploys qualified rules to CrowdStrike Falcon NGSIEM.

**Core constraint:** No rule may be automatically deployed to Falcon without passing all mandatory validation gates and meeting configured policy thresholds.

**Core differentiator:** Rules are generated from verified security events observed in real telemetry, not from arbitrary LLM prompts.

---

## Pipeline Stages

```
Input Sources
  ├── Proactive Detection Agent findings
  ├── Threat Hunt results (threat_hunts table)
  ├── Correlation Agent clusters (incident_clusters table)
  ├── Confirmed investigation outcomes
  ├── Threat intelligence IOCs
  └── Historical security incidents
         │
         ▼
1. DETECTION OPPORTUNITY DISCOVERY
   • Query detection_opportunities table
   • Search for patterns without matching rules
   • Check existing Falcon rule inventory (read-only)
   • Avoid duplicate opportunities
         │
         ▼
2. FIELD CATALOGUE DISCOVERY (prerequisite)
   • Query actual available fields from Falcon NGSIEM
   • Store in field_catalogue table
   • Agents must not use fields not in catalogue
         │
         ▼
3. RULE GENERATION (LLM — detection_engineering_model)
   • Input: opportunity + field_catalogue + evidence_refs
   • Output: structured rule spec (not raw CQL)
   • Rule spec validated against JSON schema
   • CQL generated from validated spec only
         │
         ▼
4. INDEPENDENT REVIEW (LLM — detection_review_model, different family)
   • Security Reviewer: logic accuracy
   • Query Validator: field existence, CQL syntax, scope
   • False Positive Analyst: legitimate activity patterns
   • Performance Reviewer: estimated alert volume
   • Policy Evaluator: deterministic policy check (not LLM)
         │
         ▼
5. VALIDATION ENGINE (8 gates)
   Gate 1: Schema validation
   Gate 2: Query execution (Falcon API, actual execution)
   Gate 3: Positive test cases
   Gate 4: Negative test cases
   Gate 5: Historical backtest (configurable window)
   Gate 6: Operational validation (alert volume estimate)
   Gate 7: Isolation validation (no cross-app matches)
   Gate 8: Policy authorization (deterministic)
         │
         ▼
6. SHADOW TESTING
   • Query runs against scoped telemetry
   • No production detections generated
   • Alert volume and behaviour observed
         │
         ▼
7. CANARY DEPLOYMENT (optional, per app config)
   • Rule enabled on limited scope
   • Behaviour monitored before full activation
         │
         ▼
8. PRODUCTION ACTIVATION
   • Requires: FALCON_AUTO_DEPLOY_ENABLED=true
   • Requires: all gates passed
   • Requires: canary results within budget
   • Rule Deployment Service makes API call
   • Falcon rule ID persisted
         │
         ▼
9. MONITORING AND FEEDBACK
   • Alert volume tracked post-deployment
   • Auto-rollback if volume budget exceeded
   • Investigation outcomes feed rule quality registry
```

---

## Rule Naming Convention

```
AISOCBENCH-{APPLICATION}-{TECHNIQUE}-{RULE_ID}

Examples:
  AISOCBENCH-BEH-T1110-001    # BEH: Brute Force
  AISOCBENCH-UPG-T1078-002    # UPG: Valid Accounts
  AISOCBENCH-CLASHGAME-T1190-001  # ClashGame: Exploit Public-Facing Application
```

---

## CQL Rule Constraints

Generated rules must:

1. Include application scope (Falcon CID or authorized agent ID filter).
2. Set `outcome = detection` only. No response actions.
3. Reference only fields present in `field_catalogue` for the target source type.
4. Include a `threshold_count` to avoid single-event noise.
5. Include `suppression_seconds` to prevent alert floods.
6. Not reference remediation, containment, or prevention policy operations.

Generated rules must not:
- Match events outside the authorized application.
- Create response actions, SOAR integrations, or prevention policies.
- Modify or reference unrelated enterprise detection rules.

---

## Validation Gate Details

### Gate 1 — Schema Validation
- Validates against `detections/schemas/rule_definition.json`.
- Checks: required fields, field types, severity enum, mitre_techniques format, evidence_refs non-empty, namespace=AISOCBENCH, outcome=detection, prohibited=all false.

### Gate 2 — Query Validation
- Executes the CQL query against Falcon NGSIEM using `FALCON_SEARCH_CLIENT_ID`.
- Verifies syntax, field references, and successful execution.
- **Gate passes only if the query actually executes without error.**
- Checks query resource limits (search window, result size).

### Gate 3 — Positive Test Cases
- Requires approved historical incidents or labelled attack telemetry.
- For development: synthetic test events defined in `detections/tests/`.
- Gate passes when the rule matches at least one confirmed attack event.

### Gate 4 — Negative Test Cases
- Uses known legitimate activity from labelled benign telemetry.
- Gate passes when FP rate on labelled benign set is below threshold.

### Gate 5 — Historical Backtest
- Replays the query against `RULE_BACKTEST_LOOKBACK_DAYS` of real data.
- Separates development data from held-out validation data.
- Records: TP, FP, TN, FN, precision, recall, F1.
- Precision and recall calculated only from labelled data, not AI verdicts.

### Gate 6 — Operational Validation
- Measures: alerts/hour, alerts/day, duplicate rate, query duration, resource consumption.
- Passes if `alerts_per_hour <= RULE_MAX_ALERTS_PER_HOUR`.

### Gate 7 — Isolation Validation
- Verifies the query does not match events from other applications or tenants.
- Runs query against a cross-application test dataset.
- **Any cross-application match = gate fails.**

### Gate 8 — Policy Authorization
- Deterministic check in Rule Deployment Service (not LLM).
- Verifies: all prior gates passed, app has auto-deploy enabled, deployment budget not exceeded.

---

## Self-Validation Prohibition

A rule must not use its own Falcon-generated alerts as positive test cases during its validation lifecycle.

**Mechanism:** `rule_validation_results` records include `rule_candidate_id`. Evidence references in positive test cases must predate the rule creation timestamp.

---

## Rule Deployment Service

The only component with write access to Falcon via `FALCON_RULE_CLIENT_ID`.

**API operations:**
- Create: `POST /correlation-rules/entities/rules/v1`
- Update: `PATCH /correlation-rules/entities/rules/v1`
- Query existing: `GET /correlation-rules/queries/rules/v1`

**Safety controls:**
- Validates all 8 gates passed before any API call.
- Checks deployment budget (max per day).
- Confirms rule after creation by reading back from Falcon.
- Persists `falcon_rule_id`, version, and API response in `rule_deployments`.
- Never exposes write credentials to LLMs, MCP tools, or investigation agents.
- Kill switch: if `DETECTION_ENGINEERING_KILL_SWITCH=true`, halts all operations immediately.

---

## Automatic Rollback Conditions

Rollback is permitted only when `RULE_AUTO_ROLLBACK_ENABLED=true` and:
- `alerts_per_hour > RULE_MAX_ALERTS_PER_HOUR × 3` (sustained for 30 min).
- Query execution fails 3 consecutive times.
- Unauthorized application match detected.
- Rule regression confirmed by monitoring.

Rollback uses `PATCH` to disable the rule (not DELETE). The previous version is preserved.

---

## Detection-as-Code Directory Structure

```
detections/
├── schemas/
│   └── rule_definition.json      # JSON schema for all rule files
├── templates/
│   └── rule_template.json        # Template for new rules
├── policies/
│   └── deployment_policy.json    # Deployment policy configuration
├── beh/
│   ├── candidates/               # AI-generated, under review
│   ├── validated/                # All 8 gates passed
│   └── deployed/                 # Active in Falcon (with falcon_rule_id)
├── upg/
│   ├── candidates/
│   ├── validated/
│   └── deployed/
├── clashgame/
│   ├── candidates/
│   ├── validated/
│   └── deployed/
└── tests/
    └── test_rule_schema.py       # Schema and safety validation tests
```

Rule files in `deployed/` include the Falcon rule ID and version for drift detection and reconciliation.
