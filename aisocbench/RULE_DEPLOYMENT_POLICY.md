# Rule Deployment Policy

**Version:** 1.0  
**Updated:** 2026-12-11

---

## Purpose

This policy defines the conditions under which AISOCBench may automatically deploy CQL correlation rules to CrowdStrike Falcon NGSIEM and the controls that govern that deployment.

---

## Deployment Eligibility Requirements

A rule may be automatically deployed to production only when **all** of the following conditions are true:

1. `FALCON_RULE_DEPLOYMENT_ENABLED=true`
2. `FALCON_AUTO_DEPLOY_ENABLED=true` for the target application
3. `DETECTION_ENGINEERING_KILL_SWITCH=false`
4. All 8 validation gates have passed (not `insufficient_data`)
5. Shadow testing completed (minimum 48 hours) with alert rate within budget
6. Canary deployment completed (if `FALCON_RULE_CANARY_ENABLED=true`) with FP rate below threshold
7. Deployment budget available: fewer than `RULE_MAX_NEW_DEPLOYMENTS_PER_DAY` rules deployed in the current 24-hour window
8. No conflicting active rule with the same fingerprint exists in Falcon
9. The rule candidate is owned by AISOCBench (`namespace = AISOCBENCH`)

---

## What AISOCBench May Deploy

✅ **Permitted:**
- CQL correlation rules that generate detection-only outcomes.
- Rules scoped to authorized applications (BEH, UPG, ClashGame) using verified Falcon CID or agent IDs.
- Rules with the naming convention `AISOCBENCH-{APPLICATION}-{TECHNIQUE}-{RULE_ID}`.

❌ **Prohibited:**
- Rules that trigger remediation or response actions.
- Rules that modify prevention policies.
- Rules that could match events from unrelated applications or other customer tenants.
- Modifying or disabling enterprise-managed rules not owned by AISOCBench.
- Creating containment, isolation, or blocking actions.
- Rules without independent evidence references.

---

## Credential Governance

The rule-deployment credential (`FALCON_RULE_CLIENT_ID/SECRET`) is:
- Loaded only by the Rule Deployment Service process.
- Never passed to any LLM, MCP tool, or investigation agent.
- Never logged (the credential value itself; not the credential name).
- Rotated if the Rule Deployment Service process crashes or is restarted unexpectedly.

Required Falcon OAuth2 scope: `Correlation Rules: Write`  
No other scope should be granted to this credential.

---

## Rollback Policy

The Rule Deployment Service may automatically disable (not delete) a rule it owns when `RULE_AUTO_ROLLBACK_ENABLED=true` and any of:

- Alert volume exceeds `RULE_MAX_ALERTS_PER_HOUR × 3` sustained for 30 minutes.
- Query execution fails 3 consecutive times.
- Unauthorized application match detected in monitoring.

Rollback uses `PATCH /correlation-rules/entities/rules/v1` with `enabled=false`. The rule is not deleted. The previous version is preserved. The rollback is logged in `rule_deployments` with `rollback_at` and `rollback_reason`.

**AISOCBench must never automatically disable enterprise-managed rules.** It may only rollback rules it deployed (identified by `rule_deployments.falcon_rule_id`).

---

## Audit Trail

Every deployment, update, and rollback is recorded in `rule_deployments` with:
- Operation, Falcon rule ID and version, policy snapshot, authorized by, timestamps.
- API response (sanitized of credentials).
- Rollback reason if applicable.

Records are immutable. No deployment record may be modified after creation.

---

## Emergency Kill Switch

Setting `DETECTION_ENGINEERING_KILL_SWITCH=true` immediately halts:
- All new rule deployments.
- All candidate generation.
- All shadow testing.

It does not automatically disable already-active Falcon rules. Contact your Falcon administrator to disable active rules if needed.

---

## Deployment Budget Defaults

| Parameter | Default | Purpose |
|-----------|---------|---------|
| `RULE_MAX_NEW_DEPLOYMENTS_PER_DAY` | 5 | Prevents alert floods from many new rules |
| `RULE_MAX_ALERTS_PER_HOUR` per rule | 20 | Per-rule alert volume budget |
| `RULE_BACKTEST_LOOKBACK_DAYS` | 7 | Backtest window |
| `RULE_MIN_PRECISION` | 0.95 | Minimum measured precision |
| `RULE_MIN_RECALL` | 0.90 | Minimum measured recall |

These are conservative pilot defaults. Adjust after measuring real workload data. Changes require a policy file version increment and administrator review.
