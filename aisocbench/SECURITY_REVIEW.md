# Security Review

**Version:** 1.0  
**Updated:** 2026-12-11  
**Scope:** AISOCBench platform including new detection engineering capabilities

---

## Threat Model Summary

AISOCBench processes untrusted data (security telemetry, threat intelligence, alert content) and uses it to inform AI agents that generate detection rules deployed to production security infrastructure. The threat model must account for:

1. **Prompt injection via telemetry:** Malicious content in alerts, log lines, or threat intelligence feeds attempting to manipulate agent instructions.
2. **Unauthorized rule deployment:** An attacker who can influence the detection engineering pipeline could deploy rules that suppress detection of their own activity.
3. **Cross-application data leakage:** Telemetry from BEH appearing in UPG investigations, or vice versa.
4. **Credential compromise:** Any of the three CrowdStrike credential sets being exposed.
5. **Alert flood attacks:** A crafted attack pattern triggering a high-volume detection rule that AISOCBench auto-deploys, causing SOC fatigue.

---

## Existing Security Controls (Verified)

| Control | Location | Status |
|---------|----------|--------|
| HMAC token auth on agent service | service.py:28-37 | ✅ Implemented |
| Citation enforcement (model cannot invent evidence) | engine.mjs:329-331 | ✅ Implemented |
| AI disposition never closes a case | engine.mjs:342 comment + case status logic | ✅ Implemented |
| Secret redaction in analyst output | analyst.py | ✅ Implemented (verify against new telemetry fields) |
| Read-only CrowdStrike guard | config.mjs + integrations/crowdstrike | ✅ Implemented |
| Optimistic concurrency on job leases | engine.mjs:owned() check | ✅ Implemented |
| Independent verification before closure | engine.mjs:306-411 | ✅ Implemented |
| Multi-tenant isolation (tenant_id on all tables) | All migrations | ✅ Implemented |
| Structured JSON output validation | analyst.py | ✅ Implemented |

---

## New Security Controls Required (Detection Engineering)

### Mandatory

| Control | Status | Priority |
|---------|--------|----------|
| Write credentials never passed to LLM | Architecture (not code yet) | P1 |
| Rule Deployment Service isolated process | Architecture (not code yet) | P1 |
| Application scope validation on every query | Architecture (not code yet) | P1 |
| Gate 7 isolation check before any deployment | Architecture (not code yet) | P1 |
| Self-validation prohibition (rule cannot validate itself) | Architecture (not code yet) | P1 |
| Kill switch for all autonomous actions | .env.example added | P1 |
| Alert volume budget per rule | .env.example + policy doc | P1 |
| Deployment budget (max rules/day) | .env.example + policy doc | P1 |
| Immutable validation records | Migration 021 (no UPDATE) | P1 |

### Recommended

| Control | Status | Priority |
|---------|--------|----------|
| Rate limiting on backend API routes | Not implemented | P2 |
| Prometheus/OpenTelemetry metrics | Not implemented | P2 |
| Structured audit log for all deployment actions | Partial (rule_deployments table) | P2 |
| SQLite WAL checkpoint monitoring | Not implemented | P2 |

---

## Prompt Injection Analysis

**Attack surface:** Any text from an external source that reaches a model context window.

**Sources and mitigations:**

| Source | Mitigation |
|--------|-----------|
| CrowdStrike alert content | Passed as structured JSON record, not interpolated into prompt |
| Threat intelligence feeds | Same; never embedded in system instructions |
| Application log lines | Redacted by analyst.py before model call |
| Generated CQL queries | Reviewed by independent model, executed by deterministic service |
| Field catalogue entries | Stored as typed fields; LLM receives field names, not raw API responses |

**What must never happen:** An instruction embedded in a log line changing the agent's role, permitted tools, or causing the deployment service to bypass a gate.

**Implementation requirement:** The deployment service must validate policy deterministically in code. No LLM call decides whether a gate passed or a deployment is authorized.

---

## Credential Security

| Credential | Protection | Do Not |
|-----------|-----------|--------|
| `FALCON_CLIENT_ID/SECRET` | File-based (`_FILE` variant), never committed | Log the value, pass to LLM |
| `FALCON_SEARCH_CLIENT_ID/SECRET` | File-based | Grant write scope, share with investigation service |
| `FALCON_RULE_CLIENT_ID/SECRET` | File-based, isolated process | Log, pass to LLM, share, grant investigation scope |
| `SOC_AGENT_TOKEN` | File-based | Commit, embed in Docker image |

**Production requirement:** Use Secret Manager (AWS Secrets Manager, Azure Key Vault, or equivalent). The `_FILE` pattern in `.env.example` supports this.

---

## Application Scope Security

The Application Asset Registry (migration 019) is the trust boundary. Its contents must be:

- Configured by administrators, not by AI agents.
- Not derivable from application names or IP addresses in alert content.
- Based on verified Falcon agent IDs, host groups, or CIDs.

**Quarantine:** Alerts from unknown entities go to `alert_quarantine` and never create a case or influence a generated rule. A quarantined alert must be manually resolved by an administrator before it can be promoted.

---

## Known Limitations

| Limitation | Risk | Mitigation |
|-----------|------|-----------|
| CrowdStrike REST API and Falcon MCP access the same underlying events | Cannot use both for independent verification | Use genuinely independent sources (WAF, CloudTrail, change management) |
| SQLite single-writer model | Write contention under multi-agent load | Monitor WAL checkpoint metrics; migrate to PostgreSQL at scale |
| No automated security scanning (SAST/DAST) in CI | Vulnerabilities may not be caught | Add Semgrep or equivalent in Phase 7 |
| Secret redaction in analyst.py not tested against new telemetry fields | New field types may expose sensitive data | Extend redaction tests for each new telemetry source |
| No external pen test completed | Unknown vulnerabilities in backend API | Schedule before Phase 7 production release |
