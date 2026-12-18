# Advisor Session Summary — 2026-12-10

## 1. Setup
- Installed the `c-level-skills` plugin (CEO and CTO advisors).

## 2. CEO Advisor
- There was no company context, so the product was inferred from the codebase: **Autonomous SOC Workbench** at **pilot stage** (SQLite, single host).
- Offered five topics to work on: strategy bet, raise readiness, pilot-to-paid, board prep, org and hiring.

## 3. Company Context
- Draft created at `~/.claude/company-context.md`. Only the product and pilot notes are filled in; everything else is `[not captured]`.
- **Pending:** founder interview, starting with "What are you building, and who is it for?"

## 4. CTO Advisor — Technical Review

| # | Risk | Severity |
|---|------|----------|
| 1 | Bus factor ~1: 61 of 66 commits by one author (`mshrnth`) | P0/P1 |
| 2 | No CI. Tests only run manually via `make test` | P1 |
| 3 | SQLite single writer limits growth past ~3–5 tenants | P2 → P1 |
| 4 | ~~`integrations/` has 0 tests~~ **Corrected:** covered by root `tests/test_jira.py` and `tests/test_operations.py` | — |
| 5 | SLA, external security review, retention policy and IR owner not done (per SECURITY.md) | P1 before first paid contract |

**Strength:** solid security design. Tenants are isolated, model output is treated as untrusted (an AI verdict alone can't close a case), remediation is disabled in the pilot, and security tests exist.

**Recommended next steps:**
1. Add a CI workflow (GitHub Actions running `make test`) and protect `main`. About 1 day.
2. Require a second reviewer on every PR and write 3–5 ADRs for the key decisions. About 1–2 days.
3. Run the existing SQLite backup/restore drill (`scripts/backup.py`, `scripts/check-recovery.py`) on a schedule. Within 30 days.
4. Write an ADR on moving to Postgres once there are ~3 tenants or a customer requires HA.

## Open Questions
- Is `mshrnth` a co-founder, an employee or a contractor?
- Set up the CI workflow now?
- Answer the company-context interview questions.

---

# Full Project Review — 2026-12-10

All files were read in four parts: backend, worker/inference, frontend, and infrastructure/tooling. Tests were **not** run.

## What is built

| Area | Done |
|------|------|
| **Backend** (FastAPI, ~4.7k LOC, 44 tests) | Login and sessions (Argon2, 8h/30-min idle, rate limits, CSRF, origin guard); 8 RBAC roles; invites and password reset; tenant-scoped cases, evidence, reports and ATT&CK mappings; PDF export; SSE streams for cases and chat; audit log; metrics; telemetry ingest with 11 regex rules plus a burst detector; threat-intelligence research with VirusTotal; AI chat assistant; Vapi voice callback; Prometheus metrics. 29 tables. |
| **Worker** (Node 24, ~1.7k LOC) | Read-only MCP and HTTP alert polling with cursors and dedup; repeat linking and reopening; leased L1 triage → L2 deep → L3 advanced → independent verification; strict auto-close policy (allowlisted rule, low/med severity, second source on a different host, under 24h, no contradiction); Vapi on-call voice calls for critical alerts. |
| **Inference** (Python WSGI, ~1.1k LOC) | Stateless model gateway with 10 roles; Ollama (local) or OpenAI-compatible providers; model allowlist; strict JSON output; citation validation; redaction; token accounting. |
| **Frontend** (React 19 + Vite) | 10 screens, all on live APIs (no mock data): Login/Recovery, Overview, Investigations, Case detail (evidence, timeline, reports, live SSE), Threat intelligence, Reports, Operations monitor, Agents & policies, Account/Users/Audit, plus a Security Assistant chat drawer. Playwright and axe browser tests. |
| **Notifier** | Slack, Teams, webhook and SMTP email with retries and idempotency; Jira status sync for existing issues. |
| **Deployment** | Hardened Docker Compose; GCP Terraform (VM, disk, snapshots, Secret Manager, optional Cloud Run); digest-pinned promote script with smoke tests and rollback; backup, recovery and load-check scripts. |

## Issues found (ingest tenant flaw and migration numbering checked by hand; the rest come from code review, not reproduced)

**Security**
- `backend/app/ingest.py:110`: one shared ingest token plus a caller-supplied `X-SOC-Tenant` header lets anyone holding the token write events into **any** tenant. Bind tokens per tenant.

**Missing features**
- Cases are read-only. There's no API to change status, assign, close or review evidence (the README claims "evidence review"), no recommendation acknowledge/dismiss, and no role change.
- No CI: `promote.sh` expects a GitHub pipeline that doesn't exist. Prometheus rules aren't connected to anything. Terraform has no load balancer, DNS, TLS or remote state.

**Bugs**
- Migrations are numbered with two `004` files and no `007`.
- The timeline `actor` is always null because the `events` table has no actor column.
- The research PDF crashes when a run has a source but no tool.
- The worker drops `recommendations` and `investigation` from the model response.
- Permanent inference errors (422/424) are retried 4 times as if temporary.
- The worker sends all evidence, but inference rejects more than 12 records.
- Model catalog prices are parsed but never used, so there's no cost tracking.

**Docs and cleanup**
- README drift: it says the notifier handles voice, omits Slack/Teams/webhook, and lists the wrong httpx version. `.env.example` is missing the SMTP, Jira, ingest and Ollama variables.
- Dead code: unused router in `research.py`, unused `session_remediations` and `jira_sync` tables in backend, and unused `opentelemetry-api` and `pillow` dependencies.
- The frontend skips redaction in `Provenance.tsx`. Chat SSE doesn't refresh the cache for cases other than the selected one.
- Do **not** commit `agy.txt`: it names a GCP project and a credential path.
