# Production deployment checklist

This covers moving the workbench from the loopback development setup to a production host. The compose stack
(`compose.yaml`) is the supported production shape: every service runs read-only, without capabilities, as a non-root
user, with secrets mounted read-only from `./secrets/*`.

For the quickest path (CrowdStrike, Slack and Teams credentials only) follow [CONNECT.md](CONNECT.md), then
run `python scripts/preflight.py` for a pass/fail checklist.

## 1. TLS, origin and cookies

- [ ] Put a TLS-terminating reverse proxy (Caddy, nginx, a cloud load balancer) in front of the `frontend` service.
      The frontend already sets `Content-Security-Policy`, `X-Content-Type-Options` and `Referrer-Policy`; add
      `Strict-Transport-Security: max-age=31536000` at the proxy and redirect HTTP to HTTPS.
- [ ] `SOC_PUBLIC_ORIGIN=https://soc.example.com`: the exact browser origin. State-changing requests from any other
      origin are rejected with 403 (this is the "Your role does not have access" error seen when it doesn't match).
- [ ] `SOC_SECURE_COOKIES=1`: session cookie becomes `__Host-soc_session; Secure; HttpOnly; SameSite=Strict`.
- [ ] Only the proxy is reachable from the network. The compose file publishes the frontend on `127.0.0.1:4192` only;
      backend, agent and worker have no published ports.

## 2. Secrets

All secrets are files under `./secrets/` (git-ignored, excluded from every Docker build context) and are referenced by
`*_FILE` variables. Never put secret values in `compose.yaml`, images or the repository.

| Secret | File (host) | Used by |
|---|---|---|
| Inference service token (≥32 chars) | `secrets/agent/service-token`, `secrets/shared/service-token` | agent, worker, backend |
| Vertex service-account key | `secrets/agent/vertex-sa.json` (`SOC_VERTEX_CREDENTIALS_FILE=/run/agent/vertex-sa.json`) | agent |
| Ingest bearer token (≥32 chars) + `SOC_INGEST_TENANT` | `secrets/backend/ingest-token` | backend |
| CrowdStrike API client id / secret | `secrets/crowdstrike/client-id`, `client-secret` | crowdstrike |
| Connector bearer token (≥32 chars) | `secrets/shared/cs-mcp.token` | crowdstrike, worker |
| Notification routes (Slack/Teams webhooks) | `secrets/notifications/routes.json` | notifier |
| Metrics scrape token (≥32 chars) | `SOC_METRICS_TOKEN_FILE` | backend |

- [ ] Files are mode `0440`, readable by the container user (agent runs as uid 65532, worker/connector as `node`).
- [ ] The Vertex service account has only `roles/aiplatform.user` on the one project. Rotate its key at least every 90 days
      (or use workload identity and drop the key file entirely).
- [ ] The CrowdStrike API client has **Alerts: Read** only. No write scopes are needed or used.
- [ ] Generate tokens with `python -c "import secrets;print(secrets.token_urlsafe(48))"`.

## 3. Model provider (Vertex AI)

```
SOC_AI_PROVIDER=vertex
SOC_AI_MODEL=google/gemini-3.5-flash
GOOGLE_CLOUD_PROJECT=<project-id>
GOOGLE_CLOUD_LOCATION=global
SOC_VERTEX_CREDENTIALS_FILE=/run/agent/vertex-sa.json
```

- [ ] `GET /ready` on the agent returns 200 (503 `agent_unconfigured` means the model or credentials are missing).
- [ ] Confirm the model is enabled for the project; a 404 from Vertex surfaces as `provider_configuration` (424).
- The agent retries Vertex 429/5xx twice with backoff inside a 45 s budget and re-mints the access token once on 401.
  The worker then retries a failed stage up to 4 times (5·2ⁿ s backoff); after that the case is escalated with a
  `recovery_exhausted` investigation report for a human.

## 4. Alert sources

- **CrowdStrike Falcon:** set the `CS_*` keys (see [CONNECT.md](CONNECT.md)), run
  `python scripts/configure.py --target compose`, then `docker compose --profile crowdstrike up -d`. The script writes
  `secrets/crowdstrike/*`, `secrets/shared/cs-mcp.token` and `secrets/worker/sources.json`, which the worker loads
  automatically (`SOC_WORKER_SOURCES_AUTO_FILE`). The connector shares the worker's network namespace and listens on
  loopback only. Check connectivity first with `node integrations/crowdstrike/alerts-mcp.mjs --check`. A hand-written
  `SOC_WORKER_SOURCES_FILE` takes precedence, for example when you need a `verify` binding.
- **Push ingest:** `POST /api/ingest` with the ingest bearer token; the token is bound to `SOC_INGEST_TENANT`.

## 5. Notifications (Slack / Teams)

- [ ] Set `SOC_SLACK_WEBHOOK_URL` / `SOC_TEAMS_WEBHOOK_URL` and run `python scripts/configure.py --target compose` to
      write `secrets/notifications/routes.json`, or write the routes file by hand.
- [ ] `docker compose --profile notifications up -d`, routes file with `"detail": "full"` to post the complete
      investigation report (see SECURITY.md). Use an HTTPS `console` URL so report links open the console.
- Delivery uses leases, an `Idempotency-Key`, and retries 408/429/5xx with exponential backoff (max 5 attempts).

## 6. Safety policy (do not change in production)

- Integrations are read-only; recommendations are advisory and never executed automatically.
- An AI verdict alone never closes a case. Closure requires an independent verification record from a separately bound
  verifier source, and only for allow-listed low/medium rules.
- Model output must cite record IDs from the supplied evidence; uncited or invalid output is rejected.

## 7. Data, backups and restore

SQLite runs in WAL mode in the `state` volume (`/data/investigations.db`, plus `-wal` and `-shm`).

- [ ] Back up with the online backup API, not a file copy of a live database:
      `docker compose exec backend python -c "import sqlite3;s=sqlite3.connect('/data/investigations.db');d=sqlite3.connect('/data/backup.db');s.backup(d)"`
      then move `backup.db` off-host (encrypted). Schedule at least daily.
- [ ] **Test a restore** into a scratch stack before go-live, and quarterly afterwards.
- [ ] Keep separate databases (and tenants) for staging and production.
- Migrations in `backend/app/migrations` apply automatically on backend start, in order, and are tracked in
  `schema_migrations`. Back up before upgrading. Rolling back means redeploying the previous images **and** restoring the
  pre-upgrade backup (migrations are forward-only).

## 8. Monitoring

- Health: backend `GET /api/health`, agent `GET /health` and `/ready`, worker `GET :4174/health`, connector
  `GET :4181/health`, frontend `GET /healthz`. All containers define Docker healthchecks.
- Metrics: `GET /internal/metrics` with `Authorization: Bearer <SOC_METRICS_TOKEN>` (Prometheus text). Alert on:
  - `soc_investigation_dead_jobs > 0` or a growing `soc_investigation_overdue_seconds`
  - `soc_investigation_recovery_exhausted_24h > 0` (model/provider failing)
  - `soc_collector_errors > 0` (alert source unreachable)
  - `soc_delivery_failures` increasing (Slack/Teams webhook broken)
  - `soc_model_tokens_24h` well above baseline (cost)
- Logs are single-line JSON on stdout from every service (request ID / trace ID, route, status, duration; no secrets
  or evidence bodies). Ship them to your log platform.
- Point an external uptime check at the public `/healthz`.

## 9. Abuse limits already enforced

- Login: per-account and per-source attempt budget (argon2 password hashing).
- Threat-intelligence research: 12 runs per tenant per minute. Assistant chat: 10 prompts per analyst and 40 per tenant per
  minute (429 beyond that).
- Request body size limits on all API routes; ingest batch size limits.

## 10. Go-live

- [ ] Provision the first tenant admin: `docker compose exec backend python -m app.manage provision --tenant <id> --email <you> --role tenant_admin`
- [ ] Run all test suites (README → Testing & Verification) on the release commit.
- [ ] Exercise one end-to-end alert in staging: source alert → case → triage/deep/advanced → investigation report →
      Slack/Teams message.
- [ ] Rollback plan agreed: previous image tags retained, last backup verified.

---

## 11. Phase 2 — Autonomous Detection Workers

All Phase 2 workers default to **disabled**. Enable them one at a time after verifying Phase 1 is stable.

### New environment variables

| Variable | Default | Description |
|---|---|---|
| `THREAT_HUNTING_ENABLED` | `false` | Enable autonomous threat hunting worker |
| `DETECTION_ENGINEERING_ENABLED` | `false` | Enable CQL rule generation worker |
| `CORRELATION_AGENT_ENABLED` | `false` | Enable entity correlation worker |
| `RISK_ASSESSMENT_ENABLED` | `false` | Enable application risk scoring worker |
| `FALCON_RULE_DEPLOYMENT_ENABLED` | `false` | Enable Falcon NGSIEM rule deployment service |
| `DETECTION_ENGINEERING_KILL_SWITCH` | `false` | Set `true` to immediately stop all rule generation and deployment |

### Kill switch

If the detection engineering pipeline produces unexpected behaviour, set `DETECTION_ENGINEERING_KILL_SWITCH=true` and restart the worker. No new rule candidates will be generated and no rules will be deployed until it is set back to `false`.

### CrowdStrike credential sets

Three separate API client credential pairs are required. Never share write-scoped credentials with investigation workers.

| Credential pair | Env vars | Scope | Used by |
|---|---|---|---|
| Investigation (existing) | `FALCON_CLIENT_ID` / `FALCON_CLIENT_SECRET` | Alerts: Read, Hosts: Read | worker, crowdstrike connector |
| Telemetry search (new) | `FALCON_SEARCH_CLIENT_ID` / `FALCON_SEARCH_CLIENT_SECRET` | Event Search: Read | hunt and detection engineering workers |
| Rule deployment (new) | `FALCON_RULE_CLIENT_ID` / `FALCON_RULE_CLIENT_SECRET` | Correlation Rules: Write | `rule_deploy.mjs` only |

> **Security:** `FALCON_RULE_CLIENT_ID` and `FALCON_RULE_CLIENT_SECRET` must **never** be stored in a shared `.env` file or passed to any process other than `rule_deploy.mjs`. Use a secrets manager (AWS Secrets Manager, HashiCorp Vault, Docker Secrets) and mount the credential as a file, referenced by `FALCON_RULE_CLIENT_ID_FILE` / `FALCON_RULE_CLIENT_SECRET_FILE`.

### Mandatory safety constraints

These two variables must remain `false` in all environments. They are not feature flags — changing them would violate the security boundary of the platform.

```
AUTO_REMEDIATION_ENABLED=false
ENDPOINT_CONTAINMENT_ENABLED=false
```

### New frontend routes

| Route | Description |
|---|---|
| `/detection` | Detection Engineering Command Centre — rule candidates, hunts, opportunities, risk |
| `/agents` | AI Agent Command Centre — all 13 agent roles, status, runtime type |

### Enabling workers in production

1. Set `MONITORED_APPLICATIONS=beh,upg,clashgame` and restart the worker.
2. Verify that `GET /api/applications` returns the three pre-seeded applications.
3. Enable `THREAT_HUNTING_ENABLED=true` only. Monitor `/detection` → Threat Hunts tab for 24 h.
4. Enable `DETECTION_ENGINEERING_ENABLED=true`. Review candidates in the Rule Candidates tab before enabling deployment.
5. Enable `RISK_ASSESSMENT_ENABLED=true` and `CORRELATION_AGENT_ENABLED=true`.
6. After passing all 8 validation gates, enable `FALCON_RULE_DEPLOYMENT_ENABLED=true` **only** after verifying Falcon NGSIEM credentials in a sandbox environment.
