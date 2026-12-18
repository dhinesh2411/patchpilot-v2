# Connect CrowdStrike, Slack and Teams (5 minutes)

You add credentials to `.env`, restart, and the workbench does the rest:

Falcon alert → read-only connector → AI investigation (L1 → L2 → L3) → full report → Slack / Teams.

You don't write any JSON by hand. `start_dashboard.ps1` generates the worker source and notifier route files under `secrets/local/`, which git ignores.

## 1. CrowdStrike Falcon (API alerts + MCP investigation context)

Two read-only paths share one API client:

- **Falcon API connector** (`integrations/crowdstrike/alerts-mcp.mjs`): continuous alert ingestion from the unified Alerts API (EDR, Next-Gen SIEM, Insight XDR, Identity Protection, OverWatch and third-party detections). It handles OAuth2 token generation and refresh, pagination, a persisted cursor (survives restarts), 429 rate limits (`X-RateLimit-RetryAfter`), retries with backoff, and optionally Falcon Event Streams.
- **Falcon MCP** (the official [`falcon-mcp`](https://github.com/CrowdStrike/falcon-mcp) server): the L1, L2 and L3 stages read host, process, threat-intelligence, prevalence and vulnerability context for each case.

### Create the API client

In the Falcon console, go to **Support and resources → API clients and keys → Create API client**. Grant **Read only**. Never grant a Write scope.

| Scope | Access | Needed for |
|---|---|---|
| **Alerts** | Read | Required. Alert ingestion and the MCP `detections` tools. |
| Event streams | Read | Only if `CROWDSTRIKE_EVENT_STREAM_ENABLED=true`. |
| Hosts | Read | MCP host lookup (L1+). |
| Actors, Indicators, Reports (Falcon Intelligence) | Read | MCP IOC enrichment (L2+). Needs a Falcon Intelligence subscription. |
| Vulnerabilities | Read | MCP open vulnerabilities on the host (L3). Needs Falcon Spotlight / Exposure Management. |

The connector can only call `POST /oauth2/token`, `GET /alerts/queries/alerts/v2`, `POST /alerts/entities/alerts/v2` (a read-by-ID call), `GET /sensors/entities/datafeed/v2` and the stream session refresh. Any other path is refused in code before it leaves the process.

**Licensing.** Alerts need a Falcon subscription that produces them (Falcon Insight XDR/EDR, Next-Gen SIEM, Identity Protection, etc.). Event Streams, Falcon Intelligence and Spotlight are separately licensed. A missing licence or scope does not break anything: that MCP tool is reported as a gap in the case, and Settings shows the tool status.

### Regions (`FALCON_BASE_URL`)

| Cloud | API base URL |
|---|---|
| US-1 | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |
| US-GOV-2 | `https://api.us-gov-2.crowdstrike.mil` |

### Add to `.env`

```ini
CROWDSTRIKE_ENABLED=true
FALCON_CLIENT_ID=<client id>
FALCON_CLIENT_SECRET=<client secret>
FALCON_BASE_URL=https://api.us-2.crowdstrike.com
FALCON_MEMBER_CID=                       # MSSP / Flight Control child CID only
CROWDSTRIKE_MCP_ENABLED=true             # Falcon context for L1/L2/L3

# Optional
CROWDSTRIKE_POLL_INTERVAL_SECONDS=60     # Alerts API poll interval (10-3600)
CROWDSTRIKE_LOOKBACK_HOURS=24            # how far back the first read goes (1-720)
CROWDSTRIKE_EVENT_STREAM_ENABLED=false   # near-real-time trigger; needs Event streams: Read
CS_PRODUCTS=epp,ngsiem,xdr               # limit products; empty = all
CS_ALERT_FILTER=severity:>=40            # extra Falcon FQL
SOC_INGEST_TENANT=local                  # workbench tenant that receives the alerts
```

Prefer files over inline secrets: `FALCON_CLIENT_ID_FILE` / `FALCON_CLIENT_SECRET_FILE`. The older `CS_CLIENT_ID`, `CS_CLIENT_SECRET`, `CS_BASE_URL` and `CS_LOOKBACK_HOURS` names still work. `CROWDSTRIKE_READ_ONLY` must stay `true`; any other value stops the integration from starting. If `CROWDSTRIKE_ENABLED` is unset, credentials alone enable it, so older `.env` files keep working.

You don't set `CS_MCP_TOKEN` or the Falcon MCP key yourself. The launcher generates both under `secrets/`, which git ignores.

### Falcon MCP

With `CROWDSTRIKE_MCP_URL` empty, the launcher runs `falcon-mcp` 0.20.2 for you, bound to `127.0.0.1:4182`. The first start installs it into `.venv` with pip. Docker uses `quay.io/crowdstrike/falcon-mcp`. The server always starts with `--read-only` (no tool that changes tenant state is registered), `--modules detections,hosts,intel,spotlight` and a `--tools` allowlist. The worker also enforces its own allowlist and only calls tools the server marks read-only:

| Stage | Falcon MCP tools |
|---|---|
| L1 triage | `falcon_search_hosts`, `falcon_get_detection_details` |
| L2 investigation | + `falcon_search_detections` (host history, process lineage), `falcon_search_indicators` (IOC intel) |
| L3 investigation | + `falcon_search_detections` (fleet-wide hash prevalence), `falcon_search_vulnerabilities` |

To use your own falcon-mcp deployment, set `CROWDSTRIKE_MCP_URL=https://…/mcp` and `CROWDSTRIKE_MCP_AUTH_TOKEN` (sent as `x-api-key`). Only `CROWDSTRIKE_MCP_TRANSPORT=streamable-http` is supported, because the worker opens a short session per stage. CrowdStrike's hosted MCP uses a different discovery-style tool surface and is not supported here.

Falcon context is saved as `falcon_*` evidence on the case and appears in the investigation report. **It never counts as independent verification.** The Falcon API and Falcon MCP read the same CrowdStrike telemetry, and the worker refuses any verification binding that shares that telemetry, a `falcon_`/`crowdstrike_` tool, or the MCP endpoint.

### Check it

In **Settings & Integrations → CrowdStrike Falcon** you can see connection health, last synchronization, alerts ingested, API rate limit, Event Stream state and each MCP tool's status. Admins can use **Test connection**, which makes a live token and alert query through the connector and a Falcon connectivity check through MCP. Credentials never reach the browser or the backend. The worker runs the test and stores only the outcome.

## 2. Slack

Create an incoming webhook: **api.slack.com/apps → Create app → Incoming Webhooks → Add New Webhook to Workspace**, then pick the channel.

```ini
SOC_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T000/B000/XXXX
# or SOC_SLACK_WEBHOOK_URL_FILE=C:/secure/slack-webhook
```

## 3. Microsoft Teams

In the channel, open **⋯ → Workflows → "Post to a channel when a webhook request is received"**, finish the wizard, and copy the URL.

```ini
SOC_TEAMS_WEBHOOK_URL=https://prod-00.westus.logic.azure.com/workflows/...
# or SOC_TEAMS_WEBHOOK_URL_FILE=C:/secure/teams-webhook
```

Optional settings:
- `SOC_NOTIFY_EVENTS`: the event kinds to send. The default is `investigation_report`, which sends one full report per investigated alert.
- `SOC_NOTIFY_CRITICAL_PING`: `1` (default) also sends an instant short message the moment a **critical** alert arrives, before the full report. Set `0` for reports only.
- `SOC_NOTIFY_TENANT`: which tenant's reports are sent. The default is `SOC_INGEST_TENANT`.

## 4. Start and check

```powershell
.\start_dashboard.ps1
```

On startup the script:
- prints `CrowdStrike OK: authenticated to …, N alert(s) in the last 24h`, or the failing step with a hint
- starts the connector, worker and notifier

In a second window, run the setup check:

```powershell
.\.venv\Scripts\python.exe scripts\preflight.py          # every piece, green/red
.\.venv\Scripts\python.exe scripts\preflight.py --live   # also makes one tiny model call
.\.venv\Scripts\python.exe scripts\notify_test.py        # posts one [TEST] message to Slack/Teams
.\.venv\Scripts\python.exe scripts\notify_test.py --dry-run
```

To prove the whole loop without touching Falcon or posting anything, run the end-to-end script:

```powershell
.\.venv\Scripts\python.exe scripts\e2e_fake_crowdstrike.py
```

It uses a fake Falcon API and a temporary database, but your real model. The notifier runs as a dry run.

## What happens to each alert

1. The worker polls the connector every few seconds and opens one case per new Falcon alert. Recurring alerts on the same entity and rule are linked to the existing case.
2. The AI investigates:
   - L1 triage runs on every alert.
   - L2 runs on high or critical alerts, or when the evidence contradicts itself.
   - L3 runs on critical alerts.
3. A full investigation report is written, and Slack and Teams receive it. Each message has a button that links to the report in the console.
4. **Cases are never auto-closed on the AI's say-so.** Without an independent verification source, every investigated case is escalated to an analyst with the full report.

   To let the workbench close verified benign cases, add a `verify` binding to a change-management or ITSM read source in a hand-written `SOC_WORKER_SOURCES_FILE`. See `DEPLOYMENT.md`.

Nothing in this loop changes anything in CrowdStrike, on endpoints or in identity systems. All recommendations are advisory only.

## Docker Compose

```bash
python scripts/configure.py --target compose      # writes secrets/crowdstrike/*, secrets/worker/sources.json,
                                                  # secrets/shared/cs-mcp.token, secrets/shared/falcon-mcp.key,
                                                  # secrets/notifications/routes.json
docker compose --profile crowdstrike --profile notifications up -d
```

Add `--profile crowdstrike-mcp` to also run the official falcon-mcp container (read-only, loopback inside the worker's network namespace; it reads the same secret files):

```bash
docker compose --profile crowdstrike --profile crowdstrike-mcp --profile notifications up -d
```

Set `SOC_PUBLIC_ORIGIN` to the public `https://` console origin so the report links in Slack and Teams work.
