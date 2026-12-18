# Autonomous SOC Workbench

A tenant-isolated Security Operations Center (SOC) investigation workbench for authenticated case review, read-only MCP alert polling, model-backed triage and escalation, independent verification, persisted evidence, live timelines, threat research, and PDF report export.

SQLite is the pilot database selection. Keep API and worker writers on a single host with a durable local disk.

---

## Services

| Service | Directory | Role |
| --- | --- | --- |
| **Console** | [frontend/](frontend/README.md) | React + Vite dark-mode analyst UI (Overview, Investigations, Threat intelligence, Reports, Operations monitor, Agents & policies, Account settings) |
| **API** | [backend/](backend/README.md) | FastAPI service handling session auth, RBAC, tenant isolation, SSE streams, and PDF export |
| **Inference** | [ai-agents/](ai-agents/README.md) | WSGI inference service supporting Ollama and OpenAI-compatible model endpoints |
| **Worker** | [workers/](workers/README.md) | Node.js poller for read-only MCP alert ingestion, L2/L3 escalation, verification, and closure |
| **CrowdStrike connector** *(optional)* | [integrations/crowdstrike/](CONNECT.md) | Read-only Falcon Alerts API ingestion (OAuth2, pagination, cursors, rate limits, Event Streams) exposed to the worker as a loopback MCP tool (`crowdstrike` Compose profile) |
| **Falcon MCP** *(optional)* | official [`falcon-mcp`](https://github.com/CrowdStrike/falcon-mcp) | Read-only CrowdStrike context for the L1/L2/L3 stages (`crowdstrike-mcp` Compose profile) |
| **Notifier** *(optional)* | [integrations/](integrations/JIRA.md) | Notification delivery for voice callbacks, SMTP, and Jira updates (`notifications` Compose profile) |

---

## Run Locally

### Option 1: Native Scripts (recommended, no Docker)

Requirements: Python 3.11 or newer and Node.js 24.7 or newer (npm is included with Node.js). On Windows, use PowerShell and the `.ps1` scripts below; on macOS/Linux, use the Bash scripts.

**Windows (PowerShell):**

1. Install Python and Node.js, then open PowerShell in this directory.
2. Run first-time setup and launch the services:
   ```powershell
   .\first_time.ps1
   .\start_dashboard.ps1
   ```
   PowerShell may require `Set-ExecutionPolicy -Scope Process Bypass` in that terminal. Logs are written to `data\local\logs`; startup failures include the exited service's stderr tail. PowerShell environment variables override values in `.env`, so correct or remove an invalid `SOC_AI_MODEL` override before starting. Press Ctrl+C to stop the services.

**macOS/Linux (Bash):**

1. **First-time setup** (creates `.venv/`, installs Python & Node dependencies, migrates `data/local/investigations.db`, and provisions the initial `tenant_admin` in `secrets/local/login.json`):
   ```bash
   ./first_time.sh
   ```

2. **Start the workbench** (clears ports `8000`, `8081`, `4174`, `4190`, runs migrations, and launches all 4 services):
   ```bash
   ./start_dashboard.sh
   ```
   Open `http://127.0.0.1:4190/` and sign in with the credentials in `secrets/local/login.json`.

The local worker starts without configured alert sources or a model, so the console is available but will not process real alerts until those integrations are configured.

### Option 2: Docker Compose

1. Start the stack:
   ```bash
   docker compose up -d --build --wait
   ```
   The console is available at `http://127.0.0.1:4192`.

2. Provision the first local tenant admin account (you will be prompted for a password):
   ```bash
   docker compose exec backend python -m app.manage provision --tenant internal --email you@example.org --role tenant_admin
   ```

   This creates an empty workspace; the worker waits for explicitly configured MCP sources (`SOC_WORKER_SOURCES_FILE`) and inference configuration (`SOC_AI_MODEL`).

3. **Exercise stack (optional):** On a development workstation, a separate exercise override is available with controlled MCP servers and a local Ollama volume:
   ```bash
   docker compose -f compose.yaml -f compose.exercise.yaml up -d --build --wait
   ```
   Its private local login is written to `secrets/exercise/login.json`. Keep this override separate from customer deployments.

---

## CrowdStrike Falcon integration

Read-only, two paths, one API client. The full guide is in [CONNECT.md](CONNECT.md).

1. In Falcon, create an API client with **read-only** scopes: `Alerts: Read` (required). Add `Hosts: Read`, the Falcon Intelligence `Actors/Indicators/Reports: Read` and `Vulnerabilities: Read` for MCP context, and `Event streams: Read` for streaming.
2. Put the credentials in `.env`. Never put them in `.env.example`; `.env` and `secrets/` are git-ignored.
   ```ini
   CROWDSTRIKE_ENABLED=true
   FALCON_CLIENT_ID=...
   FALCON_CLIENT_SECRET=...
   FALCON_BASE_URL=https://api.us-2.crowdstrike.com   # your cloud
   CROWDSTRIKE_MCP_ENABLED=true                       # optional: Falcon context for L1/L2/L3
   ```
3. Restart. Locally: `.\start_dashboard.ps1` or `./start_dashboard.sh`. These generate the internal tokens and start the connector and, if enabled, `falcon-mcp`. With Docker:
   ```bash
   python scripts/configure.py --target compose
   docker compose --profile crowdstrike --profile crowdstrike-mcp up -d
   ```
4. Open **Settings & Integrations → CrowdStrike Falcon** to see health, last sync, alerts ingested, rate limit, stream and MCP tool status. Admins can run **Test connection**.

What it does: Falcon alerts become deduplicated cases with persisted cursors, and the AI stages enrich each case with Falcon host, process, IOC, prevalence and vulnerability context. Falcon findings appear in investigations, the risk dashboard and the CISO overview/board PDF. What it never does: remediation, containment, file deletion or any other write. Write paths are blocked in code, `falcon-mcp` runs with `--read-only` and a tool allowlist, and `CROWDSTRIKE_READ_ONLY` cannot be turned off. Falcon API and MCP data are the same telemetry, so neither can satisfy the independent verification that case closure requires. Missing credentials simply leave the integration off.

---

## Testing & Verification

```bash
# Contracts & Python lint
python scripts/contract.py --check
ruff check backend/app ai-agents integrations --select E9,F82

# Backend, integration, and agent tests
PYTHONPATH=backend python -m pytest backend/tests
PYTHONPATH=backend python -m unittest discover -s tests
PYTHONPATH=backend python -m unittest discover -s ai-agents/tests

# Worker tests
npm test --prefix workers

# Frontend checks & Playwright E2E
npm run format:check --prefix frontend
npm run lint --prefix frontend
npm test --prefix frontend
npm run build --prefix frontend
npm run test:browser --prefix frontend
```

---

## UI theme

The console keeps the original workbench look on every screen: dark graphite surfaces, hairline rules, one amber accent, Host Grotesk/Inter for text and Atkinson Hyperlegible/IBM Plex Mono for identifiers. Panels are flat (no blur, glow or gradients) and there is a single dark theme.

**Tokens** live in `frontend/src/tokens.css` (`--color-*`, `--chart-*`, type, spacing, radii). The newer screens (Dashboard, Risks, KPIs, Settings) use `--cy-*` names, which `frontend/src/theme-cyber.css` maps onto those shared tokens, so changing a token changes every screen. Severity hues (`--chart-sev-*`) are reserved for severity. Inter is self-hosted via `@fontsource/inter` (the CSP blocks font CDNs).

**App shell** (`frontend/src/ui/AppHeader.tsx`, `nav.ts`, `shell.css`, `CommandPalette.tsx`):

- The top bar: brand, tenant and current page, a Ctrl/⌘+K command palette (pages, create actions, case and risk search), notifications (high-risk findings from the last 7 days), Sign out and the account link.
- The tab row below it lists every destination in four groups (Command Center, Security Operations, Reporting, Administration) separated by hairlines. Long names get a short tab label (for example "CISO" for CISO Intelligence) and keep the full name as the accessible name. The row wraps on narrower screens; at 768px and below it becomes the Workspace menu.
- Role-based visibility: Settings & Integrations is hidden from `viewer`, and create actions follow the backend's write roles. The server still enforces every permission.

**Reusable components** in `frontend/src/ui/`: `StatCard`, `ChartCard`, `RiskTile`/`RiskPill`, `DateRangePicker`, `FilterChipGroup`, `DataTable`, `SettingsRow`, `Charts` (`VBarChart`, `MultiLineChart`), and pure helpers in `logic.ts`.

---

## Documentation

* **Core:** [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md) · [Production deployment](DEPLOYMENT.md)
* **Services:** [Backend](backend/README.md) · [Frontend](frontend/README.md) · [Workers](workers/README.md) · [AI Agents](ai-agents/README.md) · [Jira Integration](integrations/JIRA.md) · [Infrastructure](infrastructure/README.md)
