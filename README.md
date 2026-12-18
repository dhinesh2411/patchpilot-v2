# PatchPilot v2 — complete copied stack (aisocbench frontend + backend + agentic PatchPilot)

PatchPilot v2 lives entirely in `C:\Users\2636676\Downloads\patchpilot-v2`. It is a **complete copy of the
original setup** — the SOCBench (aisocbench) frontend, its backend, worker, AI-agents service and data —
**plus** the new fully agentic PatchPilot backend that powers the Patch Management screen. Nothing in
v2 depends on the original folders or the original ports; the original stack (`:4190`, `:8000`, `:8002`,
`:4174`, `:8081` etc.) is left untouched and can run side by side.

`original-backup/` contains a hash-verified snapshot of the original projects taken before any change
(see `BACKUP_NOTES.md`).

## What runs where (v2 stack)

| Service | Port | Path | Notes |
|---|---|---|---|
| **Console / frontend** (copied aisocbench frontend, Vite) | **4290** | `aisocbench/frontend` | **This is the UI.** Open `http://127.0.0.1:4290/` |
| **PatchPilot backend** (agentic harness + compat API) | **8012** | `app/`, `run.py`, `config.yaml` | Used by the Patch Management screen (`Settings`, `Target Graph`, `Remediation`) |
| aisocbench backend (SOCBench API) | 8100 | `aisocbench/backend` | Auth, dashboard, cases, etc.; `/api` proxy from the frontend |
| aisocbench AI agents | 8181 | `aisocbench/ai-agents` | Chat/research inference proxy |
| aisocbench worker | 4274 | `aisocbench/workers` | Background ingestion/detection loops on the v2 DB |

Start / stop the whole v2 stack:

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
.\start_v2.ps1      # starts all five services and waits for health checks
.\stop_v2.ps1       # stops only the v2 processes started from this folder
```

* Console: **http://127.0.0.1:4290/** — login `admin@example.test` / `SocAdmin@2026!`
* PatchPilot API: `http://127.0.0.1:8012/` (`/docs`, `/healthz`)
* SOCBench API: `http://127.0.0.1:8100/api/health`
* Logs: `data\logs\` (PatchPilot) and `aisocbench\data\local\logs\v2-*.log` (SOCBench services).
* The v2 stack has its own copies of `aisocbench\.venv`, `aisocbench\frontend\node_modules`,
  `aisocbench\workers\node_modules`, `aisocbench\data\local\investigations.db` and `aisocbench\.env`.
  It never reads or writes the original `Downloads\aisocbench-main` or `Downloads\patchpilot` folders.

## The UI: aisocbench frontend only (no separate frontend)

The only frontend is the copied aisocbench console. There is no standalone PatchPilot console and no
separate HTML dashboard — the PatchPilot backend at `:8012` is an API only (`GET /` returns a small JSON
service descriptor).

**Patch Management** (left nav) has five native tabs (React, no iframes, no embedded sub-apps) with a persistent target header at the top (target selector + selected target description and open / verified / total finding counts):

1. **Overview** - landing page: KPI cards (open findings, verified resolved, autonomous runs, LLM tokens + USD, knowledge graph), setup banner when no targets exist, **Start autonomous run** (live only - no dry-run checkbox or human-in-the-loop options), recent runs (click -> Runs detail) and the findings table with **Inspect** dossier (status note + immutable status / verification history). No raw events or tool logs are dumped here.
2. **Runs** - runs list (status, duration, agents, outcomes, tokens + USD, report availability) -> run detail: the agent-written human **Report** (executive summary, scope, verified outcomes, mitigated outcomes, open findings & residual risk, changes & rollback, recommendations, cost & effort; optional HTML/PDF export), the **agent team tree** and each agent's **line-by-line action timeline** (narration + tool row + status/duration). Click any action -> exact input arguments, exact output/stdout/JSON and stored evidence snapshots.
3. **Knowledge Graph** - only real agent-curated knowledge boards (max 4 per target, defined with `define_graph_view` using a short title + concise description); no synthetic/overview nodes, no per-service/systemd cards, no derived fallback cards. Deterministic layered SVG layout: semantic lanes (Assets & services -> Stack & surface -> Dependencies -> Weaknesses -> Actions & outcomes), grouped card grids by kind, real edges, search, kind filters, pan/zoom/fit, click-to-focus and a readable node detail panel (properties, relationships, raw JSON collapsed). Boards are target-scoped; raw inventory stays in the findings view and agent tools. APIs: `GET /api/graph/targets`, `GET /api/graph/views`, `GET /api/graph/target/{id}?board=<key|title>` (aliases `view`, `service`; no derived fallback on the canvas).
4. **Activity Log** - separate page: every recorded event (tool calls, agent lifecycle, finding status transitions, graph boards, vulnerability records, report drafting) with filters (run, agent, event type, text search, failures only, load older, auto-refresh). Click any row -> exact payload; tool events open the exact tool call with full input/output and evidence snapshots.
5. **Settings** - full PatchPilot configuration, native in the console:
   * **Targets** — add/edit/delete Linux, Windows, Docker-host and Kubernetes targets; SSH form
     (username, port, generate key pair / paste private key / key file path / password, sudo,
     known_hosts, host-key verification, timeout), WinRM form (port, HTTPS, username, password,
     transport, TLS validation), Kubernetes kubeconfig/context/namespace, per-target scanner binary
     paths, services/health-check rows; **Test**, **Fetch key & test**, **Delete**. Generated/pasted keys
     and passwords are written to `secrets/` files (write-only; never returned by the API) and a newly
     generated public key is shown once for installation on the target.
   * **No scanner setup in the UI** — the Scanners card and per-target scanner fields were removed.
     Ingestion is expected via JSON import, live webhook, platform pulls or externally run scans; if
     agents should also run Trivy/Grype/OSV-Scanner/Nuclei themselves, their defaults live in
     `config.yaml` (`scanner.*`, including optional `enabled`, paths and `execution` auto/local/remote).
   * **Import scanner report (JSON)** — scanner type (auto-detect or explicit), optional target, file
     upload or paste JSON/XML/JSONL → `POST /api/import-scan` normalises and stores real findings.
   * **Live webhook ingestion** — endpoint `POST /api/webhooks/ingest` (or `/api/webhooks/ingest/<scanner>`)
     with optional `?scanner=auto|trivy|grype|osv|nuclei|generic|crowdstrike|tenable|rapid7|qualys`
     and `?target_id=<target>` (or `X-Scanner` / `X-Target-Id` headers); raw report body (JSON / JSONL /
     XML). Every request needs `X-Webhook-Token` or `Authorization: Bearer <token>`. Generate a token
     (shown once) or set your own in Settings → Live webhook ingestion; token is stored write-only in
     `secrets/webhook.token`; enable/disable + max payload size are configurable. Pushes are
     normalised, de-duplicated by stable id, stored as findings + graph + evidence snapshot and
     recorded as a `webhook.ingested` event. If no token is configured the endpoint returns 503.
   * **Vulnerability platforms** — CrowdStrike Falcon (OAuth2 + Spotlight), Tenable.io (API keys +
     export job), Rapid7 InsightVM (Basic auth), Qualys VMDR (Basic auth XML): enable, base URL,
     write-only credentials, **Pull … now** (`POST /api/platforms/{name}/pull`).
   * **CI/CD providers** — GitHub and GitLab provider enable/API URL/token plus per-repository rows with
     **Enabled**, **Access** (`read` rejects branch/commit/PR/MR/pipeline writes; `write`/`admin` allow),
     optional per-repo **API URL override** and per-repo **token** (fallback to provider token).
   * **LLM** - provider, base URL, model, write-only API key, timeout, retries and live token usage + **USD cost**.
     Every call stores real provider-reported tokens (prompt/completion/total/cached/reasoning) and provider cost fields
     when present (`usage.cost`, `opencode.list_cost`, `allowance`, `billing_source`); otherwise USD is computed from the
     live rate card refreshed from the provider's `/models` API (OpenCode / OpenRouter-style, input/output/cache-read rates +
     time-window multipliers), with a fallback to the public `models.dev` pricing registry API for providers whose own
     `/models` does not expose prices (OpenAI / Anthropic / etc.), and only then operator fallback prices
     (`pricingPromptPerM` / `pricingCompletionPerM`). Cache TTL is 15 minutes and a missing/new model forces a fresh API check;
     Settings -> Refresh live pricing forces a re-check. The UI headlines the **USD vendor list-price value** of the real
     tokens (amount highlighted, tokens underneath) and shows provider-billed USD separately (e.g. OpenCode Go plan bills
     `$0.00` while the vendor value is shown) plus the exact rate card/source. Never estimated; unpriced calls are counted
     separately; per-model/day/weekday tables; cost is included in agent-drafted reports.
   * Changes are validated, written atomically and hot-reloaded in the running PatchPilot backend
     (file-mtime watch), no restart needed.

Other aisocbench screens (Dashboard, CISO, SOC Overview, etc.) are the copied original screens running
against the v2 SOCBench backend on `:8100`.

### Rebuild/verify the v2 frontend

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2\aisocbench\frontend
node node_modules\typescript\bin\tsc --noEmit        # typecheck
node node_modules\vitest\vitest.mjs run              # 92 tests
# optional production build: npm run build (dist/ is not used by the Vite dev server on :4290)
```

## Core rules of the PatchPilot backend

* **Live only by default** — `mode: live`, `dryRun: false`. No mock/simulated provider, no fake
  findings, no seeded demo estate, no fallback when an LLM/target/scanner/token is missing.
* **No policy gate / no hardcoded remediation decisions** — no `policy_engine`, no approval workflow, no
  risk thresholds or fixed fix mapping. LLM agents decide what to discover, spawn, prioritise, fix,
  verify and roll back.
* **Engineering is the harness** — typed tool schemas, real executors, tolerant output normalisation,
  structured-output parsing/repair, retries/timeouts, concurrency + budget limits, SQLite
  state/checkpoints/audit, a shared knowledge graph and evidence snapshots.
* **Dry-run is an internal harness/CLI switch only** - `dryRun: true` (or `run.py run --dry-run`) runs real
  discovery, scanners, graph and planning while the tool registry intercepts every mutating tool and records what
  would have been executed. It is **not exposed in the console UI** (no checkbox/option; UI runs are always live).
* **`demo` mode is reserved** — the config field exists but there is no demo data or UI.

## Architecture

```
Root Supervisor Agent (LLM, persistent goal)
  ├─ spawn_agents([{role, task, tools?, max_steps?}, ...]) -> parallel multi-agent team (children can spawn too)
  ├─ spawn_agent(role, task, tools?, max_steps?)           -> single specialist sub-agent
  ├─ Agent harness (app/harness.py)   tool registry + dryRun interception + budgets + persistence + events
  ├─ Knowledge graph (app/kg.py)      targets ↔ hosts ↔ packages/services/containers/workloads ↔ findings ↔ CVEs ↔ components
  ├─ Tolerant normalisation (app/normalize.py)   Trivy/Grype/OSV-Scanner/Nuclei/generic + platform exports
  ├─ Real tools (app/tools/, 71 registered tools + spawn_agent + spawn_agents)
  │     SSH/WinRM · discovery · scanners + generic import · Vuln platforms · package upgrade+rollback
  │     · Windows Update/KB · Docker · Kubernetes · HTTP/TCP probes · GitHub+GitLab API/sandbox · KG · findings
  └─ Agent-drafted human report (app/report.py): completed runs -> report-writer LLM pass -> stored report + optional clean HTML/PDF export
```

Agentic flow: discover real targets → run real scans (Trivy/Grype/OSV/Nuclei + imported reports and
platform pulls) → plan with graph/blast-radius context → execute real fixes (OS packages, Windows KBs,
container image redeploy, dependency PR/MR + CI, K8s rollout) → verify with probes/scans → roll back on
failure → persist everything (runs, agents, messages, tool calls, events, snapshots, findings, graph,
provider-reported LLM token usage) → auto-generate HTML + PDF report.

**Automatic event-driven runs:** with `autoRun.enabled: true` (default), configuring a target automatically enqueues an analysis run (discover → service-analysis team → knowledge boards/inventory), and new vulnerability details from imports/webhooks/platform pulls automatically enqueue a patch run for the matched target (or merge one queued follow-up while a run is active; a single dispatcher starts it right after). The run goals are generic workflow instructions — the agents still plan, spawn, decide fixes, verify independently and report.

**Agent-owned plan + runtime budget feedback:** every agent gets `update_plan` (a shared task board stored per run and preloaded in every child's context) and every tool observation carries a `[harness runtime: step X/Y · elapsed · tokens used · plan ...]` note so agents can pace themselves and delegate instead of looping in analysis; active runs can be stopped at the next safe boundary (`POST /api/runs/{id}/stop`, UI Stop run button) and persist as `stopped` without a report.

**Agent teams + agent-defined knowledge boards + independent verification:** after `discover_target`, the
supervisor spawns teams **in parallel** with `spawn_agents` (batch) - e.g. a service-analysis agent per running
application/container service, a host/subsystem analyst, a vulnerability analyst; sub-agents can spawn their own
parallel sub-teams. Service-analysis agents inspect the live runtime/endpoints/code/config/dependencies, record facts
with `record_service_analysis`, and define **at most 4 real knowledge boards per target** with `define_graph_view`
(short title + concise description, exact real member nodes via node ids / `{kind,key}` / query selectors / key-prefix,
optional `exclude`, `mode='replace'|'add'|'remove'`; a 5th board is rejected so agents consolidate instead). They
record confirmed non-CVE weaknesses with `record_vulnerability` + evidence. Remediation and verification are separate
waves: implementers apply changes and report candidate fixes with raw before/after evidence but do **not** self-close
findings; a fresh, independent, **blind** verification wave re-runs the original exploit/condition twice on the live
system, inspects real state and tries bypasses. Critical/high findings and any mitigated claim need two independent
confirmations; only the supervisor sets final statuses with structured `verification` evidence in
`update_finding_status` (recorded in the immutable `finding_status_history` table). Status doctrine: `fixed` = root
cause removed + re-test fails; `verified` = independently confirmed; `mitigated` = an added control directly blocks the
exploit (re-test fails); **exposure reduction (loopback-only bind, NSG/firewall restriction, hardening, resource limits,
compensating hygiene) is NOT mitigation** - the finding stays `open` with residual-risk notes, and unfixable root
causes stay open with a proposed real fix. `kg_record` accepts tolerant edge forms and reports `edgesSkipped`.

## Project layout

```
patchpilot-v2/
  start_v2.ps1 / stop_v2.ps1   start/stop the complete v2 stack (all five services)
  config.yaml / config.example.yaml   PatchPilot backend config (targets, scanners, platforms, CI, LLM)
  secrets/                     write-only secrets (LLM key, SSH keys, passwords, tokens)
  data/                        PatchPilot SQLite DB, reports, logs, v2-stack.pids
  run.py                       PatchPilot CLI: validate-config | doctor | init-keys | import-scan | report | init-db | serve | run
  requirements.txt
  app/                         PatchPilot backend (FastAPI, harness, tools, normalisers, KG, reports, settings, compat)
  tests/                      100 tests (pytest)
  aisocbench/                  complete copy of the aisocbench stack configured for v2:
    frontend/                  the console UI (React/Vite); Patch Management includes native Target Graph + Settings tabs
      src/patchpilot/          PatchPilotSettings.tsx, TargetGraph.tsx, patchpilot-pages.css
      src/patchpilot.ts        PatchPilot API client (default base http://<host>:8012, VITE_PATCHPILOT_BASE overrides)
    backend/                   SOCBench backend (uvicorn app.main:app on :8100)
    ai-agents/                 AI agents service (:8181)
    workers/                   worker process (:4274)
    data/local/investigations.db   v2 copy of the SOCBench database
    .env, .venv, frontend/node_modules, workers/node_modules
    (the old integrated PatchPilot copy from the original repo is not copied; v2's PatchPilot backend is at the repo root)
  original-backup/             hash-verified snapshot of the original projects (see BACKUP_NOTES.md)
  BACKUP_NOTES.md              backup contents, exclusions, restore instructions
  LAB_SETUP.md                 step-by-step target + scanner setup, doctor workflow, dry-run/live run guide
```

## Install & run (PatchPilot backend only, if needed)

Python 3.12 and network access to the LLM endpoint. The v2 stack created its venvs already; to recreate:

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
.\start_v2.ps1                                  # normal way to run everything

# PatchPilot backend standalone (API only, port 8012):
.\.venv\Scripts\python.exe run.py serve -c config.yaml --host 0.0.0.0 --port 8012
.\.venv\Scripts\python.exe run.py validate-config -c config.yaml
.\.venv\Scripts\python.exe run.py init-keys -c config.yaml
.\.venv\Scripts\python.exe run.py doctor -c config.yaml --fix       # --llm-ping, --no-network, --json
.\.venv\Scripts\python.exe run.py run -c config.yaml --dry-run      # real discovery/scans/plan; mutations blocked
.\.venv\Scripts\python.exe run.py run -c config.yaml --goal "..."
.\.venv\Scripts\python.exe run.py report -c config.yaml --run-id <run-id>
.\.venv\Scripts\python.exe run.py import-scan -c config.yaml --scanner grype --file scan.json --target-id lab-web-01
```

### Configuration highlights (`config.yaml`)

* `llm`: any OpenAI-compatible chat/completions endpoint. `apiKey`, `apiKeyFile` or `apiKeyEnv`; missing
  key - explicit error, never a fallback. Pricing: provider `/models` API (OpenCode/OpenRouter style) -> public
  `models.dev` registry API fallback for providers without prices in `/models` -> optional `pricingPromptPerM` /
  `pricingCompletionPerM` fallback; rate card cached 15 min, re-checked when a model is missing or on refresh. Provider
  cost fields (`usage.cost`, `opencode.list_cost`) are stored verbatim; headline USD is the vendor list-price value,
  provider-billed USD is shown separately; never estimated.
* `targets`: `kind` ∈ `linux | windows | docker-host | kubernetes`; each needs its real access block
  (`ssh` or `winrm`), plus `docker` / `kubernetes` for those kinds, optional `services` for probes and
  optional `scannerPaths`/`trivyPath` per target. Usually managed from **Settings → Targets**.
* `scanner`: `enabled: [trivy, grype, osv, nuclei, generic]`; binary paths `trivyPath`, `grypePath`,
  `osvPath`, `nucleiPath`; `timeoutSeconds`, `extraArgs`; `execution` map (`auto|local|remote` per
  engine). A target's `scannerPaths` overrides the binary used when the scan runs over SSH on that target.
* `platforms`: CrowdStrike / Tenable / Rapid7 / Qualys sections (write-only secret files configured in
  Settings).
* `ci.github` / `ci.gitlab`: both can be enabled simultaneously; repositories have a unique `id` used by
  `ci_*` tools, `enabled`, `access` (`read|write|admin`), optional `apiUrl` override and optional
  per-repo token. Tokens: `token`/`tokenFile`/`tokenEnv` (fallbacks `GITHUB_TOKEN` / `GITLAB_TOKEN`).
* Secrets can be inline, via files (relative to the config directory) or environment variables;
  `${VAR}` / `${VAR:-default}` expansion is supported in YAML. Missing secret files never crash
  status/validation — they are reported with hints.
* `agent`: runtime budgets only (`maxSteps`, `subagentMaxSteps`, `maxDepth`, `maxSubagents`,
  `maxParallelToolCalls`, `maxParallelAgents`, output-size limits).
* `autoRun`: event-driven automation (default enabled): `enabled`, `analyzeOnTargetSave`, `patchOnFindings`.
  Saving a target in Settings starts a plan-driven analysis run for it automatically; a JSON import, live webhook
  ingest or vulnerability-platform pull with findings starts the autonomous patch workflow for the matched target
  immediately when idle, or queues/merges one follow-up per target while a run is active (started automatically when
  the active run finishes). Events: `auto_run.started`, `auto_run.queued`, `auto_run.skipped`; `/api/status` exposes
  `autoRun` and `queuedAutoRuns`. Set `autoRun.enabled: false` to require manual runs only.

### Scanners (multi-engine, real)

| Scanner | Tools | What it scans |
|---|---|---|
| **Trivy** | `trivy_scan_image`, `trivy_scan_host`, `trivy_scan_k8s` | container images, Linux rootfs, Kubernetes cluster |
| **Grype** | `grype_scan_image`, `grype_scan_dir` | container images / directories / artifacts |
| **OSV-Scanner** | `osv_scan_dir` | source trees & lockfiles (v1/v2 CLI shapes) |
| **Nuclei** | `nuclei_scan_url` | live web applications/APIs |
| **Generic import** | `run.py import-scan --scanner generic` / Settings → Import | normalised findings from any other scanner/platform export |

`scanner_capabilities` tells agents which scanners are enabled and where their binaries are. Every scan
produces a raw snapshot and normalised findings (warnings for malformed entries, never a crash).

### Reports (agent-drafted, human-readable)

* **Completed runs** get an agent-written report: after the run finishes, a dedicated report-writer LLM pass turns the
  factual run data (finding statuses + verification evidence, successful changes, residual-risk notes, cost) into a
  structured human report: Executive summary, Scope, Verified outcomes, Mitigated outcomes (exploit blocked), Open
  findings & residual risk, Changes made & rollback, Recommendations, Cost & effort. The report-writer call is
  accounted in token usage/cost and recorded as event `report.drafted`.
* The report is prose/bullets for a human operator - it **never embeds raw tool calls, event logs or JSON walls**.
  Raw actions and exact outputs stay in the Runs timeline and Activity Log.
* **Failed/stopped runs do not get a full report**; the report endpoints answer honestly (`available: false` / 409)
  with the run error and team activity available in the UI.
* Clean HTML/PDF export is rendered from the same stored report: `GET /api/runs/{run_id}/report?format=json|html|pdf`,
  `POST /api/runs/{run_id}/report/draft` (re-draft for an existing completed run), `run.py report -c config.yaml --run-id <id>`.
  Stored in `run_reports`; PDF via ReportLab - no browser needed.

### PatchPilot API endpoints (port 8012)

* Core: `GET /`, `/healthz`, `/api/status`, `/api/targets`, `GET/POST /api/runs`, `GET /api/runs/{id}`,
  `POST /api/runs/{id}/stop` (stop the active run at the next safe boundary), `GET /api/runs/{id}/trace` (agent team tree + shared plan + per-agent steps/tool calls + usage/cost), `GET /api/tool-calls/{id}`
  (exact arguments, result/output, snapshots, related events), `GET /api/runs/{id}/messages?agent_id=`,
  `GET /api/runs/{id}/report?format=json|html|pdf`, `POST /api/runs/{id}/report/draft`,
  `GET /api/events?run_id=&agent_id=&type=&q=&failed=&order=&after=&limit=` (paginated, enriched with `toolCallId`),
  `GET /api/findings`, `GET /api/findings/{id}` (incl. `statusHistory` + verification),
  `GET /api/graph`, `/api/graph/stats`, `/api/graph/neighbors`, `/api/graph/targets`,
  `/api/graph/views`, `/api/graph/target/{target_id}?board=<key|title>&max_nodes=...`,
  `GET /api/pricing?refresh=false`, `GET /api/guide`, `/assets/setup-guide.svg`, `/docs`.
* Settings: `GET /api/config`, `POST /api/config/targets`, `DELETE /api/config/targets/{id}`,
  `POST /api/config/targets/{id}/test`, `PUT /api/config/scanner`, `PUT /api/config/ci`,
  `PUT /api/config/llm`, `PUT /api/config/platforms`; secrets are never returned.
* Ingestion: `POST /api/import-scan` (`scanner=auto|trivy|grype|osv|nuclei|generic|crowdstrike|tenable|rapid7|qualys`),
  `POST /api/webhooks/ingest` and `POST /api/webhooks/ingest/{scanner}` (live push, `X-Webhook-Token` /
  `Authorization: Bearer` required; query/headers `scanner`, `target_id`), `PUT /api/config/webhooks`
  (enable/disable, generate or set token, payload limit),
  `POST /api/platforms/{crowdstrike|tenable|rapid7|qualys}/pull`.
* Usage/pricing: `GET /api/usage/summary?days=30&refresh=false` (real tokens + vendor-value USD, provider-billed USD, computed-from-rate-card USD, by model/day/weekday + pricing source/rates), `GET /api/pricing?refresh=true`.
* Compatibility API (`app/compat.py`, CORS enabled) used by the Patch Management screen and the
  aisocbench console: `/api/overview`, `/api/meta`, `/api/risks`, `/api/assets`, `/api/findings`,
  `/api/findings/{id}`, `/api/findings/{id}/explain|advance`, `/api/patches`, `/api/approvals`,
  `/api/policies`, `/api/transport`, `/api/runs`, `/api/runs/{id}`, `/api/agents`, `/api/jobs`,
  `/api/events` + `/api/events/stream` (SSE), `/api/compliance`, `/api/reports/executive`,
  `/api/audit/verify|export|stats`, `/api/integrations`, `/api/settings`, `/api/autopilot`,
  `/api/lab/ingest-json`. Demo/lab endpoints return explicit 501 (live-only).
* Data: `data/patchpilot-v2.db` (SQLite WAL): runs, agents, messages, tool calls, events, snapshots,
  findings, `finding_status_history`, `llm_usage` (tokens + provider/computed USD cost), `run_reports`, kg_nodes,
  kg_edges; `data/pricing-cache.json` (provider rate card); HTML/PDF exports under `data/reports/`.

## Tool reference (71 registered tools + `spawn_agent` + `spawn_agents`)

| Group | Tools |
|---|---|
| Targets | `list_targets`, `discover_target`, `read_inventory`, `discover_ci` |
| SSH / WinRM | `ssh_exec`, `ssh_write_file`, `winrm_exec` |
| Scanner | `scanner_capabilities`, `trivy_scan_image`, `trivy_scan_host`, `trivy_scan_k8s`, `grype_scan_image`, `grype_scan_dir`, `osv_scan_dir`, `nuclei_scan_url`, `list_findings`, `get_finding`, `update_finding_status` |
| Vuln platforms | `crowdstrike_pull_vulnerabilities`, `tenable_pull_vulnerabilities`, `rapid7_pull_vulnerabilities`, `qualys_pull_vulnerabilities` |
| Linux patch | `linux_get_package`, `linux_check_updates`, `linux_apply_upgrade`, `linux_rollback_packages`, `linux_restart_services` |
| Windows patch | `windows_list_updates`, `windows_install_updates`, `windows_verify_kb`, `windows_uninstall_kb` |
| Docker | `docker_list`, `docker_inspect`, `docker_logs`, `docker_pull`, `docker_update_container_image`, `docker_restore_container`, `docker_run` |
| Kubernetes | `k8s_list_workloads`, `k8s_get_workload`, `k8s_set_image`, `k8s_rollout_undo`, `k8s_rollout_status`, `k8s_logs` |
| Verification | `http_probe`, `probe_service`, `tcp_probe` |
| Knowledge graph | `kg_record`, `kg_query`, `kg_neighbors`, `kg_blast_radius`, `kg_stats` |
| Service graphs & any-class findings | `record_service_analysis`, `record_vulnerability`, `list_service_graphs`, `get_service_graph` |
| Agent-defined graph views | `define_graph_view`, `list_graph_views`, `get_graph_view` |
| CI/CD | `ci_repositories`, `ci_list_tree`, `ci_get_file`, `ci_create_branch`, `ci_commit_files`, `ci_open_change_request`, `ci_change_request_status`, `ci_merge_change_request`, `ci_list_workflows`, `ci_trigger_pipeline`, `ci_list_pipelines`, `ci_sandbox_run` |
| Agent | `spawn_agents` (parallel batch), `spawn_agent` (registered by the runtime; sub-agents can spawn their own), `update_plan` (shared agent-owned task plan, preloaded in every agent's context) |

Mutating tools (intercepted in `dryRun`): `ssh_exec`, `ssh_write_file`, `winrm_exec`, `linux_apply_upgrade`,
`linux_rollback_packages`, `linux_restart_services`, `windows_install_updates`, `windows_uninstall_kb`,
`docker_pull`, `docker_update_container_image`, `docker_restore_container`, `docker_run`, `k8s_set_image`,
`k8s_rollout_undo`, `update_finding_status`, `ci_create_branch`, `ci_commit_files`,
`ci_open_change_request`, `ci_merge_change_request`, `ci_trigger_pipeline`, `ci_sandbox_run`.

## Reliability

* **Tolerant normalisation** — malformed scanner/probe entries become warnings, never crashes; raw
  payloads stored as snapshots; canonical dedupe with stable ids; multiple CLI output generations
  supported (OSV-Scanner v1/v2, Trivy image/rootfs/k8s/enveloped, Grype, Nuclei JSONL, noisy output).
* **Tool isolation** — tool exceptions become structured error results returned to the LLM.
* **LLM resilience** — retries for 408/409/425/429/5xx with backoff/Retry-After; native tool calls,
  legacy `function_call`, content parts, JSON tool envelope fallback, one-shot gateway parameter
  fallback (drops unsupported `tools`/`temperature` and continues via JSON actions).
* **Doctor & access helpers** — `init-keys` generates Ed25519 keys; `doctor --fix` fetches host keys and
  checks every configured link with actionable hints; missing secret files never crash status.
* **Bounded autonomy** — depth/sub-agent/step/parallelism/output-size limits are runtime budgets; no
  decision logic.
* **Durable state** — SQLite WAL with lock, per-agent messages, tool calls, events, snapshots, run
  results; API background thread marks failed runs explicitly; no fake success.
* **Validation** — SSH/WinRM/Docker/K8s/CI/scanner tool arguments validated before reaching shells/APIs.
* **Rollback handles** — Docker redeploy returns previous container/image + auto-restore on failed start;
  K8s returns previous image + `k8s_rollout_undo`; Linux returns before versions +
  `linux_rollback_packages`; Windows has `windows_uninstall_kb`; reports list rollback handles.

## Tests

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
.\.venv\Scripts\python.exe -m pytest -q                 # 100 passed (PatchPilot backend)

cd aisocbench\frontend
node node_modules\typescript\bin\tsc --noEmit           # typecheck clean
node node_modules\vitest\vitest.mjs run                 # 92 passed (aisocbench frontend tests)
```

Backend coverage: config validation/secret redaction/env expansion; Trivy/Grype/OSV-Scanner/Nuclei/
platform normalisation, CVSS vector scoring and tolerant parsers; DB/KG/blast radius/target-wise graph
isolation; harness tool loop, parallel dynamic spawning, dry-run interception, tool errors, max steps,
LLM errors, spawn limits/tool scoping, real token-usage recording; discovery for Linux/Docker/K8s/
Windows; Linux/Windows/Docker/K8s patch tools (rollback/failure/auto-restore); scanner execution modes
(auto/local/remote); HTTP/TCP probes against a real local server; GitHub and GitLab flows + per-repo
read-only enforcement; CI sandbox; LLM client parsing/retries/fallbacks; doctor checks + host-key fix +
init-keys; HTML/PDF report generation + report/guide API endpoints; API lifecycle/redaction/explicit
503; external scan import (auto-detect); platform clients (mock transport) + tools; settings CRUD
(write-only secrets, platforms, per-repo CI access, scanner execution, LLM pricing).
