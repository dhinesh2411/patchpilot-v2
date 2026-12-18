# PatchPilot - Autonomous Patch Management

> **Consolidated folder: `patchpilot/` — current version, no mock/fake LLM.**
> Everything developed for PatchPilot (frontend + backend) lives in this single folder:
>
> | Path | Contents |
> |---|---|
> | `backend/` | FastAPI + SQLite backend (`app/`, `tests/`, `requirements.txt`, `Dockerfile`) |
> | `frontend/` | Standalone PatchPilot React console (`src/`, built `dist/`, Vite/Docker config) — served by PatchPilot on `:8002` |
> | `socbench-frontend/` | **Original SOCBench / aisocbench frontend (Defentra SOC console) source** with Security Operations → Patch Management already integrated (`src/PatchManagement.tsx`, `src/patchpilot.ts`, `src/patchmanagement.css`, `src/ui/nav.ts`, `src/main.tsx`) — run at `:4190`, needs the aisocbench backend on `:8000` |
> | `aisocbench-integration/` | Only the 6 files changed in `aisocbench-main/frontend` for Patch Management (drop-in into an existing `aisocbench-main/frontend`; see its `README.md`) |
> | `scripts/` | `run_local.ps1`, Linux onboarding, `trivy_push.py`, `check_targets.py`, `add_linux_target.ps1` |
> | `secrets/targets.example.json`, `docker-compose.yml`, `ARCHITECTURE.md`, `INTEGRATION_GUIDE.md` | Config & docs |
>
> **LLM policy: live LLM only — no mock, no fake, no deterministic planning fallback.** LLM agents
> (`llm-risk-scout-*`, `llm-orchestration-planner`, `intel-review-*`, `analyst-*`, executive narrative)
> decide prioritisation, orchestration plan/waves, threat-intel focus reviews and narratives. If no
> real provider is configured (`PATCHPILOT_LLM_PROVIDER` + `_BASE_URL` / `_API_KEY` / `_MODEL`, or
> Ollama), runs fail closed and the API returns **HTTP 503** on `POST /api/runs`,
> `POST /api/findings/{id}/advance`, `POST /api/findings/{id}/explain` and
> `GET /api/reports/executive` (502 on provider failure). Copy `.env.example` → `.env` and fill in
> your provider; the full-flow tests are skipped until a real provider is configured (no fake LLM in
> tests either).

A standalone, policy-bounded **autonomous vulnerability & patch management** solution. It ingests
vulnerability findings, enriches them with CVE / CVSS / EPSS / CISA KEV intelligence, ranks them by
business risk, decides autonomously inside a deterministic policy boundary, provisions JIT access,
executes verified patches in parallel with self-spawning agents, rolls back and self-heals on failure,
and closes the loop with evidence, compliance reporting and a hash-chained audit trail.

**Zero-HITL by default:** there is no human approval gate and autopilot is on — every finding with a compatible patch is scored, decided, patched, verified and closed fully automatically. Human approvals can be re-enabled with a single runtime toggle or `PATCHPILOT_HITL=1` (see [Zero-HITL configuration](#zero-hitl-fully-automatic--the-default)).

It is a **separate project**: `aisocbench-main` (SOC investigation workbench) and `Agentic_SOC-main`
(alert triage / response console) are untouched and only ever read **read-only** by PatchPilot's
collectors. See [`INTEGRATION_GUIDE.md`](INTEGRATION_GUIDE.md).

> **Transport mode:** all host actions run through a sandboxed **simulated SSH / WinRM transport**
> (`backend/app/transport.py`). No server, scanner or endpoint is contacted. The transport interface is
> the single seam to implement for real execution; policy, orchestration, audit and UI stay unchanged.

## Run it (already running locally)

| Surface | URL |
|---|---|
| **PatchPilot console** (built React app served by the API) | <http://127.0.0.1:8002/> |
| REST API docs (Swagger) | <http://127.0.0.1:8002/docs> |
| Health | <http://127.0.0.1:8002/api/health> |
| Dev console (Vite, optional) | `cd frontend && npm run dev` → <http://127.0.0.1:4175> |

There is **no login** — it is a local console. Start it yourself with:

```powershell
# from patchpilot/
.\scripts\run_local.ps1            # creates .venv if needed, builds the UI if needed, starts :8002
```

or manually:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002 --app-dir backend
```

Docker (Compose v2, console → <http://localhost:8088>, API → <http://localhost:8002/docs>):

```bash
copy .env.example .env      # optional
docker compose up --build
```

First start seeds a realistic demo estate: **10 assets, 25 findings, 13 patch candidates, 3 policies**
(one active Production policy, one Development policy, one inactive reboot-guard example). Reset any
time from the header ↺ button or `POST /api/lab/reset`.

## Console tour (9 tabs)

| Tab | What you see |
|---|---|
| **Overview** | KPI strip (open findings, verified remediated, awaiting approval, KEV open, MTTR, risk reduced), priority & risk-posture charts, SLA compliance, latest autonomous run, top risks, KEV exposure, live SSE activity ticker |
| **Vulnerabilities** | Full risk-ranked finding queue with priority tiles, filters, search, sort, SLA chips; click any row for the remediation dossier drawer (risk breakdown, patch intelligence, compatibility checks, policy decision, JIT/execution/verification/rollback evidence, agent list, timeline, actions) |
| **Patches** | Patch catalog grouped by fixed build: CVEs, supersedence, reboot/restart/size, availability & applied status; "no vendor patch" list with compensating controls |
| **Agents** | Run selector, agent totals by status/depth/role, **self-spawning agent tree** (supervisor → recruiter → finding managers → dynamically recruited specialists) and the agent-to-agent message feed |
| **Approvals** | Empty by default (zero-HITL banner explains the gate is off, with a one-click *Enable human approvals*). When the gate is enabled: policy-gated high-impact changes with Approve & dispatch / Reject, plus decision history (including auto-released rows) |
| **Policies** | Live-editable deterministic policy boundary per environment + **Human approval gate (HITL) toggle**. Off = zero-HITL fully automatic (threshold/ceiling/reboot-guard fields dimmed as HITL-only); on = approval gate active |
| **Audit** | Hash-chain verifier, JSONL / text export, live event table filtered by entity type |
| **Integrations** | CrowdStrike MCP & scanner normalisers, autopilot, read-only neighbour status (aisocbench-main, Agentic_SOC-main) with pull buttons, lab controls (demo scans, simulated blocked RCE, reset) |
| **Compliance** | Regulatory control mapping (PCI-DSS, SOC 2, ISO 27001, CIS), compliance by environment & asset, remediation incidents, recent verifications, downloadable executive report |

Header: SSE live indicator, **Human approvals** toggle (off by default), **Autopilot** toggle (on by default),
reset, and **Run full remediation** (also runs automatically via autopilot when new findings appear).

## Real patching (zero to a patched host): SSH & WinRM transport

The **execution transport** has two implementations:

| Mode (`PATCHPILOT_TRANSPORT`) | Behaviour |
|---|---|
| **`auto`** *(default)* | **Real** SSH/WinRM execution for assets listed in the targets file (`secrets/targets.json`, keyed by hostname / asset id / IP); the **simulated** demo transport for every other (demo) asset. |
| **`real`** | Real execution for every asset. Assets without a target entry fail precheck with `target_not_configured` (nothing is changed) and raise an incident. |
| **`simulated`** | Force the sandbox (never contacts a real host). |

**What the real transport does** (`backend/app/remote.py`):

- **Linux over SSH (paramiko):** precheck (connectivity, package manager, installed version, apt/dnf candidate ≥ fixed version, disk space, restartable `systemd` unit, system health, recorded old version for rollback) → execute (`apt-get update -qq` + `apt-get install -y --only-upgrade <pkg>` with conffile flags; `dnf -y upgrade <pkg>` / `yum -y update <pkg>` / `apk upgrade <pkg>`; optional `systemctl restart <svc>`) → verify (real `dpkg-query`/`rpm -q` version compared to the fixed version with dpkg/rpm version ordering, package state, `systemctl is-active`, `systemd` state, reboot-required detection) → on failed verify **rollback** = reinstall the recorded pre-patch version (`apt-get install --allow-downgrades pkg=old`, `dnf/yum downgrade`) + restart + re-verify. Transient errors (dpkg lock, repository unreachable) are retried by policy `retry_limit`.
- **Windows over WinRM (pywinrm):** precheck (`Get-HotFix` / CIM, disk, `wuauserv`, pending reboot) → execute via the built-in Windows Update COM API (`Microsoft.Update.Session`: search `IsInstalled=0 and Type='Software'` for the KB, download, install; result codes 2/3 = ok) → verify (`Win32_QuickFixEngineering` + `Get-HotFix`, optional service state, reboot pending) → rollback = `wusa.exe /uninstall /kb:<n> /quiet /norestart`.
- **Never automatic:** rebooting. `reboot_required` is recorded in job/verification evidence; reboot inside your own change window.
- **Never touched:** application components (`lang-pkgs`/npm/pip/jar). Precheck fails with `unsupported_component`; ship those via your deployment pipeline.
- **Safety:** package / version / service / KB values are strictly validated before command construction; SSH host keys are verified strictly (`PATCHPILOT_KNOWN_HOSTS` / `knownHostsFile`, opt-out per target via `insecureIgnoreHostKey`); WinRM HTTPS with certificate validation by default; credentials are referenced by file and never stored in the DB or written to the audit log.

### Configure a real target (`secrets/targets.json`)

Copy `secrets/targets.example.json` to `secrets/targets.json` (git-ignored):

```json
{
  "web-prod-02": {
    "protocol": "ssh", "host": "10.20.1.12", "port": 22, "username": "patchpilot",
    "privateKeyFile": "C:/patchpilot/secrets/web-prod-02_ed25519", "useSudo": true,
    "knownHostsFile": "C:/patchpilot/secrets/known_hosts"
  },
  "win-app-01": {
    "protocol": "winrm", "host": "10.20.3.41", "port": 5986, "useHttps": true,
    "username": "CORP\\patchpilot", "passwordFile": "C:/patchpilot/secrets/win-app-01.password",
    "transport": "ntlm", "insecureTls": false
  }
}
```

Secrets are read from `privateKeyFile` / `passwordFile` / `sudoPasswordFile` / `privateKeyPassphraseFile` (or inline `password` / `sudoPassword` for tests). SSH requires non-interactive sudo by default (`sudo -n`) — grant the account NOPASSWD for the package manager + `systemctl` (see `INTEGRATION_GUIDE.md` §4.5), or set `sudoPasswordFile` (uses `sudo -S`).

**Workflow**: fill `secrets/targets.json` → add the host key with `ssh-keyscan -H <host> >> secrets\known_hosts` → run the read-only probe:

```powershell
.\.venv\Scripts\python.exe scripts\check_targets.py --list
.\.venv\Scripts\python.exe scripts\check_targets.py --hostname web-prod-02   # read-only: hostname, OS, pkg mgr, sudo check
```

Then push a Trivy scan for that host (see `INTEGRATION_GUIDE.md` §4.4) — findings ingested for a configured host automatically use the **real** transport in the next run/autopilot cycle: the dossier job shows `REAL transport` and the audit trail carries the commands, exit codes, verification checks and rollback (if any). Targets file changes take effect immediately (no restart needed). `GET /api/transport` and the Integrations tab show configured targets and readiness (secrets are never exposed).

`.env` extras: `PATCHPILOT_TRANSPORT=auto|real|simulated`, `PATCHPILOT_TARGETS_FILE=`, `PATCHPILOT_KNOWN_HOSTS=`, `PATCHPILOT_STRICT_HOST_KEY=1`, `PATCHPILOT_REAL_CONNECT_TIMEOUT=15`, `PATCHPILOT_REAL_COMMAND_TIMEOUT=900`, `PATCHPILOT_APT_UPDATE_BEFORE=1`.

> Verification status: the real transport is covered by 12 tests using fake SSH/WinRM backends (version comparators, precheck/execute/verify/rollback, retryable locks, injection guards, end-to-end pipeline, forced-real precheck blocks, API). I could not reach a real Linux/Windows host from the build machine — validate a real host with `scripts/check_targets.py` and then one finding before enabling it broadly.

## Zero-HITL (fully automatic) — the default

| Setting | Default | Effect |
|---|---|---|
| `PATCHPILOT_HITL` (env) / `meta.hitl_enabled` | `0` (OFF) | **Zero-HITL**: no approval requests are created. Every finding with a compatible vendor patch and an allowed reboot path is auto-authorised by the policy engine and executed. Approval ceiling, reboot-approval guard and autonomy threshold are ignored because there is nobody to ask. Hard boundaries still defer: `reboot_allowed=0`, `allow_mitigation=0`, enforced maintenance window outside hours, no matching active policy. |
| `PATCHPILOT_AUTOPILOT` (env) | `1` (ON) | Autopilot thread watches for un-decided/open findings every `PATCHPILOT_AUTOPILOT_INTERVAL` seconds (default 6s) and runs the orchestrator automatically — after startup, after reset, after any ingestion. No click required. |
| `PATCHPILOT_HITL=1` | — | Re-enables the human approval gate: risk ≥ ceiling or reboot-guard rules produce Approvals (see Policies tab). |
| `PATCHPILOT_INGEST_TOKEN` | empty (open) | Shared secret for remote scanner pushes (`POST /api/ingest/scanner`): callers send `X-Ingest-Token: <token>` or `Authorization: Bearer <token>`. `.env` in the project root is loaded at startup. Remote Trivy hosts: see [`INTEGRATION_GUIDE.md`](INTEGRATION_GUIDE.md) §4.4 and `scripts/trivy_push.py`. |

Runtime control (no restart):

```bash
# turn human approvals ON (classic gated mode)
curl -X POST http://127.0.0.1:8002/api/settings -H "Content-Type: application/json" -d '{"hitlEnabled": true}'

# turn them OFF again -> zero-HITL; any PENDING approvals are auto-released and dispatched immediately
curl -X POST http://127.0.0.1:8002/api/settings -H "Content-Type: application/json" -d '{"hitlEnabled": false}'
# -> {"hitlEnabled": false, "released": ["f-007"], "dispatched": true, ...}

curl http://127.0.0.1:8002/api/settings     # current mode, autopilot, env defaults
```

Console equivalents: header **Human approvals** toggle, the toggle on the **Policies** and banner on the **Approvals** tabs.
Default full estate (25 findings) in zero-HITL: **21 verified · 3 mitigated (no vendor patch) · 1 rolled back + incident · 0 awaiting approval · 0 deferred · 0 open**. A lab reset restores the zero-HITL default (`PATCHPILOT_HITL`) and, with autopilot on, the fresh estate is remediated again within seconds.

## Feature coverage (against the requested pillars)

1. **Data ingestion & intelligence** — scanner normalisers for CrowdStrike Spotlight, Rapid7
   InsightVM, Tenable/Nessus, **Trivy JSON** and generic JSON (`POST /api/ingest/scanner`),
   idempotent dedupe by asset+CVE+package, CVE/CVSS/EPSS/KEV enrichment, scanner-reported
   `FixedVersion` promoted to patch intelligence, asset inventory sync, read-only pulls from the
   two neighbour repos. Remote scanners push with optional `PATCHPILOT_INGEST_TOKEN`; a standalone
   `scripts/trivy_push.py` runs Trivy on the scanner host and posts the report (see
   [`INTEGRATION_GUIDE.md`](INTEGRATION_GUIDE.md) §4.4).
2. **AI-driven risk assessment** — deterministic explainable scoring (`backend/app/scoring.py`):
   CVSS, EPSS, KEV, public exploit, exposure (internet/internal), asset criticality, vulnerability
   age, SLA pressure, mitigation urgency, EOL → 0–100 risk score, P0–P3 priority, SLA clock and
   reasons list.
3. **Intelligent patch management** — patch intelligence (`patch_intel.py`): fixed-version catalog,
   compatibility checks (availability, package manager, reboot impact, disk, repository trust,
   dependency solver, snapshot, EOL), supersedence, batch dedupe, alternative remediation.
4. **Autonomous decision-making** — deterministic policy engine (`policy_engine.py`): outcomes
   `auto_remediate` / `mitigate` / `defer` in zero-HITL mode (default) and `needs_approval` only when
   the optional human approval gate is enabled; re-validated just before execution, per-asset policy
   match by environment.
5. **Autonomous policy & governance** — editable policies, zero-HITL by default (no approvals),
   optional human approval gate toggle, per-job JIT lease (900 s, upgrade-only scope, revoked on
   completion), concurrency caps, maintenance window, retry/rollback limits, immutable hash-chained
   audit trail.
6. **Secure server connectivity** — provisioner agent mints a JIT session lease per execution
   (simulated SSH for Linux, WinRM for Windows); the real adapter plugs into `transport.py`.
7. **Autonomous patch execution** — apt / dnf / yum / rpm / Windows / application artifacts, canary
   marking, bounded parallel jobs (`Semaphore = min(policy.max_concurrent, PATCHPILOT_MAX_PARALLEL)`),
   idempotent job records, service restart, reboot handling.
8. **Pre-patch validation** — 9-point precheck (installed/target version, signature, dependency
   solver, disk, service dependencies, health, snapshot, baseline) recorded per job.
9. **Autonomous failure management** — failure classification, bounded transient retries, automatic
   snapshot rollback when verification fails, incident brief, fallback recommendations, isolation.
10. **Post-patch verification** — 8-point verification (version, CVE remediated, service & app
    health, system stability, post-scan, exposure posture, reboot check), evidence attached, finding
    closed; failure triggers recovery.
11. **Multi-agent orchestration** — supervisor, recruiter, finding managers and 14 specialist roles;
    agents **spawn agents dynamically** (recruiter → managers → specialists recruited per finding:
    analyst, policy-revalidator, provisioner, executor, verifier, recovery, mitigator,
    risk-reassessment, audit-closer, incident-manager) with an agent-to-agent message bus.
12. **MCP & enterprise integrations** — integration registry + CrowdStrike MCP/scanner adapters +
    audit/ingest webhooks; real MCP client is a thin adapter (see Integration Guide).
13. **Continuous learning & optimisation** — historical run/job outcomes recorded for every
    finding, reassessment agent after each outcome, policy-driven feedback (autonomy threshold
    tuning, adaptive re-ranking on re-ingest / re-evaluation), MTTR & failure analytics.
14. **Monitoring, reporting & compliance** — real-time dashboard over SSE, executive JSON report,
    SLA/MTTR metrics, asset compliance, incident list, audit export.
15. **Critical differentiators** — see features 4–10 + hash-chained audit in `backend/app/db.py`
    (`verify_audit_chain`) verified live in the Audit tab.
16. **Five pillars** — Vulnerability Intelligence · Autonomous Risk & Decision Engine ·
    Policy-Driven Secure Access · Autonomous Patch Execution · Closed-Loop Verification & Self-Recovery.

## How a finding flows

```
Ingest → enrich & normalise → deterministic risk score + priority + SLA
   → policy decision {auto_remediate | needs_approval | defer | mitigate}
   → [approval gate] → policy re-validation → JIT lease (provisioner)
   → precheck (snapshot) → patch execute ── transient failure → bounded retry
        ├─ verify OK → close loop (risk reassessment + audit attestation) → verified
        └─ verify FAIL → rollback snapshot → incident brief → rollback ≠ verified
```

## Tests

```powershell
cd patch-management
.\.venv\Scripts\python.exe -m pytest -q backend/tests
```

17 original tests + 12 real-transport tests = **29 tests**: seeding & scoring, zero-HITL vs approval-gate decisions (incl. hard boundaries),
patch intelligence/compatibility, rollback-when-disabled, full 25-finding zero-HITL orchestration
(agent hierarchy, dynamic recruitment, retries, rollback, incidents, audit chain; 21 verified /
3 mitigated / 1 rolled back, 0 approvals), enabling HITL + approve/reject flow, zero-HITL switch
auto-releasing pending approvals, reboot-guard policy in HITL mode, scanner normalisation (incl.
Trivy JSON + FixedVersion patch creation) & idempotency, ingestion→pipeline, read-only aisocbench
pull, transport contract, full HTTP API flow, optional ingest token, lab endpoints, single-finding
advance, autopilot end-to-end; **real transport:** dpkg/rpm/KB version comparators, target config &
mode resolution, SSH precheck/execute/verify/rollback/idempotent no-op/transient lock retry/injection
guards/auth failure, WinRM Windows Update KB flow, orchestrator end-to-end on a fake real SSH host
(real job `execution_mode=real`, secrets never audited), forced-real blocks unconfigured targets,
`/api/transport` + script download. Run with `.\.venv\Scripts\python.exe -m pytest -q backend/tests`.

## Layout

```
patch-management/
  backend/
    app/
      main.py            FastAPI routes, SSE stream, static dashboard mount
      orchestrator.py    multi-agent runtime (supervisor/recruiter/managers/specialists)
      policy_engine.py   deterministic decision boundary
      scoring.py         risk score, priority, SLA, reasons
      patch_intel.py     fixed versions, checks, alternatives, dedupe
      transport.py       transport dispatch: real SSH/WinRM vs simulated sandbox
      remote.py          REAL transport: SSH (apt/dnf/yum/apk) + WinRM (Windows Update KBs), verify, rollback
      adapters.py        scanner payload normalisers + demo payloads
      collector.py       read-only neighbour pulls + scanner ingestion
      report.py          overview, risk, compliance, executive aggregates
      seed.py            demo estate (10 assets, 25 findings, patches, policies)
      db.py              SQLite schema + hash-chained audit log
    tests/               29 pytest tests (incl. real transport with fake SSH/WinRM backends)
  scripts/
    run_local.ps1        start API + console (-Bind 0.0.0.0 for LAN)
    trivy_push.py        standalone Trivy → PatchPilot push helper (also served at /api/scripts/trivy_push.py)
    check_targets.py     read-only probe for real SSH/WinRM targets
  secrets/
    targets.example.json real target configuration template (copy to targets.json; git-ignored)
  frontend/              React 18 + Vite + TypeScript dark console
  docker-compose.yml     backend (:8002) + nginx frontend (:8088)
  INTEGRATION_GUIDE.md   integration with aisocbench-main & Agentic_SOC-main
  ARCHITECTURE.md        detailed design
```

## API quick reference

`GET /api/health · /api/meta · /api/overview · /api/risks · /api/findings · /api/findings/{id} ·
/api/patches · /api/assets · /api/compliance · /api/reports/executive · /api/runs · /api/runs/{id} ·
/api/agents · /api/jobs · /api/events · /api/events/stream (SSE) · /api/policies · /api/approvals ·
/api/autopilot · /api/settings · /api/audit/verify · /api/audit/stats · /api/audit/export · /api/integrations`

`POST /api/runs · /api/findings/{id}/advance · /api/findings/{id}/explain · /api/settings · /api/approvals/{id}/approve · /api/approvals/{id}/reject ·
/api/autopilot · /api/ingest/scanner · /api/pull/aisocbench · /api/pull/agentic-soc ·
/api/lab/ingest-demo · /api/lab/rce/execute · /api/lab/reset`

`PUT /api/policies/{id}`

## Notes & limits

- Simulated transport: "RCE attempts" in the lab are simulated containment events; no endpoint is
  touched. Real execution requires implementing `backend/app/transport.py`.
- **LLM agent layer (real LLM required — no mock, no deterministic planning fallback).** The LLM decides
  the final priority of every finding (`llm-risk-scout-*`), the orchestration plan (execution order,
  focus findings for extra threat-intel review, maintenance waves — `llm-orchestration-planner`), the
  focus threat-intel reviews (`intel-review-*`), per-finding analyst narratives and the executive report
  narrative. Configure one of:
  - OpenAI-compatible endpoint: `PATCHPILOT_LLM_PROVIDER=openai` (or `auto`), `PATCHPILOT_LLM_BASE_URL`
    (e.g. `https://api.openai.com/v1`, OpenRouter, Groq, vLLM, LM Studio), `PATCHPILOT_LLM_API_KEY`,
    `PATCHPILOT_LLM_MODEL`.
  - Local Ollama: `PATCHPILOT_LLM_PROVIDER=ollama`, `PATCHPILOT_LLM_BASE_URL=http://127.0.0.1:11434/api/chat`,
    `PATCHPILOT_LLM_MODEL=llama3.1`.
  - Optional `PATCHPILOT_LLM_TIMEOUT` (default 90s).
  Without a configured provider every run fails closed (`run.failed`, `LLM NOT CONFIGURED`), and the
  explain/report endpoints return HTTP 503. LLM output is schema-validated (unknown ids / invalid
  priorities are rejected, never repaired with a synthetic fallback). The deterministic policy engine
  remains the authorisation boundary (autonomy scope, approval ceiling, reboot/window rules, transport);
  scoring arithmetic feeds the LLM as evidence. There is no simulator: `mock`/`off` resolve to
  unconfigured. The test suite has no fake/mock LLM either — tests that always run verify that
  unconfigured/failing LLM calls raise `LLMError` (HTTP 503/502), schema validation rejects invalid
  output and runs fail closed; full-flow tests are skipped unless a real provider is configured.
- SQLite + single-process uvicorn fits the pilot profile; the API is stateless apart from the DB.
