# PatchPilot — Architecture

> **Mode:** all host actions use the simulated transport (`backend/app/transport.py`). The policy,
> orchestration, audit, API and UI layers are production-shaped; only the transport is simulated.

## 1. Component view

```
+------------------------- browser (React 18 / Vite / TS) --------------------------+
| 9 tabs: Overview · Vulnerabilities (+ dossier drawer) · Patches · Agents ·        |
| Approvals · Policies · Audit · Integrations · Compliance                          |
| live updates via EventSource GET /api/events/stream (SSE) + debounced refresh     |
+------------------------------------+---------------------------------------------+
                                     | REST / SSE   (same origin :8002; Vite dev :4175)
+------------------------------------v---------------------------------------------+
| FastAPI  backend/app/main.py                                                      |
|   orchestrator.py  --->  policy_engine.py  --->  transport.py (simulated SSH/WinRM)|
|   scoring.py       --->  patch_intel.py                                          |
|   adapters.py + collector.py  (scanner normalisers; read-only neighbour pulls)    |
|   report.py        (overview / risks / compliance / executive aggregates)         |
|   db.py            (SQLite WAL + hash-chained audit log)                           |
+-------------------+------------------------------------+-------------------------+
                    | read-only                          | read-only GET
            aisocbench-main (SQLite mode=ro, REST)   Agentic_SOC-main (/api/meta, /api/cases)
```

## 2. Storage model (SQLite, WAL)

| Table | Purpose |
|---|---|
| `assets` | Discovered servers: hostname, OS/family, package manager, environment, criticality, business unit, owner, exposure, tags, application_id, source |
| `vulns` | Vulnerability intelligence: CVE, title/description, CVSS, severity, EPSS, KEV, threat actor, public-exploit flag, CWE, published, source |
| `patches` | Patch catalog: package, package manager, fixed version, kind, reboot/restart, size, supersedes, notes, alternative remediation |
| `findings` | Per-asset finding: installed/fixed version, patch availability, exposure, status, risk score, priority, SLA due, detected/closed timestamps, decision + reason + policy id, autonomy flag, evidence JSON, simulation hint (`sim`) |
| `policies` | Environment policies (thresholds, approvals, reboot, window, concurrency, retries, rollback, mitigation, active) |
| `approvals` | Approval requests for policy-gated findings: pending / approved / rejected, actor, timestamps |
| `jobs` | One patch execution job per finding execution: status, stage, attempt, canary, lease id, execution mode, precheck/output/postcheck/rollback JSON, error |
| `agents` | Every agent instance: name, role, parent_id, depth, finding_id, task, status, timestamps, duration, result JSON |
| `runs` | Orchestration run record + outcome counters + summary |
| `events` | **Append-only hash-chained audit log**: ts, entity_type, entity_id, actor, action, detail JSON, prev_hash, hash |
| `meta` | Small key/value store (e.g. last Agentic SOC snapshot) |

`events.hash = SHA-256(prev_hash | ts | entity_type | entity_id | actor | action | detail)` with genesis
`prev_hash = "GENESIS"`. `db.verify_audit_chain()` recomputes the whole chain; the Audit tab exposes it
live plus JSONL/text export.

## 3. Risk scoring (`scoring.py`)

Deterministic, explainable, 0–100 risk score composed of:

| Component | Max | Notes |
|---|---|---|
| Severity (CVSS/10 × 30) | 30 | CVSS base |
| Threat intel (EPSS×20 + KEV×10 + exploit×5 + 3 if KEV&exploit) | 35 | capped |
| Exposure | 10 | internet = 10, internal = 2 |
| Asset criticality | 12 | critical 12 / high 8 / medium 4 / low 1 |
| Vulnerability age | 8 | 0.25/day |
| SLA pressure | 8 | breached 8, ≤24h 4, ≤72h 2 |
| Mitigation urgency | 3 | when no vendor patch exists |
| End-of-life | 4 | EOL platform |

Priority: **P0** if (KEV ∧ risk ≥ 82) ∨ risk ≥ 88 ∨ (critical asset ∧ internet ∧ KEV); **P1** ≥ 68;
**P2** ≥ 48; **P3** otherwise. SLA window: critical 7d, high 14d, medium 30d, low 60d, tightened to 3d
for KEV and 5d for internet-facing criticals.

## 4. Patch intelligence (`patch_intel.py`)

Resolves the catalog patch for (CVE, package, package-manager) with an `app` component fallback and
returns compatibility checks: patch availability, package manager path, reboot impact, disk space,
repository signature/checksum, dependency solver, snapshot availability (VSS on Windows / fs snapshot
on Linux), end-of-life warning. Produces the dry-run command plan and alternative remediation.

## 5. Policy engine (`policy_engine.py`) — the autonomous decision boundary

Plain Python, no model involved. Policy match = active policy for the asset's environment (or `*`),
preferring environment-specific and higher autonomy threshold. The engine has two modes selected by
the runtime setting `meta.hitl_enabled` (default from env `PATCHPILOT_HITL`; `0` = zero-HITL).

### Zero-HITL mode (default, fully automatic)

1. **No matching policy** → defer (fail-closed).
2. **No compatible patch** → `mitigate` if policy allows compensating controls, else `defer`.
3. **reboot required ∧ reboot not allowed** → defer (hard boundary — nobody to escalate to).
4. **enforce_window ∧ outside window** → defer (runs automatically inside the window).
5. Otherwise → `auto_remediate` with rationale "Zero-HITL: no human approval required — policy …
   pre-authorises fully automatic execution".

`needs_approval` is never produced; the approval ceiling, reboot-approval guard and autonomy
threshold are HITL-only knobs (shown dimmed in the UI).

### Human approval gate mode (`hitl_enabled = true`)

1. No compatible patch → `mitigate` / `defer`. 2. risk < `min_risk_autonomous` → `defer`.
3. reboot required ∧ reboot not allowed → `needs_approval` (`reboot_not_authorised`).
4. reboot required ∧ `require_approval_on_reboot` → `needs_approval`. 5. risk ≥
`require_approval_above_risk` → `needs_approval`. 6. enforced window outside → `defer`.
7. Otherwise → `auto_remediate`.

A human approval sets the decision to `human_approved` and re-runs the remediation path for that
finding only. Every decision is re-validated by a dynamic `policy-revalidation` agent immediately
before execution. Toggling the gate off (`POST /api/settings {"hitlEnabled": false}`) marks every
pending approval `approved` (`decided_by = "zero-hitl (auto-released)"`), emits
`approval.auto_released` and dispatches a `zero-hitl` run for those findings.

Autopilot (`Orchestrator._autopilot_loop`, on by default via `PATCHPILOT_AUTOPILOT=1`) polls every
`PATCHPILOT_AUTOPILOT_INTERVAL` seconds (6 s) for `status='open'` findings with `decision IS NULL or
decision='auto_remediate'` and starts a run for them — so seeding, resetting or ingesting findings
needs no human click.

## 6. Multi-agent orchestration (`orchestrator.py`)

One run at a time (process-wide lock). Autopilot and approval runs skip if busy; manual runs wait.

### Agent roster (spawned at three levels; children are recruited by their parent agent)

| Level | Agents | Role |
|---|---|---|
| 0 | `patch-orchestrator-{run}` (supervisor) | owns the run, final report, resolves conflicts |
| 1 | `patch-intel-scout`, `governance-evaluator`, `scheduler-planner`, `risk-scout-1..2`, `threat-intel-correlator` | shared specialists fan-out concurrently once per run |
| 1 | `agent-recruiter` | **appoints one manager agent per queued finding** (25 managers for 25 findings) |
| 2 | `manager-{finding}` | owns one finding end to end; recruits its own specialist children |
| 3 | `analyst-{f}`, `provisioner-{f}`, `executor-{f}`, `verifier-{f}` | standard per-finding path |
| 3 (dynamic) | `policy-revalidator-{f}`, `recovery-{f}`, `mitigator-{f}`, `risk-reassess-{f}`, `audit-closer-{f}`, `incident-{f}` | only spawned when the situation requires them (dynamic agent creation by the agent itself) |

Every spawn/finish/action is an audit event; agent-to-agent messages (delegate / report / alert) are
`message.sent` events carrying `from`, `to`, `kind`, `content` and are rendered in the Agents tab.

Concurrency: finding managers run in a `ThreadPoolExecutor` of `max_parallel_agents` (max over active
policies, capped by finding count). Patch job execution is additionally gated by a semaphore of
`min(max_concurrent over active policies, PATCHPILOT_MAX_PARALLEL)`. The first executed job of a run is
marked **canary**.

### Finding lifecycle (per manager)

```
open ─┐ (defer, hard boundary only in zero-HITL) ─► deferred
      ├ (no patch, mitigate) ─────────────────────► mitigated ─┐
      ├ (approval gate, HITL mode only) ──────────► awaiting_approval ──(approve / HITL switched off)──┐
      │                                                   └─(reject)──► deferred                         │
      ├ (authorised — always in zero-HITL) ───────► remediating ──verify ok──► verified ◄──────────────┘
      │                                                   │                                  │
      │                                                   ├─ transient failure → bounded retry ┘
      │                                                   └─ verify fail → rollback ──► rolled_back
      │                                                        (or failed if rollback disabled)
      └─ close loop after every outcome: risk-reassessment + audit-closer = finding.closed
```

Job records persist `precheck` (9 checks + snapshot id), `output` (commands, from→to versions, restart,
reboot flag), `postcheck` (8 verification checks) and `rollback` evidence. Failure classes in the demo:
`transient_repository_timeout` (retried, then succeeds) and `service_health_regression` (rollback).

## 7. Simulated execution transport (`transport.py`)

Contract for a real adapter (`class Transport` with `connect / precheck / execute / verify / rollback`)
documented in the module header. `execute_stage(mode, stage, sim, attempt, finding, intel, asset)`
returns deterministic JSON per stage. The `sim` hint on a finding (`flaky`, `rollback`, else ok) drives
the demo failure paths so retry, rollback and recovery are exercised end-to-end every full run.

## 8. API & real-time updates

FastAPI routes in `main.py`; every state-changing call writes audit events; `GET /api/events/stream`
is an SSE feed that polls the `events` table (0.25 s) and pushes `event: change` frames with the
event JSON. The React console subscribes with `EventSource`, debounces refreshes (650 ms) and falls
back to 3 s polling when SSE is disconnected. Because the static build is mounted at `/`, one port
(`:8002`) serves both the console and the API.

## 9. Determinism & safety properties

- Policy authorisation is never delegated to a model.
- Fail-closed: no matching policy → defer; approval gate (when enabled) never auto-approves;
  disabling the gate auto-releases pending approvals with a full audit record; verification failure
  never closes a finding. Zero-HITL (default) removes human gates entirely while keeping hard
  boundaries (reboot not allowed, mitigation disabled, enforced maintenance window).
- Idempotency: scanner re-ingest dedupes by (asset, CVE, package); job leases and finding status guard
  against duplicate concurrent remediation.
- Immutable audit trail with verifiable hash chain and export.
- Read-only neighbour access: SQLite opened with `?mode=ro`, HTTP collectors only issue GETs.

## 10. Extension points

| Need | Where to implement |
|---|---|
| Real SSH / WinRM / cloud SSM / Ansible execution | `backend/app/transport.py` (replace simulated stage results; keep return shapes) |
| JIT credentials from Vault / cloud STS | provisioner step in `orchestrator._path_remediate` (replace simulated lease info) |
| Real scanner / CrowdStrike Spotlight / MCP ingestion | `backend/app/adapters.py` normalisers + `collector.ingest_scanner` (or a scheduled MCP client pushing to `POST /api/ingest/scanner`) |
| CVE/EPSS/KEV live enrichment | refresh `vulns` table via a scheduled task; `scoring.py` already consumes the fields |
| Narrative summaries / executive PDF | optional narrative LLM layered on `report.executive_report`; PDF renderer |
| PostgreSQL | swap `db.py` connection layer; schema is plain SQL |
