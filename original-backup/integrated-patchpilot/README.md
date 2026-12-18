# PatchPilot — patch-management backend (inside the SOCBench repo)

This folder is the **PatchPilot patch-management solution backend** (FastAPI + SQLite) that lives
inside the SOCBench/aisocbench main repository. The **UI is the SOCBench frontend** in `../frontend`
(original defentra/SOCBench console with **Security Operations → Patch Management** integrated);
that page calls this backend on `:8002` (see `../frontend/src/patchpilot.ts`).

```
aisocbench-main/
├── backend/                 # SOCBench API (:8000) — existing
├── frontend/                # SOCBench UI (:4190) — includes Security Operations → Patch Management
└── patchpilot/              # ← our solution backend (this folder)
    ├── backend/app/         # FastAPI app: llm, orchestrator, policy_engine, scoring, patch_intel,
    │                        #   remote (real SSH/WinRM), transport, collector, adapters, report, db, seed
    ├── backend/tests/       # pytest suite (no fake/mock LLM)
    ├── scripts/             # run_local.ps1, linux_setup.sh, add_linux_target.ps1, trivy_push.py, check_targets.py
    ├── secrets/targets.example.json
    └── .env.example
```

## LLM agents — live LLM only (no mock, no fake, no deterministic planning fallback)

The LLM decides **prioritisation**, **orchestration**, **threat-intel focus reviews** and **narratives**;
the deterministic policy engine stays the authorisation boundary (approval/reboot/window/autonomy),
and schema validation rejects malformed LLM output (it is never repaired with a fallback).

| Agent | What the LLM decides |
|---|---|
| `llm-risk-scout-1/2` | Final priority (`P0–P3`) + rationale for every finding (may raise or lower; persisted as `findings.priority/llm_priority/llm_rationale`) |
| `llm-orchestration-planner` | Execution `order`, `focus` findings (≤4 extra threat-intel reviews) and maintenance `waves`; managers are dispatched wave by wave from this plan |
| `intel-review-<fid>` | Exploitation assessment / urgency / exploited flag for planner focus findings |
| `analyst-<fid>` | Per-finding AI narrative (saved as the finding's AI note) |
| Executive report | Narrative paragraphs (`narrativeSource = llm:<model>`) |
| `Explain with AI` button | `POST /api/findings/{id}/explain` |

If no real provider is configured, or the provider errors / returns invalid output, runs **fail closed**:
`POST /api/runs` and `POST /api/findings/{id}/advance` return **503** (`LLM NOT CONFIGURED …`) or **502**
(provider error), `GET /api/reports/executive` and `POST /api/findings/{id}/explain` return 503/502, and
the run is recorded as `failed` with nothing executed.

### Configure LLM (shared with aisocbench)

By default PatchPilot reuses **aisocbench's LLM configuration from the repo-root `.env`**
(`aisocbench-main/.env`) — you don't need a separate PatchPilot LLM config. The loader reads
`PATCHPILOT_ENV_FILE` → `patchpilot/.env` → `aisocbench-main/.env` (first value wins; real process
environment always wins), and `start_dashboard.ps1` loads the root `.env` for all services.

```ini
# aisocbench-main/.env  — used by both aisocbench AI agents and PatchPilot

# OpenAI-compatible endpoint (OpenAI, OpenRouter, Groq, vLLM, OpenCode Go, …)
SOC_AI_PROVIDER=openai
SOC_AI_MODEL=deepseek-v4.1-flash
SOC_AI_BASE_URL=https://opencode.ai/inference/go/openai/v1
OPENAI_API_KEY=<your-api-key>          # or OPENAI_API_KEY_FILE=/path/to/key-file

# Local Ollama (no key)
# SOC_OLLAMA_URL=http://127.0.0.1:11434
# SOC_AI_MODEL=llama3.1

# Google Vertex AI (service-account JSON key)
# SOC_AI_PROVIDER=vertex
# SOC_AI_MODEL=google/gemini-3.5-flash
# GOOGLE_APPLICATION_CREDENTIALS=C:/path/to/vertex-sa.json   # or SOC_VERTEX_CREDENTIALS_FILE
# SOC_VERTEX_PROJECT=<gcp-project>  SOC_VERTEX_LOCATION=global   # defaults: GOOGLE_CLOUD_PROJECT / GOOGLE_CLOUD_LOCATION, project_id from the key
```

Use Chat-Completions models on OpenCode Go (`deepseek-v4.1-flash`, `glm-5.3-flash`, `kimi-k2.7-code`, …);
`gpt-*`/`grok-*` need Responses API and `qwen*`/`minimax-*` need Anthropic Messages, which this
client does not speak.

#### Optional PatchPilot-only overrides (`patchpilot/.env`)

For running PatchPilot against a different provider than aisocbench, set any of
`PATCHPILOT_LLM_PROVIDER` (`openai` | `ollama` | `vertex`), `PATCHPILOT_LLM_BASE_URL`,
`PATCHPILOT_LLM_API_KEY`, `PATCHPILOT_LLM_MODEL` (plus `PATCHPILOT_LLM_TIMEOUT`,
`PATCHPILOT_LLM_SESSION_ID`). Any value left blank falls back to the shared aisocbench config.
A non-empty `PATCHPILOT_LLM_PROVIDER` (other than `auto`) forces that provider.

## Run

```powershell
cd C:\Users\2636676\Downloads\aisocbench-main\patchpilot
Copy-Item .env.example .env      # optional: PatchPilot-only settings / LLM overrides
.\scripts\run_local.ps1          # starts the backend on 127.0.0.1:8002 (creates .venv on first run)
```

Verify:

```powershell
(Invoke-RestMethod http://127.0.0.1:8002/api/meta).mode     # llmProvider/llmLive/live LLM label
Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/lab/reset | Out-Null
Invoke-RestMethod -Method Post http://127.0.0.1:8002/api/runs -ContentType 'application/json' -Body '{"actor":"tester"}'
(Invoke-RestMethod 'http://127.0.0.1:8002/api/events?action=llm.&limit=200').events | Group-Object action | Select-Object Name,Count
```

SOCBench UI: run the original frontend in `../frontend/` (`npm ci && npm run dev` → http://127.0.0.1:4190/,
login `admin@example.test` / `admin-local-dev-2026`; SOCBench API on `:8000`), then open
**Security Operations → Patch Management**. The UI’s `src/patchpilot.ts` calls this backend at
`http://<host>:8002` (override with `VITE_PATCHPILOT_BASE`).

Runtime data lives in `./data/patchpilot.db`; logs in `./logs/backend.out.log` / `backend.err.log`.

### LLM debug log (`logs/llm.log`)

Every LLM call appends one JSONL line to `./logs/llm.log` (override with `PATCHPILOT_LLM_LOG`), so raw model
output can be inspected when debugging. Fields: `ts`, `purpose` (`risk_prioritization` /
`orchestration_plan` / `threat_intel_review` / `analyst_brief` / `executive_report`), `findingId`,
`provider`, `model`, `url`, `ok`, `status`, `finishReason`, `maxTokens`, `temperature`, `durationMs`,
`usage`, `error`, `text` (raw final output), `reasoning` (tail of `reasoning_content`), `reasoningChars`,
`rawError` (provider error body on HTTP 4xx/5xx).

```powershell
# watch the latest raw LLM outputs
Get-Content C:\Users\2636676\Downloads\aisocbench-main\patchpilot\logs\llm.log -Tail 3 |
  ForEach-Object { ($_ | ConvertFrom-Json) | Select-Object ts, purpose, ok, finishReason, maxTokens, durationMs, error, text | Format-List }
```

Reasoning models (`deepseek-v4.1-flash` on OpenCode Go) count reasoning tokens against `max_tokens`; the
agents therefore use generous budgets (4k–16k) and `PATCHPILOT_LLM_MAX_TOKENS` can set a higher minimum
floor. If output is somehow still non-JSON, the raw text is in `llm.log` and the run fails closed with the
parse error.

> LLM layer: real provider only (no mock/fake). Execution transport: real SSH/WinRM for assets with
> targets in the targets file; the built-in sandbox transport remains for demo assets without targets
> when `PATCHPILOT_TRANSPORT=auto` (set `real` to require real targets for every asset).

## API highlights

`GET /api/meta · /api/overview · /api/findings · /api/findings/{id} · /api/runs · /api/runs/{id} ·
/api/agents · /api/events?action=llm. · /api/events/stream · /api/reports/executive · /api/integrations ·
/api/audit/verify · /docs`
`POST /api/runs · /api/findings/{id}/advance · /api/findings/{id}/explain · /api/lab/reset · /api/lab/ingest-json · /api/ingest/scanner · /api/ingest/auto`

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q backend\tests
```

- No fake/mock LLM exists in the tests either. Without a real provider configured: **27 passed, 14 skipped**
  (the skipped full-flow tests run when `PATCHPILOT_LLM_*` is configured and consume real model calls).
- Tests that always run cover: unconfigured/failing provider → `LLMError` / HTTP 503/502, schema
  validation rejects invalid LLM output, orchestrator fails closed, scoring/policy/ingest/transport.
