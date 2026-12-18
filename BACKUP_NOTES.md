# PatchPilot v2 — original backup & intended structure

## Intent (corrected)

The intended workflow is:

1. **Back up the complete original PatchPilot setup into this new `patchpilot-v2` folder first.**
2. Implement all new behaviour **only inside this copy** (`patchpilot-v2`).
3. Run the modified copy — never modify the original folders.

`original-backup/` in this folder is that untouched baseline. The original projects were only read:

- Standalone original: `C:\Users\2636676\Downloads\patchpilot`
- Integrated backend: `C:\Users\2636676\Downloads\aisocbench-main\patchpilot`
- SOCBench Patch Management frontend integration files:
  `C:\Users\2636676\Downloads\aisocbench-main\frontend\src\PatchManagement.tsx` (+ `patchpilot.ts`, `patchmanagement.css`, `main.tsx`, `ui/nav.ts`, `tests/nav.test.ts`, `tests/browser.mjs`)

## Backup contents (`original-backup/`)

| Area | Contents |
|---|---|
| `standalone-patchpilot/` | Complete standalone original PatchPilot project (backend, frontend incl. built `dist`, scripts, docs, Docker files, `.env.example`, `targets.example.json`, nested reference copies) |
| `integrated-patchpilot/` | Integrated backend copy used by the SOCBench frontend (backend, scripts, examples, README) |
| `socbench-frontend-integration/` | The 7 Patch Management frontend integration files with original paths preserved |
| `MANIFEST.json` | Per-file SHA-256 manifest for all 260 copied files (verified: 0 mismatches vs sources) |

**Excluded (runtime/generated/secrets, not source setup):**
`.venv/`, `node_modules/`, `__pycache__/`, `.pytest_cache/`, `data/` (runtime DBs), `logs/`,
actual `.env` secret files, actual `secrets/targets.json`, `*.pyc`/`*.pyo`.
Example/template config files (`.env.example`, `targets.example.json`) **are included**.

> Note: the integrated backend snapshot reflects the shared-LLM behaviour already present in
> `aisocbench-main\patchpilot` at backup time; the standalone snapshot is the pristine original
> project. Both are preserved verbatim in the backup.

## Modified implementation (this folder, outside `original-backup/`)

v2 is the **complete copied stack**, configured to run entirely from `patchpilot-v2`:

- `aisocbench/` — full copy of `aisocbench-main`: the aisocbench frontend (`aisocbench/frontend`, the
  only UI), backend (`aisocbench/backend`), worker, ai-agents, config and data DB, with its own venvs
  and node_modules. It runs on v2 ports: frontend `:4290`, backend `:8100`, ai-agents `:8181`, worker `:4274`.
- `app/`, `run.py`, `config.yaml` — the new fully agentic PatchPilot backend on `:8012`, used by the
  Patch Management screen. `app/compat.py` maps the original PatchPilot endpoints used by the
  Patch Management UI onto the agentic data.
- Patch Management in the copied frontend (`aisocbench/frontend/src/PatchManagement.tsx` +
  `src/patchpilot/`) has three native tabs built in React (no iframes): **Remediation**, **Target
  Graph** (real, target-wise knowledge graph from `kg_nodes`/`kg_edges`) and **Settings** (targets,
  scanners + execution locations, JSON ingestion, vulnerability platforms, CI/CD per-repo access, LLM
  + real provider-reported token usage / day-of-week). API base defaults to `:8012`
  (`VITE_PATCHPILOT_BASE` overrides).
- Intentional replacements required by the requirements (documented in `README.md`): deterministic
  policy/approval orchestration → fully agentic harness (`app/harness.py`, `app/tools/`); single-scanner
  Trivy-only ingest → Trivy + Grype + OSV-Scanner + Nuclei + generic import + CrowdStrike/Tenable/
  Rapid7/Qualys pulls (`app/normalize.py`, `app/tools/scanner.py`, `app/tools/platforms.py`); seeded
  demo estate → live-only default with honest empty states; env-only targets → Settings UI
  (`app/settings.py`); embedded knowledge graph UI (`src/patchpilot/TargetGraph.tsx`).
- Start/stop everything with `.\start_v2.ps1` / `.\stop_v2.ps1`.
- Original folders (`Downloads\patchpilot`, `Downloads\aisocbench-main`) and their services
  (`:4190`, `:8000`, `:8002`, `:4174`, `:8081`) are **never modified** by v2.

## Restore / use the backup

To run the pristine original standalone setup from this backup (for reference only — it contains
the original deterministic behaviour and demo seeding):

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2\original-backup\standalone-patchpilot
.\scripts\run_local.ps1 -Port 8002          # builds frontend dist if needed, starts API + console
```

To restore the integrated backend copy, use `original-backup\integrated-patchpilot\backend`
with the same `app.main:app` uvicorn entry point as the original
(`python -m uvicorn app.main:app --app-dir backend`).

## Verify the backup

```powershell
cd C:\Users\2636676\Downloads\patchpilot-v2
.\.venv\Scripts\python.exe -c "import json,hashlib,pathlib; m=json.loads(pathlib.Path('original-backup/MANIFEST.json').read_text()); print(len(m['files']), 'files in manifest')"
# Re-running the copy/verify scripts regenerates MANIFEST.json; hash mismatches must be 0.
```
