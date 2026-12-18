# aisocbench integration — Security Operations → Patch Management

These are the exact current files changed in `aisocbench-main/frontend` to embed the PatchPilot
console as **Security Operations → Patch Management** (LLM-agent UI included, no mock/fake wording).

> The **full original SOCBench frontend source** (with these files already applied) is also in this
> consolidated folder at `../socbench-frontend/` — that is the complete Defentra/aisocbench console
> (`http://127.0.0.1:4190/`), while `../frontend/` is the standalone PatchPilot console served on
> `:8002`. Use both, or drop these files into your own `aisocbench-main/frontend` copy.

| File (path preserved under `frontend/`) | Role |
|---|---|
| `frontend/src/PatchManagement.tsx` | Full Patch Management page: KPIs, charts, findings table, dossier drawer with **AI agents — prioritisation & analyst narrative** section and **Explain with AI** button, demo JSON ingestion, agents / policies / audit cards |
| `frontend/src/patchpilot.ts` | Thin typed client for the PatchPilot API on `:8002` (`VITE_PATCHPILOT_BASE` or same hostname port 8002); surfaces API error `detail` (e.g. HTTP 503 `LLM NOT CONFIGURED …`) |
| `frontend/src/patchmanagement.css` | Page styles (including `.pm-ai-note`) |
| `frontend/src/ui/nav.ts` | Adds **Patch Management** under Security Operations + search keywords |
| `frontend/src/main.tsx` | Lazy route for `/patch-management` |
| `frontend/tests/nav.test.ts` | Navigation test for the Patch Management entry |

## Apply

Copy the `frontend/` tree over `aisocbench-main/` (paths match), then from `aisocbench-main/frontend`:

```powershell
npm install          # only if node_modules is not present
npm run dev          # console at http://127.0.0.1:4190/ (login admin@example.test / admin-local-dev-2026)
npx tsc --noEmit
npx eslint src/PatchManagement.tsx
npx vitest run
npm run build
```

The page expects the PatchPilot backend/console on the same host port **8002**; override with
`VITE_PATCHPILOT_BASE=http://<host>:8002` if needed. When PatchPilot's live LLM provider is not
configured, action buttons and the executive report show the backend's explicit error (HTTP 503) —
nothing is simulated.
