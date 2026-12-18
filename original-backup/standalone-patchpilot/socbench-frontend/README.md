# Investigation console (SOCBench / Defentra) — with Patch Management integrated

> This copy in `patchpilot/socbench-frontend/` is the **original SOCBench (aisocbench) frontend** with
> **Security Operations → Patch Management** already integrated (see `src/PatchManagement.tsx`,
> `src/patchpilot.ts`, `src/patchmanagement.css`, `src/ui/nav.ts`, `src/main.tsx`).
> It serves the full SOC console on `http://127.0.0.1:4190/` (login `admin@example.test` /
> `admin-local-dev-2026`) and expects the aisocbench backend on `:8000` plus PatchPilot on `:8002`.
> `npm ci && npm run dev` starts it from this folder (Node 24). The separate `patchpilot/frontend/` is
> the smaller standalone PatchPilot console served by PatchPilot itself on `:8002`.

React and TypeScript provide an authenticated analyst console. Vite builds static assets and the Caddy container forwards same-origin API requests to the private backend. The app fetches metric values, case evidence, timelines, operations, reports and permissions from tenant-scoped HTTP endpoints. Each open investigation subscribes to its case stream and refreshes on update. A disconnected stream falls back to periodic reads.

Run the following in this directory with Node 24 and the backend API running on loopback port 8000.

```sh
npm ci
npm run dev
```

The development URL is http://127.0.0.1:4190. Set API_ORIGIN for a different private development API. Configure the corresponding public origin on the API. The deployed frontend listens on 8080, serves /healthz and uses API_UPSTREAM with backend:8000 as its default. Deploy behind HTTPS for production cookies.

## Validation

```sh
npm run lint
npm run format:check
npm run build
npm test
npx playwright install chromium
npm run test:browser
docker build -t soc-workbench-console .
```

The browser suite needs Python with the sibling backend dependencies installed. It creates a disposable SQLite database, generates a test credential and starts both the real API and frontend on loopback. On Windows it uses Edge by default. Set PW_CHANNEL to override the browser. Set PW_ARTIFACT_DIR for desktop and mobile screenshots. This suite covers email sign-in, an SSE connection, persisted investigation records, case PDF and research PDF downloads, dashboard, saved threat-intelligence reports, operations, login history, invitation redemption, logout and a serious/critical axe accessibility check on the flagship view.

The performance targets for the authenticated desktop workspace are initial JavaScript under 200 KB gzip, p75 LCP under 2.5 seconds, INP under 200 ms and CLS under 0.1. WCAG 2.1 AA is the accessibility target. Frontend engineering owns regression checks. Field Web Vitals and assistive-technology acceptance require pilot observations. Browser sessions use opaque HttpOnly cookies. No browser localStorage is used.

Dependency compatibility references include [Vite's guide](https://vite.dev/guide/), [React and TypeScript](https://react.dev/learn/typescript), and [TanStack Query's React installation requirements](https://tanstack.com/query/latest/docs/framework/react/installation).
