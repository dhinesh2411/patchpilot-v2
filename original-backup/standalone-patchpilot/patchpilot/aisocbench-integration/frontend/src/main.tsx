import { lazy, Suspense, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  QueryClient,
  QueryClientProvider,
  keepPreviousData,
  useQuery,
} from "@tanstack/react-query";
import { api, HttpError, type Session } from "./api";
import { AppHeader, Sidebar, useShellNav } from "./ui/AppHeader";
import { Overview } from "./Overview";
import { Recovery } from "./Recovery";
import { Login } from "./Login";
import { Queue, Notice } from "./Queue";
import { ChatDrawer } from "./ChatDrawer";
import "@fontsource/inter/latin-400.css";
import "@fontsource/inter/latin-500.css";
import "@fontsource/inter/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "./styles.css";
import "./redesign.css";
import "./cinema.css";
import "./theme-cyber.css";
import "./ui/shell.css";
// Heavier screens load on first visit so the console shell and the SOC dashboard paint fast.
const Executive = lazy(() =>
  import("./Dashboard").then((m) => ({ default: m.Dashboard })),
);
const Ciso = lazy(() => import("./Ciso").then((m) => ({ default: m.Ciso })));
const AlertWorkflow = lazy(() =>
  import("./AlertWorkflow").then((m) => ({ default: m.AlertWorkflow })),
);
const AttackPath = lazy(() =>
  import("./AttackPath").then((m) => ({ default: m.AttackPath })),
);
const Research = lazy(() =>
  import("./Research").then((m) => ({ default: m.Research })),
);
const Detail = lazy(() =>
  import("./Detail").then((m) => ({ default: m.Detail })),
);
const Operations = lazy(() =>
  import("./Operations").then((m) => ({ default: m.Operations })),
);
const Reports = lazy(() =>
  import("./Operations").then((m) => ({ default: m.Reports })),
);
const Account = lazy(() =>
  import("./Account").then((m) => ({ default: m.Account })),
);
const Risks = lazy(() => import("./Risks").then((m) => ({ default: m.Risks })));
const Kpis = lazy(() => import("./Kpis").then((m) => ({ default: m.Kpis })));
const Settings = lazy(() =>
  import("./Settings").then((m) => ({ default: m.Settings })),
);
const DetectionEngineering = lazy(() =>
  import("./Detection").then((m) => ({ default: m.Detection })),
);
const PatchManagement = lazy(() =>
  import("./PatchManagement").then((m) => ({ default: m.PatchManagement })),
);
const AgentCentre = lazy(() =>
  import("./Agents").then((m) => ({ default: m.Agents })),
);
const EndpointsView = lazy(() =>
  import("./console/EndpointsView").then((m) => ({
    default: m.EndpointsView,
  })),
);

const REDIRECTS: Record<string, string> = {
  "/": "/dashboard",
  "/overview": "/dashboard",
  "/executive": "/dashboard",
  "/hunt": "/intel",
  "/inventory": "/agents",
};

const ROUTE_CHUNKS: Record<string, () => Promise<unknown>> = {
  "/dashboard": () => import("./Dashboard"),
  "/ciso": () => import("./Ciso"),
  "/risks": () => import("./Risks"),
  "/kpis": () => import("./Kpis"),
  "/soc-overview": () => import("./Overview"),
  "/workflow": () => import("./AlertWorkflow"),
  "/cases/": () => import("./Detail"),
  "/attack-path": () => import("./AttackPath"),
  "/intel": () => import("./Research"),
  "/detection": () => import("./Detection"),
  "/patch-management": () => import("./PatchManagement"),
  "/endpoints": () => import("./console/EndpointsView"),
  "/reports": () => import("./Operations"),
  "/operations": () => import("./Operations"),
  "/agents": () => import("./Agents"),
  "/settings": () => import("./Settings"),
};
/** Start fetching a route's code when the pointer or focus reaches its link. */
function prefetchRoute(href: string) {
  const key = Object.keys(ROUTE_CHUNKS).find(
    (k) => href === k || (k.endsWith("/") && href.startsWith(k)),
  );
  if (key) void ROUTE_CHUNKS[key]();
}
function RouteFallback() {
  return (
    <div className="route-fallback" aria-hidden="true">
      <div className="skeleton route-fallback-head" />
      <div className="skeleton route-fallback-hero" />
      <div className="route-fallback-row">
        <div className="skeleton" />
        <div className="skeleton" />
        <div className="skeleton" />
      </div>
    </div>
  );
}
const client = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      staleTime: 10000,
      // Keep showing the last result while a new period/filter loads, so
      // panels never flash empty. Screens keyed by entity remount instead.
      placeholderData: keepPreviousData,
    },
  },
});
function App() {
  const [token, setToken] = useState(() =>
    location.hash.startsWith("#account-link/") ? location.hash.slice(14) : "",
  );
  useEffect(() => {
    if (token)
      history.replaceState(null, "", location.pathname + location.search);
  }, [token]);
  const nav = useShellNav();
  const [route, setRoute] = useState(location.hash.slice(1) || "/dashboard"),
    [error, setError] = useState("");
  const session = useQuery({
    queryKey: ["session"],
    queryFn: async () => {
      try {
        return await api<Session>("/session");
      } catch (e) {
        if (e instanceof HttpError && e.status === 401) return null;
        throw e;
      }
    },
  });
  useEffect(() => {
    const change = () => {
      if (location.hash.startsWith("#account-link/")) {
        setToken(location.hash.slice(14));
        return;
      }
      const next = location.hash.slice(1) || "/dashboard";
      setRoute((prev) => {
        // New page: start at the top. Filter changes on the same page keep the scroll position.
        if (prev.split("?")[0] !== next.split("?")[0]) window.scrollTo(0, 0);
        return next;
      });
    };
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    function expired() {
      client.setQueryData(["session"], null);
      client.removeQueries({ predicate: (q) => q.queryKey[0] !== "session" });
    }
    window.addEventListener("session-expired", expired);
    return () => window.removeEventListener("session-expired", expired);
  }, []);
  const rawPath = route.split("?")[0];
  const redirectTarget = REDIRECTS[rawPath];
  useEffect(() => {
    if (!redirectTarget) return;
    const query = route.includes("?") ? "?" + route.split("?")[1] : "";
    location.replace("#" + redirectTarget + query);
  }, [redirectTarget, route]);
  if (token)
    return (
      <Recovery
        token={token}
        exit={() => {
          setToken("");
          location.hash = "/dashboard";
        }}
      />
    );
  if (session.isPending)
    return (
      <main className="gate" role="status">
        Opening workspace…
      </main>
    );
  if (session.error)
    return (
      <main className="gate">
        <Notice error={session.error} retry={() => void session.refetch()} />
      </main>
    );
  if (!session.data)
    return (
      <Login
        done={(s) => {
          client.setQueryData(["session"], s);
          setError("");
          window.scrollTo(0, 0);
        }}
      />
    );
  const { user, csrfToken } = session.data;
  async function logout() {
    try {
      await api("/logout", {
        method: "POST",
        headers: { "X-CSRF-Token": csrfToken },
      });
      client.clear();
      client.setQueryData(["session"], null);
      location.hash = "/dashboard";
    } catch {
      setError("Sign-out could not be confirmed. Please try again.");
    }
  }
  const path = redirectTarget ?? rawPath;
  const params = new URLSearchParams(route.split("?")[1] ?? "");
  let id = "";
  try {
    if (path.startsWith("/cases/")) id = decodeURIComponent(path.slice(7));
  } catch {
    id = "";
  }
  const accountSettings = path === "/account" || path === "/audit";
  const dashboard = path === "/dashboard";
  const current = id ? "/cases" : dashboard ? "/dashboard" : path;
  return (
    <div className="shell" data-collapsed={nav.collapsed || undefined}>
      <a
        className="skip"
        href="#main"
        onClick={(e) => {
          e.preventDefault();
          document.getElementById("main")?.focus();
        }}
      >
        Skip to content
      </a>
      <Sidebar
        current={current}
        role={user.role}
        tenant={user.tenant}
        nav={nav}
        onPrefetch={prefetchRoute}
      />
      <div className="shell-main">
        <AppHeader
          current={current}
          caseId={id}
          email={user.email}
          role={user.role}
          nav={nav}
          onLogout={logout}
        />
        <main tabIndex={-1} id="main" className="workbench">
          {error && (
            <p role="alert" className="error">
              {error}
            </p>
          )}
          <Suspense fallback={<RouteFallback />}>
            {dashboard ? (
              <Executive email={user.email} />
            ) : path === "/soc-overview" ? (
              <Overview />
            ) : path === "/workflow" ? (
              <AlertWorkflow session={session.data} />
            ) : path === "/risks" ? (
              <Risks params={params} />
            ) : path === "/kpis" ? (
              <Kpis key={route} csrf={csrfToken} params={params} />
            ) : path === "/settings" ? (
              <Settings csrf={csrfToken} />
            ) : path === "/ciso" ? (
              <Ciso tenant={user.tenant} />
            ) : path === "/attack-path" ? (
              <AttackPath />
            ) : path === "/operations" ? (
              <Operations />
            ) : path === "/reports" ? (
              <Reports />
            ) : path === "/endpoints" ? (
              <EndpointsView />
            ) : accountSettings ? (
              <Account session={session.data} />
            ) : path === "/intel" ? (
              <Research session={session.data} />
            ) : path === "/detection" ? (
              <DetectionEngineering />
            ) : path === "/patch-management" ? (
              <PatchManagement />
            ) : path === "/agents" ? (
              <AgentCentre />
            ) : id ? (
              <Detail key={id} id={id} session={session.data} params={params} />
            ) : path === "/cases" ? (
              <Queue
                key={route}
                initialSeverity={params.get("severity") ?? ""}
                initialQuery={params.get("q") ?? ""}
                initialStatus={params.get("status") ?? ""}
              />
            ) : (
              <section className="panel">
                <h1>Page unavailable</h1>
                <a href="#/dashboard">Open the SOC dashboard</a>
              </section>
            )}
          </Suspense>
        </main>
      </div>
      <ChatDrawer session={session.data} activeCaseId={id || null} />
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={client}>
    <App />
  </QueryClientProvider>,
);
