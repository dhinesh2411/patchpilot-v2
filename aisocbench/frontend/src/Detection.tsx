import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Zap } from "lucide-react";
import {
  api,
  date,
  fetchApplications,
  human,
  type ApplicationRisk,
  type DetectionOpportunity,
  type RuleCandidate,
  type ThreatHunt,
} from "./api";
import { Badge, Notice } from "./Queue";
import { getEndpointLabel, SUPPORTED_ENDPOINTS } from "./console/data";

type Tab = "overview" | "intel" | "opportunities" | "candidates" | "risk";

const TABS: { id: Tab; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "intel", label: "Threat Intel" },
  { id: "opportunities", label: "Opportunities" },
  { id: "candidates", label: "Rule Candidates" },
  { id: "risk", label: "Application Risk" },
];

function StatusBadge({ value }: { value: string }) {
  return <Badge value={value} />;
}

function ScoreBar({ score }: { score: number }) {
  const pct = Math.min(100, Math.max(0, score));
  const color =
    pct >= 75
      ? "var(--tone-critical)"
      : pct >= 55
        ? "var(--tone-high)"
        : pct >= 35
          ? "var(--tone-medium)"
          : "var(--tone-ok)";
  return (
    <span
      style={{
        display: "inline-flex",
        alignItems: "center",
        gap: "0.5rem",
        width: "100%",
      }}
    >
      <span
        style={{
          flex: 1,
          background: "var(--surface-raised)",
          borderRadius: 2,
          height: 6,
        }}
      >
        <span
          style={{
            display: "block",
            width: pct + "%",
            background: color,
            height: 6,
            borderRadius: 2,
          }}
        />
      </span>
      <b
        style={{
          minWidth: "2.5rem",
          textAlign: "right",
          fontVariantNumeric: "tabular-nums",
        }}
      >
        {score}
      </b>
    </span>
  );
}

function Overview() {
  const hunts = useQuery({
    queryKey: ["det-hunts-all"],
    queryFn: () => api<{ items: ThreatHunt[] }>("/detection/hunts"),
    refetchInterval: 30000,
  });
  const opps = useQuery({
    queryKey: ["det-opps-open"],
    queryFn: () =>
      api<{ items: DetectionOpportunity[]; total: number }>(
        "/detection/opportunities?status=open",
      ),
    refetchInterval: 30000,
  });
  const cands = useQuery({
    queryKey: ["det-cands-all"],
    queryFn: () => api<{ items: RuleCandidate[] }>("/detection/candidates"),
    refetchInterval: 30000,
  });
  const risk = useQuery({
    queryKey: ["app-risk"],
    queryFn: () => api<{ items: ApplicationRisk[] }>("/detection/risk"),
    refetchInterval: 60000,
  });

  const huntsDone =
    hunts.data?.items.filter((h) => h.status === "completed").length ?? 0;
  const huntsRunning =
    hunts.data?.items.filter(
      (h) => h.status === "running" || h.status === "queued",
    ).length ?? 0;
  const openOpps = opps.data?.total ?? 0;
  const candidatesReviewing =
    cands.data?.items.filter((c) => c.status === "reviewing").length ?? 0;
  const candidatesReady =
    cands.data?.items.filter((c) => c.status === "approved").length ?? 0;
  const avgRisk = risk.data?.items.length
    ? Math.round(
        risk.data.items.reduce((s, r) => s + r.score, 0) /
          risk.data.items.length,
      )
    : null;

  return (
    <div>
      <div className="metric-rail" aria-label="Detection engineering summary">
        {(
          [
            {
              label: "Threat Intel runs",
              value: huntsRunning > 0 ? huntsRunning : huntsDone,
              sub: huntsRunning > 0 ? "running" : "completed",
            },
            {
              label: "Open opportunities",
              value: openOpps,
              sub: "awaiting rule",
            },
            {
              label: "Candidates in review",
              value: candidatesReviewing,
              sub: "in pipeline",
            },
            {
              label: "Approved rules",
              value: candidatesReady,
              sub: "ready to deploy",
            },
            {
              label: "Avg application risk",
              value: avgRisk !== null ? avgRisk : "—",
              sub: avgRisk !== null ? "out of 100" : "not computed",
            },
          ] as { label: string; value: number | string; sub: string }[]
        ).map((m) => (
          <div key={m.label} className="metric">
            <span className="metric-label">{m.label}</span>
            <strong className="metric-value">{m.value}</strong>
            <span className="metric-sub">{m.sub}</span>
          </div>
        ))}
      </div>
      {risk.data?.items.length ? (
        <section className="panel" style={{ marginTop: "1.5rem" }}>
          <h2>Application risk snapshot</h2>
          <div className="tablewrap">
            <table>
              <thead>
                <tr>
                  <th>Application</th>
                  <th>Score</th>
                  <th>Classification</th>
                  <th className="num">Open cases</th>
                  <th className="num">Confirmed incidents</th>
                  <th>Computed</th>
                </tr>
              </thead>
              <tbody>
                {risk.data.items.map((r) => (
                  <tr key={r.applicationId}>
                    <td>
                      <b className="mono">{r.applicationId.toUpperCase()}</b>
                    </td>
                    <td style={{ minWidth: 160 }}>
                      <ScoreBar score={r.score} />
                    </td>
                    <td>
                      <StatusBadge value={r.classification} />
                    </td>
                    <td className="num">{r.openCases}</td>
                    <td className="num">{r.confirmedIncidents}</td>
                    <td>{date(r.computedAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
      <p className="cc-foot" style={{ marginTop: "1rem" }}>
        Detection Engineering is evidence-driven. Rules are generated from
        verified security events only. All gate results are immutable audit
        records.
      </p>
    </div>
  );
}

function ThreatIntelTab() {
  const q = useQuery({
    queryKey: ["det-hunts"],
    queryFn: () => api<{ items: ThreatHunt[] }>("/detection/hunts"),
    refetchInterval: 30000,
  });
  if (q.error) return <Notice error={q.error} retry={() => void q.refetch()} />;
  const items = q.data?.items ?? [];
  if (!q.data) return <p role="status">Loading Threat Intel correlations…</p>;
  return (
    <section className="panel">
      <h2>Threat Intel</h2>
      {items.length === 0 ? (
        <p className="ciso-empty">No Threat Intel correlations recorded yet.</p>
      ) : (
        <div className="tablewrap">
          <table>
            <thead>
              <tr>
                <th>Application</th>
                <th>Hypothesis</th>
                <th>Type</th>
                <th>Techniques</th>
                <th>Status</th>
                <th>Confidence</th>
                <th>Created</th>
                <th>Completed</th>
              </tr>
            </thead>
            <tbody>
              {items.map((h) => (
                <tr key={h.id}>
                  <td>
                    <b className="mono">{h.applicationId.toUpperCase()}</b>
                  </td>
                  <td style={{ maxWidth: 300 }}>{h.hypothesis}</td>
                  <td>{human(h.huntType)}</td>
                  <td>{h.mitreTechniques.slice(0, 3).join(", ") || "—"}</td>
                  <td>
                    <StatusBadge value={h.status} />
                  </td>
                  <td>{h.confidence ? human(h.confidence) : "—"}</td>
                  <td>{date(h.createdAt)}</td>
                  <td>{h.completedAt ? date(h.completedAt) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Opportunities() {
  const [appFilter, setAppFilter] = useState("");
  const appsQuery = useQuery({
    queryKey: ["applications"],
    queryFn: fetchApplications,
    refetchInterval: 60000,
  });
  const q = useQuery({
    queryKey: ["det-opps", appFilter],
    queryFn: () =>
      api<{ items: DetectionOpportunity[]; total: number }>(
        "/detection/opportunities?status=&limit=100" +
          (appFilter ? "&app_id=" + encodeURIComponent(appFilter) : ""),
      ),
    refetchInterval: 30000,
  });
  const endpointOptions = SUPPORTED_ENDPOINTS.map((ep) => ({
    id: ep.id,
    name:
      appsQuery.data?.items.find((a) => a.applicationId === ep.id)?.name ??
      ep.name,
  }));
  if (q.error) return <Notice error={q.error} retry={() => void q.refetch()} />;
  const items = q.data?.items ?? [];
  if (!q.data) return <p role="status">Loading opportunities…</p>;
  return (
    <section className="panel">
      <h2>Detection opportunities</h2>
      <div style={{ marginBottom: "1rem" }}>
        <select
          aria-label="Filter opportunities by endpoint"
          value={appFilter}
          onChange={(e) => setAppFilter(e.target.value)}
          className="filter-select"
        >
          <option value="">All endpoints (4)</option>
          {endpointOptions.map((ep) => (
            <option key={ep.id} value={ep.id}>
              {ep.name}
            </option>
          ))}
        </select>
      </div>
      {items.length === 0 ? (
        <p className="ciso-empty">
          No detection opportunities yet. Opportunities are discovered from
          Threat Intel correlations and verified security events.
        </p>
      ) : (
        <div className="tablewrap">
          <table>
            <thead>
              <tr>
                <th>Application</th>
                <th>Hypothesis</th>
                <th>Techniques</th>
                <th>Source</th>
                <th>Priority</th>
                <th>Status</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {items.map((o) => (
                <tr key={o.id}>
                  <td>
                    <b className="mono">{o.applicationId.toUpperCase()}</b>
                  </td>
                  <td style={{ maxWidth: 320 }}>{o.hypothesis}</td>
                  <td>{o.mitreTechniques.slice(0, 3).join(", ") || "—"}</td>
                  <td>{human(o.discoverySource)}</td>
                  <td>{o.estimatedPriority}</td>
                  <td>
                    <StatusBadge value={o.status} />
                  </td>
                  <td>{date(o.createdAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Candidates() {
  const q = useQuery({
    queryKey: ["det-cands"],
    queryFn: () =>
      api<{ items: RuleCandidate[] }>("/detection/candidates?limit=100"),
    refetchInterval: 30000,
  });
  if (q.error) return <Notice error={q.error} retry={() => void q.refetch()} />;
  const items = q.data?.items ?? [];
  if (!q.data) return <p role="status">Loading rule candidates…</p>;
  return (
    <section className="panel">
      <h2>Rule candidates</h2>
      <p className="page-sub">
        Generated by the Detection Engineering agent. All candidates must pass 8
        validation gates before deployment to Falcon NGSIEM.
      </p>
      {items.length === 0 ? (
        <p className="ciso-empty">
          No rule candidates yet. Enable{" "}
          <code>DETECTION_ENGINEERING_ENABLED=true</code> in the worker
          environment and ensure detection opportunities exist.
        </p>
      ) : (
        <div className="tablewrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Application</th>
                <th>Severity</th>
                <th>Techniques</th>
                <th>Status</th>
                <th>Version</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {items.map((c) => (
                <tr key={c.id}>
                  <td>
                    <code className="mono" style={{ fontSize: "0.8em" }}>
                      {c.name}
                    </code>
                  </td>
                  <td>
                    <b className="mono">{c.applicationId.toUpperCase()}</b>
                  </td>
                  <td>
                    <StatusBadge value={c.severity} />
                  </td>
                  <td>{c.mitreTechniques.slice(0, 3).join(", ") || "—"}</td>
                  <td>
                    <StatusBadge value={c.status} />
                  </td>
                  <td>{c.ruleVersion}</td>
                  <td>{date(c.updatedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function AppRisk() {
  const q = useQuery({
    queryKey: ["app-risk-tab"],
    queryFn: () => api<{ items: ApplicationRisk[] }>("/detection/risk"),
    refetchInterval: 60000,
  });
  if (q.error) return <Notice error={q.error} retry={() => void q.refetch()} />;
  const items = q.data?.items ?? [];
  if (!q.data) return <p role="status">Loading risk scores…</p>;
  return (
    <div>
      {items.length === 0 ? (
        <section className="panel">
          <p className="ciso-empty">
            No risk scores computed yet. Enable{" "}
            <code>RISK_ASSESSMENT_ENABLED=true</code> in the worker environment.
          </p>
        </section>
      ) : (
        items.map((r) => (
          <section
            className="panel"
            key={r.applicationId}
            style={{ marginBottom: "1.5rem" }}
          >
            <h2>{getEndpointLabel(r.applicationId)} — Application Risk</h2>
            <div className="metric-rail" style={{ marginBottom: "1rem" }}>
              {[
                { label: "Risk score", value: <ScoreBar score={r.score} /> },
                { label: "Classification", value: human(r.classification) },
                { label: "Confirmed incidents", value: r.confirmedIncidents },
                { label: "Open cases", value: r.openCases },
                { label: "Active intel runs", value: r.activeHunts },
              ].map((m) => (
                <div key={m.label} className="metric-cell">
                  <span className="metric-label">{m.label}</span>
                  <b
                    className="metric-value"
                    style={{ display: "flex", alignItems: "center" }}
                  >
                    {m.value}
                  </b>
                </div>
              ))}
            </div>
            {r.contributingFactors.length > 0 && (
              <div>
                <h3
                  style={{
                    fontSize: "0.85rem",
                    textTransform: "uppercase",
                    letterSpacing: "0.05em",
                    opacity: 0.7,
                    marginBottom: "0.5rem",
                  }}
                >
                  Contributing factors
                </h3>
                <ul style={{ paddingLeft: "1.25rem" }}>
                  {r.contributingFactors.map((f, i) => (
                    <li key={i}>{f}</li>
                  ))}
                </ul>
              </div>
            )}
            {r.missingTelemetrySources.length > 0 && (
              <p style={{ marginTop: "0.75rem", color: "var(--tone-high)" }}>
                Missing telemetry: {r.missingTelemetrySources.join(", ")} — gaps
                are scored as unknown risk, not zero risk.
              </p>
            )}
            <p className="cc-foot">Computed {date(r.computedAt)}</p>
          </section>
        ))
      )}
    </div>
  );
}

export function Detection() {
  const [tab, setTab] = useState<Tab>("overview");
  return (
    <div>
      <div className="pagehead">
        <div>
          <h1>
            <Zap
              size={20}
              style={{ verticalAlign: "middle", marginRight: "0.5rem" }}
              aria-hidden="true"
            />
            Detection Engineering
          </h1>
          <p className="page-sub">
            Threat Intel correlation, evidence-driven CQL rule generation, and
            application risk assessment across the 4 supported endpoints. All
            rules require passing 8 validation gates before Falcon NGSIEM
            deployment.
          </p>
        </div>
      </div>
      <div
        className="segmented"
        role="tablist"
        aria-label="Detection Engineering sections"
        style={{ marginBottom: "1.5rem" }}
      >
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            aria-pressed={tab === t.id}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === "overview" && <Overview />}
      {tab === "intel" && <ThreatIntelTab />}
      {tab === "opportunities" && <Opportunities />}
      {tab === "candidates" && <Candidates />}
      {tab === "risk" && <AppRisk />}
    </div>
  );
}
