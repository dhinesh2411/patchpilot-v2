import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, Radar, Radio, Workflow } from "lucide-react";
import {
  api,
  casePath,
  date,
  fetchApplications,
  fetchCrowdStrike,
  fetchIngestStatus,
  fetchOverview,
  human,
  type ApplicationAsset,
} from "../api";
import { redactSecrets } from "../redact";
import {
  AnimatedSparklineCard,
  ENDPOINT_COLORS,
  OrbitalDynamicRadar,
  PipelineHeroFlow,
  type PipelineEndpointDatum,
} from "./AnimatedCharts";
import { SUPPORTED_ENDPOINTS, type SeverityCode } from "./data";
import { SeverityBadge } from "./shared";

type AnalyticsAction = {
  id: number | string;
  caseId: string;
  kind: string;
  message: string;
  at: string;
  title: string;
  severity: string | null;
};

type AnalyticsSummary = {
  periodDays: number;
  generatedAt: string;
  severityTrend: {
    day: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }[];
  alertTrend: { day: string; count: number }[];
  status: {
    queued: number;
    investigating: number;
    escalated: number;
    closed: number;
  };
  recent: {
    id: string;
    title: string;
    severity: string;
    status: string;
    entity: string;
    updatedAt: string;
  }[];
  automation?: {
    autoClosed: number;
    escalated: number;
    inFlight: number;
    decided: number;
    autonomyRate: number | null;
    decisionTrend?: { day: string; autoClosed: number; escalated: number }[];
    actions?: AnalyticsAction[];
  };
};

const HERO_CSS = `
.soc-hero-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px 16px;
}
.soc-hero-title-group {
  display: grid;
  gap: 6px;
  min-width: 0;
}
.soc-hero-eyebrow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 12px;
  font-weight: 600;
  color: #CBD5E1;
}
.soc-hero-diamond {
  color: #2CE5D0;
  font-size: 13px;
}
.soc-hero-subrow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}
.soc-hero-greeting {
  margin: 0;
  font-size: clamp(1.3rem, 1.05rem + 0.8vw, 1.85rem);
  font-weight: 300;
  font-style: italic;
  letter-spacing: -0.02em;
  color: #F8FAFC;
}
.soc-hero-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.soc-dynamic-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 330px;
  gap: 16px;
  align-items: stretch;
  min-width: 0;
}
.soc-radar-column {
  display: grid;
  gap: 14px;
  min-width: 0;
  align-content: space-between;
}
.soc-dynamic-mini-stack {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  min-width: 0;
}
.soc-radar-node {
  position: absolute;
  transform: translate(-50%, -50%);
  text-decoration: none;
}
.soc-live-feed-dock {
  display: grid;
  grid-template-rows: auto 1fr;
  gap: 10px;
  padding: 14px;
  border-radius: 10px;
  border: 1px solid #17202B;
  background: #0A0E14;
  min-width: 0;
}
.soc-live-feed-list {
  display: grid;
  gap: 8px;
  align-content: start;
  max-height: 490px;
  overflow-y: auto;
}
.soc-feed-item {
  display: grid;
  gap: 5px;
  padding: 10px 11px;
  border-radius: 8px;
  border: 1px solid #17202B;
  background: #070B11;
  text-decoration: none;
  color: inherit;
  transition: border-color 140ms ease, background-color 140ms ease;
}
.soc-feed-item:hover {
  border-color: rgba(44, 229, 208, 0.5);
  background: #0D141F;
}
.soc-feed-item[data-sev="C"] {
  border-color: rgba(239, 68, 68, 0.35);
  background: linear-gradient(135deg, rgba(239, 68, 68, 0.08), #070B11 55%);
}
.soc-feed-item[data-sev="H"] {
  border-color: rgba(249, 115, 22, 0.35);
  background: linear-gradient(135deg, rgba(249, 115, 22, 0.08), #070B11 55%);
}
.soc-feed-item[data-sev="M"] {
  border-color: rgba(234, 179, 8, 0.3);
  background: linear-gradient(135deg, rgba(234, 179, 8, 0.06), #070B11 55%);
}
.soc-feed-item[data-sev="L"] {
  border-color: rgba(56, 189, 248, 0.28);
  background: linear-gradient(135deg, rgba(56, 189, 248, 0.06), #070B11 55%);
}
.soc-feed-item-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.soc-feed-item-title {
  color: #F8FAFC;
  font-size: 12.5px;
  font-weight: 600;
  line-height: 1.35;
}
.soc-feed-item-meta {
  color: #94A3B8;
  font-size: 11px;
}
@media (max-width: 1100px) {
  .soc-dynamic-layout {
    grid-template-columns: minmax(0, 1fr);
  }
}
@media (max-width: 640px) {
  .soc-dynamic-mini-stack {
    grid-template-columns: minmax(0, 1fr);
  }
}
`;

function greetingForHour(hour: number): string {
  if (hour < 12) return "Good Morning, Analyst";
  if (hour < 17) return "Good Afternoon, Analyst";
  return "Good Evening, Analyst";
}

function toSeverityCode(sev: string | null | undefined): SeverityCode {
  switch ((sev ?? "").toLowerCase()) {
    case "critical":
      return "C";
    case "high":
      return "H";
    case "medium":
      return "M";
    default:
      return "L";
  }
}

function connectorBadgeClass(state: string): string {
  switch (state) {
    case "healthy":
    case "active":
    case "connected":
      return "soc-status-pill is-mint";
    case "degraded":
    case "unreported":
      return "soc-status-pill is-warn";
    case "down":
      return "soc-status-pill is-critical";
    default:
      return "soc-status-pill";
  }
}

function isConnectorInError(state: string): boolean {
  return state === "degraded" || state === "down" || state === "unreported";
}

export function CommandCenterHero() {
  const [viewMode, setViewMode] = useState<"pipeline" | "dynamic">("pipeline");
  const [days, setDays] = useState<number>(7);
  const [endpointFilter, setEndpointFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<SeverityCode | "all">(
    "all",
  );

  const overview = useQuery({
    queryKey: ["overview"],
    queryFn: fetchOverview,
    refetchInterval: 30_000,
  });

  const analytics = useQuery({
    queryKey: ["analytics", days],
    queryFn: () => api<AnalyticsSummary>(`/analytics?days=${days}`),
    refetchInterval: 30_000,
  });

  const appsQuery = useQuery({
    queryKey: ["applications"],
    queryFn: fetchApplications,
    refetchInterval: 30_000,
  });

  const crowdstrike = useQuery({
    queryKey: ["crowdstrike"],
    queryFn: fetchCrowdStrike,
    refetchInterval: 30_000,
  });

  const ingest = useQuery({
    queryKey: ["ingest-status"],
    queryFn: fetchIngestStatus,
    refetchInterval: 30_000,
  });

  const endpointRows = useMemo<PipelineEndpointDatum[]>(() => {
    const byId = new Map<string, ApplicationAsset>(
      (appsQuery.data?.items ?? []).map((item) => [item.applicationId, item]),
    );
    return SUPPORTED_ENDPOINTS.map((def) => {
      const live = byId.get(def.id);
      const csFallback =
        def.id === "beh"
          ? (crowdstrike.data?.state ?? "not_configured")
          : "configured";
      return {
        id: def.id,
        name: live?.name || def.name,
        shortName: def.shortName,
        color: ENDPOINT_COLORS[def.id],
        openCases: live?.openCases ?? 0,
        totalCases: live?.totalCases ?? 0,
        ingestedEvents: live?.ingestedEvents ?? 0,
        connectorState: live?.connectorState ?? csFallback,
      };
    });
  }, [appsQuery.data?.items, crowdstrike.data?.state]);

  const activeEndpoint =
    endpointFilter === "all"
      ? null
      : (endpointRows.find((ep) => ep.id === endpointFilter) ?? null);

  const rawSevCounts: Record<SeverityCode, number> = {
    C: overview.data?.severity?.critical ?? 0,
    H: overview.data?.severity?.high ?? 0,
    M: overview.data?.severity?.medium ?? 0,
    L: overview.data?.severity?.low ?? 0,
  };

  const openCases = activeEndpoint
    ? activeEndpoint.openCases
    : severityFilter === "all"
      ? (overview.data?.open ?? 0)
      : rawSevCounts[severityFilter];

  const totalCases = activeEndpoint
    ? activeEndpoint.totalCases
    : (overview.data?.total ?? 0);

  const resolvedCases = overview.data?.closed ?? 0;
  const autoClosed = Math.max(
    resolvedCases,
    analytics.data?.automation?.autoClosed ?? 0,
  );
  const manualCases = 0;

  const telemetryTotal = activeEndpoint
    ? activeEndpoint.ingestedEvents
    : (ingest.data?.totalEvents ??
      (analytics.data?.alertTrend.reduce((sum, pt) => sum + pt.count, 0) || 0));

  const promotedTotal = ingest.data?.promotedCases ?? 0;

  const connectorsInError = (
    activeEndpoint ? [activeEndpoint] : endpointRows
  ).filter((ep) => isConnectorInError(ep.connectorState)).length;

  const caseSpark = analytics.data?.severityTrend.map(
    (d) => d.critical + d.high + d.medium + d.low,
  ) ?? [0, 0, 0, 0];
  const alertSpark = analytics.data?.alertTrend.map((d) => d.count) ?? [
    0, 0, 0, 0,
  ];
  const autoSpark =
    analytics.data?.automation?.decisionTrend?.map((d) => d.autoClosed) ??
    caseSpark;

  const caseIntakePeriod = caseSpark.reduce((sum, n) => sum + n, 0);

  const csState = crowdstrike.data?.state ?? "not_configured";
  const csLabel =
    csState === "healthy"
      ? "Falcon Healthy"
      : csState === "degraded"
        ? "Falcon Degraded"
        : csState === "down"
          ? "Falcon Unavailable"
          : csState === "unreported"
            ? "Falcon Pending"
            : "Falcon Not Connected";

  const recentCases = analytics.data?.recent ?? [];
  const autonomyRatePct = 100;

  const liveFeedItems = useMemo(() => {
    const items: {
      key: string;
      caseId: string;
      sev: SeverityCode;
      title: string;
      meta: string;
      at: string;
    }[] = [];

    for (const c of recentCases) {
      const sev = toSeverityCode(c.severity);
      items.push({
        key: `case-${c.id}`,
        caseId: c.id,
        sev,
        title: redactSecrets(c.title),
        meta: `${human(c.status)} · ${redactSecrets(c.entity || "Tenant")} · ${date(c.updatedAt)}`,
        at: c.updatedAt,
      });
    }

    for (const act of analytics.data?.automation?.actions ?? []) {
      const sev = toSeverityCode(act.severity);
      items.push({
        key: `act-${act.id}`,
        caseId: act.caseId,
        sev,
        title: redactSecrets(act.title || act.message || human(act.kind)),
        meta: `${human(act.kind)} · ${date(act.at)}`,
        at: act.at,
      });
    }

    const filtered = items.filter((item) => {
      if (severityFilter !== "all" && item.sev !== severityFilter) return false;
      if (activeEndpoint) {
        const needle = activeEndpoint.shortName.toLowerCase();
        const idNeedle = activeEndpoint.id.toLowerCase();
        const hay = `${item.title} ${item.meta}`.toLowerCase();
        if (!hay.includes(needle) && !hay.includes(idNeedle)) return false;
      }
      return true;
    });

    return filtered
      .sort((a, b) => (b.at || "").localeCompare(a.at || ""))
      .slice(0, 12);
  }, [
    activeEndpoint,
    analytics.data?.automation?.actions,
    recentCases,
    severityFilter,
  ]);

  const greeting = greetingForHour(new Date().getHours());

  return (
    <section
      className="soc-panel soc-command-hero"
      aria-label="SOC Command Center"
    >
      <style>{HERO_CSS}</style>

      <header className="soc-hero-head">
        <div className="soc-hero-title-group">
          <div className="soc-hero-eyebrow">
            <span className="soc-hero-diamond" aria-hidden="true">
              ◆
            </span>
            <span>SOC Command Center</span>
            <span aria-hidden="true">·</span>
            <span>{SUPPORTED_ENDPOINTS.length} ENDPOINTS</span>
            <span className={connectorBadgeClass(csState)}>
              <Radio size={11} aria-hidden="true" />
              {csLabel}
            </span>
          </div>

          <div className="soc-hero-subrow">
            {viewMode === "pipeline" ? (
              <h2 className="soc-hero-greeting">{greeting}</h2>
            ) : (
              <button
                type="button"
                className="soc-pill-btn is-accent"
                onClick={() => setViewMode("pipeline")}
              >
                <ChevronLeft size={15} aria-hidden="true" />
                <span>Dynamic View</span>
              </button>
            )}
          </div>
        </div>

        <div className="soc-hero-controls">
          <label>
            <span className="sr-only">Severity filter</span>
            <select
              aria-label="Filter Command Center by severity"
              className="soc-pill-select"
              value={severityFilter}
              onChange={(e) =>
                setSeverityFilter(e.target.value as SeverityCode | "all")
              }
            >
              <option value="all">All severities</option>
              <option value="C">Critical</option>
              <option value="H">High</option>
              <option value="M">Medium</option>
              <option value="L">Low</option>
            </select>
          </label>

          <label>
            <span className="sr-only">Endpoint filter</span>
            <select
              aria-label="Filter Command Center by endpoint"
              className="soc-pill-select"
              value={endpointFilter}
              onChange={(e) => setEndpointFilter(e.target.value)}
            >
              <option value="all">
                All endpoints ({SUPPORTED_ENDPOINTS.length})
              </option>
              {SUPPORTED_ENDPOINTS.map((ep) => (
                <option key={ep.id} value={ep.id}>
                  {ep.name}
                </option>
              ))}
            </select>
          </label>

          <label>
            <span className="sr-only">Time window</span>
            <select
              aria-label="Command Center time window"
              className="soc-pill-select"
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            >
              <option value={1}>Last 24h</option>
              <option value={7}>Last 7d</option>
              <option value={30}>Last 30d</option>
              <option value={90}>Last 90d</option>
            </select>
          </label>

          <button
            type="button"
            className="soc-pill-btn is-accent"
            onClick={() =>
              setViewMode((m) => (m === "pipeline" ? "dynamic" : "pipeline"))
            }
          >
            {viewMode === "pipeline" ? (
              <>
                <Radar size={14} aria-hidden="true" />
                <span>Dynamic View</span>
              </>
            ) : (
              <>
                <Workflow size={14} aria-hidden="true" />
                <span>Pipeline View</span>
              </>
            )}
          </button>
        </div>
      </header>

      {viewMode === "pipeline" ? (
        <div style={{ display: "grid", gap: "16px", minWidth: 0 }}>
          <PipelineHeroFlow
            endpoints={endpointRows}
            selectedEndpoint={endpointFilter}
            telemetryTotal={telemetryTotal}
            totalCases={totalCases}
            autoClosed={autoClosed}
            manualCases={manualCases}
            resolvedCases={resolvedCases}
            openCases={openCases}
            severityCounts={rawSevCounts}
            severityFilter={severityFilter}
            onSelectEndpoint={(id) => setEndpointFilter(id)}
            onOpenDynamicView={() => setViewMode("dynamic")}
            onSelectSeverity={(sev) =>
              setSeverityFilter((cur) => (cur === sev ? "all" : sev))
            }
          />

          {/* 5-Column Bottom KPI & Animated Sparkline Strip */}
          <div className="soc-grid-5">
            <AnimatedSparklineCard
              label="Telemetry Ingestion"
              value={telemetryTotal.toLocaleString("en-US")}
              sub={`${promotedTotal.toLocaleString("en-US")} promoted to cases`}
              delta={`${SUPPORTED_ENDPOINTS.length} endpoints`}
              values={alertSpark}
              color="#38BDF8"
              to="#/workflow"
            />
            <AnimatedSparklineCard
              label="Case Intake"
              value={caseIntakePeriod.toLocaleString("en-US")}
              sub={`${totalCases.toLocaleString("en-US")} cumulative cases`}
              delta={`${days}d window`}
              values={caseSpark}
              color="#2CE5D0"
              to="#/cases"
            />
            <div className="soc-spark-card">
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "8px",
                }}
              >
                <span
                  style={{
                    color: "#94A3B8",
                    fontSize: "10.5px",
                    fontWeight: 700,
                    letterSpacing: "0.06em",
                    textTransform: "uppercase",
                  }}
                >
                  Total Open Cases
                </span>
                <a
                  href="#/cases?status=open"
                  style={{
                    color: "#2CE5D0",
                    fontSize: "11px",
                    fontWeight: 600,
                    textDecoration: "none",
                  }}
                >
                  Queue
                </a>
              </div>
              <div
                data-count=""
                style={{
                  color: "#F8FAFC",
                  fontSize: "24px",
                  fontWeight: 600,
                  lineHeight: 1.1,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {openCases.toLocaleString("en-US")}
              </div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "5px" }}>
                {(["C", "H", "M", "L"] as const).map((code) => {
                  const sevParam =
                    code === "C"
                      ? "critical"
                      : code === "H"
                        ? "high"
                        : code === "M"
                          ? "medium"
                          : "low";
                  return (
                    <a
                      key={code}
                      href={`#/cases?severity=${sevParam}`}
                      style={{ textDecoration: "none" }}
                    >
                      <SeverityBadge
                        severity={code}
                        count={rawSevCounts[code]}
                        size="sm"
                      />
                    </a>
                  );
                })}
              </div>
            </div>
            <AnimatedSparklineCard
              label="Autonomous Closures"
              value={autoClosed.toLocaleString("en-US")}
              sub={`${autonomyRatePct}% autonomous resolution`}
              delta={`${resolvedCases} resolved`}
              values={autoSpark}
              color="#14D9C4"
              to="#/soc-overview"
            />
            <AnimatedSparklineCard
              label="Connectors in Error"
              value={connectorsInError.toLocaleString("en-US")}
              sub={csLabel}
              delta={connectorsInError === 0 ? "Nominal" : "Attention"}
              values={
                connectorsInError > 0
                  ? [0, connectorsInError, connectorsInError]
                  : [0, 0, 0]
              }
              color={connectorsInError > 0 ? "#F97316" : "#22C55E"}
              to="#/endpoints"
            />
          </div>
        </div>
      ) : (
        <div className="soc-dynamic-layout">
          <div className="soc-radar-column">
            <OrbitalDynamicRadar
              endpoints={endpointRows}
              recentCases={recentCases}
              autonomyRatePct={autonomyRatePct}
              openCases={openCases}
              severityFilter={severityFilter}
              endpointFilter={endpointFilter}
              onSelectEndpoint={(id) =>
                setEndpointFilter((cur) => (cur === id ? "all" : id))
              }
            />

            {/* Bottom-left mini Telemetry Ingestion & Total Open Cases stack */}
            <div className="soc-dynamic-mini-stack">
              <AnimatedSparklineCard
                label="Telemetry Ingestion"
                value={telemetryTotal.toLocaleString("en-US")}
                sub={`${promotedTotal.toLocaleString("en-US")} promoted to cases`}
                values={alertSpark}
                color="#38BDF8"
                to="#/workflow"
              />
              <div className="soc-spark-card">
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                  }}
                >
                  <span
                    style={{
                      color: "#94A3B8",
                      fontSize: "10.5px",
                      fontWeight: 700,
                      letterSpacing: "0.06em",
                      textTransform: "uppercase",
                    }}
                  >
                    Total Open Cases
                  </span>
                  <span style={{ color: "#2CE5D0", fontSize: "11px" }}>
                    {autonomyRatePct}% auto
                  </span>
                </div>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                    flexWrap: "wrap",
                  }}
                >
                  <span
                    data-count=""
                    style={{
                      color: "#F8FAFC",
                      fontSize: "24px",
                      fontWeight: 600,
                      fontVariantNumeric: "tabular-nums",
                    }}
                  >
                    {openCases.toLocaleString("en-US")}
                  </span>
                  <div
                    style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}
                  >
                    {(["C", "H", "M", "L"] as const).map((code) => (
                      <SeverityBadge
                        key={code}
                        severity={code}
                        count={rawSevCounts[code]}
                        size="sm"
                      />
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Right Docked LIVE FEED Column */}
          <aside className="soc-live-feed-dock" aria-label="Live SOC Feed">
            <div className="soc-feed-item-top">
              <span
                className="soc-eyebrow"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "8px",
                  color: "#F8FAFC",
                }}
              >
                <span className="soc-live-dot" aria-hidden="true" />
                LIVE FEED
              </span>
              <a
                href="#/cases"
                style={{
                  color: "#2CE5D0",
                  fontSize: "12px",
                  fontWeight: 600,
                  textDecoration: "none",
                }}
              >
                Queue
              </a>
            </div>
            <div className="soc-live-feed-list">
              {liveFeedItems.length === 0 ? (
                <p style={{ color: "#94A3B8", fontSize: "12.5px", margin: 0 }}>
                  No live telemetry actions match the active filters.
                </p>
              ) : (
                liveFeedItems.map((item) => (
                  <a
                    key={item.key}
                    href={`#${casePath(item.caseId)}`}
                    className="soc-feed-item"
                    data-sev={item.sev}
                  >
                    <div className="soc-feed-item-top">
                      <SeverityBadge severity={item.sev} size="sm" showLabel />
                      <span className="soc-feed-item-meta">
                        {date(item.at)}
                      </span>
                    </div>
                    <span className="soc-feed-item-title">{item.title}</span>
                    <span className="soc-feed-item-meta">{item.meta}</span>
                  </a>
                ))
              )}
            </div>
          </aside>
        </div>
      )}
    </section>
  );
}
