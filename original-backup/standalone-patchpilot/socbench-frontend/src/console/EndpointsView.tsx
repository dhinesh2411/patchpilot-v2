import { useMemo, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Edit3, Monitor, Save, X } from "lucide-react";
import {
  api,
  fetchApplications,
  fetchCrowdStrike,
  fetchIngestStatus,
  human,
  updateApplication,
  type ApplicationAsset,
  type ApplicationUpdatePayload,
  type Session,
} from "../api";
import { CrowdStrikeCard } from "../CrowdStrike";
import { Notice } from "../Queue";
import {
  AnimatedHorizBars,
  AnimatedSparklineCard,
  ENDPOINT_COLORS,
} from "./AnimatedCharts";
import { ConsoleShell } from "./ConsoleShell";
import { SUPPORTED_ENDPOINTS, type SupportedEndpointId } from "./data";
import { DonutGaugeSvg, SocKpiTile } from "./shared";

const ADMIN_EDIT_ROLES = new Set(["tenant_admin", "super_admin"]);

function parseCsvList(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function connectorPillClass(state: string): string {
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

interface EndpointDraft {
  name: string;
  cloud_provider: string;
  criticality: string;
  environment: string;
  business_owner: string;
  authorized_host_groups: string;
  host_identifiers: string;
  authorized_log_connectors: string;
  auto_deploy_rules: boolean;
  max_alerts_per_hour: number;
}

function toDraft(asset: ApplicationAsset): EndpointDraft {
  return {
    name: asset.name,
    cloud_provider: asset.cloudProvider || "aws",
    criticality: asset.criticality || "high",
    environment: asset.environment || "production",
    business_owner: asset.businessOwner ?? "",
    authorized_host_groups: (asset.authorizedHostGroups ?? []).join(", "),
    host_identifiers: (asset.hostIdentifiers ?? []).join(", "),
    authorized_log_connectors: (asset.authorizedLogConnectors ?? []).join(", "),
    auto_deploy_rules: Boolean(asset.autoDeployRules),
    max_alerts_per_hour: asset.maxAlertsPerHour ?? 20,
  };
}

export function EndpointsView() {
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<SupportedEndpointId | "all">(
    "all",
  );
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState<EndpointDraft | null>(null);
  const [saveNotice, setSaveNotice] = useState<string>("");

  const session = useQuery({
    queryKey: ["session"],
    queryFn: () => api<Session>("/session"),
  });

  const appsQuery = useQuery({
    queryKey: ["applications"],
    queryFn: fetchApplications,
    refetchInterval: 30_000,
  });

  const csQuery = useQuery({
    queryKey: ["crowdstrike"],
    queryFn: fetchCrowdStrike,
    refetchInterval: 30_000,
  });

  const ingestQuery = useQuery({
    queryKey: ["ingest-status-endpoints"],
    queryFn: fetchIngestStatus,
    refetchInterval: 30_000,
  });

  const analyticsQuery = useQuery({
    queryKey: ["analytics-endpoints"],
    queryFn: () =>
      api<{
        alertTrend: { day: string; count: number }[];
        severityTrend: {
          day: string;
          critical: number;
          high: number;
          medium: number;
          low: number;
        }[];
      }>("/analytics?days=7"),
    refetchInterval: 30_000,
  });

  const role = session.data?.user.role ?? "";
  const csrf = session.data?.csrfToken ?? "";
  const canEdit = ADMIN_EDIT_ROLES.has(role);

  const mergedEndpoints = useMemo(() => {
    const byId = new Map(
      (appsQuery.data?.items ?? []).map((item) => [item.applicationId, item]),
    );
    return SUPPORTED_ENDPOINTS.map((def) => {
      const live = byId.get(def.id);
      const fallbackAsset: ApplicationAsset = live ?? {
        applicationId: def.id,
        name: def.name,
        falconCid: null,
        cloudProvider: def.cloudProvider,
        criticality: def.criticality,
        environment: def.environment,
        businessOwner: null,
        authorizedAgentIds: [],
        authorizedHostGroups: [],
        hostIdentifiers: [],
        awsAccountIds: [],
        azureSubscriptionIds: [],
        cloudResourceIds: [],
        authorizedLogConnectors: [def.defaultConnector],
        autoDeployRules: false,
        maxAlertsPerHour: 20,
        openCases: 0,
        totalCases: 0,
        ingestedEvents: 0,
        connectorState:
          def.id === "beh"
            ? (csQuery.data?.state ?? "not_configured")
            : "configured",
        createdAt: "",
        updatedAt: "",
      };
      return {
        def,
        live,
        asset: fallbackAsset,
      };
    });
  }, [appsQuery.data?.items, csQuery.data?.state]);

  const visibleEndpoints =
    selectedId === "all"
      ? mergedEndpoints
      : mergedEndpoints.filter((e) => e.def.id === selectedId);

  const totals = useMemo(() => {
    return mergedEndpoints.reduce(
      (acc, { asset }) => ({
        openCases: acc.openCases + (asset.openCases ?? 0),
        totalCases: acc.totalCases + (asset.totalCases ?? 0),
        ingestedEvents: acc.ingestedEvents + (asset.ingestedEvents ?? 0),
        autoDeploy: acc.autoDeploy + (asset.autoDeployRules ? 1 : 0),
      }),
      { openCases: 0, totalCases: 0, ingestedEvents: 0, autoDeploy: 0 },
    );
  }, [mergedEndpoints]);

  const saveMutation = useMutation({
    mutationFn: async ({
      appId,
      base,
      next,
    }: {
      appId: string;
      base: ApplicationAsset;
      next: EndpointDraft;
    }) => {
      const payload: ApplicationUpdatePayload = {
        name: next.name.trim() || base.name,
        cloud_provider: next.cloud_provider,
        criticality: next.criticality,
        environment: next.environment,
        business_owner: next.business_owner.trim() || null,
        authorized_agent_ids: base.authorizedAgentIds ?? [],
        authorized_host_groups: parseCsvList(next.authorized_host_groups),
        host_identifiers: parseCsvList(next.host_identifiers),
        aws_account_ids: base.awsAccountIds ?? [],
        azure_subscription_ids: base.azureSubscriptionIds ?? [],
        cloud_resource_ids: base.cloudResourceIds ?? [],
        authorized_log_connectors: parseCsvList(next.authorized_log_connectors),
        auto_deploy_rules: next.auto_deploy_rules,
        max_alerts_per_hour: Math.max(
          1,
          Math.min(1000, Number(next.max_alerts_per_hour) || 20),
        ),
      };
      return updateApplication(appId, payload, csrf);
    },
    onSuccess: (updated) => {
      setEditingId(null);
      setDraft(null);
      setSaveNotice(`Saved scope for ${updated.name}.`);
      void qc.invalidateQueries({ queryKey: ["applications"] });
    },
  });

  function beginEdit(asset: ApplicationAsset) {
    setSaveNotice("");
    saveMutation.reset();
    setEditingId(asset.applicationId);
    setDraft(toDraft(asset));
  }

  function submitEdit(e: FormEvent, base: ApplicationAsset) {
    e.preventDefault();
    if (!draft) return;
    saveMutation.mutate({
      appId: base.applicationId,
      base,
      next: draft,
    });
  }

  return (
    <ConsoleShell
      activeModule="endpoints"
      title="Endpoints"
      subtitle="Authorized monitoring scope across the 4 supported endpoints and CrowdStrike Falcon ingestion"
      breadcrumbs={[
        { label: "Command Center", to: "#/dashboard" },
        { label: "Endpoints" },
      ]}
    >
      {appsQuery.error && (
        <Notice
          error={appsQuery.error as Error}
          retry={() => void appsQuery.refetch()}
        />
      )}

      {saveNotice && (
        <div
          className="soc-panel"
          role="status"
          style={{
            borderColor: "rgba(44, 229, 181, 0.55)",
            display: "flex",
            alignItems: "center",
            gap: "8px",
            color: "#2CE5B5",
          }}
        >
          <CheckCircle2 size={16} aria-hidden="true" />
          <span>{saveNotice}</span>
        </div>
      )}

      <div className="soc-grid-4">
        <SocKpiTile
          label="Supported Endpoints"
          value={String(SUPPORTED_ENDPOINTS.length)}
          sub="BEH · Chaos Game · UPG · GitLab"
          tone="teal"
        />
        <SocKpiTile
          label="Open Cases"
          value={totals.openCases.toLocaleString("en-US")}
          sub={`${totals.totalCases.toLocaleString("en-US")} total scoped cases`}
          to="#/cases?status=open"
          tone={totals.openCases > 0 ? "warn" : "blue"}
        />
        <SocKpiTile
          label="Ingested Events"
          value={totals.ingestedEvents.toLocaleString("en-US")}
          sub="Normalized across authorized scopes"
          to="#/workflow"
          tone="blue"
        />
        <SocKpiTile
          label="Auto-Deploy Scopes"
          value={`${totals.autoDeploy} / ${SUPPORTED_ENDPOINTS.length}`}
          sub="Detection rule deployment policy"
          to="#/detection"
          tone="violet"
        />
      </div>

      {/* Animated 4-Endpoint Telemetry & Coverage Row */}
      {(() => {
        const healthyCount = mergedEndpoints.filter(({ asset }) => {
          const st = asset.connectorState || "configured";
          return (
            st === "healthy" ||
            st === "active" ||
            st === "connected" ||
            st === "configured"
          );
        }).length;
        const warnCount = mergedEndpoints.filter(({ asset }) => {
          const st = asset.connectorState || "";
          return (
            st === "degraded" || st === "unreported" || st === "not_configured"
          );
        }).length;
        const downCount = mergedEndpoints.filter(
          ({ asset }) => asset.connectorState === "down",
        ).length;
        const alertSpark = analyticsQuery.data?.alertTrend.map(
          (d) => d.count,
        ) ?? [0, 0, 0, 0];
        const caseSpark = analyticsQuery.data?.severityTrend.map(
          (d) => d.critical + d.high + d.medium + d.low,
        ) ?? [0, 0, 0, 0];
        const totalEvents =
          ingestQuery.data?.totalEvents ?? totals.ingestedEvents;

        return (
          <section
            className="soc-grid-3"
            aria-label="4-Endpoint Telemetry and Coverage"
          >
            <div className="soc-card">
              <div className="soc-card-head">
                <span className="soc-eyebrow">Connector Health</span>
                <span className="soc-status-pill is-mint">
                  {healthyCount} / {SUPPORTED_ENDPOINTS.length} Active
                </span>
              </div>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "16px",
                  flexWrap: "wrap",
                }}
              >
                <DonutGaugeSvg
                  segments={[
                    { label: "Healthy", value: healthyCount, color: "#14D9C4" },
                    { label: "Attention", value: warnCount, color: "#F97316" },
                    {
                      label: "Unavailable",
                      value: downCount,
                      color: "#EF4444",
                    },
                  ]}
                  size={112}
                  strokeWidth={11}
                  centerValue={`${healthyCount}/${SUPPORTED_ENDPOINTS.length}`}
                  centerLabel="SCOPED"
                  title="Connector health across 4 endpoints"
                />
                <dl
                  style={{
                    margin: 0,
                    display: "grid",
                    gap: "7px",
                    fontSize: "12.5px",
                    flex: "1 1 130px",
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      gap: "10px",
                    }}
                  >
                    <dt style={{ color: "#94A3B8" }}>Healthy / Scoped</dt>
                    <dd
                      style={{ margin: 0, color: "#2CE5D0", fontWeight: 600 }}
                    >
                      {healthyCount}
                    </dd>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      gap: "10px",
                    }}
                  >
                    <dt style={{ color: "#94A3B8" }}>Pending / Degraded</dt>
                    <dd
                      style={{ margin: 0, color: "#FDBA74", fontWeight: 600 }}
                    >
                      {warnCount}
                    </dd>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      gap: "10px",
                    }}
                  >
                    <dt style={{ color: "#94A3B8" }}>Unavailable</dt>
                    <dd
                      style={{ margin: 0, color: "#FCA5A5", fontWeight: 600 }}
                    >
                      {downCount}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>

            <div className="soc-card">
              <div className="soc-card-head">
                <span className="soc-eyebrow">
                  Per-Endpoint Event &amp; Case Volume
                </span>
                <span style={{ color: "#94A3B8", fontSize: "11.5px" }}>
                  4 scopes
                </span>
              </div>
              <AnimatedHorizBars
                unit="events"
                items={mergedEndpoints.map(({ def, asset }) => ({
                  id: def.id,
                  label: def.shortName,
                  value: asset.ingestedEvents ?? 0,
                  secondaryLabel: `${asset.openCases ?? 0} open`,
                  color: ENDPOINT_COLORS[def.id],
                }))}
              />
            </div>

            <div style={{ display: "grid", gap: "12px", minWidth: 0 }}>
              <AnimatedSparklineCard
                label="7d Telemetry Velocity"
                value={totalEvents.toLocaleString("en-US")}
                sub={`${ingestQuery.data?.promotedCases ?? 0} promoted to cases`}
                values={alertSpark}
                color="#38BDF8"
                to="#/workflow"
              />
              <AnimatedSparklineCard
                label="7d Scoped Case Intake"
                value={totals.totalCases.toLocaleString("en-US")}
                sub={`${totals.openCases} open across 4 endpoints`}
                values={caseSpark}
                color="#14D9C4"
                to="#/cases"
              />
            </div>
          </section>
        );
      })()}

      <section className="soc-panel" aria-label="Supported endpoint registry">
        <div className="soc-panel-head">
          <div>
            <h2>Authorized Endpoint Scope (4)</h2>
            <p className="soc-panel-sub">
              Only these four endpoints are authorized for telemetry ingestion,
              triage, and detection engineering.
            </p>
          </div>
          <div
            className="soc-toolbar-group"
            role="group"
            aria-label="Filter endpoint"
          >
            <button
              type="button"
              className={
                selectedId === "all"
                  ? "soc-status-pill is-mint"
                  : "soc-status-pill"
              }
              style={{ cursor: "pointer", minHeight: "30px" }}
              onClick={() => setSelectedId("all")}
            >
              All ({SUPPORTED_ENDPOINTS.length})
            </button>
            {SUPPORTED_ENDPOINTS.map((ep) => (
              <button
                key={ep.id}
                type="button"
                className={
                  selectedId === ep.id
                    ? "soc-status-pill is-mint"
                    : "soc-status-pill"
                }
                style={{ cursor: "pointer", minHeight: "30px" }}
                onClick={() => setSelectedId(ep.id)}
              >
                {ep.shortName}
              </button>
            ))}
          </div>
        </div>

        <div className="soc-grid-2">
          {visibleEndpoints.map(({ def, live, asset }) => {
            const isEditing = editingId === def.id && draft !== null;
            const connectorState = asset.connectorState || "configured";
            return (
              <article
                key={def.id}
                className="soc-panel"
                style={{
                  background: "#060A12",
                  borderColor: isEditing ? "#2CE5B5" : "#1C293D",
                }}
              >
                <div className="soc-panel-head">
                  <div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        flexWrap: "wrap",
                      }}
                    >
                      <Monitor size={15} color="#2CE5B5" aria-hidden="true" />
                      <h3
                        style={{
                          margin: 0,
                          color: "#F8FAFC",
                          fontSize: "15px",
                        }}
                      >
                        {asset.name}
                      </h3>
                      <span className="soc-status-pill">{def.id}</span>
                    </div>
                    <p className="soc-panel-sub" style={{ marginTop: "4px" }}>
                      {def.description}
                    </p>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: "8px",
                    }}
                  >
                    <span className={connectorPillClass(connectorState)}>
                      {human(connectorState)}
                    </span>
                    {canEdit && live && !isEditing && (
                      <button
                        type="button"
                        className="soc-status-pill"
                        style={{ cursor: "pointer", minHeight: "28px" }}
                        onClick={() => beginEdit(asset)}
                      >
                        <Edit3 size={12} aria-hidden="true" /> Edit scope
                      </button>
                    )}
                  </div>
                </div>

                {isEditing && draft ? (
                  <form
                    onSubmit={(e) => submitEdit(e, asset)}
                    style={{ display: "grid", gap: "10px" }}
                  >
                    <div className="soc-grid-2">
                      <label
                        style={{
                          display: "grid",
                          gap: "4px",
                          fontSize: "12px",
                          color: "#CBD5E1",
                        }}
                      >
                        Display Name
                        <input
                          value={draft.name}
                          onChange={(e) =>
                            setDraft({ ...draft, name: e.target.value })
                          }
                          required
                          style={{
                            padding: "6px 10px",
                            borderRadius: "6px",
                            border: "1px solid #283548",
                            background: "#0B111C",
                            color: "#F8FAFC",
                          }}
                        />
                      </label>
                      <label
                        style={{
                          display: "grid",
                          gap: "4px",
                          fontSize: "12px",
                          color: "#CBD5E1",
                        }}
                      >
                        Business Owner
                        <input
                          value={draft.business_owner}
                          onChange={(e) =>
                            setDraft({
                              ...draft,
                              business_owner: e.target.value,
                            })
                          }
                          placeholder="owner@tenant"
                          style={{
                            padding: "6px 10px",
                            borderRadius: "6px",
                            border: "1px solid #283548",
                            background: "#0B111C",
                            color: "#F8FAFC",
                          }}
                        />
                      </label>
                      <label
                        style={{
                          display: "grid",
                          gap: "4px",
                          fontSize: "12px",
                          color: "#CBD5E1",
                        }}
                      >
                        Criticality
                        <select
                          value={draft.criticality}
                          onChange={(e) =>
                            setDraft({ ...draft, criticality: e.target.value })
                          }
                          style={{
                            padding: "6px 10px",
                            borderRadius: "6px",
                            border: "1px solid #283548",
                            background: "#0B111C",
                            color: "#F8FAFC",
                          }}
                        >
                          <option value="critical">Critical</option>
                          <option value="high">High</option>
                          <option value="medium">Medium</option>
                          <option value="low">Low</option>
                        </select>
                      </label>
                      <label
                        style={{
                          display: "grid",
                          gap: "4px",
                          fontSize: "12px",
                          color: "#CBD5E1",
                        }}
                      >
                        Environment
                        <select
                          value={draft.environment}
                          onChange={(e) =>
                            setDraft({ ...draft, environment: e.target.value })
                          }
                          style={{
                            padding: "6px 10px",
                            borderRadius: "6px",
                            border: "1px solid #283548",
                            background: "#0B111C",
                            color: "#F8FAFC",
                          }}
                        >
                          <option value="production">Production</option>
                          <option value="staging">Staging</option>
                          <option value="development">Development</option>
                          <option value="test">Test</option>
                        </select>
                      </label>
                      <label
                        style={{
                          display: "grid",
                          gap: "4px",
                          fontSize: "12px",
                          color: "#CBD5E1",
                        }}
                      >
                        Cloud Provider
                        <select
                          value={draft.cloud_provider}
                          onChange={(e) =>
                            setDraft({
                              ...draft,
                              cloud_provider: e.target.value,
                            })
                          }
                          style={{
                            padding: "6px 10px",
                            borderRadius: "6px",
                            border: "1px solid #283548",
                            background: "#0B111C",
                            color: "#F8FAFC",
                          }}
                        >
                          <option value="aws">AWS</option>
                          <option value="azure">Azure</option>
                          <option value="gcp">GCP</option>
                          <option value="on-prem">On-Prem</option>
                          <option value="multi">Multi</option>
                        </select>
                      </label>
                      <label
                        style={{
                          display: "grid",
                          gap: "4px",
                          fontSize: "12px",
                          color: "#CBD5E1",
                        }}
                      >
                        Max Alerts / Hour
                        <input
                          type="number"
                          min={1}
                          max={1000}
                          value={draft.max_alerts_per_hour}
                          onChange={(e) =>
                            setDraft({
                              ...draft,
                              max_alerts_per_hour: Number(e.target.value) || 20,
                            })
                          }
                          style={{
                            padding: "6px 10px",
                            borderRadius: "6px",
                            border: "1px solid #283548",
                            background: "#0B111C",
                            color: "#F8FAFC",
                          }}
                        />
                      </label>
                    </div>

                    <label
                      style={{
                        display: "grid",
                        gap: "4px",
                        fontSize: "12px",
                        color: "#CBD5E1",
                      }}
                    >
                      Host Identifiers (comma-separated)
                      <input
                        value={draft.host_identifiers}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            host_identifiers: e.target.value,
                          })
                        }
                        style={{
                          padding: "6px 10px",
                          borderRadius: "6px",
                          border: "1px solid #283548",
                          background: "#0B111C",
                          color: "#F8FAFC",
                        }}
                      />
                    </label>
                    <label
                      style={{
                        display: "grid",
                        gap: "4px",
                        fontSize: "12px",
                        color: "#CBD5E1",
                      }}
                    >
                      Authorized Host Groups (comma-separated)
                      <input
                        value={draft.authorized_host_groups}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            authorized_host_groups: e.target.value,
                          })
                        }
                        style={{
                          padding: "6px 10px",
                          borderRadius: "6px",
                          border: "1px solid #283548",
                          background: "#0B111C",
                          color: "#F8FAFC",
                        }}
                      />
                    </label>
                    <label
                      style={{
                        display: "grid",
                        gap: "4px",
                        fontSize: "12px",
                        color: "#CBD5E1",
                      }}
                    >
                      Authorized Log Connectors (comma-separated)
                      <input
                        value={draft.authorized_log_connectors}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            authorized_log_connectors: e.target.value,
                          })
                        }
                        style={{
                          padding: "6px 10px",
                          borderRadius: "6px",
                          border: "1px solid #283548",
                          background: "#0B111C",
                          color: "#F8FAFC",
                        }}
                      />
                    </label>
                    <label
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        fontSize: "12.5px",
                        color: "#E2E8F0",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={draft.auto_deploy_rules}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            auto_deploy_rules: e.target.checked,
                          })
                        }
                      />
                      Auto-deploy validated detection rules within this scope
                    </label>

                    {saveMutation.error && (
                      <p
                        role="alert"
                        style={{
                          color: "#FCA5A5",
                          margin: 0,
                          fontSize: "12.5px",
                        }}
                      >
                        {(saveMutation.error as Error).message}
                      </p>
                    )}

                    <div
                      style={{
                        display: "flex",
                        gap: "8px",
                        justifyContent: "flex-end",
                      }}
                    >
                      <button
                        type="button"
                        className="soc-status-pill"
                        style={{ cursor: "pointer", minHeight: "32px" }}
                        onClick={() => {
                          setEditingId(null);
                          setDraft(null);
                        }}
                      >
                        <X size={13} aria-hidden="true" /> Cancel
                      </button>
                      <button
                        type="submit"
                        className="soc-status-pill is-mint"
                        disabled={saveMutation.isPending}
                        style={{ cursor: "pointer", minHeight: "32px" }}
                      >
                        <Save size={13} aria-hidden="true" />
                        {saveMutation.isPending ? "Saving…" : "Save scope"}
                      </button>
                    </div>
                  </form>
                ) : (
                  <>
                    <div className="soc-grid-4">
                      <div>
                        <span className="soc-eyebrow">Open Cases</span>
                        <div
                          style={{
                            fontSize: "18px",
                            fontWeight: 700,
                            color: "#F8FAFC",
                          }}
                        >
                          {asset.openCases ?? 0}
                        </div>
                      </div>
                      <div>
                        <span className="soc-eyebrow">Total Cases</span>
                        <div
                          style={{
                            fontSize: "18px",
                            fontWeight: 700,
                            color: "#F8FAFC",
                          }}
                        >
                          {asset.totalCases ?? 0}
                        </div>
                      </div>
                      <div>
                        <span className="soc-eyebrow">Events</span>
                        <div
                          style={{
                            fontSize: "18px",
                            fontWeight: 700,
                            color: "#F8FAFC",
                          }}
                        >
                          {(asset.ingestedEvents ?? 0).toLocaleString("en-US")}
                        </div>
                      </div>
                      <div>
                        <span className="soc-eyebrow">Criticality</span>
                        <div
                          style={{
                            fontSize: "14px",
                            fontWeight: 600,
                            color: "#CBD5E1",
                          }}
                        >
                          {human(asset.criticality)}
                        </div>
                      </div>
                    </div>

                    <dl
                      style={{
                        display: "grid",
                        gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                        gap: "8px 16px",
                        margin: "8px 0 0",
                        paddingTop: "10px",
                        borderTop: "1px solid #151E2B",
                        fontSize: "12.5px",
                      }}
                    >
                      <div>
                        <dt className="soc-eyebrow">Environment &amp; Cloud</dt>
                        <dd style={{ margin: "2px 0 0", color: "#E2E8F0" }}>
                          {human(asset.environment)} ·{" "}
                          {asset.cloudProvider.toUpperCase()}
                        </dd>
                      </div>
                      <div>
                        <dt className="soc-eyebrow">Business Owner</dt>
                        <dd style={{ margin: "2px 0 0", color: "#E2E8F0" }}>
                          {asset.businessOwner || "Unassigned"}
                        </dd>
                      </div>
                      <div>
                        <dt className="soc-eyebrow">Host Identifiers</dt>
                        <dd style={{ margin: "2px 0 0", color: "#CBD5E1" }}>
                          {asset.hostIdentifiers.length
                            ? asset.hostIdentifiers.join(", ")
                            : "None scoped"}
                        </dd>
                      </div>
                      <div>
                        <dt className="soc-eyebrow">Log Connectors</dt>
                        <dd style={{ margin: "2px 0 0", color: "#CBD5E1" }}>
                          {asset.authorizedLogConnectors.length
                            ? asset.authorizedLogConnectors.join(", ")
                            : def.defaultConnector}
                        </dd>
                      </div>
                    </dl>
                  </>
                )}
              </article>
            );
          })}
        </div>
      </section>

      <CrowdStrikeCard csrf={csrf} role={role} />
    </ConsoleShell>
  );
}
