import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { gsap } from "gsap";
import {
  Activity,
  ArrowRight,
  FolderSearch,
  Plus,
  Radio,
  ShieldHalf,
  Sparkles,
  Terminal,
} from "lucide-react";
import {
  casePath,
  date,
  fetchApplications,
  fetchCaseWorkflow,
  fetchIngestEvents,
  fetchWorkflowOverview,
  simulateWorkflow,
  type CaseWorkflow,
  type Session,
} from "./api";
import { ENDPOINT_COLORS, WorkflowFlowDiagram } from "./console/AnimatedCharts";
import { SUPPORTED_ENDPOINTS } from "./console/data";
import { prefersReducedMotion } from "./motion";
import { Badge, Notice } from "./Queue";
import { redactSecrets } from "./redact";
import {
  CaseWorkflowInspector,
  formatDurationSec,
  LifecycleStepper,
  StagePill,
} from "./WorkflowWorkbench";
import "./workflow.css";

export function AlertWorkflow({ session }: { session: Session }) {
  const rootRef = useRef<HTMLDivElement>(null);
  const queryClient = useQueryClient();
  const [stageFilter, setStageFilter] = useState<number | null>(null);
  const [intakeFilter, setIntakeFilter] = useState<"all" | "true" | "false">(
    "all",
  );
  const [advanceMode, setAdvanceMode] = useState<"full" | "queued">("full");
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [simulatingId, setSimulatingId] = useState<string | null>(null);
  const [simNotice, setSimNotice] = useState<string>("");
  const [simError, setSimError] = useState<string>("");
  const [customOpen, setCustomOpen] = useState(false);
  const [customSourceType, setCustomSourceType] = useState("website");
  const [customSource, setCustomSource] = useState("waf-edge");
  const [customEntity, setCustomEntity] = useState("WEB-PRD-09");
  const [customMessage, setCustomMessage] = useState(
    "GET /api/v1/accounts?id=1 UNION SELECT password FROM users--",
  );
  const [liveSse, setLiveSse] = useState(false);

  const overview = useQuery({
    queryKey: ["workflow-overview"],
    queryFn: fetchWorkflowOverview,
    refetchInterval: 10000,
  });

  const appsQuery = useQuery({
    queryKey: ["applications"],
    queryFn: fetchApplications,
    refetchInterval: 30000,
  });

  const intake = useQuery({
    queryKey: ["ingest-events", intakeFilter],
    queryFn: () => fetchIngestEvents({ limit: 25, promoted: intakeFilter }),
    refetchInterval: 10000,
  });

  const visibleCases = (overview.data?.cases ?? []).filter(
    (c) => stageFilter === null || c.workflowStage.step === stageFilter,
  );
  const activeCaseId =
    selectedCaseId &&
    (overview.data?.cases ?? []).some((c) => c.id === selectedCaseId)
      ? selectedCaseId
      : (visibleCases[0]?.id ?? overview.data?.cases[0]?.id ?? null);

  const caseWf = useQuery({
    queryKey: ["case-workflow", activeCaseId],
    queryFn: () => fetchCaseWorkflow(activeCaseId!),
    enabled: Boolean(activeCaseId),
    refetchInterval: liveSse ? false : 8000,
  });

  const refetchCaseWf = caseWf.refetch;
  const refetchOverview = overview.refetch;
  useEffect(() => {
    if (!activeCaseId) return;
    const channel = new EventSource(
      "/api" + casePath(activeCaseId) + "/stream",
    );
    const refresh = () => {
      void refetchCaseWf();
      void refetchOverview();
    };
    channel.onopen = () => setLiveSse(true);
    channel.onerror = () => {
      setLiveSse(false);
    };
    channel.addEventListener("update", refresh);
    return () => channel.close();
  }, [activeCaseId, refetchCaseWf, refetchOverview]);

  const hasOverview = Boolean(overview.data);
  useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el || prefersReducedMotion() || !hasOverview) return;
    const ctx = gsap.context(() => {
      gsap.from(".wf-global-node", {
        y: 8,
        autoAlpha: 0,
        duration: 0.26,
        stagger: 0.03,
        ease: "power2.out",
      });
    }, el);
    return () => ctx.revert();
  }, [hasOverview]);

  async function submitCustomTelemetry(e: FormEvent) {
    e.preventDefault();
    setSimulatingId("custom");
    setSimError("");
    setSimNotice("");
    try {
      const res = await simulateWorkflow(session.csrfToken, {
        scenario: "custom",
        advanceMode,
        customSourceType,
        customSource,
        customEntity,
        customMessage,
      });
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["workflow-overview"] }),
        queryClient.invalidateQueries({ queryKey: ["ingest-events"] }),
      ]);
      if (res.caseId) {
        setStageFilter(null);
        setSelectedCaseId(res.caseId);
        if (res.workflow) {
          queryClient.setQueryData(["case-workflow", res.caseId], res.workflow);
        }
        setSimNotice(`Promoted custom telemetry into case ${res.caseId}.`);
      } else {
        setIntakeFilter("false");
        setSimNotice(
          `Signal scored ${res.events[0]?.riskScore ?? 0}/100 (below ${overview.data?.threshold ?? 40} threshold) — recorded in suppressed telemetry feed.`,
        );
      }
    } catch (err) {
      setSimError(
        err instanceof Error
          ? err.message
          : "Custom telemetry submission failed.",
      );
    } finally {
      setSimulatingId(null);
    }
  }

  function handleWorkflowUpdated(next: CaseWorkflow) {
    queryClient.setQueryData(["case-workflow", next.case.id], next);
    void queryClient.invalidateQueries({ queryKey: ["workflow-overview"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
    void queryClient.invalidateQueries({ queryKey: ["queue"] });
    void queryClient.invalidateQueries({ queryKey: ["ciso"] });
  }

  return (
    <div ref={rootRef} className="wf-studio">
      <header className="wf-head">
        <div>
          <h1>Alert workflow &amp; remediation studio</h1>
          <p className="wf-head-sub">
            Trace every alert from raw telemetry ingestion and hybrid risk
            scoring through leased L1–L3 AI triage, Safe-AI verification gates,
            governed containment playbooks, and 100% autonomous verified
            closure.
          </p>
        </div>
        <div className="wf-head-actions">
          <span className={"feed " + (liveSse ? "online" : "")}>
            <Radio size={14} aria-hidden="true" />
            {liveSse ? "Live SSE stream" : "Auto-syncing"}
          </span>
          {overview.data && (
            <span className="wf-stage-pill" data-state="completed">
              MTTR: {formatDurationSec(overview.data.meanResolutionSeconds)}
            </span>
          )}
          <a href="#/ciso" className="download">
            <ShieldHalf size={14} aria-hidden="true" /> CISO posture
          </a>
        </div>
      </header>

      {overview.error && (
        <Notice error={overview.error} retry={() => void overview.refetch()} />
      )}

      {/* 0. Animated 4-Endpoint -> 8-Stage Topology Map */}
      {(() => {
        const byId = new Map(
          (appsQuery.data?.items ?? []).map((a) => [a.applicationId, a]),
        );
        const flowEndpoints = SUPPORTED_ENDPOINTS.map((def) => {
          const live = byId.get(def.id);
          return {
            id: def.id,
            name: live?.name || def.name,
            shortName: def.shortName,
            color: ENDPOINT_COLORS[def.id],
            ingestedEvents: live?.ingestedEvents ?? 0,
            openCases: live?.openCases ?? 0,
          };
        });
        const fallbackStages = [
          {
            step: 1,
            key: "ingest",
            label: "Ingest",
            count: 0,
            sub: "Telemetry intake",
          },
          {
            step: 2,
            key: "detect",
            label: "Detect",
            count: 0,
            sub: "Hybrid rules",
          },
          {
            step: 3,
            key: "correlate",
            label: "Correlate",
            count: 0,
            sub: "Case linking",
          },
          {
            step: 4,
            key: "investigate",
            label: "AI Triage",
            count: 0,
            sub: "L1–L3 worker",
          },
          {
            step: 5,
            key: "verify",
            label: "Verify Gate",
            count: 0,
            sub: "Safe-AI check",
          },
          {
            step: 6,
            key: "escalate",
            label: "Escalate",
            count: 0,
            sub: "Outbound dispatch",
          },
          {
            step: 7,
            key: "remediate",
            label: "Remediate",
            count: 0,
            sub: "Governed playbook",
          },
          {
            step: 8,
            key: "resolve",
            label: "Resolved",
            count: 0,
            sub: "Verified closure",
          },
        ];
        const flowStages = overview.data?.stages ?? fallbackStages;
        return (
          <WorkflowFlowDiagram
            endpoints={flowEndpoints}
            stages={flowStages}
            selectedStage={stageFilter}
            onSelectStage={(step) =>
              setStageFilter((cur) => (cur === step ? null : step))
            }
          />
        );
      })()}

      {/* 1. Global 8-Stage Pipeline Rail */}
      {overview.data && (
        <section aria-label="Tenant-wide 8-stage alert pipeline">
          <div className="wf-global-rail">
            {overview.data.stages.map((st) => (
              <button
                key={st.key}
                type="button"
                className="wf-global-node"
                aria-pressed={stageFilter === st.step}
                onClick={() =>
                  setStageFilter((cur) => (cur === st.step ? null : st.step))
                }
              >
                <span className="wf-global-step">Stage 0{st.step}</span>
                <span className="wf-global-label">{st.label}</span>
                <strong className="wf-global-count">
                  {st.count.toLocaleString("en-US")}
                </strong>
                <span className="wf-global-sub">{st.sub}</span>
              </button>
            ))}
          </div>
          {stageFilter !== null && (
            <div
              style={{
                marginTop: 8,
                display: "flex",
                alignItems: "center",
                gap: 10,
              }}
            >
              <small className="measured">
                Filtering active cases by Stage 0{stageFilter}
              </small>
              <button type="button" onClick={() => setStageFilter(null)}>
                Show all stages
              </button>
            </div>
          )}
        </section>
      )}

      {/* 2. Live Telemetry Ingestion */}
      {overview.data && (
        <section className="wf-sim-panel" aria-labelledby="wf-sim-heading">
          <div className="wf-sim-bar">
            <h2 id="wf-sim-heading">
              <Sparkles size={16} aria-hidden="true" /> Live telemetry ingestion
              &amp; pipeline controls
            </h2>
            {overview.data.canOperate ? (
              <div className="wf-sim-controls">
                <div
                  className="wf-mode-group"
                  role="group"
                  aria-label="Pipeline execution mode"
                >
                  <button
                    type="button"
                    aria-pressed={advanceMode === "full"}
                    onClick={() => setAdvanceMode("full")}
                  >
                    Auto-run AI &amp; verify stages
                  </button>
                  <button
                    type="button"
                    aria-pressed={advanceMode === "queued"}
                    onClick={() => setAdvanceMode("queued")}
                  >
                    Pause at Stage 3 (step manually)
                  </button>
                </div>
                <button type="button" onClick={() => setCustomOpen((v) => !v)}>
                  <Plus size={14} aria-hidden="true" />
                  {customOpen
                    ? "Hide custom log injector"
                    : "Inject custom raw log"}
                </button>
              </div>
            ) : (
              <small className="subtle">
                Read-only viewer session — simulation triggers require an
                analyst or administrative role.
              </small>
            )}
          </div>

          {simError && (
            <Notice error={new Error(simError)} retry={() => setSimError("")} />
          )}
          {simNotice && (
            <p
              role="status"
              className="subtle"
              style={{ margin: 0, color: "var(--color-ok)" }}
            >
              {redactSecrets(simNotice)}
            </p>
          )}

          {overview.data.canOperate && customOpen && (
            <form
              className="wf-custom-form"
              onSubmit={(e) => void submitCustomTelemetry(e)}
            >
              <div className="wf-field">
                <label htmlFor="wf-src-type">Source type</label>
                <select
                  id="wf-src-type"
                  value={customSourceType}
                  onChange={(e) => setCustomSourceType(e.target.value)}
                >
                  <option value="website">website</option>
                  <option value="server">server</option>
                  <option value="auth">auth</option>
                  <option value="cloud">cloud</option>
                  <option value="firewall">firewall</option>
                </select>
              </div>
              <div className="wf-field">
                <label htmlFor="wf-src-name">Sensor / source</label>
                <input
                  id="wf-src-name"
                  value={customSource}
                  onChange={(e) => setCustomSource(e.target.value)}
                />
              </div>
              <div className="wf-field">
                <label htmlFor="wf-src-entity">Target entity</label>
                <input
                  id="wf-src-entity"
                  value={customEntity}
                  onChange={(e) => setCustomEntity(e.target.value)}
                />
              </div>
              <div className="wf-field">
                <label htmlFor="wf-src-msg">
                  Raw telemetry message (auto-redacted &amp; scored)
                </label>
                <input
                  id="wf-src-msg"
                  value={customMessage}
                  onChange={(e) => setCustomMessage(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="primary"
                disabled={simulatingId !== null}
              >
                <Terminal size={14} aria-hidden="true" />
                Ingest &amp; score
              </button>
            </form>
          )}
        </section>
      )}

      {/* 3. Live Intake + Active Case Lifecycle Theater */}
      <div className="wf-split">
        <div className="wf-left-col">
          {/* Case Workflow Queue */}
          <section className="wf-card" aria-labelledby="wf-cases-heading">
            <div className="wf-card-head">
              <h2 id="wf-cases-heading">
                <FolderSearch size={16} aria-hidden="true" /> Cases in workflow
                ({visibleCases.length})
              </h2>
              <a href="#/cases" className="subtle">
                Full queue <ArrowRight size={12} aria-hidden="true" />
              </a>
            </div>
            {visibleCases.length ? (
              <ul className="wf-case-list">
                {visibleCases.map((c) => (
                  <li key={c.id}>
                    <button
                      type="button"
                      className="wf-case-btn"
                      aria-current={c.id === activeCaseId ? "true" : undefined}
                      onClick={() => setSelectedCaseId(c.id)}
                    >
                      <span className="wf-case-btn-top">
                        <Badge value={c.severity} />
                        <StagePill badge={c.workflowStage} />
                      </span>
                      <span className="wf-case-btn-title">
                        {redactSecrets(c.title)}
                      </span>
                      <span className="wf-case-btn-top">
                        <small className="mono">
                          {redactSecrets(c.entity ?? c.source)}
                        </small>
                        <small className="measured">
                          {date(c.updatedAt)} UTC
                        </small>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="empty">
                {stageFilter !== null
                  ? "No cases are currently at this workflow stage."
                  : "Ingest telemetry or wait for an incoming alert to trace a live case."}
              </p>
            )}
          </section>

          {/* Raw Telemetry Intake & Noise Filter */}
          <section className="wf-card" aria-labelledby="wf-intake-heading">
            <div className="wf-card-head">
              <h2 id="wf-intake-heading">
                <Activity size={16} aria-hidden="true" /> Telemetry intake &amp;
                noise filter
              </h2>
              <span className="measured">
                Gate {intake.data?.threshold ?? 40}/100
              </span>
            </div>
            <div
              className="wf-mode-group"
              role="group"
              aria-label="Filter ingested signals"
            >
              {(
                [
                  ["all", `All (${intake.data?.total ?? 0})`],
                  ["true", `Promoted (${intake.data?.promotedTotal ?? 0})`],
                  [
                    "false",
                    `Suppressed (${intake.data?.suppressedTotal ?? 0})`,
                  ],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={intakeFilter === key}
                  onClick={() => setIntakeFilter(key)}
                >
                  {label}
                </button>
              ))}
            </div>

            {intake.data?.items.length ? (
              <ul className="wf-intake-list">
                {intake.data.items.map((ev) => (
                  <li
                    key={ev.id}
                    className="wf-intake-item"
                    data-promoted={ev.promoted ? "true" : "false"}
                  >
                    <div className="wf-intake-top">
                      <span className="mono">
                        {ev.sourceType} · {redactSecrets(ev.entity)}
                      </span>
                      {ev.promoted && ev.caseId ? (
                        <button
                          type="button"
                          className="wf-cite-btn"
                          onClick={() => setSelectedCaseId(ev.caseId)}
                        >
                          Promoted → {ev.caseId}
                        </button>
                      ) : (
                        <span className="badge low">Suppressed noise</span>
                      )}
                    </div>
                    <p className="wf-intake-msg">{redactSecrets(ev.message)}</p>
                    <div className="wf-score-row">
                      <div className="wf-score-track" aria-hidden="true">
                        <span
                          className="wf-score-fill"
                          data-promoted={ev.promoted ? "true" : "false"}
                          style={{ width: `${Math.min(100, ev.riskScore)}%` }}
                        />
                        <span
                          className="wf-score-thresh"
                          style={{
                            left: `${Math.min(100, intake.data?.threshold ?? 40)}%`,
                          }}
                        />
                      </div>
                      <span className="mono">
                        {ev.riskScore}/100
                        {ev.matchedRules.length
                          ? ` · ${ev.matchedRules.join(", ")}`
                          : ""}
                      </span>
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="empty">
                No ingested telemetry matching this filter yet.
              </p>
            )}
          </section>
        </div>

        {/* Right Column: Selected Case 8-Stage Execution & Remediation */}
        <div className="wf-right-col">
          {!activeCaseId ? (
            <section className="wf-card">
              <h2>
                Select an active case or ingest telemetry to inspect its
                end-to-end workflow
              </h2>
              <p className="subtle">
                Select a case from the queue or inject raw telemetry to trace
                hybrid risk scoring, correlation, L1–L3 AI investigation,
                Safe-AI verification gates, outbound notifications, and governed
                remediation.
              </p>
            </section>
          ) : caseWf.error ? (
            <Notice error={caseWf.error} retry={() => void caseWf.refetch()} />
          ) : !caseWf.data ? (
            <div
              className="skeleton skeleton-chart"
              role="status"
              aria-label="Loading case workflow"
            />
          ) : (
            <div>
              <div className="wf-card" style={{ marginBottom: 16 }}>
                <div className="wf-card-head">
                  <div>
                    <small className="mono">{caseWf.data.case.id}</small>
                    <h2 style={{ marginTop: 2 }}>
                      {redactSecrets(caseWf.data.case.title)}
                    </h2>
                  </div>
                  <div
                    style={{ display: "flex", gap: 8, alignItems: "center" }}
                  >
                    <Badge value={caseWf.data.case.severity} />
                    <Badge value={caseWf.data.case.status} />
                  </div>
                </div>
              </div>
              <LifecycleStepper workflow={caseWf.data} />
              <CaseWorkflowInspector
                key={caseWf.data.case.id}
                workflow={caseWf.data}
                csrf={session.csrfToken}
                userEmail={session.user.email}
                onUpdated={handleWorkflowUpdated}
                onOpenEvidence={(evId) => {
                  location.hash =
                    casePath(caseWf.data.case.id) +
                    "?evidence=" +
                    encodeURIComponent(evId);
                }}
                showDossierLink={true}
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
