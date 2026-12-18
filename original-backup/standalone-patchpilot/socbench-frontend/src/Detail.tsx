import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Download,
  FileCheck2,
  FileText,
  GitBranch,
  Network,
  Radio,
  ShieldCheck,
  SquareActivity,
  Wrench,
  X,
} from "lucide-react";
import {
  api,
  casePath,
  date,
  fetchCaseWorkflow,
  fetchInvestigationReport,
  HttpError,
  human,
  levels,
  type CaseWorkflow,
  type Investigation,
  type Session,
} from "./api";
import { CaseScoreArc, HBars, StepAreaTimeline, type Tone } from "./charts";
import { InvestigationReport } from "./InvestigationReport";
import { slideIn, startMotion } from "./motion";
import { Provenance } from "./Provenance";
import { Badge, Notice } from "./Queue";
import { redactSecrets } from "./Research";
import { CaseWorkflowInspector, LifecycleStepper } from "./WorkflowWorkbench";

function drawerMotion(el: HTMLElement | null) {
  if (el) return slideIn(el, "right");
}

function formatDurationMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return "Pending";
  const sec = Math.round(ms / 1000);
  if (sec < 60) return `${sec} s`;
  const min = Math.round(sec / 60);
  if (min < 120) return `${min} min`;
  return `${(min / 60).toFixed(1)} h`;
}

const SEV_BASE_SCORE: Record<string, number> = {
  critical: 92,
  high: 76,
  medium: 54,
  low: 28,
};

const SEV_TONE_MAP: Record<string, Tone> = {
  critical: "sev-critical",
  high: "sev-high",
  medium: "sev-medium",
  low: "sev-low",
};

const tabs = [
  "Full report",
  "Overview",
  "Workflow & remediation",
  "Evidence",
  "Timeline",
  "Reports",
] as const;
type Tab = (typeof tabs)[number];

function safeHttpUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:"
      ? parsed.toString()
      : null;
  } catch {
    return null;
  }
}

export function Detail({
  id,
  session,
  params,
}: {
  id: string;
  session?: Session;
  params?: URLSearchParams;
}) {
  const rootRef = useRef<HTMLDivElement>(null);
  const queryClient = useQueryClient();
  const [chosen, setTab] = useState<Tab | null>(null),
    [live, setLive] = useState(false),
    [selectedStep, setSelectedStep] = useState<number | null>(null),
    [inspectedEvidenceId, setInspectedEvidenceId] = useState<string | null>(
      null,
    );
  useEffect(() => {
    if (rootRef.current) return startMotion(rootRef.current);
  }, []);
  useEffect(() => {
    if (!inspectedEvidenceId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setInspectedEvidenceId(null);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [inspectedEvidenceId]);
  const path = casePath(id);
  const report = useQuery({
    queryKey: ["investigation-report", id],
    queryFn: () => fetchInvestigationReport(id),
    retry: (n, e) => !(e instanceof HttpError && e.status === 404) && n < 2,
    refetchInterval: (q) => (q.state.data ? false : 15000),
  });
  const workflow = useQuery({
    queryKey: ["case-workflow", id],
    queryFn: () => fetchCaseWorkflow(id),
    refetchInterval: live ? false : 8000,
  });
  const hasReport = Boolean(report.data);
  const evidenceParam = params?.get("evidence") ?? "";
  const defaultTab: Tab = evidenceParam
    ? "Evidence"
    : params?.get("tab") === "workflow"
      ? "Workflow & remediation"
      : hasReport
        ? "Full report"
        : "Overview";
  const tab: Tab = chosen ?? defaultTab;
  const { data, error, isPending, refetch } = useQuery({
    queryKey: ["case", id],
    queryFn: () => api<Investigation>(path),
    refetchInterval: live ? false : 8000,
  });

  const refetchWorkflow = workflow.refetch;
  const refetchReport = report.refetch;
  useEffect(() => {
    const channel = new EventSource("/api" + path + "/stream");
    const update = () => {
      void refetch();
      void refetchWorkflow();
      void refetchReport();
    };
    channel.onopen = () => setLive(true);
    channel.onerror = () => {
      setLive(false);
      update();
    };
    channel.addEventListener("update", update);
    return () => channel.close();
  }, [path, refetch, refetchWorkflow, refetchReport]);

  useEffect(() => {
    if (!evidenceParam || !data) return;
    requestAnimationFrame(() =>
      document
        .getElementById("record-" + evidenceParam)
        ?.scrollIntoView({ block: "center" }),
    );
  }, [evidenceParam, data]);

  if (isPending) return <p role="status">Loading investigation…</p>;
  if (error)
    return (
      <>
        <a href="#/cases">Case queue</a>
        <Notice error={error} retry={() => void refetch()} />
      </>
    );

  const c = data.case;
  const recommendations = [
    ...(data.defenseRecommendations ?? data.recommendations ?? []),
  ].sort((a, b) => {
    const ai = levels.indexOf((a.priority ?? "").toLowerCase());
    const bi = levels.indexOf((b.priority ?? "").toLowerCase());
    return (ai === -1 ? levels.length : ai) - (bi === -1 ? levels.length : bi);
  });

  // Derive Incident Telemetry Strip values purely from /api/cases/{id} and /api/cases/{id}/workflow
  const wf = workflow.data;
  const sevKey = (c.severity ?? "").toLowerCase();
  const riskScore =
    wf?.detection?.maxRiskScore && wf.detection.maxRiskScore > 0
      ? wf.detection.maxRiskScore
      : (SEV_BASE_SCORE[sevKey] ?? 50);
  const completedStages = wf?.aiPipeline?.stages ?? [];
  const latestConf = [...completedStages]
    .reverse()
    .find((s) => typeof s.confidence === "number")?.confidence;
  const confidenceText =
    typeof latestConf === "number"
      ? `${Math.round(latestConf * 100)}%`
      : "Pending";

  // Evidence breakdown by kind (fallback to source)
  const kindMap = new Map<string, number>();
  for (const e of data.evidence) {
    const k = e.kind || e.source || "signal";
    kindMap.set(k, (kindMap.get(k) ?? 0) + 1);
  }
  const evidenceBreakdown = [...kindMap.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 4)
    .map(([k, count], i) => ({
      key: k,
      label: human(k),
      value: count,
      tone: (i === 0 ? "accent" : i === 1 ? "cool" : "muted") as Tone,
    }));

  // Chronological step-area timeline from evidence + timeline timestamps
  const rawStamps = [
    ...data.evidence.map((e) => ({ at: e.observedAt, label: e.source })),
    ...data.timeline.map((t) => ({ at: t.createdAt, label: t.event })),
  ]
    .filter((item) => item.at && !Number.isNaN(Date.parse(item.at)))
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  const stepTimelinePoints = rawStamps.map((item, idx) => ({
    at: item.at,
    label: item.label,
    value: idx + 1,
  }));

  // SLA & response timing
  const createdMs = Date.parse(c.createdAt);
  const sortedTimeline = [...data.timeline]
    .filter((t) => !Number.isNaN(Date.parse(t.createdAt)))
    .sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  const triageEvent =
    sortedTimeline.find((t) =>
      /triage|assess|stage|investigat|escalat|closed/i.test(t.event),
    ) ?? sortedTimeline[0];
  const aiStageAt = wf?.stages.find((s) => s.key === "investigate" && s.at)?.at;
  const firstTriageMs = triageEvent
    ? Date.parse(triageEvent.createdAt)
    : aiStageAt
      ? Date.parse(aiStageAt)
      : NaN;
  const timeToTriage =
    Number.isFinite(createdMs) && Number.isFinite(firstTriageMs)
      ? formatDurationMs(Math.max(0, firstTriageMs - createdMs))
      : "Pending";

  const closedMs = c.closedAt ? Date.parse(c.closedAt) : NaN;
  const timeToResolution =
    wf?.closure?.resolutionSeconds != null
      ? formatDurationMs(wf.closure.resolutionSeconds * 1000)
      : Number.isFinite(createdMs) && Number.isFinite(closedMs)
        ? formatDurationMs(Math.max(0, closedMs - createdMs))
        : "In progress";

  const inspectedIndex = inspectedEvidenceId
    ? data.evidence.findIndex((e) => e.id === inspectedEvidenceId)
    : -1;
  const inspectedEvidence =
    inspectedIndex >= 0 ? data.evidence[inspectedIndex] : null;
  const inspectedTechniques = inspectedEvidence
    ? data.techniques.filter((t) => t.evidenceId === inspectedEvidence.id)
    : [];

  function handleWorkflowUpdated(next: CaseWorkflow) {
    queryClient.setQueryData(["case-workflow", id], next);
    void refetch();
    void report.refetch();
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
    void queryClient.invalidateQueries({ queryKey: ["queue"] });
    void queryClient.invalidateQueries({ queryKey: ["workflow-overview"] });
  }

  return (
    <div ref={rootRef}>
      <header className="dossier-head">
        <div className="dossier-top">
          <a href="#/cases" className="back">
            <ArrowLeft size={14} />
            Investigations
          </a>
          <div className="headtools">
            <a className="download" href="#/workflow">
              <GitBranch size={14} aria-hidden="true" />
              Workflow studio
            </a>
            <span className={"feed " + (live ? "online" : "")}>
              <Radio size={14} />
              {live ? "Live updates" : "Periodic updates"}
            </span>
            <a
              className="download"
              href={"/api" + path + "/report.pdf"}
              download
            >
              <Download size={15} />
              Case PDF
            </a>
          </div>
        </div>
        <h1>{redactSecrets(c.title)}</h1>
        <div className="dossier-meta">
          <span className="measured">{c.id}</span>
          <Badge value={c.severity} />
          <Badge value={c.status} />
          <span className="subtle measured">
            <Clock3 size={14} />
            Opened {date(c.createdAt)} UTC
          </span>
        </div>
      </header>

      {workflow.data && (
        <LifecycleStepper
          workflow={workflow.data}
          selectedStep={selectedStep}
          onSelectStep={(step) => {
            setSelectedStep(step);
            setTab("Workflow & remediation");
          }}
        />
      )}

      <nav aria-label="Investigation sections" className="tabs">
        {tabs
          .filter((t) => t !== "Full report" || hasReport)
          .map((t) => (
            <button
              key={t}
              aria-current={t === tab ? "page" : undefined}
              onClick={() => setTab(t)}
            >
              {t === "Full report" && <FileText size={14} aria-hidden />}
              {t === "Workflow & remediation" && (
                <Wrench size={14} aria-hidden />
              )}
              {t}
              {t !== "Overview" &&
                t !== "Full report" &&
                t !== "Workflow & remediation" && (
                  <small className="measured">
                    {t === "Evidence"
                      ? data.evidence.length
                      : t === "Timeline"
                        ? data.timeline.length
                        : data.reports.length}
                  </small>
                )}
              {t === "Workflow & remediation" && workflow.data && (
                <small className="measured">
                  {workflow.data.remediation.completedCount}/
                  {Math.max(
                    workflow.data.remediation.completedCount,
                    recommendations.length,
                  )}
                </small>
              )}
            </button>
          ))}
      </nav>
      {tab === "Full report" && report.data ? (
        <InvestigationReport
          report={report.data}
          onEvidence={(e) => {
            setTab("Evidence");
            requestAnimationFrame(() =>
              document
                .getElementById("record-" + e)
                ?.scrollIntoView({ block: "center" }),
            );
          }}
        />
      ) : tab === "Workflow & remediation" ? (
        workflow.error ? (
          <Notice
            error={workflow.error}
            retry={() => void workflow.refetch()}
          />
        ) : !workflow.data ? (
          <p role="status">Loading alert workflow…</p>
        ) : (
          <CaseWorkflowInspector
            workflow={workflow.data}
            csrf={session?.csrfToken ?? ""}
            userEmail={session?.user.email ?? ""}
            onUpdated={handleWorkflowUpdated}
            onOpenEvidence={(evId) => {
              setTab("Evidence");
              requestAnimationFrame(() =>
                document
                  .getElementById("record-" + evId)
                  ?.scrollIntoView({ block: "center" }),
              );
            }}
          />
        )
      ) : (
        <div className="detailgrid">
          <div className="maincol">
            {tab === "Overview" && (
              <>
                <div
                  className="detail-telemetry-strip"
                  aria-label="Incident telemetry"
                >
                  <section className="detail-tel-card" data-reveal="">
                    <div className="detail-tel-head">
                      <span className="detail-tel-eyebrow">Score</span>
                      <Badge value={c.severity} />
                    </div>
                    <CaseScoreArc
                      score={riskScore}
                      label="Case score"
                      subtitle={`${human(c.severity)} · ${human(c.verdict)}`}
                      tone={SEV_TONE_MAP[sevKey] ?? "accent"}
                      breakdown={[
                        {
                          label: "Severity",
                          value: human(c.severity),
                          tone: SEV_TONE_MAP[sevKey],
                        },
                        {
                          label: "Detection risk",
                          value:
                            wf?.detection?.maxRiskScore != null
                              ? `${wf.detection.maxRiskScore}/100`
                              : "Baseline",
                        },
                        {
                          label: "AI confidence",
                          value: confidenceText,
                          tone: "cool",
                        },
                        {
                          label: "Signals",
                          value:
                            wf?.correlation?.signalCount ??
                            data.evidence.length,
                        },
                      ]}
                    />
                  </section>

                  <section className="detail-tel-card" data-reveal="">
                    <div className="detail-tel-head">
                      <span className="detail-tel-eyebrow">
                        Alerts &amp; evidence breakdown
                      </span>
                      <span className="measured">
                        {data.evidence.length} records
                      </span>
                    </div>
                    {evidenceBreakdown.length > 0 ? (
                      <HBars
                        label="Evidence breakdown by kind"
                        unit="records"
                        rows={evidenceBreakdown}
                      />
                    ) : (
                      <p className="empty">No evidence recorded yet.</p>
                    )}
                    <StepAreaTimeline
                      points={stepTimelinePoints}
                      label="Cumulative evidence and timeline activity"
                      tone="cool"
                    />
                  </section>

                  <section className="detail-tel-card" data-reveal="">
                    <div className="detail-tel-head">
                      <span className="detail-tel-eyebrow">
                        SLA &amp; response timing
                      </span>
                      <Clock3 size={14} aria-hidden="true" />
                    </div>
                    <div className="detail-sla-grid">
                      <div className="detail-sla-metric">
                        <span>Time to first triage</span>
                        <strong className="measured">{timeToTriage}</strong>
                      </div>
                      <div className="detail-sla-metric">
                        <span>Time to resolution</span>
                        <strong className="measured">{timeToResolution}</strong>
                      </div>
                    </div>
                    <dl className="detail-sla-meta">
                      <div>
                        <dt>Opened</dt>
                        <dd className="measured">{date(c.createdAt)} UTC</dd>
                      </div>
                      <div>
                        <dt>Techniques</dt>
                        <dd className="measured">{data.techniques.length}</dd>
                      </div>
                      <div>
                        <dt>Timeline events</dt>
                        <dd className="measured">{data.timeline.length}</dd>
                      </div>
                    </dl>
                  </section>
                </div>

                {hasReport && (
                  <button
                    className="report-callout"
                    onClick={() => setTab("Full report")}
                  >
                    <FileText size={18} aria-hidden />
                    <span>
                      <strong>Full investigation report is ready</strong>
                      <small>
                        Bottom line, action plan, timeline, ATT&amp;CK mapping
                        and indicators in one view.
                      </small>
                    </span>
                  </button>
                )}
                <section className="panel decision">
                  <div className="sectiontitle">
                    <ShieldCheck size={17} />
                    <h2>Decision record</h2>
                  </div>
                  <h3 className="verdict-title">{human(c.verdict)}</h3>
                  <p>
                    {c.summary
                      ? redactSecrets(c.summary)
                      : "An evidence-backed assessment has not yet been recorded."}
                  </p>
                  {c.closedAt && (
                    <small className="measured">
                      Closed {date(c.closedAt)} UTC
                    </small>
                  )}
                </section>
                <section className="panel" aria-label="Defense recommendations">
                  <div className="sectiontitle">
                    <ShieldCheck size={17} />
                    <h2>Defense recommendations &amp; remediation</h2>
                  </div>
                  <p className="subtle">
                    Recommendations-only preview — open Workflow &amp;
                    remediation for governed playbook approval and blast-radius
                    verification.
                  </p>
                  {recommendations.map((rec) => (
                    <article className="record" key={rec.id}>
                      <div className="recordhead">
                        <Badge value={rec.priority || "medium"} />
                        <small>{human(rec.category)}</small>
                        {rec.highImpactContainment && (
                          <span className="badge critical">
                            High-impact containment
                          </span>
                        )}
                      </div>
                      <h3>{human(rec.actionType)}</h3>
                      <p className="mono">{redactSecrets(rec.target)}</p>
                      <p>{redactSecrets(rec.rationale)}</p>
                    </article>
                  ))}
                  <button
                    type="button"
                    className="primary"
                    onClick={() => setTab("Workflow & remediation")}
                  >
                    <Wrench size={14} aria-hidden="true" />
                    Open governed remediation &amp; workflow
                  </button>
                </section>
                <section className="panel">
                  <div className="sectiontitle">
                    <SquareActivity size={17} />
                    <h2>Recent activity</h2>
                  </div>
                  <Timeline timeline={data.timeline.slice(-4)} />
                </section>
                <Provenance
                  data={data}
                  evidence={(evId) => {
                    setTab("Evidence");
                    requestAnimationFrame(() =>
                      document
                        .getElementById("record-" + evId)
                        ?.scrollIntoView({ block: "center" }),
                    );
                  }}
                  report={(repId) => {
                    setTab("Reports");
                    requestAnimationFrame(() =>
                      document
                        .getElementById("report-" + repId)
                        ?.scrollIntoView({ block: "center" }),
                    );
                  }}
                />
              </>
            )}
            {tab === "Timeline" && (
              <section className="panel">
                <h2>Investigation timeline</h2>
                <Timeline timeline={data.timeline} />
              </section>
            )}
            {tab === "Evidence" && (
              <section className="panel">
                <h2>Evidence explorer</h2>
                {!data.evidence.length ? (
                  <p className="empty">No evidence has been collected.</p>
                ) : (
                  data.evidence.map((e) => (
                    <article
                      key={e.id}
                      className="record"
                      id={"record-" + e.id}
                    >
                      <div className="recordhead">
                        <span className="mono">{e.id}</span>
                        <Badge value={e.kind} />
                      </div>
                      <h3>{redactSecrets(e.source)}</h3>
                      <p>{redactSecrets(e.summary)}</p>
                      <div className="evidence-foot">
                        <small className="measured">
                          {date(e.observedAt)} UTC
                        </small>
                        <button
                          type="button"
                          className="inspect-causality-btn"
                          onClick={() => setInspectedEvidenceId(e.id)}
                        >
                          <Activity size={13} aria-hidden="true" />
                          Inspect causality
                        </button>
                      </div>
                    </article>
                  ))
                )}
              </section>
            )}
            {tab === "Reports" && (
              <section className="panel">
                <h2>Investigation reports</h2>
                {!data.reports.length ? (
                  <p className="empty">
                    Reports appear when the investigation records its findings.
                  </p>
                ) : (
                  data.reports.map((r) => (
                    <article
                      className="record"
                      key={r.id}
                      id={"report-" + r.id}
                    >
                      <div className="recordhead">
                        <small>{human(r.kind)}</small>
                        <a
                          className="download"
                          href={
                            "/api" +
                            path +
                            "/reports/" +
                            encodeURIComponent(r.id) +
                            ".pdf"
                          }
                          download
                        >
                          <Download size={15} />
                          PDF
                        </a>
                      </div>
                      <h3>{redactSecrets(r.title)}</h3>
                      <p>{redactSecrets(r.summary)}</p>
                      <div className="refs">
                        {r.evidenceIds.map((e) => (
                          <button
                            key={e}
                            onClick={() => {
                              setTab("Evidence");
                              requestAnimationFrame(() =>
                                document
                                  .getElementById("record-" + e)
                                  ?.scrollIntoView({ block: "center" }),
                              );
                            }}
                          >
                            {e}
                          </button>
                        ))}
                      </div>
                      <small className="measured">
                        {date(r.createdAt)} UTC
                      </small>
                    </article>
                  ))
                )}
              </section>
            )}
          </div>
          <aside className="inspector-rail">
            <div className="panels">
              <section className="panel-cell">
                <div className="sectiontitle">
                  <Network size={16} />
                  <h2>Case context</h2>
                </div>
                <dl>
                  {[
                    [
                      "Affected entity",
                      c.entity ? redactSecrets(c.entity) : "",
                    ],
                    ["Alert source", c.source ? redactSecrets(c.source) : ""],
                    ["Verdict", human(c.verdict)],
                    [
                      "Assigned owner",
                      data.assignedTo
                        ? redactSecrets(data.assignedTo)
                        : "Unassigned",
                    ],
                    ["Last updated", date(c.updatedAt) + " UTC"],
                  ].map(([k, v]) => (
                    <div key={k}>
                      <dt>{k}</dt>
                      <dd className="measured">{v || "Unspecified"}</dd>
                    </div>
                  ))}
                </dl>
              </section>
              {data.techniques?.length > 0 && (
                <section className="panel-cell">
                  <h2>MITRE ATT&amp;CK</h2>
                  {data.techniques.map((t) => {
                    const href = safeHttpUrl(t.url);
                    return (
                      <article className="record" key={t.id + t.evidenceId}>
                        {href ? (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            {t.id} · {t.name}
                          </a>
                        ) : (
                          <span>
                            {t.id} · {t.name}
                          </span>
                        )}
                        <div className="refs">
                          <button
                            aria-label={"Open source evidence " + t.evidenceId}
                            onClick={() => {
                              setTab("Evidence");
                              requestAnimationFrame(() =>
                                document
                                  .getElementById("record-" + t.evidenceId)
                                  ?.scrollIntoView({ block: "center" }),
                              );
                            }}
                          >
                            {t.evidenceId}
                          </button>
                        </div>
                      </article>
                    );
                  })}
                </section>
              )}
              <section className="panel-cell">
                <div className="sectiontitle">
                  <FileCheck2 size={16} />
                  <h2>Case artifacts</h2>
                </div>
                <div className="artifacts">
                  <button onClick={() => setTab("Evidence")}>
                    Evidence records
                    <b className="measured">{data.evidence.length}</b>
                  </button>
                  <button onClick={() => setTab("Reports")}>
                    Saved reports
                    <b className="measured">{data.reports.length}</b>
                  </button>
                  <button onClick={() => setTab("Workflow & remediation")}>
                    Remediation actions
                    <b className="measured">{data.remediations?.length ?? 0}</b>
                  </button>
                </div>
              </section>
            </div>
          </aside>
        </div>
      )}

      {inspectedEvidence &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="causality-scrim"
            role="presentation"
            onClick={(ev) => {
              if (ev.target === ev.currentTarget) setInspectedEvidenceId(null);
            }}
          >
            <aside
              ref={drawerMotion}
              className="causality-drawer"
              role="dialog"
              aria-modal="true"
              aria-label={`Causality inspector for ${inspectedEvidence.id}`}
            >
              <header className="causality-head">
                <div>
                  <span className="detail-tel-eyebrow">
                    Evidence causality inspector
                  </span>
                  <h2>{redactSecrets(inspectedEvidence.source)}</h2>
                  <div className="dossier-meta">
                    <span className="mono">{inspectedEvidence.id}</span>
                    <Badge value={inspectedEvidence.kind} />
                  </div>
                </div>
                <button
                  type="button"
                  className="causality-close"
                  aria-label="Close causality drawer"
                  onClick={() => setInspectedEvidenceId(null)}
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </header>

              <div className="causality-body">
                <section className="causality-block" data-stagger="">
                  <h3>Entity &amp; observation</h3>
                  <dl>
                    <div>
                      <dt>Entity / host</dt>
                      <dd className="measured">
                        {c.entity ? redactSecrets(c.entity) : "Unspecified"}
                      </dd>
                    </div>
                    <div>
                      <dt>Source</dt>
                      <dd className="measured">
                        {redactSecrets(inspectedEvidence.source)}
                      </dd>
                    </div>
                    <div>
                      <dt>Observed</dt>
                      <dd className="measured">
                        {date(inspectedEvidence.observedAt)} UTC
                      </dd>
                    </div>
                  </dl>
                  <p>{redactSecrets(inspectedEvidence.summary)}</p>
                </section>

                <section className="causality-block" data-stagger="">
                  <h3>MITRE ATT&amp;CK &amp; rule context</h3>
                  {inspectedTechniques.length > 0 ? (
                    <div className="causality-tags">
                      {inspectedTechniques.map((t) => {
                        const href = safeHttpUrl(t.url);
                        return href ? (
                          <a
                            key={t.id}
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="causality-tag"
                          >
                            <span className="mono">{t.id}</span>
                            <span>{t.name}</span>
                          </a>
                        ) : (
                          <span key={t.id} className="causality-tag">
                            <span className="mono">{t.id}</span>
                            <span>{t.name}</span>
                          </span>
                        );
                      })}
                    </div>
                  ) : data.techniques.length > 0 ? (
                    <div className="causality-tags">
                      {data.techniques.slice(0, 4).map((t) => (
                        <span
                          key={t.id + t.evidenceId}
                          className="causality-tag"
                        >
                          <span className="mono">{t.id}</span>
                          <span>{t.name}</span>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="subtle">
                      No MITRE ATT&amp;CK technique directly tagged on this
                      record.
                    </p>
                  )}
                  {wf?.detection?.matchedRules &&
                    wf.detection.matchedRules.length > 0 && (
                      <div className="causality-tags">
                        {wf.detection.matchedRules.map((rule) => (
                          <span key={rule.id} className="badge">
                            Rule {rule.id} (w={rule.weight})
                          </span>
                        ))}
                      </div>
                    )}
                </section>

                <section className="causality-block" data-stagger="">
                  <h3>Causality &amp; timeline chain</h3>
                  {sortedTimeline.length > 0 ? (
                    <ol className="timeline">
                      {sortedTimeline.map((t) => (
                        <li key={t.id}>
                          <div className="timeline-meta">
                            <span className="measured">
                              {date(t.createdAt)} UTC
                            </span>
                            {t.actor && (
                              <span className="timeline-actor">
                                {redactSecrets(t.actor)}
                              </span>
                            )}
                          </div>
                          <h3>{human(t.event)}</h3>
                          <p>{redactSecrets(t.summary)}</p>
                        </li>
                      ))}
                    </ol>
                  ) : (
                    <p className="subtle">No timeline events recorded yet.</p>
                  )}
                </section>
              </div>

              <footer className="causality-foot">
                <div className="headtools">
                  <button
                    type="button"
                    disabled={inspectedIndex <= 0}
                    onClick={() =>
                      inspectedIndex > 0 &&
                      setInspectedEvidenceId(
                        data.evidence[inspectedIndex - 1].id,
                      )
                    }
                  >
                    <ChevronLeft size={14} aria-hidden="true" />
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={
                      inspectedIndex < 0 ||
                      inspectedIndex >= data.evidence.length - 1
                    }
                    onClick={() =>
                      inspectedIndex >= 0 &&
                      inspectedIndex < data.evidence.length - 1 &&
                      setInspectedEvidenceId(
                        data.evidence[inspectedIndex + 1].id,
                      )
                    }
                  >
                    Next
                    <ChevronRight size={14} aria-hidden="true" />
                  </button>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    const targetId = inspectedEvidence.id;
                    setInspectedEvidenceId(null);
                    setTab("Evidence");
                    requestAnimationFrame(() =>
                      document
                        .getElementById("record-" + targetId)
                        ?.scrollIntoView({ block: "center" }),
                    );
                  }}
                >
                  Focus in main DOM
                </button>
              </footer>
            </aside>
          </div>,
          document.body,
        )}
    </div>
  );
}

function Timeline({ timeline }: { timeline: Investigation["timeline"] }) {
  return !timeline.length ? (
    <p className="empty">No activity recorded yet.</p>
  ) : (
    <ol className="timeline">
      {timeline.map((t) => (
        <li key={t.id}>
          <div className="timeline-meta">
            <span className="measured">{date(t.createdAt)} UTC</span>
            {t.actor && (
              <span className="timeline-actor">{redactSecrets(t.actor)}</span>
            )}
          </div>
          <h3>{human(t.event)}</h3>
          <p>{redactSecrets(t.summary)}</p>
        </li>
      ))}
    </ol>
  );
}
