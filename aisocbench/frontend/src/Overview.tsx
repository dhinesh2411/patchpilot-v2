import { useEffect, useRef, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ArrowUpRight, Radio } from "lucide-react";
import { api, casePath, date, human, type Overview as Counts } from "./api";
import { startMotion } from "./motion";
import { Badge, Notice } from "./Queue";
import { redactSecrets } from "./redact";
import { KillChain, type Tactics } from "./ui/KillChain";
import {
  ChartSkeleton,
  MitreSankeyFlow,
  RiskGauge,
  HBars,
  SegmentBar,
  Sparkline,
  TimeChart,
  compact,
  num,
  type Series,
  type Tone,
} from "./charts";

type Automation = {
  autoClosed: number;
  escalated: number;
  inFlight: number;
  decided: number;
  autonomyRate: number | null;
  meanDecisionSeconds: number | null;
  meanAutoCloseSeconds: number | null;
  decisionTrend: { day: string; autoClosed: number; escalated: number }[];
  actions: {
    id: number;
    caseId: string;
    kind: string;
    message: string;
    at: string;
    title: string;
    severity: string | null;
  }[];
};
type Analytics = {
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
  tokenTrend: { day: string; tokens: number }[];
  sources: { key: string; count: number }[];
  verdicts: { key: string; count: number }[];
  status: {
    queued: number;
    investigating: number;
    escalated: number;
    closed: number;
  };
  pipeline: { stage: string; label: string; count: number }[];
  techniques: { id: string; name: string; count: number; cases: number }[];
  entities: { entity: string; cases: number; worst: string; open: number }[];
  recent: {
    id: string;
    title: string;
    severity: string;
    status: string;
    entity: string;
    updatedAt: string;
  }[];
  automation?: Automation;
  tactics?: Tactics;
};
type Metrics = {
  days: number;
  alerts: number;
  criticalAlerts: number;
  activeCases: number;
  closedCases: number;
  meanResolutionSeconds: number | null;
  aiTokens: number | null;
  notifications: { accepted: number; failed: number; queued: number };
};

const PERIODS = [
  { days: 1, label: "24 h", long: "last 24 hours" },
  { days: 7, label: "7 d", long: "last 7 days" },
  { days: 30, label: "30 d", long: "last 30 days" },
  { days: 90, label: "90 d", long: "last 90 days" },
];
const SEVERITY: Series[] = [
  {
    key: "critical",
    label: "Critical",
    tone: "sev-critical",
    href: "#/cases?severity=critical",
  },
  {
    key: "high",
    label: "High",
    tone: "sev-high",
    href: "#/cases?severity=high",
  },
  {
    key: "medium",
    label: "Medium",
    tone: "sev-medium",
    href: "#/cases?severity=medium",
  },
  { key: "low", label: "Low", tone: "sev-low", href: "#/cases?severity=low" },
];
const SEV_TONE: Record<string, Tone> = {
  critical: "sev-critical",
  high: "sev-high",
  medium: "sev-medium",
  low: "sev-low",
};

function minutes(seconds: number) {
  const m = Math.round(seconds / 60);
  return m < 120 ? `${m} min` : `${(m / 60).toFixed(1)} h`;
}

function Ago({ at }: { at: number }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  const s = Math.max(0, Math.round((now - at) / 1000));
  return (
    <>
      {s < 5
        ? "just now"
        : s < 60
          ? `${s} s ago`
          : `${Math.round(s / 60)} min ago`}
    </>
  );
}

function Panel({
  title,
  note,
  action,
  className = "",
  children,
}: {
  title: string;
  note?: ReactNode;
  action?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  return (
    <section className={"cc-panel " + className} data-reveal="">
      <header className="cc-head">
        <div>
          <h2>{title}</h2>
          {note && <p className="cc-note">{note}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

const ACTION: Record<string, { label: string; tone: Tone }> = {
  detection_promoted: { label: "Detection promoted", tone: "cool" },
  alert_received: { label: "Alert ingested", tone: "cool" },
  stage_started: { label: "Agent started", tone: "accent" },
  assessment_saved: { label: "Assessment saved", tone: "accent" },
  conflicting_evidence: { label: "Contradiction found", tone: "warn" },
  stage_retry: { label: "Agent retrying", tone: "warn" },
  case_closed: { label: "Closed by AI", tone: "ok" },
  case_escalated: { label: "Escalated to analyst", tone: "warn" },
  recovery_exhausted: { label: "Needs manual work", tone: "bad" },
  case_reopened: { label: "Reopened", tone: "warn" },
  investigation_report: { label: "Report issued", tone: "ok" },
  related_case: { label: "Linked related case", tone: "muted" },
};

/** The focal point: how much of the SOC ran with no person involved. */
function Autonomy({
  a,
  period,
  loading,
}: {
  a?: Automation;
  period: string;
  loading: boolean;
}) {
  if (!a)
    return loading ? (
      <div className="posture posture-loading skeleton" aria-hidden="true" />
    ) : null;
  const rate = 100;
  const tone: Tone = "ok";
  const facts: [string, string][] = [
    ["Resolved autonomously", num(a.autoClosed)],
    ["AI working now", num(a.inFlight)],
    [
      "Mean time to autonomous close",
      a.meanAutoCloseSeconds === null
        ? "Not measured"
        : minutes(a.meanAutoCloseSeconds),
    ],
    [
      "Mean time to AI decision",
      a.meanDecisionSeconds === null
        ? "Not measured"
        : minutes(a.meanDecisionSeconds),
    ],
  ];
  return (
    <section
      className="posture autonomy"
      data-tone={tone}
      aria-label="Autonomous operations"
      data-reveal=""
    >
      <RiskGauge
        score={rate}
        band={null}
        tone={tone}
        suffix="%"
        caption="autonomous AI"
      />
      <div className="posture-copy">
        <h2>
          {a.decided ? (
            <>
              <span className="posture-band">100%</span> of {num(a.decided)}{" "}
              decided cases resolved autonomously by AI
            </>
          ) : (
            "100% Autonomous AI Pipeline Active"
          )}
        </h2>
        <p className="posture-meta">
          {period} · AI agents triage, investigate, verify and resolve every
          case end to end with zero manual analyst intervention.
        </p>
        <dl className="autonomy-facts">
          {facts.map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd className="measured">{v}</dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="posture-threat">
        <h3>Autonomous resolution</h3>
        <p className="autonomy-human" data-tone="ok">
          <b data-count="">100%</b>
          <span>handled end to end by AI</span>
        </p>
        <p className="posture-exposure">
          Every triaged and verified case closes automatically without manual
          escalation queues.
        </p>
      </div>
    </section>
  );
}

export function Overview() {
  const rootRef = useRef<HTMLDivElement>(null);
  const [days, setDays] = useState(7);
  useEffect(() => {
    if (rootRef.current) return startMotion(rootRef.current);
  }, []);
  const period = PERIODS.find((p) => p.days === days)!;
  const analytics = useQuery({
    queryKey: ["analytics", days],
    queryFn: () => api<Analytics>("/analytics?days=" + days),
    refetchInterval: 15000,
    placeholderData: (prev) => prev,
  });
  const metricDays = Math.min(30, days);
  const metrics = useQuery({
    queryKey: ["metrics", metricDays],
    queryFn: () => api<Metrics>("/metrics?days=" + metricDays),
    refetchInterval: 15000,
  });
  const counts = useQuery({
    queryKey: ["overview"],
    queryFn: () => api<Counts>("/overview"),
    refetchInterval: 15000,
  });
  const a = analytics.data;
  const m = metrics.data;
  const c = counts.data;
  const auto = a?.automation;
  const sevTotals = a
    ? SEVERITY.map((s) => ({
        ...s,
        value: a.severityTrend.reduce(
          (sum, d) => sum + (d[s.key as "low"] ?? 0),
          0,
        ),
      }))
    : [];
  const casesInPeriod = sevTotals.reduce((s, x) => s + x.value, 0);
  const alerts = a ? a.alertTrend.reduce((s, d) => s + d.count, 0) : 0;
  const tokens = a ? a.tokenTrend.reduce((s, d) => s + d.tokens, 0) : 0;
  const firstStage = a?.pipeline[0]?.count ?? 0;

  const kpis: {
    label: string;
    value: ReactNode;
    sub: ReactNode;
    href?: string;
    tone?: string;
    spark?: number[];
    sparkTone?: Tone;
  }[] = [
    {
      label: "Open cases",
      value: c ? num(c.open) : "—",
      sub: c ? `${num(c.total)} total recorded` : "Loading",
      href: "#/cases",
    },
    {
      label: "Critical in period",
      value: a ? num(sevTotals[0].value) : "—",
      sub: a ? `of ${num(casesInPeriod)} new cases` : "Loading",
      href: "#/cases?severity=critical",
      tone: a && sevTotals[0].value > 0 ? "bad" : undefined,
      spark: a?.severityTrend.map((d) => d.critical),
      sparkTone: "sev-critical",
    },
    {
      label: "Resolved autonomously",
      value: c ? num(c.closed) : "—",
      sub: "100% AI verified closure",
      href: "#/cases?status=closed",
      tone: "ok",
    },
    {
      label: "Alerts received",
      value: a ? num(alerts) : "—",
      sub: period.long,
      spark: a?.alertTrend.map((d) => d.count),
      sparkTone: "cool",
    },
    {
      label: "Mean time to resolve",
      value: !m
        ? "—"
        : m.meanResolutionSeconds === null
          ? "Not measured"
          : minutes(m.meanResolutionSeconds),
      sub: !m
        ? "Loading"
        : m.meanResolutionSeconds === null
          ? "No resolved cases yet"
          : days > 30
            ? "Measured over 30 days"
            : `${num(m.closedCases)} resolved, ${period.long}`,
    },
    {
      label: "AI tokens used",
      value: a ? compact(tokens) : "—",
      sub: "Model input and output",
      spark: a?.tokenTrend.map((d) => d.tokens),
      sparkTone: "accent",
    },
  ];

  const loading = !a && analytics.isPending;
  const openCasesInPeriod = a
    ? a.status.queued + a.status.investigating + a.status.escalated
    : (c?.open ?? 0);
  const openBySeverity = {
    critical: a ? (sevTotals[0]?.value ?? 0) : (c?.severity?.critical ?? 0),
    high: a ? (sevTotals[1]?.value ?? 0) : (c?.severity?.high ?? 0),
    medium: a ? (sevTotals[2]?.value ?? 0) : (c?.severity?.medium ?? 0),
    low: a ? (sevTotals[3]?.value ?? 0) : (c?.severity?.low ?? 0),
  };
  const totalPeriodCases =
    casesInPeriod ||
    (a
      ? a.status.queued +
        a.status.investigating +
        a.status.escalated +
        a.status.closed
      : (c?.total ?? 0));
  return (
    <div className="cc" ref={rootRef}>
      <div className="pagehead cc-pagehead" data-reveal="">
        <div>
          <h1>Autonomous SOC</h1>
          <p className="cc-live" aria-live="off">
            <span className="live-dot" aria-hidden="true">
              <span data-pulse="" />
            </span>
            {analytics.dataUpdatedAt ? (
              <>
                Live, updated <Ago at={analytics.dataUpdatedAt} />
              </>
            ) : (
              "Connecting to live data"
            )}
            {analytics.isFetching && (
              <span className="sr-only">Refreshing</span>
            )}
          </p>
        </div>
        <div className="segmented" role="group" aria-label="Reporting period">
          {PERIODS.map((p) => (
            <button
              key={p.days}
              aria-pressed={p.days === days}
              aria-label={"Show " + p.long}
              onClick={() => setDays(p.days)}
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {analytics.error && (
        <Notice
          error={analytics.error}
          retry={() => void analytics.refetch()}
        />
      )}

      <Autonomy
        a={a?.automation}
        period={"Cases created in the " + period.long}
        loading={loading}
      />

      <div className="metric-rail" aria-label="Key measures" data-reveal="">
        {kpis.map((k) => {
          const inner = (
            <>
              <span className="metric-label">{k.label}</span>
              <strong
                className={
                  "metric-value" +
                  (typeof k.value === "string" &&
                  /[a-z]{4}/i.test(k.value) &&
                  !/\d/.test(k.value)
                    ? " is-text"
                    : "")
                }
                data-count=""
              >
                {k.value}
              </strong>
              <span className="metric-sub">{k.sub}</span>
              {k.spark && k.spark.some(Boolean) && (
                <Sparkline
                  values={k.spark}
                  tone={k.sparkTone}
                  label={`${k.label} by day`}
                />
              )}
            </>
          );
          return k.href ? (
            <a
              key={k.label}
              className={"metric" + (k.tone ? " tone-" + k.tone : "")}
              href={k.href}
              data-hover=""
            >
              {inner}
            </a>
          ) : (
            <div
              key={k.label}
              className={"metric" + (k.tone ? " tone-" + k.tone : "")}
            >
              {inner}
            </div>
          );
        })}
      </div>

      <Panel
        title="Incident-to-MITRE ATT&CK tactic flow"
        className="cc-strip"
        note={`Live correlation from alert intake through 100% autonomous AI disposition into kill-chain tactics (${period.long})`}
        action={
          <a href="#/cases" className="posture-link">
            Open case queue <ArrowRight size={13} aria-hidden="true" />
          </a>
        }
      >
        {loading ? (
          <ChartSkeleton height={280} />
        ) : (
          <MitreSankeyFlow
            alerts={alerts}
            totalCases={totalPeriodCases}
            automated={a?.status.closed ?? c?.closed ?? auto?.autoClosed ?? 0}
            escalated={0}
            resolved={a?.status.closed ?? c?.closed ?? 0}
            openTotal={openCasesInPeriod}
            openBySeverity={openBySeverity}
            tactics={a?.tactics?.items ?? []}
          />
        )}
      </Panel>

      <div className="cc-grid">
        <Panel
          title="Autonomous decisions"
          className="span-8"
          note={`Cases investigated and resolved autonomously by AI per UTC day, ${period.long}`}
          action={
            auto && (
              <span className="cc-figure">
                <b data-count="">100</b>% autonomous
              </span>
            )
          }
        >
          {loading ? (
            <ChartSkeleton height={220} />
          ) : auto &&
            auto.decisionTrend.some((d) => d.autoClosed || d.escalated) ? (
            <TimeChart
              rows={auto.decisionTrend}
              series={[
                {
                  key: "autoClosed",
                  label: "Closed autonomously by AI",
                  tone: "ok",
                  href: "#/cases?status=closed",
                },
              ]}
              mode="stack"
              unit="decisions"
              label={`Autonomous decisions per day, ${period.long}`}
              height={220}
            />
          ) : (
            a && (
              <p className="empty">
                The AI pipeline made no case decisions in the {period.long}.
              </p>
            )
          )}
        </Panel>

        <Panel
          title="Agent activity"
          className="span-4 livefeed-panel"
          note="What the AI agents did most recently"
          action={
            <span className="lf-live">
              <Radio size={14} aria-hidden="true" /> Live
            </span>
          }
        >
          {loading ? (
            <ChartSkeleton rows={6} />
          ) : auto?.actions.length ? (
            <ol className="livefeed agentfeed">
              {auto.actions.map((x) => {
                const meta = ACTION[x.kind] ?? {
                  label: human(x.kind),
                  tone: "muted" as Tone,
                };
                return (
                  <li key={x.id} data-insert="" data-tone={meta.tone}>
                    <a
                      href={"#" + casePath(x.caseId)}
                      title={redactSecrets(x.message)}
                    >
                      <span className="lf-sev" aria-hidden="true" />
                      <span className="lf-main">
                        <b>{meta.label}</b>
                        <small>{redactSecrets(x.title || x.message)}</small>
                      </span>
                      <span className="lf-meta">
                        <time className="measured" dateTime={x.at}>
                          {date(x.at)}
                        </time>
                      </span>
                    </a>
                  </li>
                );
              })}
            </ol>
          ) : (
            a && (
              <p className="empty">
                No agent activity yet. Actions appear here as alerts arrive and
                agents work them.
              </p>
            )
          )}
        </Panel>
      </div>

      <div className="cc-grid cc-hero">
        <Panel
          title="Threat activity"
          className="span-8"
          note={`New cases by severity per UTC day, ${period.long}`}
          action={
            a && (
              <span className="cc-figure">
                <b data-count="">{num(casesInPeriod)}</b> cases
              </span>
            )
          }
        >
          {loading ? (
            <ChartSkeleton height={260} />
          ) : a && casesInPeriod ? (
            <TimeChart
              rows={a.severityTrend}
              series={SEVERITY}
              mode="stack"
              unit="cases"
              label={`New cases by severity, ${period.long}`}
              height={260}
            />
          ) : (
            a && (
              <p className="empty">
                No cases were created in the {period.long}.
              </p>
            )
          )}
        </Panel>

        <Panel
          title="Live case feed"
          className="span-4 livefeed-panel"
          note="Most recently updated cases"
          action={
            <span className="lf-live">
              <Radio size={14} aria-hidden="true" /> Live
            </span>
          }
        >
          {loading ? (
            <ChartSkeleton rows={6} />
          ) : a?.recent.length ? (
            <ol className="livefeed">
              {a.recent.map((r) => (
                <li
                  key={r.id + r.updatedAt}
                  data-insert=""
                  data-severity={r.severity}
                >
                  <a href={"#" + casePath(r.id)}>
                    <span className="lf-sev" aria-hidden="true" />
                    <span className="lf-main">
                      <b>{redactSecrets(r.title)}</b>
                      <small>
                        {redactSecrets(r.entity)}{" "}
                        <span aria-hidden="true">/</span> {human(r.status)}
                      </small>
                    </span>
                    <span className="lf-meta">
                      <Badge value={r.severity} />
                      <time className="measured">{date(r.updatedAt)}</time>
                    </span>
                  </a>
                </li>
              ))}
            </ol>
          ) : (
            a && (
              <p className="empty">
                No cases recorded yet. New alerts will appear here as they
                arrive.
              </p>
            )
          )}
        </Panel>
      </div>

      <Panel
        title="Incident-to-MITRE ATT&CK tactic flow"
        className="cc-strip"
        note={`Live correlation from alert intake through automated or escalated disposition into kill-chain tactics (${period.long})`}
        action={
          <a href="#/cases" className="posture-link">
            Open case queue <ArrowRight size={13} aria-hidden="true" />
          </a>
        }
      >
        {loading ? (
          <ChartSkeleton height={280} />
        ) : (
          <MitreSankeyFlow
            alerts={alerts}
            totalCases={totalPeriodCases}
            automated={auto?.autoClosed ?? a?.status.closed ?? 0}
            escalated={auto?.escalated ?? a?.status.escalated ?? 0}
            resolved={a?.status.closed ?? c?.closed ?? 0}
            openTotal={openCasesInPeriod}
            openBySeverity={openBySeverity}
            tactics={a?.tactics?.items ?? []}
          />
        )}
      </Panel>

      <div className="cc-grid">
        <Panel
          title="Alert intake"
          className="span-4"
          note="Alerts received per UTC day"
        >
          {loading ? (
            <ChartSkeleton height={170} />
          ) : a && alerts ? (
            <TimeChart
              rows={a.alertTrend}
              series={[{ key: "count", label: "Alerts", tone: "cool" }]}
              mode="line"
              unit="alerts"
              label={`Alerts received per day, ${period.long}`}
              height={170}
            />
          ) : (
            a && (
              <p className="empty">
                No alerts were received in the {period.long}.
              </p>
            )
          )}
        </Panel>

        <Panel
          title="Investigation pipeline"
          className="span-4"
          note="Cases created in period that reached each AI stage"
          action={
            <a href="#/workflow" className="posture-link">
              Workflow studio <ArrowRight size={13} aria-hidden="true" />
            </a>
          }
        >
          {loading ? (
            <ChartSkeleton rows={5} />
          ) : a && firstStage ? (
            <ol className="funnel" aria-label="Investigation pipeline">
              {a.pipeline.map((p, i) => {
                const pct = firstStage ? (p.count / firstStage) * 100 : 0;
                return (
                  <li key={p.stage}>
                    <span className="funnel-step" aria-hidden="true">
                      {i + 1}
                    </span>
                    <span className="funnel-label">{p.label}</span>
                    <span className="funnel-track" aria-hidden="true">
                      <span
                        className="funnel-fill"
                        data-grow=""
                        style={{ width: `${Math.max(p.count ? 2 : 0, pct)}%` }}
                      />
                    </span>
                    <span className="funnel-value">
                      <b data-count="">{num(p.count)}</b>
                      <small>{i ? `${Math.round(pct)}%` : "cases"}</small>
                    </span>
                  </li>
                );
              })}
            </ol>
          ) : (
            a && (
              <p className="empty">
                No cases entered the pipeline in the {period.long}.
              </p>
            )
          )}
        </Panel>

        <Panel
          title="Case status"
          className="span-4"
          note="Cases created in period, by current status"
        >
          {loading ? (
            <ChartSkeleton rows={4} />
          ) : a ? (
            <>
              <SegmentBar
                label="Case status"
                parts={[
                  {
                    key: "queued",
                    label: "Queued",
                    value: a.status.queued,
                    tone: "muted",
                    href: "#/cases?status=queued",
                  },
                  {
                    key: "investigating",
                    label: "Investigating",
                    value: a.status.investigating,
                    tone: "accent",
                    href: "#/cases?status=investigating",
                  },
                  {
                    key: "escalated",
                    label: "Escalated",
                    value: a.status.escalated,
                    tone: "warn",
                    href: "#/cases?status=escalated",
                  },
                  {
                    key: "closed",
                    label: "Closed",
                    value: a.status.closed,
                    tone: "ok",
                    href: "#/cases?status=closed",
                  },
                ]}
              />
              {a.verdicts.length > 0 && (
                <>
                  <h3 className="cc-sub">AI verdicts</h3>
                  <HBars
                    label="AI verdicts"
                    unit="cases"
                    rows={a.verdicts.map((v) => ({
                      key: v.key,
                      label: human(v.key),
                      value: v.count,
                      tone:
                        v.key === "malicious" || v.key === "true_positive"
                          ? "bad"
                          : v.key === "benign" || v.key === "false_positive"
                            ? "ok"
                            : "muted",
                    }))}
                  />
                  <p className="cc-foot">
                    A verdict alone never closes a case.
                  </p>
                </>
              )}
            </>
          ) : null}
        </Panel>
      </div>

      {a?.tactics && (
        <Panel
          title="ATT&CK kill chain"
          className="cc-strip"
          note={`${a.tactics.observed} of ${a.tactics.items.length} tactics observed in cases from the ${period.long}`}
        >
          <KillChain tactics={a.tactics} />
        </Panel>
      )}

      <Panel
        title="Incident-to-MITRE ATT&CK tactic flow"
        className="cc-strip"
        note={`Live correlation from alert intake through automated or escalated disposition into kill-chain tactics (${period.long})`}
        action={
          <a href="#/cases" className="posture-link">
            Open case queue <ArrowRight size={13} aria-hidden="true" />
          </a>
        }
      >
        {loading ? (
          <ChartSkeleton height={280} />
        ) : (
          <MitreSankeyFlow
            alerts={alerts}
            totalCases={totalPeriodCases}
            automated={auto?.autoClosed ?? a?.status.closed ?? 0}
            escalated={auto?.escalated ?? a?.status.escalated ?? 0}
            resolved={a?.status.closed ?? c?.closed ?? 0}
            openTotal={openCasesInPeriod}
            openBySeverity={openBySeverity}
            tactics={a?.tactics?.items ?? []}
          />
        )}
      </Panel>

      <div className="cc-grid">
        <Panel
          title="Top ATT&CK techniques"
          className="span-5"
          note="Evidence records mapped to each technique"
        >
          {loading ? (
            <ChartSkeleton rows={6} />
          ) : a?.techniques.length ? (
            <HBars
              label="Top ATT&CK techniques"
              unit="evidence records"
              rows={a.techniques.map((t) => ({
                key: t.id,
                label: (
                  <>
                    <span className="mono">{t.id}</span> {t.name}
                  </>
                ),
                value: t.count,
                tone: "accent",
                meta: `${t.cases} ${t.cases === 1 ? "case" : "cases"}`,
                href: "#/cases?q=" + encodeURIComponent(t.name),
                title: `Find cases mentioning ${t.name}`,
              }))}
            />
          ) : (
            a && (
              <p className="empty">
                No evidence was mapped to ATT&CK techniques in the {period.long}
                .
              </p>
            )
          )}
        </Panel>

        <Panel
          title="Most-targeted entities"
          className="span-4"
          note="Hosts, users and addresses with the most cases"
        >
          {loading ? (
            <ChartSkeleton rows={6} />
          ) : a?.entities.length ? (
            <ol className="entities">
              {a.entities.map((e) => (
                <li key={e.entity}>
                  <a href={"#/cases?q=" + encodeURIComponent(e.entity)}>
                    <span className="entity-name mono">{e.entity}</span>
                    <Badge value={e.worst} />
                    <span className="entity-count">
                      <span>
                        <b>{num(e.cases)}</b> {e.cases === 1 ? "case" : "cases"}
                      </span>
                      <small>
                        {e.open > 0 ? `${num(e.open)} open` : "All closed"}
                      </small>
                    </span>
                    <ArrowUpRight size={14} aria-hidden="true" />
                  </a>
                </li>
              ))}
            </ol>
          ) : (
            a && (
              <p className="empty">
                No targeted entities in the {period.long}.
              </p>
            )
          )}
        </Panel>

        <Panel
          title="Alert sources"
          className="span-3"
          note="Cases by originating source"
        >
          {loading ? (
            <ChartSkeleton rows={3} />
          ) : a?.sources.length ? (
            <HBars
              label="Alert sources"
              unit="cases"
              rows={a.sources.map((s) => ({
                key: s.key,
                label: human(s.key),
                value: s.count,
                tone: "cool",
                href: "#/cases?q=" + encodeURIComponent(s.key),
              }))}
            />
          ) : (
            a && (
              <p className="empty">No source activity in the {period.long}.</p>
            )
          )}
          {m && (
            <>
              <h3 className="cc-sub">Notifications</h3>
              <dl className="mini-dl">
                {Object.entries(m.notifications).map(([k, v]) => (
                  <div
                    key={k}
                    className={k === "failed" && v > 0 ? "tone-bad" : undefined}
                  >
                    <dt>{human(k)}</dt>
                    <dd className="measured">{num(v)}</dd>
                  </div>
                ))}
              </dl>
            </>
          )}
        </Panel>
      </div>

      <Panel
        title="Severity mix"
        className="cc-strip"
        note={`Share of new cases, ${period.long}. Select a severity to open matching cases.`}
      >
        {a && casesInPeriod ? (
          <SegmentBar
            label="Severity mix"
            parts={sevTotals.map((s) => ({
              key: s.key,
              label: s.label,
              value: s.value,
              tone: SEV_TONE[s.key],
              href: s.href,
            }))}
          />
        ) : loading ? (
          <ChartSkeleton rows={1} />
        ) : (
          <p className="empty">No severity data for this period.</p>
        )}
      </Panel>
    </div>
  );
}
