import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, date, human, casePath } from "./api";
import { CaseScoreArc, HBars, type Tone } from "./charts";
import { startMotion } from "./motion";
import {
  Bot,
  Download,
  FileText,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Notice } from "./Queue";
import "./report.css";
import { redactSecrets } from "./Research";
type Ops = {
  collectors: {
    source: string;
    lastSuccess: string | null;
    lastError: string | null;
    failures: number;
    nextPoll: string | null;
  }[];
  work: { stage: string; jobs: number; earliestDue: string | null }[];
  models: {
    model: string;
    stage: string;
    runs: number;
    inputTokens: number | null;
    outputTokens: number | null;
  }[];
  deliveries: { channel: string; state: string; count: number }[];
};
export function Operations() {
  const rootRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (rootRef.current) return startMotion(rootRef.current);
  }, []);
  const { data, error, refetch } = useQuery({
    queryKey: ["operations"],
    queryFn: () => api<Ops>("/operations"),
    refetchInterval: 15000,
  });
  const fmt = (n: number | null | undefined) =>
    n === null || n === undefined ? "—" : n.toLocaleString("en-US");
  const runs = data?.models.reduce((s, m) => s + m.runs, 0) ?? 0;
  const tokenOf = (m: Ops["models"][number]) =>
    (m.inputTokens ?? 0) + (m.outputTokens ?? 0);
  const tokens = data?.models.reduce((s, m) => s + tokenOf(m), 0) ?? 0;
  const peakTokens = Math.max(1, ...(data?.models.map(tokenOf) ?? [0]));
  const healthy = data?.collectors.filter((c) => !c.failures).length ?? 0;
  const totalCollectors = data?.collectors.length ?? 0;
  const collectorFailures =
    data?.collectors.reduce((s, c) => s + c.failures, 0) ?? 0;
  const collectorHealthPct = totalCollectors
    ? Math.round((healthy / totalCollectors) * 100)
    : null;
  const stageThroughputRows = (data?.models ?? []).map((m, idx) => ({
    key: `${m.stage}-${m.model}-${idx}`,
    label: `${human(m.stage)} · ${redactSecrets(m.model)}`,
    value: tokenOf(m) || m.runs,
    meta: `${fmt(m.runs)} ${m.runs === 1 ? "run" : "runs"}`,
    tone: (idx === 0 ? "accent" : idx === 1 ? "cool" : "ok") as Tone,
  }));
  const collectorBarRows = (data?.collectors ?? []).map((c) => ({
    key: c.source,
    label: c.source,
    value: c.failures,
    meta: c.lastSuccess ? `ok ${date(c.lastSuccess)}` : "no poll yet",
    tone: (c.failures > 0 ? "bad" : "ok") as Tone,
  }));
  const jobs = data?.work.reduce((s, w) => s + w.jobs, 0) ?? 0;
  const failed =
    data?.deliveries
      .filter((d) => d.state === "failed")
      .reduce((s, d) => s + d.count, 0) ?? 0;
  return (
    <div ref={rootRef}>
      <div className="pagehead">
        <div>
          <h1>Operations monitor</h1>
          <p className="page-sub">
            Collectors, AI agent execution, queued work and notification
            delivery for this tenant. Refreshes every 15 seconds.
          </p>
        </div>
      </div>
      {error ? (
        <Notice error={error} retry={() => void refetch()} />
      ) : !data ? (
        <div
          className="skeleton skeleton-chart"
          role="status"
          aria-label="Loading operational status"
        />
      ) : (
        <>
          <div
            className="metric-rail ops-rail"
            aria-label="Operational summary"
          >
            {[
              {
                label: "Healthy collectors",
                value: data.collectors.length
                  ? `${healthy} / ${data.collectors.length}`
                  : "None",
                sub: data.collectors.length
                  ? "No consecutive failures"
                  : "No collector activity",
                tone:
                  data.collectors.length && healthy < data.collectors.length
                    ? "bad"
                    : "",
              },
              {
                label: "AI agent runs",
                value: fmt(runs),
                sub: "Recorded model executions",
                tone: "",
              },
              {
                label: "Tokens processed",
                value: fmt(tokens),
                sub: "Model input and output",
                tone: "",
              },
              {
                label: "Queued jobs",
                value: fmt(jobs),
                sub: jobs ? "Waiting for a worker lease" : "Queue is clear",
                tone: jobs ? "warn" : "",
              },
              {
                label: "Failed deliveries",
                value: fmt(failed),
                sub: "Slack, Teams, email, webhook",
                tone: failed ? "bad" : "",
              },
            ].map((k) => (
              <div
                key={k.label}
                className={"metric" + (k.tone ? " tone-" + k.tone : "")}
              >
                <span className="metric-label">{k.label}</span>
                <strong className="metric-value" data-count="">
                  {k.value}
                </strong>
                <span className="metric-sub">{k.sub}</span>
              </div>
            ))}
          </div>

          <div className="ops-viz-grid">
            <section
              className="panel ops-health-card"
              aria-label="Collector health ring"
              data-reveal=""
            >
              <h2>Collector health</h2>
              <CaseScoreArc
                score={collectorHealthPct}
                label="Healthy"
                suffix="%"
                subtitle={
                  totalCollectors
                    ? `${healthy} of ${totalCollectors} active`
                    : "No collectors registered"
                }
                tone={
                  collectorHealthPct === null
                    ? "muted"
                    : collectorHealthPct === 100
                      ? "ok"
                      : collectorHealthPct >= 50
                        ? "warn"
                        : "bad"
                }
                breakdown={[
                  {
                    label: "Healthy sources",
                    value: fmt(healthy),
                    tone: "ok",
                  },
                  {
                    label: "Consecutive failures",
                    value: fmt(collectorFailures),
                    tone: collectorFailures > 0 ? "bad" : "muted",
                  },
                  {
                    label: "Pending jobs",
                    value: fmt(jobs),
                    tone: jobs > 0 ? "warn" : "muted",
                  },
                ]}
              />
            </section>

            <section
              className="panel ops-throughput-card"
              aria-label="Stage and collector throughput"
              data-reveal=""
            >
              <h2>Stage &amp; collector throughput</h2>
              {stageThroughputRows.length > 0 ? (
                <HBars
                  label="AI stage token throughput"
                  unit="tokens"
                  rows={stageThroughputRows}
                />
              ) : collectorBarRows.length > 0 ? (
                <HBars
                  label="Collector failure counts"
                  unit="failures"
                  rows={collectorBarRows}
                />
              ) : (
                <p className="empty">
                  Throughput bars populate as collectors poll and AI stages
                  execute.
                </p>
              )}
            </section>
          </div>

          <section className="panel">
            <h2>Alert collectors</h2>
            {data.collectors.length ? (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Last success (UTC)</th>
                      <th>Failures</th>
                      <th>Latest error</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.collectors.map((c) => (
                      <tr key={c.source}>
                        <td>{c.source}</td>
                        <td>{date(c.lastSuccess)}</td>
                        <td>{c.failures}</td>
                        <td>
                          {c.lastError ? redactSecrets(c.lastError) : "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="empty">No collector activity in this tenant.</p>
            )}
          </section>
          <section className="panel">
            <h2>Agent execution</h2>
            {data.models.length ? (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      {[
                        "Stage",
                        "Model",
                        "Runs",
                        "Input tokens",
                        "Output tokens",
                      ].map((l, i) => (
                        <th key={l} className={i > 1 ? "num" : undefined}>
                          {l}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {data.models.map((m) => (
                      <tr key={m.stage + m.model}>
                        <td>
                          <span className="ops-stage">
                            <Bot size={14} aria-hidden="true" />
                            {human(m.stage)}
                          </span>
                        </td>
                        <td className="mono">{redactSecrets(m.model)}</td>
                        <td className="num">{fmt(m.runs)}</td>
                        <td className="num">
                          <span className="ops-tokens">
                            {fmt(m.inputTokens)}
                            <span className="ops-bar" aria-hidden="true">
                              <span
                                data-grow=""
                                style={{
                                  width: `${(tokenOf(m) / peakTokens) * 100}%`,
                                }}
                              />
                            </span>
                          </span>
                        </td>
                        <td className="num">{fmt(m.outputTokens)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="empty">
                Model executions appear after a worker records usage.
              </p>
            )}
          </section>
          <div className="detailgrid">
            <section className="panel">
              <h2>Pending work</h2>
              {data.work.length ? (
                data.work.map((w) => (
                  <article className="record" key={w.stage}>
                    <h3>{human(w.stage)}</h3>
                    <p>
                      {w.jobs} jobs · Earliest due {date(w.earliestDue)} UTC
                    </p>
                  </article>
                ))
              ) : (
                <p className="empty">No pending work.</p>
              )}
            </section>
            <section className="panel">
              <h2>Notification delivery</h2>
              {data.deliveries.length ? (
                data.deliveries.map((d) => (
                  <article className="record" key={d.channel + d.state}>
                    <h3>{d.channel}</h3>
                    <p>
                      {human(d.state)} · {d.count}
                    </p>
                  </article>
                ))
              ) : (
                <p className="empty">No deliveries recorded.</p>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
type Saved = {
  id: string;
  caseId: string;
  caseTitle: string;
  kind: string;
  title: string;
  summary: string;
  evidenceIds: string[];
  createdAt: string;
};
const REPORT_KINDS = [
  { key: "", label: "All reports" },
  { key: "investigation", label: "Full investigation reports" },
  { key: "triage", label: "L1 triage" },
  { key: "deep", label: "L2 deep" },
  { key: "advanced", label: "L3 advanced" },
] as const;
const OUTCOME_LINE =
  /^Outcome: (closed verified|escalated|recovery exhausted) · severity (\w+) · verdict (\w+)/;
function reportFacts(r: Saved) {
  const [first, ...rest] = r.summary.split("\n");
  const m = OUTCOME_LINE.exec(first ?? "");
  if (!m)
    return { outcome: null, severity: null, verdict: null, text: r.summary };
  return {
    outcome: m[1].replace(" ", "_"),
    severity: m[2],
    verdict: m[3],
    text: rest.join(" "),
  };
}
const OUTCOME_TEXT: Record<string, string> = {
  closed_verified: "Closed after verification",
  escalated: "Escalated for analyst review",
  recovery_exhausted: "Automated analysis incomplete",
};
export function Reports() {
  const [q, setQ] = useState(""),
    [search, setSearch] = useState(""),
    [kind, setKind] = useState(""),
    [offset, setOffset] = useState(0);
  const result = useQuery({
    queryKey: ["reports", q, kind, offset],
    queryFn: () =>
      api<{ items: Saved[]; total: number }>(
        "/reports?" +
          new URLSearchParams({ q, kind, offset: String(offset), limit: "20" }),
      ),
  });
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Report library</h1>
          <p className="subtle">
            Every automated investigation ends in a full report. Open one to see
            the bottom line, action plan, timeline and indicators.
          </p>
        </div>
      </div>
      <section className="panel">
        <div className="queuehead">
          <h2>Case reports</h2>
          <small>{result.data?.total ?? "—"} matching</small>
        </div>
        <form
          className="tools"
          onSubmit={(e) => {
            e.preventDefault();
            setOffset(0);
            setQ(search.trim());
          }}
        >
          <input
            type="search"
            aria-label="Search reports"
            placeholder="Search by title, host or finding"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <button>Search</button>
        </form>
        <div className="rl-filters" role="group" aria-label="Report type">
          {REPORT_KINDS.map((k) => (
            <button
              key={k.key}
              aria-pressed={kind === k.key}
              onClick={() => {
                setKind(k.key);
                setOffset(0);
              }}
            >
              {k.label}
            </button>
          ))}
        </div>
        {result.error ? (
          <Notice error={result.error} retry={() => void result.refetch()} />
        ) : !result.data ? (
          <div
            className="ir-loading"
            role="status"
            aria-label="Loading reports"
          >
            <span />
            <span />
            <span />
          </div>
        ) : result.data.items.length ? (
          <ul className="rl-list">
            {result.data.items.map((r) => {
              const full = r.kind === "investigation";
              const f = reportFacts(r);
              const Icon = full
                ? f.outcome === "closed_verified"
                  ? ShieldCheck
                  : ShieldAlert
                : Bot;
              const pdf = full
                ? "/api" + casePath(r.caseId) + "/investigation-report.pdf"
                : "/api" +
                  casePath(r.caseId) +
                  "/reports/" +
                  encodeURIComponent(r.id) +
                  ".pdf";
              return (
                <li
                  key={r.caseId + r.id}
                  className="rl-card"
                  data-outcome={f.outcome ?? (full ? "report" : "stage")}
                  data-reveal
                >
                  <span className="rl-icon" aria-hidden>
                    <Icon size={18} />
                  </span>
                  <div>
                    <h3>
                      <a
                        href={"#" + casePath(r.caseId)}
                        title={redactSecrets(r.title)}
                      >
                        {redactSecrets(r.caseTitle)}
                      </a>
                    </h3>
                    <div className="rl-meta">
                      <span>
                        {full
                          ? "Full investigation report"
                          : human(r.kind) + " stage report"}
                      </span>
                      {f.outcome && (
                        <span className="rl-outcome">
                          {OUTCOME_TEXT[f.outcome] ?? human(f.outcome)}
                        </span>
                      )}
                      {f.severity && (
                        <span className={"badge " + f.severity}>
                          {human(f.severity)}
                        </span>
                      )}
                      <span className="measured">{date(r.createdAt)} UTC</span>
                    </div>
                    <p className="rl-summary">{redactSecrets(f.text)}</p>
                  </div>
                  <div className="rl-actions">
                    <a
                      className={full ? "primary" : ""}
                      href={"#" + casePath(r.caseId)}
                    >
                      <FileText size={14} aria-hidden />
                      {full ? "Open report" : "Open case"}
                    </a>
                    <a href={pdf} download>
                      <Download size={14} aria-hidden />
                      PDF
                    </a>
                  </div>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="empty">No reports match this search.</p>
        )}
        {result.data && (offset || result.data.total > 20) ? (
          <footer className="pager">
            <button disabled={!offset} onClick={() => setOffset(offset - 20)}>
              Previous
            </button>
            <button
              disabled={offset + 20 >= result.data.total}
              onClick={() => setOffset(offset + 20)}
            >
              Next
            </button>
          </footer>
        ) : null}
      </section>
    </>
  );
}
