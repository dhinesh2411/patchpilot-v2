import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowDownRight,
  ArrowUpRight,
  Download,
  Minus,
  ShieldAlert,
} from "lucide-react";
import {
  api,
  casePath,
  date,
  human,
  type CisoKpi,
  type CisoOverview,
  type RiskComparison,
  type RiskEvidence,
  type RiskHistory,
} from "./api";
import { Badge, Notice } from "./Queue";
import { redactSecrets } from "./redact";
import { BAND_TONE, RiskGauge } from "./charts";
import { downloadFile } from "./download";
import "./ciso.css";
import { KillChain, type Tactics } from "./ui/KillChain";

/** Fields added by the CISO briefing API; optional so an older backend still renders. */
type Threat = {
  id: string;
  title: string;
  severity: string;
  entity: string;
  status: string;
  ageSeconds: number | null;
  age: string | null;
  techniques: { id: string; name: string }[];
};
type Briefing = CisoOverview & {
  summary?: string[];
  threats?: Threat[];
  tactics?: Tactics;
};

const PERIODS = [
  { days: 1, label: "24 h", long: "last 24 hours" },
  { days: 7, label: "7 d", long: "last 7 days" },
  { days: 30, label: "30 d", long: "last 30 days" },
  { days: 90, label: "90 d", long: "last 90 days" },
];
const BANDS = [
  { max: 20, label: "Low" },
  { max: 40, label: "Moderate" },
  { max: 60, label: "Elevated" },
  { max: 80, label: "High" },
  { max: 100, label: "Critical" },
];
// The risk score itself lives in the hero; six per group keeps the grid even.
const POSTURE_KEYS = [
  "active_critical",
  "active_high",
  "investigated",
  "verified_benign",
  "confirmed_incidents",
  "posture_score",
];
const SOC_KEYS = [
  "mttd",
  "mtti",
  "mttr",
  "detection_coverage",
  "ai_coverage",
  "source_health",
];
const GOOD_WHEN_UP: Record<string, boolean | undefined> = {
  detection_coverage: true,
  ai_coverage: true,
  source_health: true,
  investigated: true,
  risk_score: false,
  active_critical: false,
  active_high: false,
  mttd: false,
  mtti: false,
};

export function duration(seconds: number) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 90) return s + "s";
  if (s < 5400) return Math.round(s / 60) + "m";
  if (s < 172800) return (s / 3600).toFixed(1) + "h";
  return (s / 86400).toFixed(1) + "d";
}

function ago(seconds: number | null) {
  if (seconds === null) return "No data received yet";
  return "Data as of " + (seconds < 60 ? "just now" : duration(seconds) + " ago");
}

function periodLabel(days: number) {
  return days === 1 ? "previous day" : `previous ${days} days`;
}

export function formatKpi(k: CisoKpi) {
  if (k.status === "not_measured") return "Not measured";
  if (k.status === "insufficient_data" || k.value === null) return "Insufficient data";
  if (k.unit === "seconds") return duration(k.value);
  if (k.unit === "percent") return k.value.toFixed(k.value % 1 ? 1 : 0) + "%";
  if (k.unit === "score") return k.value.toFixed(1);
  return String(k.value);
}

function Panel({
  title,
  note,
  action,
  className = "",
  children,
  id,
}: {
  title: string;
  note?: ReactNode;
  action?: ReactNode;
  className?: string;
  children: ReactNode;
  id: string;
}) {
  return (
    <section className={"cc-panel " + className} aria-labelledby={id} data-reveal="">
      <header className="cc-head">
        <div>
          <h2 id={id}>{title}</h2>
          {note && <p className="cc-note">{note}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

function Delta({
  value,
  previous,
  goodWhenUp,
  unit,
  days,
}: {
  value: number | null;
  previous: number | null;
  goodWhenUp: boolean | undefined;
  unit: CisoKpi["unit"];
  days: number;
}) {
  if (value === null || previous === null)
    return <span className="delta is-flat">No comparison for this period</span>;
  const diff = Math.round((value - previous) * 10) / 10;
  const tone =
    diff === 0 || goodWhenUp === undefined
      ? "is-flat"
      : diff > 0 === goodWhenUp
        ? "is-good"
        : "is-bad";
  const shown =
    unit === "seconds"
      ? duration(Math.abs(diff))
      : unit === "percent"
        ? Math.abs(diff) + " pts"
        : String(Math.abs(diff));
  const Icon = diff > 0 ? ArrowUpRight : diff < 0 ? ArrowDownRight : Minus;
  return (
    <span className={"delta " + tone}>
      <Icon size={13} aria-hidden="true" />
      {diff === 0 ? "No change" : (diff > 0 ? "Up " : "Down ") + shown} vs {periodLabel(days)}
    </span>
  );
}

function comparisonText(c: RiskComparison) {
  if (c.status === "comparable" && c.delta !== undefined)
    return c.delta === 0
      ? "No change since " + date(c.previousAt ?? null)
      : `${c.delta > 0 ? "Up" : "Down"} ${Math.abs(c.delta).toFixed(1)} since ${date(c.previousAt ?? null)}`;
  return c.status === "no_history" ? "No previous period to compare yet" : "Not comparable with the previous period";
}

function EvidenceLink({ item }: { item: RiskEvidence }) {
  const label = redactSecrets(item.label);
  if (item.type === "technique")
    return (
      <a
        href={"https://attack.mitre.org/techniques/" + item.id.replace(".", "/")}
        target="_blank"
        rel="noreferrer"
      >
        {item.id} · {label}
      </a>
    );
  const caseId = item.type === "case" ? item.id : item.caseId;
  return caseId ? (
    <a href={"#" + casePath(caseId)}>
      {label}
      {item.severity ? " · " + human(item.severity) : ""}
      {item.priority ? " · " + human(item.priority) : ""}
    </a>
  ) : (
    <span>{label}</span>
  );
}

/* ---------- Hero: the one focal point ---------- */
function Hero({ data }: { data: Briefing }) {
  const { risk, pulse } = data;
  const band = risk.classification;
  const c = risk.comparison;
  const trendTone =
    c.status === "comparable" && c.delta ? (c.delta > 0 ? "is-bad" : "is-good") : "is-flat";
  const TrendIcon =
    c.status === "comparable" && c.delta ? (c.delta > 0 ? ArrowUpRight : ArrowDownRight) : Minus;
  return (
    <section
      className="ciso-hero"
      data-tone={BAND_TONE[band ?? ""] ?? "muted"}
      aria-labelledby="brief-title"
      data-reveal=""
    >
      <div className="ciso-hero-score">
        <RiskGauge score={risk.score} band={band} />
        <span className="ciso-hero-band">{band ? human(band) : "Not scored"}</span>
      </div>
      <div className="ciso-hero-copy">
        <h2 id="brief-title">Executive summary</h2>
        {data.summary && data.summary.length > 0 ? (
          <div className="ciso-summary">
            <p className="ciso-summary-lead">{redactSecrets(data.summary[0])}</p>
            {data.summary.slice(1).map((line) => (
              <p key={line}>{redactSecrets(line)}</p>
            ))}
          </div>
        ) : risk.score === null ? (
          <p className="ciso-summary-lead">
            No security telemetry has been received for this workspace. Connect an alert source to start
            scoring.
          </p>
        ) : (
          <p className="ciso-summary-lead">
            Enterprise cyber risk is {human(band ?? "")} at {risk.score.toFixed(1)} out of 100.
          </p>
        )}
        <ul className="ciso-hero-facts" aria-label="Score context">
          <li className={"delta " + trendTone}>
            <TrendIcon size={14} aria-hidden="true" />
            {comparisonText(c)}
          </li>
          <li>
            {human(risk.confidence)} confidence · {Math.round(risk.coverage * 100)}% of factor weight measured
          </li>
          {pulse.completeness.missing.length > 0 && (
            <li>
              <details className="evidence ciso-inline-details">
                <summary>{pulse.completeness.missing.length} factors not measured</summary>
                <ul>
                  {pulse.completeness.missing.map((m) => (
                    <li key={m}>{m}</li>
                  ))}
                </ul>
              </details>
            </li>
          )}
        </ul>
      </div>
    </section>
  );
}

/* ---------- Drivers: every factor, measured or not ---------- */
function Drivers({ data }: { data: Briefing }) {
  const { risk } = data;
  const factors = [...risk.factors].sort(
    (a, b) => Number(b.available) - Number(a.available) || (b.contribution ?? 0) - (a.contribution ?? 0),
  );
  const measuredWeight = risk.factors.filter((f) => f.available).reduce((a, f) => a + f.weight, 0);
  const total = risk.factors.reduce((a, f) => a + f.weight, 0);
  const changes = risk.comparison.drivers ?? [];
  return (
    <Panel
      id="drivers-title"
      title="What drives the score"
      note={`Points each factor adds to the ${risk.score === null ? "score" : risk.score.toFixed(1) + " total"}`}
      className="ciso-span-7"
    >
      <ol className="ciso-drivers">
        {factors.map((f) => (
          <li key={f.key} className={f.available ? "" : "is-unmeasured"}>
            <div className="ciso-driver-head">
              <span className="ciso-driver-label">{f.label}</span>
              <span className="ciso-driver-weight">{f.weight}% weight</span>
              <b className="ciso-driver-points">
                {f.available ? (
                  <>
                    +<span data-count="">{(f.contribution ?? 0).toFixed(1)}</span> pts
                  </>
                ) : (
                  "Not measured"
                )}
              </b>
            </div>
            <span
              className="ciso-driver-track"
              role="img"
              aria-label={
                f.available
                  ? `${f.label}: ${(f.contribution ?? 0).toFixed(1)} of 100 score points`
                  : `${f.label}: not measured`
              }
            >
              {f.available && (
                <span
                  className="ciso-driver-fill"
                  data-grow=""
                  style={{ width: Math.min(100, f.contribution ?? 0) + "%" }}
                />
              )}
            </span>
            <small>{redactSecrets(f.explanation)}</small>
            {f.evidence.length > 0 && (
              <details className="evidence">
                <summary>Evidence ({f.evidence.length})</summary>
                <ul>
                  {f.evidence.map((e) => (
                    <li key={e.type + e.id}>
                      <EvidenceLink item={e} />
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </li>
        ))}
      </ol>
      {changes.length > 0 && (
        <div className="ciso-changes">
          <h3 className="cc-sub">What changed since the previous period</h3>
          <ul>
            {changes.map((d) => (
              <li key={d.key}>
                {d.label}{" "}
                <span className={d.delta > 0 ? "tone-bad" : "tone-ok"}>
                  {d.direction} {Math.abs(d.delta)} pts
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="cc-foot">
        Score = Σ(weight × factor score) ÷ measured weight ({measuredWeight} of {total}). Unmeasured factors
        are excluded, never counted as zero risk. Model {risk.calcVersion}, policy v{risk.policyVersion},{" "}
        {risk.windowDays}-day window.
      </p>
    </Panel>
  );
}

/* ---------- Trend ---------- */
function Trend({ days }: { days: number }) {
  const span = Math.max(days, 7);
  const history = useQuery({
    queryKey: ["ciso-history", span],
    queryFn: () => api<RiskHistory>("/ciso/risk/history?days=" + span),
    refetchInterval: 60000,
  });
  const points = (history.data?.items ?? []).filter((p) => p.score !== null);
  const W = 520,
    H = 230,
    L = 34,
    R = 74,
    T = 10,
    B = 24;
  const times = points.map((p) => +new Date(p.at));
  const t0 = Math.min(...times),
    t1 = Math.max(...times);
  const x = (t: number) => L + (t1 === t0 ? (W - L - R) / 2 : ((t - t0) / (t1 - t0)) * (W - L - R));
  const y = (s: number) => T + (1 - s / 100) * (H - T - B);
  const line = points.map((p, i) => (i ? "L" : "M") + x(times[i]) + " " + y(p.score!)).join(" ");
  return (
    <Panel
      id="trend-title"
      title="Risk trend"
      note={`Daily snapshot, last ${span} days · 0–100`}
    >
      {history.error ? (
        <Notice error={history.error} retry={() => void history.refetch()} />
      ) : !history.data ? (
        <div className="skeleton ciso-trend-skeleton" aria-hidden="true" />
      ) : points.length < 2 ? (
        <div className="ciso-empty">
          <b>
            {points.length === 0
              ? "No daily snapshot yet"
              : `1 daily snapshot so far${points[0].score !== null ? ` (${points[0].score})` : ""}`}
          </b>
          <p>
            The trend appears once two days have a snapshot. One is recorded each hour this dashboard is
            viewed, so nothing here is estimated.
          </p>
        </div>
      ) : (
        <>
          <svg
            className="trendchart"
            viewBox={`0 0 ${W} ${H}`}
            role="img"
            aria-label={`Risk score over the last ${span} days, from ${points[0].score} to ${points[points.length - 1].score}`}
          >
            {BANDS.map((b, i) => (
              <g key={b.label}>
                <line className="guide" x1={L} x2={W - R} y1={y(b.max)} y2={y(b.max)} />
                <text className="axis-label" x={L - 6} y={y(b.max) + 4} textAnchor="end">
                  {b.max}
                </text>
                <text className="band-label" x={W - R + 8} y={y(b.max - 10) + 4}>
                  {b.label}
                </text>
                {i === 0 && (
                  <text className="axis-label" x={L - 6} y={y(0) + 4} textAnchor="end">
                    0
                  </text>
                )}
              </g>
            ))}
            {points.map((p, i) =>
              i > 0 && p.coverage !== points[i - 1].coverage ? (
                <line
                  key={"c" + p.at}
                  className="coverage-mark"
                  x1={x(times[i])}
                  x2={x(times[i])}
                  y1={T}
                  y2={H - B}
                >
                  <title>Data coverage changed: scores before and after are not comparable</title>
                </line>
              ) : null,
            )}
            <path className="trendline" data-draw="" d={line} />
            {points.map((p, i) => (
              <circle key={p.at} className="trendpoint" cx={x(times[i])} cy={y(p.score!)} r={3}>
                <title>
                  {date(p.at)}: {p.score} ({human(p.classification ?? "")})
                </title>
              </circle>
            ))}
            <text className="axis-label" x={L} y={H - 6}>
              {date(points[0].at)}
            </text>
            <text className="axis-label" x={W - R} y={H - 6} textAnchor="end">
              {date(points[points.length - 1].at)}
            </text>
          </svg>
          <details className="evidence">
            <summary>Show as table</summary>
            <div className="tablewrap" tabIndex={0} role="region" aria-label="Risk trend data">
              <table>
                <thead>
                  <tr>
                    <th>Snapshot</th>
                    <th className="num">Score</th>
                    <th>Band</th>
                    <th className="num">Coverage</th>
                  </tr>
                </thead>
                <tbody>
                  {points.map((p) => (
                    <tr key={p.at}>
                      <td>{date(p.at)}</td>
                      <td className="num">{p.score}</td>
                      <td>{human(p.classification ?? "")}</td>
                      <td className="num">{Math.round(p.coverage * 100)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </Panel>
  );
}

/* ---------- Threats ---------- */
function Threats({ data }: { data: Briefing }) {
  const pulseThreat = data.pulse.threat;
  const threats: Threat[] =
    data.threats ??
    (pulseThreat
      ? [{ ...pulseThreat, ageSeconds: null, age: null }]
      : []);
  return (
    <Panel
      id="threats-title"
      title="Top open threats"
      note="Open high and critical cases, most severe first"
      className="ciso-span-7"
      action={
        <a className="cc-action" href="#/cases?severity=critical">
          All critical cases
        </a>
      }
    >
      {threats.length === 0 ? (
        <div className="ciso-empty">
          <b>No open high or critical cases</b>
          <p>New high-severity alerts will appear here as soon as they are ingested.</p>
        </div>
      ) : (
        <ol className="ciso-threats">
          {threats.map((t, i) => (
            <li key={t.id}>
              <a href={"#" + casePath(t.id)} className="ciso-threat" data-hover="">
                <span className="ciso-threat-rank">{i + 1}</span>
                <span className="ciso-threat-main">
                  <b>{redactSecrets(t.title)}</b>
                  <span className="ciso-threat-meta">
                    <span className="mono">{redactSecrets(t.entity)}</span>
                    <span>{human(t.status)}</span>
                    {t.age && <span>Opened {t.age} ago</span>}
                  </span>
                  {t.techniques.length > 0 && (
                    <span className="ciso-techniques">
                      {t.techniques.slice(0, 4).map((x) => (
                        <span className="ciso-technique" key={x.id} title={x.name}>
                          {x.id}
                        </span>
                      ))}
                    </span>
                  )}
                </span>
                <Badge value={t.severity} />
              </a>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  );
}

/* ---------- Exposure + priorities ---------- */
function Priorities({ data }: { data: Briefing }) {
  const { pulse } = data;
  return (
    <Panel
      id="priorities-title"
      title="Leadership priorities"
      note="Advisory actions; nothing is executed automatically"
      className="ciso-span-5"
    >
      <ol className="ciso-priorities">
        {pulse.priorities.map((p, i) => (
          <li key={p.id}>
            <span className="ciso-priority-n">{i + 1}</span>
            <div>
              <span className={"chip " + (p.source === "coverage" ? "" : "chip-" + p.priority)}>
                {p.source === "coverage" ? "Data coverage" : human(p.priority)}
              </span>
              {p.caseId ? (
                <a href={"#" + casePath(p.caseId)}>{redactSecrets(p.title).replace(/_/g, " ")}</a>
              ) : (
                <b>{redactSecrets(p.title)}</b>
              )}
              <small>{redactSecrets(p.rationale)}</small>
            </div>
          </li>
        ))}
        {pulse.priorities.length === 0 && <li className="ciso-empty">No open recommendations.</li>}
      </ol>
    </Panel>
  );
}

function Exposure({ data }: { data: Briefing }) {
  const { pulse } = data;
  return (
    <Panel id="exposure-title" title="Exposure" note="Entities involved in open high or critical cases">
      <p className="ciso-exposure">
        <b data-count="">{pulse.exposure.count}</b> {pulse.exposure.count === 1 ? "entity" : "entities"} in open
        high or critical cases
      </p>
      {pulse.exposure.entities.length > 0 && (
        <p className="ciso-entities">
          {pulse.exposure.entities.map((e) => (
            <a className="chip mono" key={e} href={"#/cases?q=" + encodeURIComponent(e)} title={redactSecrets(e)}>
              {redactSecrets(e)}
            </a>
          ))}
        </p>
      )}
      <p className="cc-foot">{pulse.exposure.basis}</p>
    </Panel>
  );
}

/* ---------- ATT&CK kill chain ---------- */
function KillChainPanel({ data, days }: { data: Briefing; days: number }) {
  const tactics = data.tactics;
  if (!tactics) return null;
  return (
    <Panel
      id="killchain-title"
      title="ATT&CK kill chain"
      note={`${tactics.observed} of ${tactics.items.length} tactics observed in cases from the last ${
        days === 1 ? "24 hours" : days + " days"
      }`}
    >
      <KillChain tactics={tactics} />
    </Panel>
  );
}

/* ---------- KPIs ---------- */
function KpiTile({ k, days }: { k: CisoKpi; days: number }) {
  const measured = k.status === "measured";
  return (
    <div className={"ciso-kpi" + (measured ? "" : " is-unmeasured")}>
      <span className="ciso-kpi-label">{k.label}</span>
      <strong className="ciso-kpi-value" data-count={measured ? "" : undefined}>
        {formatKpi(k)}
      </strong>
      {measured ? (
        <Delta value={k.value} previous={k.previous} goodWhenUp={GOOD_WHEN_UP[k.key]} unit={k.unit} days={days} />
      ) : (
        <span className="delta is-flat">{human(k.status)}</span>
      )}
      <div className="ciso-kpi-foot">
        <details className="evidence">
          <summary>How it's calculated</summary>
          <p>{k.methodology}</p>
          {k.denominator && <p>Base: {k.denominator}</p>}
        </details>
        {k.route && measured && (
          <a className="kpi-link" href={"#" + k.route} aria-label={"View " + k.label.toLowerCase()}>
            View
          </a>
        )}
      </div>
    </div>
  );
}

function Indicators({ data, days }: { data: Briefing; days: number }) {
  const byKey = new Map(data.kpis.map((k) => [k.key, k]));
  const group = (keys: string[]) =>
    keys.map((key) => byKey.get(key)).filter((k): k is CisoKpi => Boolean(k));
  return (
    <Panel
      id="kpi-title"
      title="Key indicators"
      note={`Last ${days === 1 ? "24 hours" : days + " days"} compared with the ${periodLabel(days)}`}
    >
      <h3 className="cc-sub ciso-kpi-group">Incident posture</h3>
      <div className="ciso-kpis">
        {group(POSTURE_KEYS).map((k) => (
          <KpiTile key={k.key} k={k} days={days} />
        ))}
      </div>
      <h3 className="cc-sub ciso-kpi-group">SOC effectiveness</h3>
      <div className="ciso-kpis">
        {group(SOC_KEYS).map((k) => (
          <KpiTile key={k.key} k={k} days={days} />
        ))}
      </div>
    </Panel>
  );
}

function Skeleton() {
  return (
    <div className="ciso-skeleton" aria-hidden="true">
      <div className="skeleton ciso-skel-hero" />
      <div className="ciso-grid">
        <div className="skeleton ciso-skel-panel ciso-span-7" />
        <div className="skeleton ciso-skel-panel ciso-span-5" />
      </div>
    </div>
  );
}

export function Ciso({ tenant }: { tenant: string }) {
  const [days, setDays] = useState(7);
  const [pdfState, setPdfState] = useState<{ busy: boolean; error: string }>({ busy: false, error: "" });
  const downloadPdf = async () => {
    setPdfState({ busy: true, error: "" });
    try {
      await downloadFile(`/api/ciso/report.pdf?days=${days}`, `ciso-briefing-${days}d.pdf`);
      setPdfState({ busy: false, error: "" });
    } catch (e) {
      setPdfState({ busy: false, error: e instanceof Error ? e.message : "Download failed." });
    }
  };
  const result = useQuery({
    queryKey: ["ciso", days],
    queryFn: () => api<Briefing>("/ciso/overview?days=" + days),
    refetchInterval: 60000,
  });
  const d = result.data;
  const period = PERIODS.find((p) => p.days === days)!;
  return (
    <div className="ciso">
      <div className="pagehead cc-pagehead ciso-pagehead" data-reveal="">
        <div>
          <h1>CISO Intelligence</h1>
          <p className="pagehead-meta">
            <span className="measured">{tenant}</span>
            {d && <span> · {ago(d.freshness.ageSeconds)}</span>}
          </p>
        </div>
        <div className="ciso-actions">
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
          <button
            type="button"
            className="ciso-download"
            onClick={() => void downloadPdf()}
            disabled={pdfState.busy}
            aria-busy={pdfState.busy}
          >
            <Download size={16} aria-hidden="true" />
            <span>{pdfState.busy ? "Preparing report…" : "Download CISO report"}</span>
            <small>PDF · {period.long}</small>
          </button>
          {pdfState.error && (
            <p className="ciso-download-error" role="alert">
              {pdfState.error}
            </p>
          )}
        </div>
      </div>
      {result.error ? (
        <Notice error={result.error} retry={() => void result.refetch()} />
      ) : !d ? (
        <>
          <p role="status" className="visually-hidden">
            Loading CISO intelligence…
          </p>
          <Skeleton />
        </>
      ) : (
        <div className={"ciso-body" + (result.isPlaceholderData ? " is-refreshing" : "")} aria-busy={result.isFetching}>
          {d.freshness.latestDataAt === null && (
            <div className="notice firstuse" role="note">
              <ShieldAlert size={18} aria-hidden="true" />
              <span>
                No alerts or cases have been received yet. Configure an alert source for the worker to populate
                this dashboard.
              </span>
            </div>
          )}
          <Hero data={d} />
          <div className="ciso-grid">
            <Drivers data={d} />
            <div className="ciso-span-5 ciso-stack">
              <Trend days={days} />
              <Exposure data={d} />
            </div>
          </div>
          <div className="ciso-grid">
            <Threats data={d} />
            <Priorities data={d} />
          </div>
          <KillChainPanel data={d} days={days} />
          <Indicators data={d} days={days} />
        </div>
      )}
    </div>
  );
}
