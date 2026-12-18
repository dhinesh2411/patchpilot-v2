import { useEffect, useId, useState, useRef, type ReactNode } from "react";
import { prefersReducedMotion } from "./motion";

/* Hand-built SVG charts. Zero-based scales, keyboard + pointer readouts,
   and a table fallback for every series. Motion hooks (data-draw, data-fade,
   data-grow, data-ring, data-count) are picked up by the shared motion system in motion.ts. */

export type Tone =
  | "sev-critical"
  | "sev-high"
  | "sev-medium"
  | "sev-low"
  | "accent"
  | "cool"
  | "ok"
  | "warn"
  | "bad"
  | "muted";

const fmt = new Intl.NumberFormat("en-US");
export const num = (n: number) => fmt.format(n);
export const compact = (n: number) =>
  n >= 10000
    ? new Intl.NumberFormat("en-US", {
        notation: "compact",
        maximumFractionDigits: 1,
      }).format(n)
    : fmt.format(n);

export function dayLabel(day: string) {
  const t = new Date(day + "T00:00:00Z");
  return Number.isNaN(+t)
    ? day
    : new Intl.DateTimeFormat("en-US", {
        month: "short",
        day: "numeric",
        timeZone: "UTC",
      }).format(t);
}

function niceStep(raw: number) {
  if (raw <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(raw));
  const m = raw / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
}

export function scale(max: number, integer = true) {
  let step = niceStep(max / 4);
  if (integer) step = Math.max(1, Math.round(step));
  const top = Math.max(step, Math.ceil(max / step) * step);
  const ticks: number[] = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(v);
  return { top, ticks };
}

function useWidth<T extends HTMLElement>(fallback = 640) {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => {
      const w = Math.round(entry.contentRect.width);
      if (w > 0) setWidth(w);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width] as const;
}

function useReducedMotionFlag() {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    setReduced(prefersReducedMotion());
  }, []);
  return reduced;
}

const toneVar = (t: Tone) => `var(--chart-${t})`;

const TONE_HEX: Record<Tone, [string, string]> = {
  accent: ["#14D9C4", "#38BDF8"],
  cool: ["#38BDF8", "#14D9C4"],
  ok: ["#14D9C4", "#22C55E"],
  warn: ["#F97316", "#EAB308"],
  bad: ["#EF4444", "#F97316"],
  "sev-critical": ["#EF4444", "#F97316"],
  "sev-high": ["#F97316", "#FB923C"],
  "sev-medium": ["#EAB308", "#FACC15"],
  "sev-low": ["#38BDF8", "#8B5CF6"],
  muted: ["#64748B", "#94A3B8"],
};

type Pt = [number, number];
const f1 = (p: Pt) => p[0].toFixed(1) + " " + p[1].toFixed(1);
/** Straight segments: honest at every data point. */
function linePath(pts: Pt[]) {
  return pts.map((p, i) => (i ? "L" : "M") + f1(p)).join("");
}

export type Series = { key: string; label: string; tone: Tone; href?: string };
type Row = { day: string } & Record<string, number | string>;

export function TimeChart({
  rows,
  series,
  mode,
  unit,
  label,
  height = 220,
}: {
  rows: Row[];
  series: Series[];
  mode: "stack" | "line";
  unit: string;
  label: string;
  height?: number;
}) {
  const [wrap, width] = useWidth<HTMLDivElement>();
  const reduced = useReducedMotionFlag();
  const [active, setActive] = useState<number | null>(null);
  const tableId = useId();
  const gid = "g" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const n = rows.length;
  const value = (r: Row, k: string) => Number(r[k]) || 0;
  const totals = rows.map((r) =>
    series.reduce((s, x) => s + value(r, x.key), 0),
  );
  const peak =
    mode === "stack"
      ? Math.max(0, ...totals)
      : Math.max(0, ...rows.flatMap((r) => series.map((s) => value(r, s.key))));
  const { top, ticks } = scale(peak);
  const pad = { l: 34, r: 10, t: 12, b: 24 };
  const w = Math.max(160, width);
  const iw = w - pad.l - pad.r;
  const ih = height - pad.t - pad.b;
  const columns = n < 3 || mode === "stack";
  const slot = iw / Math.max(1, n);
  const x = (i: number) =>
    columns
      ? pad.l + slot * i + slot / 2
      : pad.l + (n === 1 ? iw / 2 : (iw * i) / (n - 1));
  const y = (v: number) => pad.t + ih - (v / top) * ih;

  const bounds = series.map(() => rows.map(() => [0, 0] as [number, number]));
  rows.forEach((r, i) => {
    let acc = 0;
    series.forEach((s, si) => {
      const v = value(r, s.key);
      bounds[si][i] = mode === "stack" ? [acc, acc + v] : [0, v];
      if (mode === "stack") acc += v;
    });
  });

  const pick = (clientX: number, rect: DOMRect) => {
    const px = ((clientX - rect.left) / rect.width) * w;
    let i = columns
      ? Math.floor((px - pad.l) / slot)
      : Math.round(((px - pad.l) / iw) * (n - 1));
    i = Math.max(0, Math.min(n - 1, i));
    setActive(i);
  };
  const ax = active === null ? 0 : x(active);
  const fit = Math.max(2, Math.floor(iw / 64));
  const every = Math.max(1, Math.ceil(n / fit));

  if (!n) return <p className="empty">No data in this period.</p>;
  return (
    <div className="tchart">
      <div
        ref={wrap}
        className="tchart-plot"
        tabIndex={0}
        role="group"
        aria-label={`${label}. Use left and right arrow keys to read each day.`}
        aria-describedby={tableId}
        onFocus={() => active === null && setActive(n - 1)}
        onBlur={() => setActive(null)}
        onKeyDown={(e) => {
          const cur = active ?? n - 1;
          const next =
            e.key === "ArrowLeft"
              ? cur - 1
              : e.key === "ArrowRight"
                ? cur + 1
                : e.key === "Home"
                  ? 0
                  : e.key === "End"
                    ? n - 1
                    : null;
          if (next === null) return;
          e.preventDefault();
          setActive(Math.max(0, Math.min(n - 1, next)));
        }}
        onPointerMove={(e) =>
          pick(e.clientX, e.currentTarget.getBoundingClientRect())
        }
        onPointerLeave={() => setActive(null)}
      >
        <svg
          width="100%"
          height={height}
          viewBox={`0 0 ${w} ${height}`}
          shapeRendering="geometricPrecision"
          textRendering="geometricPrecision"
          aria-hidden="true"
          className="tchart-svg"
        >
          <defs>
            {series.map((s, si) => {
              const [c1, c2] = TONE_HEX[s.tone];
              return (
                <linearGradient
                  key={s.key}
                  id={`${gid}-${si}`}
                  x1="0"
                  y1="0"
                  x2="0"
                  y2="1"
                >
                  <stop
                    offset="0%"
                    stopColor={c1}
                    stopOpacity={mode === "stack" ? 0.96 : 0.28}
                  />
                  <stop
                    offset="100%"
                    stopColor={c2}
                    stopOpacity={mode === "stack" ? 0.56 : 0}
                  />
                </linearGradient>
              );
            })}
            {series.map((s, si) => {
              const [c1, c2] = TONE_HEX[s.tone];
              return (
                <linearGradient
                  key={`${s.key}-stroke`}
                  id={`${gid}-s-${si}`}
                  x1="0"
                  y1="0"
                  x2="1"
                  y2="0"
                >
                  <stop offset="0%" stopColor={c1} />
                  <stop offset="100%" stopColor={c2} />
                </linearGradient>
              );
            })}
          </defs>
          {ticks.map((t) => (
            <g key={t}>
              <line
                x1={pad.l}
                x2={w - pad.r}
                y1={y(t)}
                y2={y(t)}
                className={t === 0 ? "axis-base" : "axis-grid"}
              />
              <text
                x={pad.l - 8}
                y={y(t) + 4}
                className="axis-tick"
                textAnchor="end"
              >
                {compact(t)}
              </text>
            </g>
          ))}
          {columns
            ? rows.map((r, i) =>
                series.map((s, si) => {
                  const [lo, hi] = bounds[si][i];
                  const bw =
                    (mode === "stack"
                      ? Math.max(3, Math.min(34, slot * 0.6))
                      : Math.min(56, slot * 0.5)) /
                    (mode === "line" ? series.length : 1);
                  const bx =
                    x(i) -
                    (mode === "line"
                      ? (bw * series.length) / 2 - bw * si
                      : bw / 2);
                  return hi > lo ? (
                    <rect
                      key={r.day + s.key}
                      data-grow="y"
                      data-active={active === i || undefined}
                      x={bx}
                      width={bw}
                      y={y(hi)}
                      height={Math.max(1, y(lo) - y(hi) - (lo > 0 ? 1.5 : 0))}
                      rx={Math.min(2.5, bw / 4)}
                      className="tchart-bar"
                      style={{
                        fill: `url(#${gid}-${si})`,
                        color: TONE_HEX[s.tone][0],
                      }}
                    />
                  ) : null;
                }),
              )
            : series.map((s, si) => {
                const upper = bounds[si].map(
                  ([, hi], i) => [x(i), y(hi)] as Pt,
                );
                const lower = bounds[si].map(([lo], i) => [x(i), y(lo)] as Pt);
                const area =
                  linePath(upper) +
                  linePath([...lower].reverse()).replace(/^M/, "L") +
                  "Z";
                const last = upper[upper.length - 1];
                const dLine = linePath(upper);
                const lineId = `${gid}-l-${si}`;
                return (
                  <g key={s.key}>
                    <path
                      d={area}
                      data-fade=""
                      className="tchart-area"
                      style={{ fill: `url(#${gid}-${si})` }}
                    />
                    <path
                      id={lineId}
                      d={dLine}
                      data-draw=""
                      className="tchart-line"
                      style={{
                        stroke: `url(#${gid}-s-${si})`,
                        strokeWidth: mode === "line" ? 2.25 : 1.6,
                      }}
                    />
                    {mode === "line" && !reduced && upper.length > 1 && (
                      <circle
                        r={2.5}
                        fill="#F8FAFC"
                        stroke={TONE_HEX[s.tone][0]}
                        strokeWidth={1}
                      >
                        <animateMotion
                          dur={`${3 + si * 0.45}s`}
                          repeatCount="indefinite"
                        >
                          <mpath href={`#${lineId}`} />
                        </animateMotion>
                      </circle>
                    )}
                    {mode === "line" && last && (
                      <g className="tchart-end" aria-hidden="true">
                        {!reduced && (
                          <circle
                            cx={last[0]}
                            cy={last[1]}
                            r={4}
                            fill="none"
                            stroke={TONE_HEX[s.tone][0]}
                            strokeWidth={1.2}
                            opacity={0}
                          >
                            <animate
                              attributeName="r"
                              values="4;10;4"
                              dur="2.4s"
                              repeatCount="indefinite"
                            />
                            <animate
                              attributeName="opacity"
                              values="0.65;0;0.65"
                              dur="2.4s"
                              repeatCount="indefinite"
                            />
                          </circle>
                        )}
                        <circle
                          cx={last[0]}
                          cy={last[1]}
                          r={3.5}
                          style={{ fill: TONE_HEX[s.tone][0] }}
                        />
                      </g>
                    )}
                  </g>
                );
              })}
          {active !== null && (
            <g className="tchart-cursor">
              <line x1={ax} x2={ax} y1={pad.t} y2={pad.t + ih} />
              {!columns &&
                series.map((s, si) => {
                  const cy = y(bounds[si][active][1]);
                  const hex = TONE_HEX[s.tone][0];
                  return (
                    <g key={s.key}>
                      <circle
                        cx={ax}
                        cy={cy}
                        r={8}
                        className="tchart-hover-glow"
                        style={{ fill: hex }}
                      />
                      <circle
                        cx={ax}
                        cy={cy}
                        r={4}
                        style={{ fill: hex, color: hex }}
                      />
                    </g>
                  );
                })}
            </g>
          )}
          {rows.map((r, i) =>
            i === n - 1 || (i % every === 0 && n - 1 - i >= every * 0.6) ? (
              <text
                key={r.day}
                x={x(i)}
                y={height - 6}
                className="axis-tick"
                textAnchor={
                  columns
                    ? "middle"
                    : i === 0
                      ? "start"
                      : i === n - 1
                        ? "end"
                        : "middle"
                }
              >
                {dayLabel(r.day)}
              </text>
            ) : null,
          )}
        </svg>
        {active !== null && (
          <div
            className="chart-tip"
            role="status"
            style={{
              left: `${Math.min(Math.max((ax / w) * 100, 14), 86)}%`,
            }}
          >
            <b>{dayLabel(rows[active].day)}</b>
            {mode === "stack" && (
              <span className="tip-row tip-total">
                <span>Total</span>
                <b>
                  {num(totals[active])} {unit}
                </b>
              </span>
            )}
            {series.map((s) => (
              <span className="tip-row" key={s.key}>
                <span>
                  <i
                    className="swatch"
                    style={{ background: toneVar(s.tone) }}
                  />
                  {s.label}
                </span>
                <b>{num(value(rows[active], s.key))}</b>
              </span>
            ))}
          </div>
        )}
      </div>
      {series.length > 1 && (
        <ul className="legend">
          {series.map((s) => (
            <li key={s.key}>
              {s.href ? (
                <a href={s.href}>
                  <i
                    className="swatch"
                    style={{ background: toneVar(s.tone) }}
                  />
                  {s.label}
                </a>
              ) : (
                <span>
                  <i
                    className="swatch"
                    style={{ background: toneVar(s.tone) }}
                  />
                  {s.label}
                </span>
              )}
            </li>
          ))}
        </ul>
      )}
      <details className="chart-data" id={tableId}>
        <summary>Show data table</summary>
        <div className="tablewrap">
          <table>
            <thead>
              <tr>
                <th scope="col">UTC day</th>
                {series.map((s) => (
                  <th scope="col" key={s.key} className="num">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.day}>
                  <td className="measured">{r.day}</td>
                  {series.map((s) => (
                    <td key={s.key} className="measured num">
                      {num(value(r, s.key))}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

export type BarRow = {
  key: string;
  label: ReactNode;
  value: number;
  href?: string;
  tone?: Tone;
  meta?: ReactNode;
  title?: string;
};

/** Horizontal, zero-based bars. Each row drills down when it has an href. */
export function HBars({
  rows,
  unit,
  max,
  label,
}: {
  rows: BarRow[];
  unit: string;
  max?: number;
  label: string;
}) {
  const top = Math.max(1, max ?? Math.max(0, ...rows.map((r) => r.value)));
  return (
    <ol className="hbars" aria-label={label}>
      {rows.map((r) => {
        const pct = (r.value / top) * 100;
        const tone = r.tone ?? "accent";
        const [c1, c2] = TONE_HEX[tone];
        const body = (
          <>
            <span className="hbar-label">{r.label}</span>
            <span className="hbar-track" aria-hidden="true">
              <span
                className="hbar-fill"
                data-grow=""
                style={{
                  width: `${Math.max(r.value ? 1.5 : 0, pct)}%`,
                  background: `linear-gradient(90deg, ${c1}, ${c2})`,
                }}
              />
            </span>
            <span className="hbar-value">
              <b data-count="">{num(r.value)}</b>
              {r.meta && <small>{r.meta}</small>}
            </span>
            <span className="sr-only">{` ${unit}`}</span>
          </>
        );
        return (
          <li key={r.key}>
            {r.href ? (
              <a className="hbar" href={r.href} title={r.title}>
                {body}
              </a>
            ) : (
              <div className="hbar" title={r.title}>
                {body}
              </div>
            )}
          </li>
        );
      })}
    </ol>
  );
}

/** A 100% stacked horizontal bar with a linked legend. */
export function SegmentBar({
  parts,
  label,
}: {
  parts: {
    key: string;
    label: string;
    value: number;
    tone: Tone;
    href?: string;
  }[];
  label: string;
}) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  return (
    <div className="segbar">
      <div
        className="segbar-track"
        role="img"
        aria-label={
          label + ": " + parts.map((p) => `${p.label} ${p.value}`).join(", ")
        }
      >
        {total
          ? parts.map((p) => {
              const [c1, c2] = TONE_HEX[p.tone];
              return p.value ? (
                <span
                  key={p.key}
                  data-grow=""
                  style={{
                    flexGrow: p.value,
                    background: `linear-gradient(90deg, ${c1}, ${c2})`,
                  }}
                />
              ) : null;
            })
          : null}
      </div>
      <ul className="segbar-legend">
        {parts.map((p) => {
          const inner = (
            <>
              <i className="swatch" style={{ background: toneVar(p.tone) }} />
              <span>{p.label}</span>
              <b data-count="">{num(p.value)}</b>
              <small>
                {total ? Math.round((p.value / total) * 100) + "%" : "—"}
              </small>
            </>
          );
          return (
            <li key={p.key}>
              {p.href ? <a href={p.href}>{inner}</a> : <span>{inner}</span>}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function Sparkline({
  values,
  label,
  tone = "cool",
  height = 36,
}: {
  values: number[];
  label: string;
  tone?: Tone;
  height?: number;
}) {
  const [wrap, width] = useWidth<HTMLSpanElement>(220);
  const reduced = useReducedMotionFlag();
  const gid = "s" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const w = Math.max(100, width);
  const n = values.length;
  const top = Math.max(1, ...values);
  if (!n) return null;
  const pts = values.map(
    (v, i) =>
      [
        n === 1 ? w / 2 : 4 + ((w - 8) * i) / (n - 1),
        height - 5 - (v / top) * (height - 10),
      ] as Pt,
  );
  const d = linePath(pts);
  const last = pts[n - 1];
  const [c1, c2] = TONE_HEX[tone];
  const pathId = `${gid}-line`;
  return (
    <span ref={wrap} style={{ display: "block", width: "100%" }}>
      <svg
        className="spark"
        viewBox={`0 0 ${w} ${height}`}
        width="100%"
        height={height}
        shapeRendering="geometricPrecision"
        role="img"
        aria-label={label}
      >
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={c1} stopOpacity={0.28} />
            <stop offset="100%" stopColor={c2} stopOpacity={0} />
          </linearGradient>
          <linearGradient id={`${gid}-l`} x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor={c1} />
            <stop offset="100%" stopColor={c2} />
          </linearGradient>
        </defs>
        <path
          d={d + `L${last[0]} ${height}L${pts[0][0]} ${height}Z`}
          data-fade=""
          style={{ fill: `url(#${gid})` }}
        />
        <path
          id={pathId}
          d={d}
          data-draw=""
          style={{
            stroke: `url(#${gid}-l)`,
            fill: "none",
            strokeWidth: 1.85,
            strokeLinecap: "round",
            strokeLinejoin: "round",
          }}
        />
        {!reduced && n > 1 && (
          <circle r={1.8} fill="#F8FAFC" opacity={0.9}>
            <animateMotion dur="2.8s" repeatCount="indefinite">
              <mpath href={`#${pathId}`} />
            </animateMotion>
          </circle>
        )}
        {!reduced && (
          <circle
            cx={last[0]}
            cy={last[1]}
            r={3}
            fill="none"
            stroke={c2}
            strokeWidth={1.1}
            opacity={0}
          >
            <animate
              attributeName="r"
              values="3;7.5;3"
              dur="2.2s"
              repeatCount="indefinite"
            />
            <animate
              attributeName="opacity"
              values="0.65;0;0.65"
              dur="2.2s"
              repeatCount="indefinite"
            />
          </circle>
        )}
        <circle cx={last[0]} cy={last[1]} r={2.4} style={{ fill: c1 }} />
      </svg>
    </span>
  );
}

/** Skeleton block with the shape of the chart that will replace it. */
export function ChartSkeleton({
  height = 220,
  rows,
}: {
  height?: number;
  rows?: number;
}) {
  return rows ? (
    <div className="skeleton-rows" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <span
          key={i}
          className="skeleton"
          style={{ width: `${92 - i * 11}%` }}
        />
      ))}
    </div>
  ) : (
    <div
      className="skeleton skeleton-chart"
      style={{ height }}
      aria-hidden="true"
    />
  );
}

export const BAND_TONE: Record<string, string> = {
  low: "ok",
  moderate: "cool",
  elevated: "warn",
  high: "high",
  critical: "bad",
};

const GAUGE_GRAD: Record<string, [string, string]> = {
  ok: ["#14D9C4", "#22C55E"],
  cool: ["#38BDF8", "#14D9C4"],
  accent: ["#14D9C4", "#38BDF8"],
  warn: ["#F97316", "#EAB308"],
  high: ["#F97316", "#EF4444"],
  bad: ["#EF4444", "#8B5CF6"],
  muted: ["#64748B", "#94A3B8"],
};

/** 270° risk gauge. The arc sweeps in from empty; text carries the value. */
export function RiskGauge({
  score,
  band,
  tone: toneOverride,
  suffix = "",
  caption = "of 100",
}: {
  score: number | null;
  band: string | null;
  tone?: string;
  suffix?: string;
  caption?: string;
}) {
  const gid = "rg" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const reduced = useReducedMotionFlag();
  const r = 78;
  const c = 2 * Math.PI * r;
  const arc = c * 0.75;
  const value = score === null ? 0 : Math.max(0, Math.min(100, score));
  const offset = arc * (1 - value / 100);
  const tone = toneOverride ?? BAND_TONE[band ?? ""] ?? "muted";
  const [g1, g2] = GAUGE_GRAD[tone] ?? GAUGE_GRAD.accent;
  const tipAngle = (value / 100) * 1.5 * Math.PI;
  const tipX = 100 + r * Math.cos(tipAngle);
  const tipY = 100 + r * Math.sin(tipAngle);

  return (
    <div className="gauge" data-tone={tone}>
      <svg
        viewBox="0 0 200 200"
        shapeRendering="geometricPrecision"
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={g1} />
            <stop offset="100%" stopColor={g2} />
          </linearGradient>
        </defs>
        <g transform="rotate(135 100 100)">
          <circle
            className="gauge-track"
            cx="100"
            cy="100"
            r={r}
            strokeDasharray={`${arc} ${c}`}
          />
          {score !== null && (
            <>
              <circle
                className="gauge-value"
                cx="100"
                cy="100"
                r={r}
                strokeDasharray={`${arc} ${c}`}
                strokeDashoffset={offset}
                data-ring={arc}
                style={{ stroke: `url(#${gid})` }}
              />
              {value > 0 && (
                <>
                  {!reduced && (
                    <circle
                      cx={tipX}
                      cy={tipY}
                      r={5}
                      fill="none"
                      stroke={g2}
                      strokeWidth={1.4}
                      opacity={0}
                    >
                      <animate
                        attributeName="r"
                        values="5;11;5"
                        dur="2.4s"
                        repeatCount="indefinite"
                      />
                      <animate
                        attributeName="opacity"
                        values="0.65;0;0.65"
                        dur="2.4s"
                        repeatCount="indefinite"
                      />
                    </circle>
                  )}
                  <circle
                    cx={tipX}
                    cy={tipY}
                    r={4.5}
                    className="gauge-tip"
                    style={{ fill: g2, stroke: "#0B1018", strokeWidth: 1.4 }}
                  />
                </>
              )}
            </>
          )}
          {[20, 40, 60, 80].map((t) => {
            const a = (t / 100) * 1.5 * Math.PI;
            return (
              <line
                key={t}
                className="gauge-tick"
                x1={100 + (r - 14) * Math.cos(a)}
                y1={100 + (r - 14) * Math.sin(a)}
                x2={100 + (r - 9) * Math.cos(a)}
                y2={100 + (r - 9) * Math.sin(a)}
              />
            );
          })}
        </g>
      </svg>
      <span className="gauge-sweep" aria-hidden="true" />
      <div className="gauge-readout">
        {score === null ? (
          <strong className="gauge-na">Not measured</strong>
        ) : (
          <strong data-count="">
            {value.toFixed(suffix ? 0 : 1)}
            {suffix}
          </strong>
        )}
        <small>{score === null ? "insufficient data" : caption}</small>
      </div>
    </div>
  );
}

/* ==========================================================================
   CaseScoreArc: 240° open-bottom animated arc gauge + breakdown rows
   ========================================================================== */
export type CaseScoreBreakdownItem = {
  label: string;
  value: string | number;
  tone?: Tone;
};

export function CaseScoreArc({
  score,
  label = "Risk score",
  subtitle,
  tone: toneOverride,
  suffix = "",
  breakdown = [],
}: {
  score: number | null;
  label?: string;
  subtitle?: string;
  tone?: Tone;
  suffix?: string;
  breakdown?: CaseScoreBreakdownItem[];
}) {
  const gid = "csa" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const reduced = useReducedMotionFlag();
  const value = score === null ? 0 : Math.max(0, Math.min(100, score));
  const tone: Tone =
    toneOverride ??
    (score === null
      ? "muted"
      : value >= 80
        ? "bad"
        : value >= 60
          ? "warn"
          : value >= 35
            ? "cool"
            : "ok");
  const [g1, g2] = TONE_HEX[tone];
  const r = 62;
  const c = 2 * Math.PI * r;
  // 240° open-bottom arc (starts at 150°, sweeps 240° to 30°)
  const arc = c * (240 / 360);
  const offset = arc * (1 - value / 100);
  const tipAngle = (value / 100) * ((240 * Math.PI) / 180);
  const tipX = 84 + r * Math.cos(tipAngle);
  const tipY = 84 + r * Math.sin(tipAngle);

  return (
    <div className="score-arc-wrap" data-tone={tone}>
      <div className="score-arc-dial">
        <svg
          viewBox="0 0 168 150"
          shapeRendering="geometricPrecision"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor={g1} />
              <stop offset="100%" stopColor={g2} />
            </linearGradient>
          </defs>
          <g transform="rotate(150 84 84)">
            <circle
              className="score-arc-track"
              cx="84"
              cy="84"
              r={r}
              strokeDasharray={`${arc} ${c}`}
            />
            {score !== null && (
              <>
                <circle
                  className="score-arc-fill"
                  cx="84"
                  cy="84"
                  r={r}
                  strokeDasharray={`${arc} ${c}`}
                  strokeDashoffset={offset}
                  data-ring={arc}
                  style={{ stroke: `url(#${gid})` }}
                />
                {value > 0 && (
                  <>
                    {!reduced && (
                      <circle
                        cx={tipX}
                        cy={tipY}
                        r={4.5}
                        fill="none"
                        stroke={g2}
                        strokeWidth={1.3}
                        opacity={0}
                      >
                        <animate
                          attributeName="r"
                          values="4.5;10;4.5"
                          dur="2.4s"
                          repeatCount="indefinite"
                        />
                        <animate
                          attributeName="opacity"
                          values="0.65;0;0.65"
                          dur="2.4s"
                          repeatCount="indefinite"
                        />
                      </circle>
                    )}
                    <circle
                      cx={tipX}
                      cy={tipY}
                      r={4}
                      className="score-arc-tip"
                      style={{ fill: g2, stroke: "#0B1018", strokeWidth: 1.3 }}
                    />
                  </>
                )}
              </>
            )}
          </g>
        </svg>
        <div className="score-arc-center">
          <span className="score-arc-label">{label}</span>
          {score === null ? (
            <strong className="score-arc-na">—</strong>
          ) : (
            <strong className="measured" data-count="">
              {Math.round(value)}
              {suffix}
            </strong>
          )}
          {subtitle && <small>{subtitle}</small>}
        </div>
      </div>
      {breakdown.length > 0 && (
        <dl className="score-arc-breakdown">
          {breakdown.map((b) => (
            <div key={b.label}>
              <dt>{b.label}</dt>
              <dd
                className="measured"
                style={b.tone ? { color: toneVar(b.tone) } : undefined}
              >
                {b.value}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

/* ==========================================================================
   StepAreaTimeline: Animated step-area timeline sparkline with UTC markers
   ========================================================================== */
export type StepTimelinePoint = {
  at: string;
  label?: string;
  value: number;
};

function shortUtcTime(raw: string) {
  const d = new Date(raw);
  if (Number.isNaN(+d)) return raw;
  return new Intl.DateTimeFormat("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
    timeZone: "UTC",
  }).format(d);
}

export function StepAreaTimeline({
  points,
  label,
  tone = "cool",
  height = 76,
}: {
  points: StepTimelinePoint[];
  label: string;
  tone?: Tone;
  height?: number;
}) {
  const gid = "sat" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const reduced = useReducedMotionFlag();
  const w = 320;
  const pad = { l: 6, r: 6, t: 8, b: 20 };
  const iw = w - pad.l - pad.r;
  const ih = height - pad.l - pad.b;
  const [c1, c2] = TONE_HEX[tone];

  if (!points.length) {
    return (
      <div className="step-timeline is-empty" role="img" aria-label={label}>
        <svg viewBox={`0 0 ${w} ${height}`} width="100%" height={height}>
          <line
            x1={pad.l}
            x2={w - pad.r}
            y1={pad.t + ih}
            y2={pad.t + ih}
            className="axis-base"
          />
          <text
            x={w / 2}
            y={pad.t + ih / 2 + 4}
            textAnchor="middle"
            className="axis-tick"
          >
            Awaiting timeline timestamps
          </text>
        </svg>
      </div>
    );
  }

  const peak = Math.max(1, ...points.map((p) => p.value));
  const n = points.length;
  const coords = points.map((p, i) => {
    const px = pad.l + (n === 1 ? iw / 2 : (iw * i) / (n - 1));
    const py = pad.t + ih - (p.value / peak) * (ih - 6);
    return [px, py] as Pt;
  });

  // True step path: H nextX V nextY
  let stepD = `M${f1(coords[0])}`;
  for (let i = 1; i < coords.length; i++) {
    stepD += `H${coords[i][0].toFixed(1)}V${coords[i][1].toFixed(1)}`;
  }
  const base = (pad.t + ih).toFixed(1);
  const firstX = coords[0][0].toFixed(1);
  const lastX = coords[coords.length - 1][0].toFixed(1);
  const areaD = `${stepD}V${base}H${firstX}Z`;

  const firstAt = shortUtcTime(points[0].at);
  const lastAt = shortUtcTime(points[n - 1].at);

  return (
    <div className="step-timeline" role="img" aria-label={label}>
      <svg
        viewBox={`0 0 ${w} ${height}`}
        width="100%"
        height={height}
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        className="step-timeline-svg"
      >
        <defs>
          <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={c1} stopOpacity={0.32} />
            <stop offset="100%" stopColor={c2} stopOpacity={0} />
          </linearGradient>
          <linearGradient id={`${gid}-l`} x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor={c1} />
            <stop offset="100%" stopColor={c2} />
          </linearGradient>
        </defs>
        <line
          x1={pad.l}
          x2={w - pad.r}
          y1={pad.t + ih}
          y2={pad.t + ih}
          className="axis-base"
        />
        <path d={areaD} data-fade="" style={{ fill: `url(#${gid})` }} />
        <path
          id={`${gid}-step`}
          d={stepD}
          data-draw=""
          className="step-timeline-line"
          style={{ stroke: `url(#${gid}-l)` }}
        />
        {!reduced && coords.length > 1 && (
          <circle r={2.3} fill="#F8FAFC" stroke={c1} strokeWidth={0.9}>
            <animateMotion dur="2.8s" repeatCount="indefinite">
              <mpath href={`#${gid}-step`} />
            </animateMotion>
          </circle>
        )}
        {coords.map(([cx, cy], idx) => (
          <g key={idx}>
            {idx === coords.length - 1 && !reduced && (
              <circle
                cx={cx}
                cy={cy}
                r={3.5}
                fill="none"
                stroke={c1}
                strokeWidth={1.1}
                opacity={0}
              >
                <animate
                  attributeName="r"
                  values="3.5;8.5;3.5"
                  dur="2.2s"
                  repeatCount="indefinite"
                />
                <animate
                  attributeName="opacity"
                  values="0.7;0;0.7"
                  dur="2.2s"
                  repeatCount="indefinite"
                />
              </circle>
            )}
            <circle
              cx={cx}
              cy={cy}
              r={idx === coords.length - 1 ? 3.2 : 2.1}
              style={{ fill: idx === coords.length - 1 ? c1 : c2 }}
            />
          </g>
        ))}
        <text x={pad.l} y={height - 4} className="axis-tick" textAnchor="start">
          {firstAt}
        </text>
        {n > 1 && lastX !== firstX && (
          <text
            x={w - pad.r}
            y={height - 4}
            className="axis-tick"
            textAnchor="end"
          >
            {lastAt} UTC
          </text>
        )}
      </svg>
    </div>
  );
}

/* ==========================================================================
   MitreSankeyFlow: Alerts->Cases Correlation Sphere + Automated/Escalated
   Sankey Split + MITRE ATT&CK Kill-Chain Fan-Out Curves
   ========================================================================== */
export type MitreSankeyTactic = {
  key: string;
  label: string;
  cases: number;
  techniques: string[];
};

export type MitreSankeyProps = {
  alerts: number;
  totalCases: number;
  automated: number;
  escalated?: number;
  resolved: number;
  openTotal: number;
  openBySeverity: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  tactics: MitreSankeyTactic[];
};

const BASELINE_TACTICS: MitreSankeyTactic[] = [
  { key: "initial-access", label: "Initial Access", cases: 0, techniques: [] },
  { key: "execution", label: "Execution", cases: 0, techniques: [] },
  { key: "persistence", label: "Persistence", cases: 0, techniques: [] },
  {
    key: "credential-access",
    label: "Credential Access",
    cases: 0,
    techniques: [],
  },
  {
    key: "lateral-movement",
    label: "Lateral Movement",
    cases: 0,
    techniques: [],
  },
  { key: "exfiltration", label: "Exfiltration", cases: 0, techniques: [] },
];

export function MitreSankeyFlow({
  alerts,
  totalCases,
  automated,
  escalated = 0,
  resolved,
  openTotal,
  openBySeverity,
  tactics,
}: MitreSankeyProps) {
  const gid = "msf" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const reduced = useReducedMotionFlag();
  const [hoveredTactic, setHoveredTactic] = useState<string | null>(null);
  const [hoveredBranch, setHoveredBranch] = useState<
    "automated" | "resolved" | null
  >(null);

  // Pick up to 6 tactics: observed tactics first in kill-chain order, padded to 6 with baseline
  const observed = tactics.filter((t) => t.cases > 0);
  const unseen = tactics.filter((t) => t.cases === 0);
  const sourcePool = tactics.length
    ? [...observed, ...unseen]
    : BASELINE_TACTICS;
  const shownTactics = sourcePool.slice(0, 6);
  const peakTactic = Math.max(1, ...shownTactics.map((t) => t.cases));

  const autoRatio = totalCases
    ? Math.min(1, Math.max(0, automated / Math.max(1, totalCases)))
    : 0.65;
  const autoWidth = Math.max(6, Math.round(6 + autoRatio * 8));
  void escalated;

  // Concentric dot-sphere geometry around (130, 170)
  const cx = 130;
  const cy = 170;
  const rings = [
    { r: 74, count: 18, colors: ["#14D9C4", "#38BDF8"] },
    { r: 54, count: 14, colors: ["#38BDF8", "#8B5CF6"] },
    { r: 35, count: 10, colors: ["#14D9C4", "#F97316"] },
  ];
  const dialTicks = Array.from({ length: 36 }, (_, i) => {
    const a = (i / 36) * Math.PI * 2;
    return {
      x1: cx + 92 * Math.cos(a),
      y1: cy + 92 * Math.sin(a),
      x2: cx + (i % 3 === 0 ? 99 : 96) * Math.cos(a),
      y2: cy + (i % 3 === 0 ? 99 : 96) * Math.sin(a),
      major: i % 3 === 0,
    };
  });

  const sevThreads = [
    {
      key: "critical",
      code: "C",
      label: "Critical",
      count: openBySeverity.critical,
      color: "#EF4444",
      href: "#/cases?severity=critical",
    },
    {
      key: "high",
      code: "H",
      label: "High",
      count: openBySeverity.high,
      color: "#F97316",
      href: "#/cases?severity=high",
    },
    {
      key: "medium",
      code: "M",
      label: "Medium",
      count: openBySeverity.medium,
      color: "#EAB308",
      href: "#/cases?severity=medium",
    },
    {
      key: "low",
      code: "L",
      label: "Low",
      count: openBySeverity.low,
      color: "#38BDF8",
      href: "#/cases?severity=low",
    },
  ];

  const tacticRows = shownTactics.map((t, i) => {
    const ty = 46 + i * 50;
    const pct = t.cases > 0 ? Math.max(8, (t.cases / peakTactic) * 100) : 0;
    const color =
      i === 0
        ? "#14D9C4"
        : i === 1
          ? "#38BDF8"
          : i === 2
            ? "#8B5CF6"
            : i === 3
              ? "#F97316"
              : i === 4
                ? "#EF4444"
                : "#14D9C4";
    return { ...t, y: ty, pct, color };
  });

  return (
    <div className="sankey-wrap">
      <div className="sankey-svg-box">
        <svg
          className="sankey-svg"
          viewBox="0 0 980 340"
          width="100%"
          shapeRendering="geometricPrecision"
          textRendering="geometricPrecision"
          style={{ fontFamily: "Inter, system-ui, sans-serif" }}
          role="img"
          aria-label={`Incident correlation and MITRE ATT&CK flow: ${num(alerts)} alerts into ${num(totalCases)} cases, ${num(automated)} 100% autonomous AI handled, ${num(resolved)} resolved, ${num(openTotal)} open.`}
        >
          <defs>
            <linearGradient id={`${gid}-auto`} x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#14D9C4" />
              <stop offset="100%" stopColor="#38BDF8" />
            </linearGradient>
            <linearGradient id={`${gid}-esc`} x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#8B5CF6" />
              <stop offset="100%" stopColor="#F97316" />
            </linearGradient>
            <radialGradient id={`${gid}-core`} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#14D9C4" stopOpacity={0.22} />
              <stop offset="100%" stopColor="#070B12" stopOpacity={0} />
            </radialGradient>
          </defs>

          {/* Column headers */}
          <text x={cx} y={24} textAnchor="middle" className="sankey-col-label">
            CORRELATION SPHERE
          </text>
          <text x={450} y={24} textAnchor="middle" className="sankey-col-label">
            100% AUTONOMOUS DISPOSITION
          </text>
          <text x={835} y={24} textAnchor="middle" className="sankey-col-label">
            MITRE ATT&amp;CK TACTICS
          </text>

          {/* Stage 1: Concentric Correlation Dot-Sphere (Alerts -> Cases, Pure Vector Rotation) */}
          <circle cx={cx} cy={cy} r={86} fill={`url(#${gid}-core)`} />
          <g>
            {!reduced && (
              <animateTransform
                attributeName="transform"
                type="rotate"
                from={`0 ${cx} ${cy}`}
                to={`360 ${cx} ${cy}`}
                dur="44s"
                repeatCount="indefinite"
              />
            )}
            {dialTicks.map((t, i) => (
              <line
                key={i}
                x1={t.x1}
                y1={t.y1}
                x2={t.x2}
                y2={t.y2}
                className={t.major ? "sankey-tick-major" : "sankey-tick-minor"}
              />
            ))}
          </g>
          {rings.map((ring, ri) => (
            <g key={ring.r}>
              {!reduced && (
                <animateTransform
                  attributeName="transform"
                  type="rotate"
                  from={ri % 2 === 0 ? `0 ${cx} ${cy}` : `360 ${cx} ${cy}`}
                  to={ri % 2 === 0 ? `360 ${cx} ${cy}` : `0 ${cx} ${cy}`}
                  dur={`${28 - ri * 4}s`}
                  repeatCount="indefinite"
                />
              )}
              <circle
                cx={cx}
                cy={cy}
                r={ring.r}
                className="sankey-orbit-line"
              />
              {Array.from({ length: ring.count }, (_, di) => {
                const a = (di / ring.count) * Math.PI * 2;
                const px = cx + ring.r * Math.cos(a);
                const py = cy + ring.r * Math.sin(a);
                return (
                  <circle
                    key={di}
                    cx={px}
                    cy={py}
                    r={di % 2 === 0 ? 2.6 : 1.9}
                    fill={ring.colors[di % ring.colors.length]}
                    opacity={0.9}
                  />
                );
              })}
            </g>
          ))}

          {/* Sphere core readout: Alerts */}
          {!reduced && (
            <circle
              cx={cx}
              cy={cy}
              r={24}
              fill="none"
              stroke="#14D9C4"
              strokeWidth={1.2}
              opacity={0}
            >
              <animate
                attributeName="r"
                values="24;32;24"
                dur="2.8s"
                repeatCount="indefinite"
              />
              <animate
                attributeName="opacity"
                values="0.55;0;0.55"
                dur="2.8s"
                repeatCount="indefinite"
              />
            </circle>
          )}
          <circle cx={cx} cy={cy} r={24} className="sankey-hub-bg" />
          <text
            x={cx}
            y={cy + 2}
            textAnchor="middle"
            className="sankey-hub-num"
            data-count=""
          >
            {compact(alerts)}
          </text>
          <text
            x={cx}
            y={cy + 16}
            textAnchor="middle"
            className="sankey-hub-sub"
          >
            ALERTS
          </text>

          {/* Convergence lines from sphere -> Cases node */}
          {[-28, 0, 28].map((dy, idx) => {
            const pathD = `M ${cx + 76} ${cy + dy} C ${cx + 115} ${cy + dy}, 248 ${cy}, 272 ${cy}`;
            const lineColor = idx === 1 ? "#14D9C4" : "#38BDF8";
            return (
              <g key={idx}>
                <path
                  d={pathD}
                  data-draw=""
                  className="sankey-link-thin"
                  stroke={lineColor}
                />
                {!reduced && (
                  <>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={lineColor}
                      strokeWidth={1.6}
                      strokeDasharray="5 8"
                      strokeOpacity={0.92}
                    >
                      <animate
                        attributeName="stroke-dashoffset"
                        from="26"
                        to="0"
                        dur={`${1.6 + idx * 0.25}s`}
                        repeatCount="indefinite"
                      />
                    </path>
                    <circle
                      r={2.5}
                      fill={lineColor}
                      stroke="#070B12"
                      strokeWidth={0.8}
                    >
                      <animateMotion
                        dur={`${2.1 + idx * 0.4}s`}
                        repeatCount="indefinite"
                        path={pathD}
                      />
                    </circle>
                  </>
                )}
              </g>
            );
          })}

          {/* Cases hub */}
          <g className="sankey-node">
            <rect
              x={272}
              y={136}
              width={78}
              height={68}
              rx={10}
              className="sankey-node-box"
            />
            <text
              x={311}
              y={166}
              textAnchor="middle"
              className="sankey-node-val"
              data-count=""
            >
              {num(totalCases)}
            </text>
            <text
              x={311}
              y={186}
              textAnchor="middle"
              className="sankey-node-lbl"
            >
              CASES
            </text>
          </g>

          {/* Stage 2: 100% Autonomous AI Disposition Flow (Cases -> Autonomous AI -> Resolved / Open) */}
          <path
            d="M 350 170 C 392 170, 410 170, 448 170"
            data-draw=""
            className="sankey-ribbon"
            stroke={`url(#${gid}-auto)`}
            strokeWidth={autoWidth}
            opacity={hoveredBranch === "automated" ? 1 : 0.9}
          />
          {!reduced && (
            <>
              <path
                d="M 350 170 C 392 170, 410 170, 448 170"
                fill="none"
                stroke="#E0F2FE"
                strokeWidth={1.5}
                strokeDasharray="6 10"
                strokeOpacity={0.6}
              >
                <animate
                  attributeName="stroke-dashoffset"
                  from="32"
                  to="0"
                  dur="1.5s"
                  repeatCount="indefinite"
                />
              </path>
              <circle r={3} fill="#14D9C4" stroke="#070B12" strokeWidth={0.8}>
                <animateMotion
                  dur="2.1s"
                  repeatCount="indefinite"
                  path="M 350 170 C 392 170, 410 170, 448 170"
                />
              </circle>
              <circle r={1.8} fill="#F8FAFC">
                <animateMotion
                  dur="2.1s"
                  begin="1.05s"
                  repeatCount="indefinite"
                  path="M 350 170 C 392 170, 410 170, 448 170"
                />
              </circle>
            </>
          )}

          {/* Autonomous AI node (100% Autonomous) */}
          <g
            className="sankey-node"
            onPointerEnter={() => setHoveredBranch("automated")}
            onPointerLeave={() => setHoveredBranch(null)}
          >
            <rect
              x={448}
              y={132}
              width={110}
              height={76}
              rx={10}
              className="sankey-node-box is-auto"
            />
            <text
              x={503}
              y={155}
              textAnchor="middle"
              className="sankey-node-lbl"
              style={{ fill: "#14D9C4" }}
            >
              AUTONOMOUS AI
            </text>
            <text
              x={503}
              y={182}
              textAnchor="middle"
              className="sankey-node-val"
              style={{ fill: "#F8FAFC" }}
              data-count=""
            >
              {num(automated)}
            </text>
            <text
              x={503}
              y={199}
              textAnchor="middle"
              className="sankey-node-lbl"
              style={{ fill: "#2CE5D0" }}
            >
              100% AUTO
            </text>
          </g>

          {/* Autonomous AI -> Resolved / Open paths */}
          <path
            d="M 558 152 C 590 152, 594 105, 622 105"
            data-draw=""
            className="sankey-link-med"
            stroke="#14D9C4"
            opacity={0.9}
          />
          {!reduced && (
            <circle r={2.6} fill="#22C55E" stroke="#070B12" strokeWidth={0.7}>
              <animateMotion
                dur="1.7s"
                repeatCount="indefinite"
                path="M 558 152 C 590 152, 594 105, 622 105"
              />
            </circle>
          )}
          <path
            d="M 558 188 C 590 188, 594 242, 622 242"
            data-draw=""
            className="sankey-link-med"
            stroke="#38BDF8"
            opacity={0.85}
          />
          {!reduced && (
            <circle r={2.5} fill="#38BDF8" stroke="#070B12" strokeWidth={0.7}>
              <animateMotion
                dur="1.9s"
                begin="0.3s"
                repeatCount="indefinite"
                path="M 558 188 C 590 188, 594 242, 622 242"
              />
            </circle>
          )}

          {/* Resolved node */}
          <g className="sankey-node">
            <rect
              x={622}
              y={74}
              width={86}
              height={62}
              rx={10}
              className="sankey-node-box is-auto"
            />
            <text
              x={665}
              y={104}
              textAnchor="middle"
              className="sankey-node-val"
              style={{ fill: "#22C55E" }}
              data-count=""
            >
              {num(resolved)}
            </text>
            <text
              x={665}
              y={122}
              textAnchor="middle"
              className="sankey-node-lbl"
            >
              RESOLVED
            </text>
          </g>

          {/* Open node */}
          <g className="sankey-node">
            <rect
              x={622}
              y={204}
              width={86}
              height={76}
              rx={10}
              className="sankey-node-box is-open"
            />
            <text
              x={665}
              y={232}
              textAnchor="middle"
              className="sankey-node-val"
              style={{ fill: "#38BDF8" }}
              data-count=""
            >
              {num(openTotal)}
            </text>
            <text
              x={665}
              y={248}
              textAnchor="middle"
              className="sankey-node-lbl"
            >
              OPEN
            </text>
            <text
              x={665}
              y={268}
              textAnchor="middle"
              className="sankey-open-sev"
            >
              {`C:${openBySeverity.critical} H:${openBySeverity.high} M:${openBySeverity.medium} L:${openBySeverity.low}`}
            </text>
          </g>

          {/* Stage 3: Fan-out Bezier curves -> MITRE ATT&CK Tactics */}
          {tacticRows.map((t, i) => {
            const startY = i < 3 ? 112 + i * 8 : 220 + (i - 3) * 10;
            const d = `M 708 ${startY} C 742 ${startY}, 742 ${t.y + 12}, 778 ${t.y + 12}`;
            const isDim = hoveredTactic !== null && hoveredTactic !== t.key;
            const isActive = hoveredTactic === t.key;
            return (
              <g
                key={t.key}
                className="sankey-tactic-row"
                onPointerEnter={() => setHoveredTactic(t.key)}
                onPointerLeave={() => setHoveredTactic(null)}
              >
                <path
                  d={d}
                  data-draw=""
                  fill="none"
                  stroke={t.color}
                  strokeWidth={isActive ? 2.4 : t.cases ? 1.8 : 1.25}
                  strokeOpacity={isDim ? 0.2 : t.cases ? 0.85 : 0.42}
                />
                {!reduced && (
                  <>
                    <path
                      d={d}
                      fill="none"
                      stroke={t.color}
                      strokeWidth={1.4}
                      strokeDasharray="4 7"
                      strokeOpacity={
                        isDim ? 0.18 : t.cases || isActive ? 0.9 : 0.45
                      }
                    >
                      <animate
                        attributeName="stroke-dashoffset"
                        from="22"
                        to="0"
                        dur={`${1.6 + i * 0.2}s`}
                        repeatCount="indefinite"
                      />
                    </path>
                    <circle
                      r={t.cases || isActive ? 2.4 : 1.9}
                      fill={t.color}
                      stroke="#070B12"
                      strokeWidth={0.7}
                      opacity={isDim ? 0.2 : 0.95}
                    >
                      <animateMotion
                        dur={`${t.cases ? 2.1 + i * 0.2 : 3.2 + i * 0.25}s`}
                        begin={`${i * 0.3}s`}
                        repeatCount="indefinite"
                        path={d}
                      />
                    </circle>
                  </>
                )}
                <rect
                  x={778}
                  y={t.y - 4}
                  width={186}
                  height={32}
                  rx={6}
                  className="sankey-tactic-card"
                  data-active={isActive || undefined}
                />
                <text x={788} y={t.y + 10} className="sankey-tactic-name">
                  {t.label}
                </text>
                <text
                  x={954}
                  y={t.y + 10}
                  textAnchor="end"
                  className="sankey-tactic-num"
                  style={{ fill: t.cases ? t.color : "var(--color-muted)" }}
                >
                  {num(t.cases)}
                </text>
                <rect
                  x={788}
                  y={t.y + 18}
                  width={166}
                  height={4}
                  rx={2}
                  className="sankey-tactic-track"
                />
                {t.pct > 0 && (
                  <rect
                    x={788}
                    y={t.y + 18}
                    width={(166 * t.pct) / 100}
                    height={4}
                    rx={2}
                    fill={t.color}
                    data-grow=""
                  />
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Interactive severity drilldown strip */}
      <div className="sankey-footer">
        <span className="sankey-foot-title">Open cases by severity:</span>
        <div className="sankey-sev-pills">
          {sevThreads.map((s) => (
            <a
              key={s.key}
              href={s.href}
              className="sankey-sev-pill"
              style={{ borderColor: `${s.color}55` }}
            >
              <span
                className="sankey-sev-code"
                style={{ background: `${s.color}24`, color: s.color }}
              >
                {s.code}
              </span>
              <span>{s.label}</span>
              <b className="measured">{num(s.count)}</b>
            </a>
          ))}
        </div>
      </div>
    </div>
  );
}
