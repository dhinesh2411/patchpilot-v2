import { useEffect, useId, useRef, useState } from "react";
import { num, scale } from "../charts";
import { prefersReducedMotion } from "../motion";

function useWidth(fallback = 520) {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([e]) => {
      const next = Math.round(e.contentRect.width);
      if (next > 0) setW(next);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w] as const;
}

export type VBar = { key: string; label: string; value: number; href?: string };

/** Vertical zero-based bar chart with subtle gradients, glowing hover marker and readout. */
export function VBarChart({
  bars,
  unit,
  label,
  height = 240,
}: {
  bars: VBar[];
  unit: string;
  label: string;
  height?: number;
}) {
  const [ref, width] = useWidth();
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window !== "undefined") setReduced(prefersReducedMotion());
  }, []);
  const [active, setActive] = useState<number | null>(null);
  const tableId = useId();
  const gid = "vb" + useId().replace(/[^a-zA-Z0-9]/g, "");
  const { top, ticks } = scale(Math.max(0, ...bars.map((b) => b.value)));
  const pad = { l: 36, r: 8, t: 14, b: 44 };
  const iw = Math.max(120, width) - pad.l - pad.r;
  const ih = height - pad.t - pad.b;
  const slot = iw / Math.max(1, bars.length);
  const bw = Math.min(44, slot * 0.56);
  const y = (v: number) => pad.t + ih - (v / top) * ih;
  return (
    <div className="vbars" ref={ref}>
      <svg
        width="100%"
        height={height}
        viewBox={`0 0 ${Math.max(120, width)} ${height}`}
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        role="group"
        aria-label={label}
        aria-describedby={tableId}
      >
        <defs>
          <linearGradient id={`${gid}-bar`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.95} />
            <stop offset="100%" stopColor="#14D9C4" stopOpacity={0.55} />
          </linearGradient>
          <linearGradient id={`${gid}-hot`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#14D9C4" stopOpacity={1} />
            <stop offset="100%" stopColor="#8B5CF6" stopOpacity={0.75} />
          </linearGradient>
        </defs>
        {ticks.map((t) => (
          <g key={t}>
            <line
              className="grid"
              x1={pad.l}
              x2={pad.l + iw}
              y1={y(t)}
              y2={y(t)}
            />
            <text
              className="tick"
              x={pad.l - 8}
              y={y(t)}
              dy="0.32em"
              textAnchor="end"
            >
              {num(t)}
            </text>
          </g>
        ))}
        {bars.map((b, i) => {
          const x = pad.l + slot * i + (slot - bw) / 2;
          const h = Math.max(b.value ? 2 : 0, (b.value / top) * ih);
          const barTop = y(0) - h;
          const isHot = active === i;
          const short =
            b.label.length > 12 ? b.label.slice(0, 11) + "…" : b.label;
          const bar = (
            <g
              onPointerEnter={() => setActive(i)}
              onPointerLeave={() => setActive(null)}
              onFocus={() => setActive(i)}
              onBlur={() => setActive(null)}
            >
              <rect
                className="hit"
                x={pad.l + slot * i}
                y={pad.t}
                width={slot}
                height={ih}
              />
              <rect
                className="bar"
                data-active={isHot || undefined}
                data-grow="y"
                x={x}
                y={barTop}
                width={bw}
                height={h}
                rx={4}
                style={{
                  fill: `url(#${isHot ? `${gid}-hot` : `${gid}-bar`})`,
                }}
              />
              {isHot && b.value > 0 && (
                <>
                  {!reduced && (
                    <circle
                      cx={x + bw / 2}
                      cy={barTop}
                      r={4}
                      fill="none"
                      stroke="#14D9C4"
                      strokeWidth={1.2}
                      opacity={0}
                    >
                      <animate
                        attributeName="r"
                        values="4;9.5;4"
                        dur="1.8s"
                        repeatCount="indefinite"
                      />
                      <animate
                        attributeName="opacity"
                        values="0.7;0;0.7"
                        dur="1.8s"
                        repeatCount="indefinite"
                      />
                    </circle>
                  )}
                  <circle
                    cx={x + bw / 2}
                    cy={barTop}
                    r={3.2}
                    fill="#14D9C4"
                    stroke="#070B12"
                    strokeWidth={1}
                  />
                </>
              )}
              <text
                className="xlabel"
                x={x + bw / 2}
                y={pad.t + ih + 18}
                textAnchor="middle"
              >
                {short}
              </text>
              {isHot && (
                <g className="readout">
                  <rect
                    x={x + bw / 2 - 34}
                    y={barTop - 30}
                    width={68}
                    height={22}
                    rx={6}
                  />
                  <text x={x + bw / 2} y={barTop - 15} textAnchor="middle">
                    {num(b.value)}
                  </text>
                </g>
              )}
            </g>
          );
          return b.href ? (
            <a
              key={b.key}
              href={b.href}
              aria-label={`${b.label}: ${num(b.value)} ${unit}`}
            >
              {bar}
            </a>
          ) : (
            <g
              key={b.key}
              tabIndex={0}
              aria-label={`${b.label}: ${num(b.value)} ${unit}`}
            >
              {bar}
            </g>
          );
        })}
      </svg>
      <table id={tableId} className="sr-only">
        <caption>{label}</caption>
        <tbody>
          {bars.map((b) => (
            <tr key={b.key}>
              <th scope="row">{b.label}</th>
              <td>
                {num(b.value)} {unit}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
