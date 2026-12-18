import { useEffect, useId, useState, type CSSProperties } from "react";
import { prefersReducedMotion } from "../motion";
import type { SeverityCode } from "./data";

export const SEVERITY_META: Record<
  SeverityCode,
  {
    code: SeverityCode;
    label: string;
    bg: string;
    fg: string;
    border: string;
    solidBg: string;
    solidFg: string;
  }
> = {
  C: {
    code: "C",
    label: "Critical",
    bg: "rgba(239, 68, 68, 0.16)",
    fg: "#FCA5A5",
    border: "rgba(239, 68, 68, 0.55)",
    solidBg: "#EF4444",
    solidFg: "#04060A",
  },
  H: {
    code: "H",
    label: "High",
    bg: "rgba(249, 115, 22, 0.16)",
    fg: "#FDBA74",
    border: "rgba(249, 115, 22, 0.55)",
    solidBg: "#F97316",
    solidFg: "#04060A",
  },
  M: {
    code: "M",
    label: "Medium",
    bg: "rgba(234, 179, 8, 0.16)",
    fg: "#FDE047",
    border: "rgba(234, 179, 8, 0.55)",
    solidBg: "#EAB308",
    solidFg: "#04060A",
  },
  L: {
    code: "L",
    label: "Low",
    bg: "rgba(59, 130, 246, 0.18)",
    fg: "#93C5FD",
    border: "rgba(59, 130, 246, 0.55)",
    solidBg: "#60A5FA",
    solidFg: "#04060A",
  },
};

const TONE_COLOR: Record<string, string> = {
  teal: "#2CE5D0",
  blue: "#38BDF8",
  healthy: "#22C55E",
  violet: "#A78BFA",
  warn: "#FBBF24",
  critical: "#F87171",
  neutral: "#94A3B8",
};

export interface SeverityBadgeProps {
  severity: SeverityCode;
  count?: number;
  showLabel?: boolean;
  variant?: "solid" | "outline";
  size?: "sm" | "md";
  className?: string;
}

export function SeverityBadge({
  severity,
  count,
  showLabel = false,
  variant = "solid",
  size = "sm",
  className = "",
}: SeverityBadgeProps) {
  const meta = SEVERITY_META[severity];
  const isSolid = variant === "solid";
  const style: CSSProperties = {
    display: "inline-flex",
    alignItems: "center",
    gap: "6px",
    fontFamily: "var(--font-outlier, ui-monospace, monospace)",
    fontSize: size === "sm" ? "11px" : "12px",
    fontWeight: 700,
    lineHeight: 1,
    letterSpacing: "0.02em",
    whiteSpace: "nowrap",
  };

  return (
    <span
      className={`soc-sev-pill ${className}`.trim()}
      data-severity={severity}
      aria-label={`${meta.label} severity${count != null ? `, ${count}` : ""}`}
      style={style}
    >
      <span
        style={{
          display: "inline-flex",
          alignItems: "center",
          justifyContent: "center",
          minWidth: size === "sm" ? "18px" : "22px",
          height: size === "sm" ? "18px" : "22px",
          padding: "0 4px",
          borderRadius: "4px",
          background: isSolid ? meta.solidBg : meta.bg,
          color: isSolid ? meta.solidFg : meta.fg,
          border: `1px solid ${isSolid ? meta.solidBg : meta.border}`,
        }}
      >
        {meta.code}
      </span>
      {showLabel && <span style={{ color: meta.fg }}>{meta.label}</span>}
      {count != null && (
        <span
          style={{
            color: "#E2E8F0",
            fontVariantNumeric: "tabular-nums",
            fontWeight: 600,
          }}
        >
          {count}
        </span>
      )}
    </span>
  );
}

export interface SparklineSvgProps {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
  label?: string;
  fill?: boolean;
  animated?: boolean;
  showLiveDot?: boolean;
  className?: string;
}

export function SparklineSvg({
  values,
  color = "#38BDF8",
  width = 160,
  height = 36,
  label = "Telemetry trend",
  fill = true,
  animated = true,
  showLiveDot = true,
  className = "",
}: SparklineSvgProps) {
  const gradId = useId().replace(/:/g, "");
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window === "undefined") return;
    setReduced(prefersReducedMotion());
  }, []);
  const pathId = `${gradId}-line`;
  const pts = values.length > 1 ? values : [0, values[0] ?? 0];
  const min = Math.min(...pts);
  const max = Math.max(...pts);
  const span = max - min || 1;
  const padX = 4;
  const padY = 5;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;

  const coords = pts.map((v, i) => {
    const x = padX + (i / (pts.length - 1)) * innerW;
    const y =
      max === min
        ? height - padY - 1
        : padY + innerH - ((v - min) / span) * innerH;
    return [Number(x.toFixed(2)), Number(y.toFixed(2))] as const;
  });

  const lineD = coords
    .map(([x, y], i) => `${i === 0 ? "M" : "L"}${x},${y}`)
    .join(" ");
  const last = coords[coords.length - 1];
  const areaD = `${lineD} L${last[0]},${height} L${coords[0][0]},${height} Z`;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width={width}
      height={height}
      shapeRendering="geometricPrecision"
      textRendering="geometricPrecision"
      className={`soc-sparkline ${className}`.trim()}
      role="img"
      aria-label={label}
      style={{
        display: "block",
        maxWidth: "100%",
        height: "auto",
        overflow: "hidden",
      }}
    >
      <title>{`${label}`}</title>
      {fill && (
        <defs>
          <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.34" />
            <stop offset="100%" stopColor={color} stopOpacity="0.02" />
          </linearGradient>
        </defs>
      )}
      {fill && (
        <path
          d={areaD}
          fill={`url(#${gradId})`}
          data-fade={animated ? "" : undefined}
        />
      )}
      <path
        id={pathId}
        d={lineD}
        fill="none"
        stroke={color}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        data-draw={animated ? "" : undefined}
      />
      {animated && !reduced && (
        <circle r="1.8" fill="#F8FAFC" opacity="0.85">
          <animateMotion dur="2.8s" repeatCount="indefinite">
            <mpath href={`#${pathId}`} />
          </animateMotion>
        </circle>
      )}
      {showLiveDot && (
        <g>
          {animated && !reduced && (
            <circle
              cx={last[0]}
              cy={last[1]}
              r="3"
              fill="none"
              stroke={color}
              strokeWidth="1.1"
              opacity="0"
            >
              <animate
                attributeName="r"
                values="3;7;3"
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
          <circle cx={last[0]} cy={last[1]} r="2.2" fill={color} />
        </g>
      )}
    </svg>
  );
}

export interface DonutSegment {
  label: string;
  value: number;
  color: string;
}

export interface DonutGaugeSvgProps {
  value?: number;
  max?: number;
  color?: string;
  segments?: DonutSegment[];
  size?: number;
  strokeWidth?: number;
  centerValue?: string | number;
  centerLabel?: string;
  arc?: boolean;
  title?: string;
  className?: string;
}

export function DonutGaugeSvg({
  value = 0,
  max = 100,
  color = "#2CE5B5",
  segments,
  size = 116,
  strokeWidth = 10,
  centerValue,
  centerLabel,
  arc = false,
  title = "Metric gauge",
  className = "",
}: DonutGaugeSvgProps) {
  const cx = size / 2;
  const cy = size / 2;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  if (arc) {
    const clamped = Math.max(0, Math.min(max, value));
    const ratio = max > 0 ? clamped / max : 0;
    const arcSpan = circumference * 0.66;
    const filled = arcSpan * ratio;
    const startAngle = 150;
    return (
      <svg
        viewBox={`0 0 ${size} ${size}`}
        width={size}
        height={size}
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        className={`soc-donut-gauge ${className}`.trim()}
        role="img"
        aria-label={title}
        style={{
          display: "block",
          flexShrink: 0,
          fontFamily: "Inter, system-ui, sans-serif",
        }}
      >
        <title>{`${title}`}</title>
        <circle
          cx={cx}
          cy={cy}
          r={radius}
          fill="none"
          stroke="#1B2432"
          strokeWidth={strokeWidth}
          strokeDasharray={`${arcSpan} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(${startAngle} ${cx} ${cy})`}
        />
        <circle
          cx={cx}
          cy={cy}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeDasharray={`${filled} ${circumference}`}
          strokeLinecap="round"
          transform={`rotate(${startAngle} ${cx} ${cy})`}
        />
        {centerValue != null && (
          <text
            x={cx}
            y={centerLabel ? cy - 2 : cy + 6}
            textAnchor="middle"
            fill="#F8FAFC"
            fontSize={size * 0.24}
            fontWeight="600"
          >
            {`${centerValue}`}
          </text>
        )}
        {centerLabel && (
          <text
            x={cx}
            y={cy + size * 0.16}
            textAnchor="middle"
            fill="#94A3B8"
            fontSize={10}
            fontWeight="500"
          >
            {`${centerLabel}`}
          </text>
        )}
      </svg>
    );
  }

  const normalizedSegments: DonutSegment[] =
    segments && segments.length > 0
      ? segments
      : [
          { label: title, value: Math.max(0, value), color },
          {
            label: "Remaining",
            value: Math.max(0, max - value),
            color: "#1B2432",
          },
        ];

  const total = normalizedSegments.reduce((acc, s) => acc + s.value, 0) || 1;
  let offset = 0;

  return (
    <svg
      viewBox={`0 0 ${size} ${size}`}
      width={size}
      height={size}
      shapeRendering="geometricPrecision"
      textRendering="geometricPrecision"
      className={`soc-donut-gauge ${className}`.trim()}
      role="img"
      aria-label={title}
      style={{
        display: "block",
        flexShrink: 0,
        fontFamily: "Inter, system-ui, sans-serif",
      }}
    >
      <title>{`${title}`}</title>
      <circle
        cx={cx}
        cy={cy}
        r={radius}
        fill="none"
        stroke="#151E2B"
        strokeWidth={strokeWidth}
      />
      {normalizedSegments.map((seg, i) => {
        const dash = (seg.value / total) * circumference;
        const dashOffset = -offset;
        offset += dash;
        return (
          <circle
            key={`${seg.label}-${i}`}
            cx={cx}
            cy={cy}
            r={radius}
            fill="none"
            stroke={seg.color}
            strokeWidth={strokeWidth}
            strokeDasharray={`${dash} ${circumference}`}
            strokeDashoffset={dashOffset}
            transform={`rotate(-90 ${cx} ${cy})`}
            data-ring={circumference}
          />
        );
      })}
      {centerValue != null && (
        <text
          x={cx}
          y={centerLabel ? cy - 2 : cy + 5}
          textAnchor="middle"
          fill="#F8FAFC"
          fontSize={size * 0.21}
          fontWeight="600"
        >
          {`${centerValue}`}
        </text>
      )}
      {centerLabel && (
        <text
          x={cx}
          y={cy + size * 0.14}
          textAnchor="middle"
          fill="#94A3B8"
          fontSize={10.5}
          fontWeight="600"
        >
          {`${centerLabel}`}
        </text>
      )}
    </svg>
  );
}

export interface MitreTacticPillProps {
  tacticId: string;
  tacticName: string;
  techniqueId?: string;
  techniqueName?: string;
  to?: string;
  active?: boolean;
  onClick?: () => void;
  className?: string;
}

export function MitreTacticPill({
  tacticId,
  tacticName,
  techniqueId,
  techniqueName,
  to,
  active = false,
  onClick,
  className = "",
}: MitreTacticPillProps) {
  const baseStyle: CSSProperties = {
    display: "inline-flex",
    flexDirection: "column",
    gap: "3px",
    padding: "8px 11px",
    borderRadius: "8px",
    background: active ? "rgba(44, 229, 181, 0.12)" : "#0B111C",
    border: `1px solid ${active ? "#2CE5B5" : "#1B2638"}`,
    color: "#E2E8F0",
    textDecoration: "none",
    textAlign: "left",
    cursor: to || onClick ? "pointer" : "default",
    fontSize: "12px",
    lineHeight: 1.3,
  };

  const inner = (
    <>
      <span
        style={{
          color: "#2CE5B5",
          fontWeight: 600,
          fontFamily: "var(--font-outlier, ui-monospace, monospace)",
          fontSize: "11px",
        }}
      >
        {tacticId} · {tacticName}
      </span>
      {techniqueId && (
        <span style={{ color: "#CBD5E1", fontSize: "11.5px" }}>
          {techniqueId}
          {techniqueName ? ` — ${techniqueName}` : ""}
        </span>
      )}
    </>
  );

  if (to) {
    return (
      <a
        href={to}
        className={`soc-mitre-pill ${className}`.trim()}
        style={baseStyle}
      >
        {inner}
      </a>
    );
  }
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-pressed={active}
        className={`soc-mitre-pill ${className}`.trim()}
        style={baseStyle}
      >
        {inner}
      </button>
    );
  }
  return (
    <div className={`soc-mitre-pill ${className}`.trim()} style={baseStyle}>
      {inner}
    </div>
  );
}

export interface SocKpiTileProps {
  label: string;
  value: string | number;
  sub?: string;
  delta?: string;
  to?: string;
  sparkline?: number[];
  tone?:
    "teal" | "blue" | "healthy" | "violet" | "warn" | "critical" | "neutral";
  active?: boolean;
  onClick?: () => void;
  className?: string;
}

export function SocKpiTile({
  label,
  value,
  sub,
  delta,
  to,
  sparkline,
  tone = "teal",
  active = false,
  onClick,
  className = "",
}: SocKpiTileProps) {
  const accent = TONE_COLOR[tone] ?? "#2CE5D0";
  const tileStyle: CSSProperties = {
    display: "flex",
    flexDirection: "column",
    justifyContent: "space-between",
    gap: "8px",
    padding: "14px 16px",
    borderRadius: "10px",
    background: active ? "#0D1626" : "#0A0E14",
    border: `1px solid ${active ? accent : "#17202B"}`,
    color: "#F8FAFC",
    textDecoration: "none",
    textAlign: "left",
    minWidth: 0,
    cursor: to || onClick ? "pointer" : "default",
    transition: "border-color 140ms ease, background-color 140ms ease",
  };

  const content = (
    <>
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
            fontWeight: 600,
            letterSpacing: "0.06em",
            textTransform: "uppercase",
          }}
        >
          {label}
        </span>
        {delta && (
          <span
            style={{
              color: accent,
              fontSize: "11px",
              fontWeight: 600,
              fontVariantNumeric: "tabular-nums",
            }}
          >
            {delta}
          </span>
        )}
      </div>
      <div
        style={{
          display: "flex",
          alignItems: "flex-end",
          justifyContent: "space-between",
          gap: "10px",
        }}
      >
        <div style={{ minWidth: 0 }}>
          <div
            style={{
              color: "#F8FAFC",
              fontSize: "24px",
              fontWeight: 600,
              lineHeight: 1.1,
              letterSpacing: "-0.02em",
              fontVariantNumeric: "tabular-nums",
            }}
          >
            {value}
          </div>
          {sub && (
            <div
              style={{
                marginTop: "4px",
                color: "#94A3B8",
                fontSize: "11.5px",
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              {sub}
            </div>
          )}
        </div>
        {sparkline && sparkline.length > 1 && (
          <SparklineSvg
            values={sparkline}
            color={accent}
            width={78}
            height={28}
            label={`${label} trend`}
          />
        )}
      </div>
    </>
  );

  if (to) {
    return (
      <a
        href={to}
        className={`soc-kpi-tile ${className}`.trim()}
        style={tileStyle}
      >
        {content}
      </a>
    );
  }
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className={`soc-kpi-tile ${className}`.trim()}
        style={tileStyle}
      >
        {content}
      </button>
    );
  }
  return (
    <div className={`soc-kpi-tile ${className}`.trim()} style={tileStyle}>
      {content}
    </div>
  );
}
