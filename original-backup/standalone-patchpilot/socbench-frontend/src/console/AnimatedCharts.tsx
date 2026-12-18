import { useEffect, useId, useState, type ReactNode } from "react";
import { casePath } from "../api";
import { prefersReducedMotion } from "../motion";
import { redactSecrets } from "../redact";
import type { SeverityCode, SupportedEndpointId } from "./data";
import { SeverityBadge, SparklineSvg } from "./shared";

export const ENDPOINT_COLORS: Record<SupportedEndpointId, string> = {
  beh: "#2CE5D0",
  "chaos-game": "#38BDF8",
  upg: "#8B5CF6",
  "chaos-game-gitlab": "#F97316",
};

const SEV_COLOR: Record<SeverityCode, string> = {
  C: "#EF4444",
  H: "#F97316",
  M: "#EAB308",
  L: "#3B82F6",
};

const SEV_TEXT_COLOR: Record<SeverityCode, string> = {
  C: "#FCA5A5",
  H: "#FDBA74",
  M: "#FDE047",
  L: "#93C5FD",
};

const SEV_PARAM: Record<SeverityCode, string> = {
  C: "critical",
  H: "high",
  M: "medium",
  L: "low",
};

const SEV_LABEL: Record<SeverityCode, string> = {
  C: "Critical",
  H: "High",
  M: "Medium",
  L: "Low",
};

function useReducedMotionFlag(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    if (typeof window === "undefined") return;
    setReduced(prefersReducedMotion());
  }, []);
  return reduced;
}

function toSeverityCode(sev: string): SeverityCode {
  switch (sev.toLowerCase()) {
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

function polarPoint(cx: number, cy: number, r: number, deg: number) {
  const rad = (deg * Math.PI) / 180;
  return {
    x: Number((cx + Math.cos(rad) * r).toFixed(2)),
    y: Number((cy + Math.sin(rad) * r).toFixed(2)),
  };
}

function describeArc(
  cx: number,
  cy: number,
  r: number,
  startDeg: number,
  endDeg: number,
): string {
  const start = polarPoint(cx, cy, r, startDeg);
  const end = polarPoint(cx, cy, r, endDeg);
  const largeArc = Math.abs(endDeg - startDeg) > 180 ? 1 : 0;
  return `M ${start.x} ${start.y} A ${r} ${r} 0 ${largeArc} 1 ${end.x} ${end.y}`;
}

/* ==========================================================================
   1. PipelineHeroFlow: 3-Stage Animated Pipeline
   ========================================================================== */

export interface PipelineEndpointDatum {
  id: SupportedEndpointId;
  name: string;
  shortName: string;
  color: string;
  ingestedEvents: number;
  openCases: number;
  totalCases: number;
  connectorState: string;
}

export interface PipelineHeroFlowProps {
  endpoints: PipelineEndpointDatum[];
  selectedEndpoint: string;
  telemetryTotal: number;
  totalCases: number;
  autoClosed: number;
  manualCases?: number;
  resolvedCases: number;
  openCases: number;
  severityCounts: Record<SeverityCode, number>;
  severityFilter: SeverityCode | "all";
  onSelectEndpoint?: (id: string) => void;
  onOpenDynamicView: () => void;
  onSelectSeverity?: (sev: SeverityCode) => void;
}

export function PipelineHeroFlow({
  endpoints,
  selectedEndpoint,
  telemetryTotal,
  totalCases,
  autoClosed,
  manualCases = 0,
  resolvedCases,
  openCases,
  severityCounts,
  severityFilter,
  onSelectEndpoint,
  onOpenDynamicView,
  onSelectSeverity,
}: PipelineHeroFlowProps) {
  const uid = useId().replace(/:/g, "");
  const reduced = useReducedMotionFlag();
  const [hoveredBranch, setHoveredBranch] = useState<string | null>(null);

  const visibleEndpoints = endpoints.slice(0, 4);
  const epYCoords = [72, 152, 232, 312];
  const hubY = 192;
  const sphereX = 582;
  const sphereY = 192;
  const casesX = 748;
  const casesY = 192;

  const autoRatio =
    totalCases > 0 ? Math.min(1, Math.max(0, autoClosed / totalCases)) : 0.65;
  const autoRibbonW = Math.max(7, Math.round(7 + autoRatio * 8));
  void manualCases;

  // 72-tick precision outer dial ring
  const dialTicks = Array.from({ length: 72 }, (_, i) => {
    const angle = i * 5;
    const isMajor = i % 6 === 0;
    const p1 = polarPoint(sphereX, sphereY, isMajor ? 79 : 82, angle);
    const p2 = polarPoint(sphereX, sphereY, 87, angle);
    return { angle, isMajor, p1, p2 };
  });

  // 3 concentric correlation rings
  const ring1Dots = Array.from({ length: 16 }, (_, i) => {
    const pt = polarPoint(sphereX, sphereY, 68, i * (360 / 16));
    const palette = ["#2CE5D0", "#38BDF8", "#14D9C4", "#2CE5D0"];
    return {
      ...pt,
      color: palette[i % palette.length],
      r: i % 2 === 0 ? 2.5 : 1.8,
    };
  });
  const ring2Dots = Array.from({ length: 12 }, (_, i) => {
    const pt = polarPoint(sphereX, sphereY, 51, i * (360 / 12) + 15);
    const palette = ["#14D9C4", "#38BDF8", "#F59E0B", "#2CE5D0"];
    return {
      ...pt,
      color: palette[i % palette.length],
      r: i % 3 === 0 ? 2.5 : 1.9,
    };
  });
  const ring3Dots = Array.from({ length: 8 }, (_, i) => {
    const pt = polarPoint(sphereX, sphereY, 36, i * (360 / 8));
    return { ...pt, color: i % 2 === 0 ? "#2CE5D0" : "#F59E0B", r: 2.1 };
  });

  // Left 120-degree radial tick arc behind the 4 endpoints
  const leftArcD = describeArc(418, 192, 345, 132, 228);
  const leftArcTicks = Array.from({ length: 21 }, (_, i) => {
    const angle = 132 + i * ((228 - 132) / 20);
    const p1 = polarPoint(418, 192, 339, angle);
    const p2 = polarPoint(418, 192, 346, angle);
    return { angle, p1, p2 };
  });

  const inboundPathD = `M 470,${hubY} L 492,${sphereY}`;
  const outboundPathD = `M 672,${sphereY} L 702,${casesY}`;
  const autoPathD = `M 796,192 C 836,192 848,192 888,192`;
  const autoResolveD = `M 1012,172 C 1034,172 1034,121 1054,121`;

  const sevList: SeverityCode[] = ["C", "H", "M", "L"];
  const activeHoverText = (() => {
    switch (hoveredBranch) {
      case "automated":
        return `Autonomous AI resolution: ${autoClosed.toLocaleString("en-US")} cases verified and closed autonomously (100% AI-driven).`;
      case "resolved":
        return `Resolved Cases: ${resolvedCases.toLocaleString("en-US")} closed autonomously by the AI pipeline.`;
      case "open":
        return `Open Cases: ${openCases.toLocaleString("en-US")} active investigations (${sevList.map((s) => `${SEV_LABEL[s]} ${severityCounts[s]}`).join(" · ")}).`;
      case "C":
      case "H":
      case "M":
      case "L":
        return `${SEV_LABEL[hoveredBranch]} severity thread: ${severityCounts[hoveredBranch]} open cases — click to filter queue.`;
      default:
        return "Live telemetry correlates across 4 endpoints into 100% autonomous AI investigation and case resolution. Click the center sphere for Dynamic View.";
    }
  })();

  return (
    <div className="soc-pipeline-wrap" style={{ position: "relative" }}>
      <div style={{ position: "relative", width: "100%", overflow: "hidden" }}>
        <svg
          viewBox="0 0 1160 384"
          className="soc-hero-svg"
          shapeRendering="geometricPrecision"
          textRendering="geometricPrecision"
          style={{ fontFamily: "Inter, system-ui, sans-serif" }}
          role="img"
          aria-label="3-Stage SOC Telemetry Correlation and Incident Resolution Pipeline"
        >
          <title>
            3-Stage SOC Telemetry Correlation and Incident Resolution Pipeline
          </title>
          <defs>
            <radialGradient id={`${uid}-sphere-glow`} cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#2CE5D0" stopOpacity="0.18" />
              <stop offset="68%" stopColor="#38BDF8" stopOpacity="0.05" />
              <stop offset="100%" stopColor="#040609" stopOpacity="0" />
            </radialGradient>
            <linearGradient
              id={`${uid}-auto-grad`}
              x1="0%"
              y1="0%"
              x2="100%"
              y2="0%"
            >
              <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#14D9C4" stopOpacity="0.98" />
            </linearGradient>
            <linearGradient
              id={`${uid}-manual-grad`}
              x1="0%"
              y1="0%"
              x2="100%"
              y2="0%"
            >
              <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.78" />
              <stop offset="100%" stopColor="#8B5CF6" stopOpacity="0.95" />
            </linearGradient>
          </defs>

          {/* Stage 1 Header & Subtle Dashed 120° Radial Tick Arc */}
          <text
            x="20"
            y="24"
            fill="#94A3B8"
            fontSize="11"
            fontWeight="700"
            letterSpacing="1.4"
          >
            4 ENDPOINTS
          </text>
          <text
            x={sphereX}
            y="24"
            textAnchor="middle"
            fill="#94A3B8"
            fontSize="11"
            fontWeight="700"
            letterSpacing="1.4"
          >
            CORRELATION ENGINE
          </text>
          <text
            x="960"
            y="24"
            textAnchor="middle"
            fill="#94A3B8"
            fontSize="11"
            fontWeight="700"
            letterSpacing="1.4"
          >
            100% AUTONOMOUS RESOLUTION
          </text>

          <path
            d={leftArcD}
            fill="none"
            stroke="#1E293B"
            strokeWidth="1.2"
            strokeDasharray="4 5"
          />
          {leftArcTicks.map((t) => (
            <line
              key={t.angle}
              x1={t.p1.x}
              y1={t.p1.y}
              x2={t.p2.x}
              y2={t.p2.y}
              stroke="#334155"
              strokeWidth="1.2"
            />
          ))}

          {/* Stage 1: 4 Endpoint Bezier Splines & Cards */}
          {visibleEndpoints.map((ep, idx) => {
            const y = epYCoords[idx] ?? 72 + idx * 80;
            const pathId = `${uid}-ep-curve-${ep.id}`;
            const splineD = `M 250,${y} C 314,${y} 326,${hubY} 376,${hubY}`;
            const isDimmed =
              selectedEndpoint !== "all" && selectedEndpoint !== ep.id;
            const isSelected = selectedEndpoint === ep.id;

            return (
              <g
                key={ep.id}
                style={{
                  opacity: isDimmed ? 0.38 : 1,
                  transition: "opacity 180ms ease",
                  cursor: onSelectEndpoint ? "pointer" : "default",
                }}
                onClick={() => onSelectEndpoint?.(isSelected ? "all" : ep.id)}
              >
                {/* Crisp vector spline + animated dash stream */}
                <path
                  id={pathId}
                  d={splineD}
                  fill="none"
                  stroke={ep.color}
                  strokeOpacity={isDimmed ? 0.22 : 0.45}
                  strokeWidth="1.9"
                  strokeLinecap="round"
                  data-draw=""
                />
                {!reduced && (
                  <path
                    d={splineD}
                    fill="none"
                    stroke={ep.color}
                    strokeOpacity={isDimmed ? 0.22 : 0.92}
                    strokeWidth="2"
                    strokeDasharray="6 11"
                    strokeLinecap="round"
                  >
                    <animate
                      attributeName="stroke-dashoffset"
                      from="34"
                      to="0"
                      dur={`${2 + idx * 0.28}s`}
                      repeatCount="indefinite"
                    />
                  </path>
                )}
                {/* Crisp vector light-pulse packets */}
                {!reduced && (
                  <>
                    <circle
                      r="3.2"
                      fill={ep.color}
                      stroke="#040609"
                      strokeWidth="0.9"
                    >
                      <animateMotion
                        path={splineD}
                        dur={`${2.5 + idx * 0.3}s`}
                        begin={`${idx * 0.38}s`}
                        repeatCount="indefinite"
                      />
                    </circle>
                    <circle r="2" fill="#F8FAFC" opacity="0.92">
                      <animateMotion
                        path={splineD}
                        dur={`${2.5 + idx * 0.3}s`}
                        begin={`${1.25 + idx * 0.38}s`}
                        repeatCount="indefinite"
                      />
                    </circle>
                  </>
                )}

                {/* Endpoint Node Card */}
                <rect
                  x="18"
                  y={y - 29}
                  width="232"
                  height="58"
                  rx="10"
                  fill="#0A0E14"
                  stroke={isSelected ? ep.color : "#17202B"}
                  strokeWidth={isSelected ? "1.6" : "1.1"}
                />
                {/* Semantic icon badge */}
                <rect
                  x="29"
                  y={y - 16}
                  width="32"
                  height="32"
                  rx="8"
                  fill={ep.color}
                  fillOpacity="0.14"
                  stroke={ep.color}
                  strokeOpacity="0.5"
                  strokeWidth="1"
                />
                <circle cx="45" cy={y} r="5.5" fill={ep.color} />
                <text
                  x="71"
                  y={y - 5}
                  fill="#F8FAFC"
                  fontSize={ep.name.length > 20 ? "10.5" : "12"}
                  fontWeight="600"
                >
                  {ep.name}
                </text>
                <text
                  x="71"
                  y={y + 13}
                  fill="#94A3B8"
                  fontSize="10.5"
                  fontWeight="500"
                >
                  {`${ep.ingestedEvents.toLocaleString("en-US")} ev · ${ep.openCases} open`}
                </text>
              </g>
            );
          })}

          {/* TELEMETRY EVENTS Hub */}
          <g>
            <rect
              x="376"
              y="150"
              width="96"
              height="84"
              rx="12"
              fill="#0A0E14"
              stroke="#1E293B"
              strokeWidth="1.2"
            />
            <text
              x="424"
              y="173"
              textAnchor="middle"
              fill="#94A3B8"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.7"
            >
              TELEMETRY
            </text>
            <text
              x="424"
              y="186"
              textAnchor="middle"
              fill="#94A3B8"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.7"
            >
              EVENTS
            </text>
            <text
              x="424"
              y="214"
              textAnchor="middle"
              fill="#38BDF8"
              fontSize="19"
              fontWeight="700"
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {telemetryTotal.toLocaleString("en-US")}
            </text>
          </g>

          {/* Stage 2: Inbound & Outbound Particle Bridges */}
          <path
            id={`${uid}-inbound`}
            d={inboundPathD}
            fill="none"
            stroke="#38BDF8"
            strokeWidth="2"
            strokeDasharray="4 5"
          >
            {!reduced && (
              <animate
                attributeName="stroke-dashoffset"
                from="18"
                to="0"
                dur="0.9s"
                repeatCount="indefinite"
              />
            )}
          </path>
          <path
            id={`${uid}-outbound`}
            d={outboundPathD}
            fill="none"
            stroke="#14D9C4"
            strokeWidth="2"
            strokeDasharray="4 5"
          >
            {!reduced && (
              <animate
                attributeName="stroke-dashoffset"
                from="18"
                to="0"
                dur="0.9s"
                repeatCount="indefinite"
              />
            )}
          </path>
          {!reduced && (
            <>
              <circle r="3" fill="#38BDF8" stroke="#040609" strokeWidth="0.9">
                <animateMotion
                  path={inboundPathD}
                  dur="1.05s"
                  repeatCount="indefinite"
                />
              </circle>
              <circle r="2.2" fill="#F8FAFC">
                <animateMotion
                  path={inboundPathD}
                  dur="1.05s"
                  begin="0.52s"
                  repeatCount="indefinite"
                />
              </circle>
              <circle r="3" fill="#14D9C4" stroke="#040609" strokeWidth="0.9">
                <animateMotion
                  path={outboundPathD}
                  dur="1.05s"
                  repeatCount="indefinite"
                />
              </circle>
              <circle r="2.2" fill="#F8FAFC">
                <animateMotion
                  path={outboundPathD}
                  dur="1.05s"
                  begin="0.52s"
                  repeatCount="indefinite"
                />
              </circle>
            </>
          )}

          {/* Stage 2: Concentric Correlation Engine Sphere (Pure Vector Rotation) */}
          <g>
            <circle
              cx={sphereX}
              cy={sphereY}
              r="94"
              fill={`url(#${uid}-sphere-glow)`}
            />
            <circle
              cx={sphereX}
              cy={sphereY}
              r="88"
              fill="#060A10"
              stroke="#1E293B"
              strokeWidth="1.2"
            />
            {/* 72-tick precision outer dial ring */}
            <g>
              {!reduced && (
                <animateTransform
                  attributeName="transform"
                  type="rotate"
                  from={`0 ${sphereX} ${sphereY}`}
                  to={`360 ${sphereX} ${sphereY}`}
                  dur="48s"
                  repeatCount="indefinite"
                />
              )}
              {dialTicks.map((t) => (
                <line
                  key={t.angle}
                  x1={t.p1.x}
                  y1={t.p1.y}
                  x2={t.p2.x}
                  y2={t.p2.y}
                  stroke={t.isMajor ? "#2CE5D0" : "#334155"}
                  strokeWidth={t.isMajor ? "1.6" : "1"}
                  strokeOpacity={t.isMajor ? "0.95" : "0.68"}
                />
              ))}
            </g>

            {/* Ring 1 */}
            <circle
              cx={sphereX}
              cy={sphereY}
              r="68"
              fill="none"
              stroke="#132234"
              strokeWidth="1"
            />
            <g>
              {!reduced && (
                <animateTransform
                  attributeName="transform"
                  type="rotate"
                  from={`0 ${sphereX} ${sphereY}`}
                  to={`360 ${sphereX} ${sphereY}`}
                  dur="26s"
                  repeatCount="indefinite"
                />
              )}
              {ring1Dots.map((d, idx) => (
                <circle
                  key={idx}
                  cx={d.x}
                  cy={d.y}
                  r={d.r}
                  fill={d.color}
                  opacity="0.92"
                />
              ))}
            </g>

            {/* Ring 2 */}
            <circle
              cx={sphereX}
              cy={sphereY}
              r="51"
              fill="none"
              stroke="#132A38"
              strokeWidth="1"
              strokeDasharray="3 4"
            />
            <g>
              {!reduced && (
                <animateTransform
                  attributeName="transform"
                  type="rotate"
                  from={`360 ${sphereX} ${sphereY}`}
                  to={`0 ${sphereX} ${sphereY}`}
                  dur="20s"
                  repeatCount="indefinite"
                />
              )}
              {ring2Dots.map((d, idx) => (
                <circle
                  key={idx}
                  cx={d.x}
                  cy={d.y}
                  r={d.r}
                  fill={d.color}
                  opacity="0.95"
                />
              ))}
            </g>

            {/* Ring 3 */}
            <circle
              cx={sphereX}
              cy={sphereY}
              r="36"
              fill="none"
              stroke="#1C3648"
              strokeWidth="1"
            />
            <g>
              {!reduced && (
                <animateTransform
                  attributeName="transform"
                  type="rotate"
                  from={`0 ${sphereX} ${sphereY}`}
                  to={`360 ${sphereX} ${sphereY}`}
                  dur="15s"
                  repeatCount="indefinite"
                />
              )}
              {ring3Dots.map((d, idx) => (
                <circle key={idx} cx={d.x} cy={d.y} r={d.r} fill={d.color} />
              ))}
            </g>

            {/* Live Radar Sweep Sector */}
            {!reduced && (
              <g>
                <animateTransform
                  attributeName="transform"
                  type="rotate"
                  from={`0 ${sphereX} ${sphereY}`}
                  to={`360 ${sphereX} ${sphereY}`}
                  dur="6.5s"
                  repeatCount="indefinite"
                />
                <path
                  d={`M ${sphereX} ${sphereY} L ${sphereX} ${sphereY - 78} A 78 78 0 0 1 ${sphereX + 55.15} ${sphereY - 55.15} Z`}
                  fill="#2CE5D0"
                  fillOpacity="0.11"
                />
                <line
                  x1={sphereX}
                  y1={sphereY}
                  x2={sphereX}
                  y2={sphereY - 78}
                  stroke="#2CE5D0"
                  strokeWidth="1.4"
                  strokeOpacity="0.85"
                />
              </g>
            )}

            {/* Crisp vector pulse around Sphere Hub */}
            {!reduced && (
              <circle
                cx={sphereX}
                cy={sphereY}
                r="27"
                fill="none"
                stroke="#2CE5D0"
                strokeWidth="1.2"
                opacity="0"
              >
                <animate
                  attributeName="r"
                  values="27;35;27"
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

            {/* Sphere Center Hub */}
            <circle
              cx={sphereX}
              cy={sphereY}
              r="27"
              fill="#0A0E14"
              stroke="#2CE5D0"
              strokeWidth="1.6"
            />
            <text
              x={sphereX}
              y={sphereY - 2}
              textAnchor="middle"
              fill="#2CE5D0"
              fontSize="9.5"
              fontWeight="700"
              letterSpacing="0.5"
            >
              DYNAMIC
            </text>
            <text
              x={sphereX}
              y={sphereY + 10}
              textAnchor="middle"
              fill="#CBD5E1"
              fontSize="9"
              fontWeight="600"
              letterSpacing="0.4"
            >
              RADAR
            </text>
          </g>

          {/* CASES Hub */}
          <g>
            <rect
              x="702"
              y="150"
              width="94"
              height="84"
              rx="12"
              fill="#0A0E14"
              stroke="#1E293B"
              strokeWidth="1.2"
            />
            <text
              x={casesX}
              y="178"
              textAnchor="middle"
              fill="#94A3B8"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.9"
            >
              CASES
            </text>
            <text
              x={casesX}
              y="211"
              textAnchor="middle"
              fill="#F8FAFC"
              fontSize="21"
              fontWeight="700"
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {totalCases.toLocaleString("en-US")}
            </text>
          </g>

          {/* Stage 3: 100% Autonomous AI Resolution Ribbon */}
          <g
            onMouseEnter={() => setHoveredBranch("automated")}
            onMouseLeave={() => setHoveredBranch(null)}
          >
            <path
              id={`${uid}-auto-ribbon`}
              d={autoPathD}
              fill="none"
              stroke={`url(#${uid}-auto-grad)`}
              strokeWidth={autoRibbonW}
              strokeOpacity={hoveredBranch === "automated" ? 1 : 0.9}
              strokeLinecap="round"
              data-draw=""
            />
            {!reduced && (
              <>
                <path
                  d={autoPathD}
                  fill="none"
                  stroke="#E0F2FE"
                  strokeWidth="1.6"
                  strokeOpacity="0.6"
                  strokeDasharray="6 10"
                  strokeLinecap="round"
                >
                  <animate
                    attributeName="stroke-dashoffset"
                    from="32"
                    to="0"
                    dur="1.45s"
                    repeatCount="indefinite"
                  />
                </path>
                <circle
                  r="3.1"
                  fill="#2CE5D0"
                  stroke="#040609"
                  strokeWidth="0.9"
                >
                  <animateMotion
                    path={autoPathD}
                    dur="1.8s"
                    repeatCount="indefinite"
                  />
                </circle>
                <circle r="2" fill="#F8FAFC">
                  <animateMotion
                    path={autoPathD}
                    dur="1.8s"
                    begin="0.9s"
                    repeatCount="indefinite"
                  />
                </circle>
              </>
            )}
          </g>

          {/* AUTONOMOUS AI Node (100% Autonomous) */}
          <g
            onMouseEnter={() => setHoveredBranch("automated")}
            onMouseLeave={() => setHoveredBranch(null)}
          >
            <rect
              x="888"
              y="148"
              width="124"
              height="88"
              rx="12"
              fill="#0A0E14"
              stroke={hoveredBranch === "automated" ? "#14D9C4" : "#1D3542"}
              strokeWidth="1.5"
            />
            <text
              x="950"
              y="170"
              textAnchor="middle"
              fill="#14D9C4"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.8"
            >
              AUTONOMOUS AI
            </text>
            <text
              x="950"
              y="200"
              textAnchor="middle"
              fill="#F8FAFC"
              fontSize="21"
              fontWeight="700"
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {autoClosed.toLocaleString("en-US")}
            </text>
            <text
              x="950"
              y="220"
              textAnchor="middle"
              fill="#2CE5D0"
              fontSize="9.5"
              fontWeight="700"
              letterSpacing="0.8"
            >
              100% AUTO
            </text>
          </g>

          {/* Autonomous Curve to RESOLVED CASES */}
          <path
            id={`${uid}-res-auto`}
            d={autoResolveD}
            fill="none"
            stroke="#14D9C4"
            strokeWidth="2.4"
            strokeOpacity={hoveredBranch === "resolved" ? 1 : 0.88}
            data-draw=""
          />
          {!reduced && (
            <>
              <path
                d={autoResolveD}
                fill="none"
                stroke="#A7F3D0"
                strokeWidth="1.3"
                strokeDasharray="5 7"
                strokeOpacity="0.65"
              >
                <animate
                  attributeName="stroke-dashoffset"
                  from="24"
                  to="0"
                  dur="1.4s"
                  repeatCount="indefinite"
                />
              </path>
              <circle r="2.7" fill="#22C55E" stroke="#040609" strokeWidth="0.8">
                <animateMotion
                  path={autoResolveD}
                  dur="1.6s"
                  repeatCount="indefinite"
                />
              </circle>
            </>
          )}

          {/* RESOLVED CASES Node */}
          <g
            onMouseEnter={() => setHoveredBranch("resolved")}
            onMouseLeave={() => setHoveredBranch(null)}
          >
            <rect
              x="1054"
              y="84"
              width="92"
              height="74"
              rx="10"
              fill="#0A0E14"
              stroke={hoveredBranch === "resolved" ? "#22C55E" : "#17202B"}
              strokeWidth="1.3"
            />
            <text
              x="1100"
              y="105"
              textAnchor="middle"
              fill="#94A3B8"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.7"
            >
              RESOLVED
            </text>
            <text
              x="1100"
              y="118"
              textAnchor="middle"
              fill="#94A3B8"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.7"
            >
              CASES
            </text>
            <text
              x="1100"
              y="145"
              textAnchor="middle"
              fill="#4ADE80"
              fontSize="19"
              fontWeight="700"
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {resolvedCases.toLocaleString("en-US")}
            </text>
          </g>

          {/* 4 Clickable Severity Threads feeding OPEN CASES */}
          {sevList.map((sev, idx) => {
            const startY = 204 + idx * 8;
            const endY = 250 + idx * 14;
            const threadD = `M 1012,${startY} C 1032,${startY} 1032,${endY} 1054,${endY}`;
            const threadId = `${uid}-sev-${sev}`;
            const isDim = severityFilter !== "all" && severityFilter !== sev;
            const isActive = hoveredBranch === sev || severityFilter === sev;
            const hasSevCases = severityCounts[sev] > 0;
            return (
              <g
                key={sev}
                style={{
                  opacity: isDim ? 0.3 : 1,
                  cursor: "pointer",
                  transition: "opacity 160ms ease",
                }}
                onMouseEnter={() => setHoveredBranch(sev)}
                onMouseLeave={() => setHoveredBranch(null)}
                onClick={() => onSelectSeverity?.(sev)}
              >
                <path
                  id={threadId}
                  d={threadD}
                  fill="none"
                  stroke={SEV_COLOR[sev]}
                  strokeWidth={isActive ? "2.4" : "1.8"}
                  strokeOpacity={isActive ? 1 : 0.72}
                  data-draw=""
                />
                {!reduced && (
                  <>
                    <path
                      d={threadD}
                      fill="none"
                      stroke={SEV_TEXT_COLOR[sev]}
                      strokeWidth="1.4"
                      strokeDasharray="4 6"
                      strokeOpacity={hasSevCases || isActive ? 0.88 : 0.45}
                    >
                      <animate
                        attributeName="stroke-dashoffset"
                        from="20"
                        to="0"
                        dur={`${1.5 + idx * 0.25}s`}
                        repeatCount="indefinite"
                      />
                    </path>
                    <circle
                      r={hasSevCases || isActive ? "2.5" : "2"}
                      fill={SEV_COLOR[sev]}
                      stroke="#040609"
                      strokeWidth="0.7"
                    >
                      <animateMotion
                        path={threadD}
                        dur={`${hasSevCases ? 1.8 : 2.9 + idx * 0.25}s`}
                        begin={`${idx * 0.35}s`}
                        repeatCount="indefinite"
                      />
                    </circle>
                  </>
                )}
              </g>
            );
          })}

          {/* OPEN CASES Node */}
          <g
            onMouseEnter={() => setHoveredBranch("open")}
            onMouseLeave={() => setHoveredBranch(null)}
          >
            <rect
              x="1054"
              y="228"
              width="92"
              height="90"
              rx="10"
              fill="#0A0E14"
              stroke={hoveredBranch === "open" ? "#F97316" : "#17202B"}
              strokeWidth="1.3"
            />
            <text
              x="1100"
              y="250"
              textAnchor="middle"
              fill="#94A3B8"
              fontSize="10"
              fontWeight="700"
              letterSpacing="0.7"
            >
              OPEN CASES
            </text>
            <text
              x="1100"
              y="280"
              textAnchor="middle"
              fill="#F8FAFC"
              fontSize="21"
              fontWeight="700"
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {openCases.toLocaleString("en-US")}
            </text>
            <text
              x="1100"
              y="302"
              textAnchor="middle"
              fill="#CBD5E1"
              fontSize="10"
              fontWeight="600"
            >
              {`C:${severityCounts.C} H:${severityCounts.H}`}
            </text>
          </g>
        </svg>

        {/* Accessible HTML Sphere Button Overlay for Dynamic View */}
        <button
          type="button"
          onClick={onOpenDynamicView}
          aria-label="Open Dynamic View correlation radar"
          title="Click to switch to Dynamic View"
          style={{
            position: "absolute",
            left: "50.17%",
            top: "50%",
            transform: "translate(-50%, -50%)",
            width: "14.5%",
            aspectRatio: "1 / 1",
            borderRadius: "50%",
            border: "1px solid transparent",
            background: "transparent",
            cursor: "pointer",
            padding: 0,
          }}
        />
      </div>

      {/* Accessible Interactive Readout & Clickable Severity Threads */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "10px 16px",
          padding: "10px 14px",
          borderRadius: "9px",
          border: "1px solid #17202B",
          background: "#0A0E14",
        }}
      >
        <p
          aria-live="polite"
          style={{
            margin: 0,
            fontSize: "12.5px",
            color: "#CBD5E1",
            lineHeight: 1.4,
          }}
        >
          {activeHoverText}
        </p>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            gap: "8px",
          }}
          role="group"
          aria-label="Open cases by severity"
        >
          {sevList.map((code) => (
            <a
              key={code}
              href={`#/cases?severity=${SEV_PARAM[code]}`}
              style={{
                textDecoration: "none",
                opacity:
                  severityFilter === "all" || severityFilter === code
                    ? 1
                    : 0.45,
              }}
              onMouseEnter={() => setHoveredBranch(code)}
              onMouseLeave={() => setHoveredBranch(null)}
            >
              <SeverityBadge
                severity={code}
                count={severityCounts[code]}
                showLabel
              />
            </a>
          ))}
        </div>
      </div>
    </div>
  );
}

/* ==========================================================================
   2. OrbitalDynamicRadar: 360° Dynamic Radar View
   ========================================================================== */

export interface OrbitalDynamicRadarProps {
  endpoints: PipelineEndpointDatum[];
  recentCases: {
    id: string;
    title: string;
    severity: string;
    status: string;
    entity: string;
    updatedAt: string;
  }[];
  autonomyRatePct: number;
  openCases: number;
  severityFilter: SeverityCode | "all";
  endpointFilter: string;
  onSelectEndpoint?: (id: string) => void;
}

export function OrbitalDynamicRadar({
  endpoints,
  recentCases,
  autonomyRatePct,
  openCases,
  severityFilter,
  endpointFilter,
  onSelectEndpoint,
}: OrbitalDynamicRadarProps) {
  const uid = useId().replace(/:/g, "");
  const reduced = useReducedMotionFlag();
  const cx = 280;
  const cy = 280;

  const ticks = Array.from({ length: 72 }, (_, i) => {
    const angle = i * 5;
    const major = i % 6 === 0;
    const p1 = polarPoint(cx, cy, major ? 248 : 254, angle);
    const p2 = polarPoint(cx, cy, 262, angle);
    return { angle, major, p1, p2 };
  });

  const quadrantAngles = [-45, 45, 135, 225];
  const visibleEndpoints = endpoints.slice(0, 4);

  const filteredCases = recentCases.filter((c) => {
    if (
      severityFilter !== "all" &&
      toSeverityCode(c.severity) !== severityFilter
    )
      return false;
    return true;
  });
  const plottedCases = filteredCases.slice(0, 8);

  const centerR = 76;
  const centerCirc = 2 * Math.PI * centerR;
  const clampedPct = Math.max(0, Math.min(100, autonomyRatePct));
  const centerOffset = centerCirc * (1 - clampedPct / 100);

  return (
    <div
      className="soc-radar-stage"
      style={{
        position: "relative",
        width: "100%",
        maxWidth: "520px",
        aspectRatio: "1 / 1",
        margin: "0 auto",
        borderRadius: "50%",
        background:
          "radial-gradient(circle, rgba(16, 40, 60, 0.36) 0%, #05080D 72%)",
        overflow: "hidden",
      }}
    >
      <svg
        viewBox="0 0 560 560"
        className="soc-hero-svg"
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        style={{ fontFamily: "Inter, system-ui, sans-serif" }}
        role="img"
        aria-label="Dynamic Orbital SOC Correlation Radar"
      >
        <title>Dynamic Orbital SOC Correlation Radar</title>
        <defs>
          <linearGradient
            id={`${uid}-sweep`}
            x1="0%"
            y1="0%"
            x2="100%"
            y2="100%"
          >
            <stop offset="0%" stopColor="#2CE5D0" stopOpacity="0.2" />
            <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
          </linearGradient>
        </defs>

        {/* Outer 360° Radial Tick Ring (Native SVG Rotation) */}
        <circle
          cx={cx}
          cy={cy}
          r="262"
          fill="none"
          stroke="#17202B"
          strokeWidth="1"
        />
        <g>
          {!reduced && (
            <animateTransform
              attributeName="transform"
              type="rotate"
              from={`0 ${cx} ${cy}`}
              to={`360 ${cx} ${cy}`}
              dur="64s"
              repeatCount="indefinite"
            />
          )}
          {ticks.map((t) => (
            <line
              key={t.angle}
              x1={t.p1.x}
              y1={t.p1.y}
              x2={t.p2.x}
              y2={t.p2.y}
              stroke={t.major ? "#475569" : "#1E293B"}
              strokeWidth={t.major ? "1.4" : "1"}
            />
          ))}
        </g>

        {/* Radar Sweep Sector (Native SVG Rotation — zero CSS raster blur) */}
        <g>
          {!reduced && (
            <animateTransform
              attributeName="transform"
              type="rotate"
              from={`0 ${cx} ${cy}`}
              to={`360 ${cx} ${cy}`}
              dur="8.5s"
              repeatCount="indefinite"
            />
          )}
          <path
            d={`M ${cx},${cy} L ${cx},42 A 238,238 0 0,1 ${polarPoint(cx, cy, 238, -28).x},${polarPoint(cx, cy, 238, -28).y} Z`}
            fill={`url(#${uid}-sweep)`}
          />
          <line
            x1={cx}
            y1={cy}
            x2={cx}
            y2={42}
            stroke="#2CE5D0"
            strokeOpacity="0.52"
            strokeWidth="1.2"
          />
        </g>

        {/* Crosshair & Animated Concentric Orbital Tracks */}
        <line
          x1="44"
          y1={cy}
          x2="516"
          y2={cy}
          stroke="#131C28"
          strokeWidth="1"
          strokeDasharray="3 5"
        />
        <line
          x1={cx}
          y1="44"
          x2={cx}
          y2="516"
          stroke="#131C28"
          strokeWidth="1"
          strokeDasharray="3 5"
        />
        <circle
          cx={cx}
          cy={cy}
          r="218"
          fill="none"
          stroke="#1B2638"
          strokeWidth="1"
          strokeDasharray="3 6"
        >
          {!reduced && (
            <animateTransform
              attributeName="transform"
              type="rotate"
              from={`0 ${cx} ${cy}`}
              to={`360 ${cx} ${cy}`}
              dur="36s"
              repeatCount="indefinite"
            />
          )}
        </circle>
        <circle
          cx={cx}
          cy={cy}
          r="168"
          fill="none"
          stroke="#1E2C40"
          strokeWidth="1.1"
          strokeDasharray="5 5"
        >
          {!reduced && (
            <animateTransform
              attributeName="transform"
              type="rotate"
              from={`360 ${cx} ${cy}`}
              to={`0 ${cx} ${cy}`}
              dur="24s"
              repeatCount="indefinite"
            />
          )}
        </circle>
        <circle
          cx={cx}
          cy={cy}
          r="122"
          fill="none"
          stroke="#1B2638"
          strokeWidth="1"
          strokeDasharray="3 5"
        >
          {!reduced && (
            <animateTransform
              attributeName="transform"
              type="rotate"
              from={`0 ${cx} ${cy}`}
              to={`360 ${cx} ${cy}`}
              dur="18s"
              repeatCount="indefinite"
            />
          )}
        </circle>

        {/* 4 Endpoint Dynamic Telemetry Conduits + Quadrant Nodes */}
        {visibleEndpoints.map((ep, idx) => {
          const deg = quadrantAngles[idx] ?? idx * 90 - 45;
          const pt = polarPoint(cx, cy, 218, deg);
          const hubPt = polarPoint(cx, cy, centerR + 12, deg);
          const ctrlPt = polarPoint(cx, cy, 154, deg + 18);
          const conduitD = `M ${pt.x},${pt.y} Q ${ctrlPt.x},${ctrlPt.y} ${hubPt.x},${hubPt.y}`;
          const conduitId = `${uid}-radar-ep-${ep.id}`;
          const isDim = endpointFilter !== "all" && endpointFilter !== ep.id;
          const isSelected = endpointFilter === ep.id;

          return (
            <g
              key={ep.id}
              style={{
                opacity: isDim ? 0.3 : 1,
                transition: "opacity 160ms",
                cursor: onSelectEndpoint ? "pointer" : "default",
              }}
              onClick={() => onSelectEndpoint?.(ep.id)}
            >
              {/* Curved vector conduit from endpoint into Autonomous Hub */}
              <path
                id={conduitId}
                d={conduitD}
                fill="none"
                stroke={ep.color}
                strokeWidth={isSelected ? "2" : "1.5"}
                strokeOpacity={isSelected ? 0.65 : 0.34}
                strokeLinecap="round"
                data-draw=""
              />
              {!reduced && (
                <>
                  <path
                    d={conduitD}
                    fill="none"
                    stroke={ep.color}
                    strokeWidth="1.7"
                    strokeOpacity="0.88"
                    strokeDasharray="6 10"
                    strokeLinecap="round"
                  >
                    <animate
                      attributeName="stroke-dashoffset"
                      from="32"
                      to="0"
                      dur={`${1.8 + idx * 0.25}s`}
                      repeatCount="indefinite"
                    />
                  </path>
                  <circle
                    r="3.1"
                    fill={ep.color}
                    stroke="#05080D"
                    strokeWidth="0.9"
                  >
                    <animateMotion
                      dur={`${2.1 + idx * 0.25}s`}
                      begin={`${idx * 0.4}s`}
                      repeatCount="indefinite"
                    >
                      <mpath href={`#${conduitId}`} />
                    </animateMotion>
                  </circle>
                  <circle r="1.9" fill="#F8FAFC" opacity="0.95">
                    <animateMotion
                      dur={`${2.1 + idx * 0.25}s`}
                      begin={`${1.05 + idx * 0.4}s`}
                      repeatCount="indefinite"
                    >
                      <mpath href={`#${conduitId}`} />
                    </animateMotion>
                  </circle>
                  {/* Crisp vector pulse beacon on endpoint node */}
                  <circle
                    cx={pt.x}
                    cy={pt.y}
                    r="6"
                    fill="none"
                    stroke={ep.color}
                    strokeWidth="1.2"
                    opacity="0"
                  >
                    <animate
                      attributeName="r"
                      values="6;15;6"
                      dur={`${2.4 + idx * 0.3}s`}
                      repeatCount="indefinite"
                    />
                    <animate
                      attributeName="opacity"
                      values="0.68;0;0.68"
                      dur={`${2.4 + idx * 0.3}s`}
                      repeatCount="indefinite"
                    />
                  </circle>
                </>
              )}
              <circle
                cx={pt.x}
                cy={pt.y}
                r={isSelected ? "6.5" : "5.5"}
                fill={ep.color}
                stroke="#040609"
                strokeWidth="1.5"
              />
              <text
                x={pt.x}
                y={pt.y + (deg > 0 && deg < 180 ? 22 : -26)}
                textAnchor="middle"
                fill="#F8FAFC"
                fontSize="11.5"
                fontWeight="600"
              >
                {ep.shortName}
              </text>
              <text
                x={pt.x}
                y={pt.y + (deg > 0 && deg < 180 ? 36 : -13)}
                textAnchor="middle"
                fill="#94A3B8"
                fontSize="10"
                fontWeight="500"
              >
                {`${ep.ingestedEvents.toLocaleString("en-US")} ev · ${ep.openCases} open`}
              </text>
            </g>
          );
        })}

        {/* Orbital Standby Markers orbiting cleanly when 0 open cases */}
        {plottedCases.length === 0 && (
          <g>
            {!reduced && (
              <animateTransform
                attributeName="transform"
                type="rotate"
                from={`0 ${cx} ${cy}`}
                to={`360 ${cx} ${cy}`}
                dur="30s"
                repeatCount="indefinite"
              />
            )}
            {visibleEndpoints.map((ep, idx) => {
              const innerPt = polarPoint(cx, cy, 122, idx * 90);
              const outerPt = polarPoint(cx, cy, 168, idx * 90 + 45);
              return (
                <g key={`standby-${ep.id}`}>
                  <circle
                    cx={innerPt.x}
                    cy={innerPt.y}
                    r="4"
                    fill={ep.color}
                    opacity="0.85"
                  />
                  <circle
                    cx={outerPt.x}
                    cy={outerPt.y}
                    r="3.2"
                    fill="#2CE5D0"
                    opacity="0.65"
                  />
                </g>
              );
            })}
          </g>
        )}

        {/* Center Animated Ring Gauge + Crisp Perimeter Pulse */}
        {!reduced && (
          <circle
            cx={cx}
            cy={cy}
            r={centerR + 12}
            fill="none"
            stroke="#2CE5D0"
            strokeWidth="1.2"
            opacity="0"
          >
            <animate
              attributeName="r"
              values={`${centerR + 12};${centerR + 22};${centerR + 12}`}
              dur="3s"
              repeatCount="indefinite"
            />
            <animate
              attributeName="opacity"
              values="0.45;0;0.45"
              dur="3s"
              repeatCount="indefinite"
            />
          </circle>
        )}
        <circle
          cx={cx}
          cy={cy}
          r={centerR + 12}
          fill="#05080D"
          stroke="#17202B"
          strokeWidth="1.2"
        />
        <circle
          cx={cx}
          cy={cy}
          r={centerR}
          fill="none"
          stroke="#151E2B"
          strokeWidth="10"
        />
        <circle
          cx={cx}
          cy={cy}
          r={centerR}
          fill="none"
          stroke="#14D9C4"
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={centerCirc}
          strokeDashoffset={centerOffset}
          transform={`rotate(-90 ${cx} ${cy})`}
          data-ring={centerCirc}
        />
        <text
          x={cx}
          y={cy - 4}
          textAnchor="middle"
          fill="#F8FAFC"
          fontSize="30"
          fontWeight="700"
          style={{ fontVariantNumeric: "tabular-nums" }}
        >
          {`${clampedPct}%`}
        </text>
        <text
          x={cx}
          y={cy + 16}
          textAnchor="middle"
          fill="#2CE5D0"
          fontSize="10.5"
          fontWeight="700"
          letterSpacing="1"
        >
          AUTONOMOUS
        </text>
        <text
          x={cx}
          y={cy + 34}
          textAnchor="middle"
          fill="#CBD5E1"
          fontSize="11"
          fontWeight="600"
        >
          {`${openCases} OPEN CASES`}
        </text>
      </svg>

      {/* Interactive Orbital Case Badges on Dual Tracks */}
      {plottedCases.map((c, idx) => {
        const trackRadiusPct = idx % 2 === 0 ? 30 : 21.8; // corresponds to r=168 and r=122 in 560x560
        const deg = (idx / Math.max(1, plottedCases.length)) * 360 - 90;
        const rad = (deg * Math.PI) / 180;
        const leftPct = 50 + Math.cos(rad) * trackRadiusPct;
        const topPct = 50 + Math.sin(rad) * trackRadiusPct;
        return (
          <a
            key={c.id}
            href={`#${casePath(c.id)}`}
            className="soc-radar-node"
            style={{
              left: `${leftPct.toFixed(2)}%`,
              top: `${topPct.toFixed(2)}%`,
            }}
            title={redactSecrets(c.title)}
          >
            <SeverityBadge severity={toSeverityCode(c.severity)} size="sm" />
          </a>
        );
      })}
    </div>
  );
}

/* ==========================================================================
   3. SemiArcGauge: 240° Open-Bottom Arc Gauge
   ========================================================================== */

export interface SemiArcGaugeProps {
  value: number | null;
  max?: number;
  band?: string | null;
  color?: string;
  size?: number;
  strokeWidth?: number;
  label?: string;
  rows?: { label: string; value: string; tone?: string }[];
}

export function SemiArcGauge({
  value,
  max = 900,
  band,
  color = "#14D9C4",
  size = 164,
  strokeWidth = 11,
  label = "Security rating",
  rows = [],
}: SemiArcGaugeProps) {
  const uid = useId().replace(/:/g, "");
  const reduced = useReducedMotionFlag();
  const cx = size / 2;
  const cy = size / 2 + 6;
  const r = (size - strokeWidth * 2) / 2;
  const startDeg = 150;
  const sweepDeg = 240;
  const endDeg = startDeg + sweepDeg;

  const clamped =
    value == null ? 0 : Math.max(0, Math.min(max, Number(value) || 0));
  const ratio = max > 0 ? clamped / max : 0;
  const activeDeg = startDeg + sweepDeg * ratio;

  const trackD = describeArc(cx, cy, r, startDeg, endDeg);
  const arcLen = (2 * Math.PI * r * sweepDeg) / 360;
  const filledLen = arcLen * ratio;
  const tip = polarPoint(cx, cy, r, activeDeg);

  return (
    <div
      style={{
        display: "flex",
        flexWrap: "wrap",
        alignItems: "center",
        gap: "16px",
      }}
    >
      <svg
        viewBox={`0 0 ${size} ${size}`}
        width={size}
        height={size}
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        style={{
          display: "block",
          flexShrink: 0,
          maxWidth: "100%",
          fontFamily: "Inter, system-ui, sans-serif",
        }}
        role="img"
        aria-label={`${label}: ${value == null ? "Not measured" : `${Math.round(value)} of ${max}`}`}
      >
        <title>{`${label}: ${value == null ? "Not measured" : `${Math.round(value)} / ${max}`}`}</title>
        <defs>
          <linearGradient id={`${uid}-arc`} x1="0%" y1="100%" x2="100%" y2="0%">
            <stop offset="0%" stopColor={color} />
            <stop offset="100%" stopColor="#38BDF8" />
          </linearGradient>
        </defs>
        <path
          d={trackD}
          fill="none"
          stroke="#17202B"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
        />
        {value != null && ratio > 0 && (
          <>
            <path
              d={trackD}
              fill="none"
              stroke={`url(#${uid}-arc)`}
              strokeWidth={strokeWidth}
              strokeLinecap="round"
              strokeDasharray={`${filledLen} ${arcLen + 10}`}
              data-ring={arcLen}
            />
            {!reduced && (
              <circle
                cx={tip.x}
                cy={tip.y}
                r="5.5"
                fill="none"
                stroke={color}
                strokeWidth="1.2"
                opacity="0"
              >
                <animate
                  attributeName="r"
                  values="5;10.5;5"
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
            <circle
              cx={tip.x}
              cy={tip.y}
              r="3.8"
              fill="#F8FAFC"
              stroke={color}
              strokeWidth="1.5"
            />
          </>
        )}
        <text
          x={cx}
          y={cy - 2}
          textAnchor="middle"
          fill="#F8FAFC"
          fontSize={size * 0.21}
          fontWeight="700"
          style={{ fontVariantNumeric: "tabular-nums" }}
        >
          {value == null ? "—" : Math.round(value).toLocaleString("en-US")}
        </text>
        <text
          x={cx}
          y={cy + 18}
          textAnchor="middle"
          fill="#94A3B8"
          fontSize="12"
          fontWeight="500"
        >
          {`/ ${max}`}
        </text>
        {band && (
          <text
            x={cx}
            y={cy + 39}
            textAnchor="middle"
            fill={color}
            fontSize="11.5"
            fontWeight="700"
            letterSpacing="0.5"
          >
            {band.toUpperCase()}
          </text>
        )}
      </svg>

      {rows.length > 0 && (
        <dl
          style={{
            margin: 0,
            display: "grid",
            gap: "10px",
            minWidth: "150px",
            flex: "1 1 160px",
          }}
        >
          {rows.map((row) => (
            <div
              key={row.label}
              style={{
                display: "flex",
                alignItems: "baseline",
                justifyContent: "space-between",
                gap: "12px",
                paddingBottom: "8px",
                borderBottom: "1px solid #17202B",
              }}
            >
              <dt style={{ fontSize: "12.5px", color: "#94A3B8" }}>
                {row.label}
              </dt>
              <dd
                style={{
                  margin: 0,
                  fontSize: "13.5px",
                  fontWeight: 600,
                  fontVariantNumeric: "tabular-nums",
                  color: row.tone ?? "#F8FAFC",
                }}
              >
                {row.value}
              </dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

/* ==========================================================================
   4. AnimatedHorizBars: Horizontal Progress Bars with ScaleX Motion
   ========================================================================== */

export interface HorizBarItem {
  id: string;
  label: string;
  sublabel?: string;
  value: number;
  secondaryLabel?: string;
  color: string;
  href?: string;
}

export function AnimatedHorizBars({
  items,
  unit = "",
}: {
  items: HorizBarItem[];
  unit?: string;
}) {
  const maxVal = Math.max(1, ...items.map((i) => i.value));

  return (
    <div style={{ display: "grid", gap: "11px" }}>
      {items.map((item) => {
        const pct =
          item.value <= 0
            ? 4
            : Math.max(6, Math.round((item.value / maxVal) * 100));
        const inner = (
          <div style={{ display: "grid", gap: "5px" }}>
            <div
              style={{
                display: "flex",
                alignItems: "baseline",
                justifyContent: "space-between",
                gap: "8px",
                fontSize: "12.5px",
              }}
            >
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: "7px",
                  color: "#F8FAFC",
                  fontWeight: 600,
                }}
              >
                <span
                  aria-hidden="true"
                  style={{
                    width: "8px",
                    height: "8px",
                    borderRadius: "50%",
                    background: item.color,
                    flexShrink: 0,
                  }}
                />
                {item.label}
                {item.sublabel && (
                  <span style={{ color: "#94A3B8", fontWeight: 500 }}>
                    · {item.sublabel}
                  </span>
                )}
              </span>
              <span
                style={{
                  color: "#CBD5E1",
                  fontWeight: 600,
                  fontVariantNumeric: "tabular-nums",
                  whiteSpace: "nowrap",
                }}
              >
                {item.value.toLocaleString("en-US")}
                {unit ? ` ${unit}` : ""}
                {item.secondaryLabel ? ` · ${item.secondaryLabel}` : ""}
              </span>
            </div>
            <div className="soc-horiz-bar-track">
              <div
                className="soc-horiz-bar-fill"
                data-grow="x"
                style={{
                  width: `${pct}%`,
                  background: `linear-gradient(90deg, ${item.color} 0%, #38BDF8 100%)`,
                  opacity: item.value === 0 ? 0.35 : 0.95,
                }}
              />
            </div>
          </div>
        );

        return item.href ? (
          <a
            key={item.id}
            href={item.href}
            style={{ textDecoration: "none", color: "inherit" }}
          >
            {inner}
          </a>
        ) : (
          <div key={item.id}>{inner}</div>
        );
      })}
    </div>
  );
}

/* ==========================================================================
   5. AnimatedSparklineCard: Card with Stroke Draw-In + Pulsing Live Dot
   ========================================================================== */

export interface AnimatedSparklineCardProps {
  label: string;
  value: string | number;
  sub?: string;
  delta?: string;
  values: number[];
  color?: string;
  to?: string;
  children?: ReactNode;
}

export function AnimatedSparklineCard({
  label,
  value,
  sub,
  delta,
  values,
  color = "#38BDF8",
  to,
  children,
}: AnimatedSparklineCardProps) {
  const safeValues = values.length > 1 ? values : [0, values[0] ?? 0, 0];

  const inner = (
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
            fontWeight: 700,
            letterSpacing: "0.06em",
            textTransform: "uppercase",
          }}
        >
          {label}
        </span>
        {delta && (
          <span
            style={{
              color,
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
            data-count=""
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
        <SparklineSvg
          values={safeValues}
          color={color}
          width={86}
          height={30}
          label={`${label} trend`}
          animated
          showLiveDot
        />
      </div>
      {children}
    </>
  );

  if (to) {
    return (
      <a href={to} className="soc-spark-card">
        {inner}
      </a>
    );
  }
  return <div className="soc-spark-card">{inner}</div>;
}

/* ==========================================================================
   6. WorkflowFlowDiagram: 4-Endpoint -> 8-Stage Animated Workflow Map
   ========================================================================== */

export interface WorkflowDiagramEndpoint {
  id: SupportedEndpointId;
  name: string;
  shortName: string;
  color: string;
  ingestedEvents: number;
  openCases: number;
}

export interface WorkflowDiagramStage {
  step: number;
  key: string;
  label: string;
  count: number;
  sub: string;
}

export function WorkflowFlowDiagram({
  endpoints,
  stages,
  selectedStage,
  onSelectStage,
}: {
  endpoints: WorkflowDiagramEndpoint[];
  stages: WorkflowDiagramStage[];
  selectedStage: number | null;
  onSelectStage?: (step: number) => void;
}) {
  const uid = useId().replace(/:/g, "");
  const reduced = useReducedMotionFlag();
  const visibleEndpoints = endpoints.slice(0, 4);
  const visibleStages = stages.slice(0, 8);
  const epRowYs = [38, 86, 134, 182];
  const epCardH = 38;
  const stageY = 88;
  const stageH = 78;
  const stageCenterY = stageY + stageH / 2;
  const startX = 288;
  const stepDx = 110;
  const stageW = 84;
  const endRailX =
    startX + Math.max(0, visibleStages.length - 1) * stepDx + stageW;

  const stageTone = (step: number): string => {
    if (step <= 3) return "#38BDF8";
    if (step === 4) return "#2CE5D0";
    if (step === 5) return "#F59E0B";
    if (step === 6) return "#A78BFA";
    if (step === 7) return "#F97316";
    return "#22C55E";
  };

  return (
    <div className="wf-flow-card">
      <svg
        viewBox="0 0 1160 238"
        className="soc-hero-svg"
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        style={{ fontFamily: "Inter, system-ui, sans-serif" }}
        role="img"
        aria-label="Animated 4-Endpoint to 8-Stage Alert Remediation Workflow Topology"
      >
        <title>
          Animated 4-Endpoint to 8-Stage Alert Remediation Workflow Topology
        </title>

        <text
          x="16"
          y="22"
          fill="#94A3B8"
          fontSize="10.5"
          fontWeight="700"
          letterSpacing="1.2"
        >
          4 ENDPOINT INGESTION STREAMS
        </text>
        <text
          x={startX}
          y="22"
          fill="#94A3B8"
          fontSize="10.5"
          fontWeight="700"
          letterSpacing="1.2"
        >
          8-STAGE CORRELATION, AI TRIAGE &amp; REMEDIATION PIPELINE
        </text>

        {/* Left 4 Endpoints streaming into Stage 01 */}
        {visibleEndpoints.map((ep, idx) => {
          const y = epRowYs[idx] ?? 38 + idx * 48;
          const cy = y + epCardH / 2;
          const splineD = `M 204,${cy} C 244,${cy} 250,${stageCenterY} ${startX},${stageCenterY}`;
          const pathId = `${uid}-wf-ep-${ep.id}`;
          return (
            <g key={ep.id}>
              <path
                id={pathId}
                d={splineD}
                fill="none"
                stroke={ep.color}
                strokeWidth="1.8"
                strokeOpacity="0.45"
                strokeLinecap="round"
                data-draw=""
              />
              {!reduced && (
                <>
                  <path
                    d={splineD}
                    fill="none"
                    stroke={ep.color}
                    strokeWidth="1.8"
                    strokeOpacity="0.92"
                    strokeDasharray="6 10"
                    strokeLinecap="round"
                  >
                    <animate
                      attributeName="stroke-dashoffset"
                      from="32"
                      to="0"
                      dur={`${1.9 + idx * 0.25}s`}
                      repeatCount="indefinite"
                    />
                  </path>
                  <circle
                    r="2.9"
                    fill={ep.color}
                    stroke="#040609"
                    strokeWidth="0.8"
                  >
                    <animateMotion
                      dur={`${2.1 + idx * 0.28}s`}
                      begin={`${idx * 0.35}s`}
                      repeatCount="indefinite"
                    >
                      <mpath href={`#${pathId}`} />
                    </animateMotion>
                  </circle>
                </>
              )}
              <rect
                x="16"
                y={y}
                width="188"
                height={epCardH}
                rx="8"
                fill="#0A0E14"
                stroke="#17202B"
                strokeWidth="1.1"
              />
              <circle cx="32" cy={cy} r="4.5" fill={ep.color} />
              <text
                x="44"
                y={cy - 2}
                fill="#F8FAFC"
                fontSize="11"
                fontWeight="600"
              >
                {ep.shortName}
              </text>
              <text
                x="44"
                y={cy + 11}
                fill="#94A3B8"
                fontSize="9.5"
                fontWeight="500"
                style={{ fontVariantNumeric: "tabular-nums" }}
              >
                {`${ep.ingestedEvents.toLocaleString("en-US")} ev · ${ep.openCases} open`}
              </text>
            </g>
          );
        })}

        {/* Continuous End-to-End Stage Momentum Rail */}
        {visibleStages.length > 1 && (
          <g>
            <path
              id={`${uid}-wf-rail`}
              d={`M ${startX + 42},198 L ${endRailX - 42},198`}
              fill="none"
              stroke="#17202B"
              strokeWidth="2"
              strokeLinecap="round"
            />
            {!reduced && (
              <>
                <path
                  d={`M ${startX + 42},198 L ${endRailX - 42},198`}
                  fill="none"
                  stroke="#2CE5D0"
                  strokeWidth="2"
                  strokeOpacity="0.65"
                  strokeDasharray="8 12"
                  strokeLinecap="round"
                >
                  <animate
                    attributeName="stroke-dashoffset"
                    from="40"
                    to="0"
                    dur="2.2s"
                    repeatCount="indefinite"
                  />
                </path>
                <circle r="3" fill="#2CE5D0" stroke="#040609" strokeWidth="0.9">
                  <animateMotion dur="3.8s" repeatCount="indefinite">
                    <mpath href={`#${uid}-wf-rail`} />
                  </animateMotion>
                </circle>
              </>
            )}
          </g>
        )}

        {/* 8 Horizontal Pipeline Stages + Animated Stage Connectors */}
        {visibleStages.map((st, idx) => {
          const x = startX + idx * stepDx;
          const tone = stageTone(st.step);
          const isSelected = selectedStage === st.step;
          const isActive = isSelected || st.count > 0;
          const linkX1 = x + stageW;
          const linkX2 = x + stepDx;
          const linkId = `${uid}-wf-hop-${st.step}`;

          return (
            <g key={st.key}>
              {idx < visibleStages.length - 1 && (
                <g>
                  <path
                    id={linkId}
                    d={`M ${linkX1},${stageCenterY} L ${linkX2},${stageCenterY}`}
                    fill="none"
                    stroke={tone}
                    strokeWidth="2"
                    strokeOpacity="0.4"
                  />
                  {!reduced && (
                    <>
                      <path
                        d={`M ${linkX1},${stageCenterY} L ${linkX2},${stageCenterY}`}
                        fill="none"
                        stroke={tone}
                        strokeWidth="2"
                        strokeDasharray="4 4"
                        strokeOpacity="0.95"
                      >
                        <animate
                          attributeName="stroke-dashoffset"
                          from="16"
                          to="0"
                          dur="1.1s"
                          repeatCount="indefinite"
                        />
                      </path>
                      <circle r="2.3" fill="#F8FAFC">
                        <animateMotion
                          dur="1.3s"
                          begin={`${idx * 0.16}s`}
                          repeatCount="indefinite"
                        >
                          <mpath href={`#${linkId}`} />
                        </animateMotion>
                      </circle>
                    </>
                  )}
                </g>
              )}

              <g
                style={{ cursor: onSelectStage ? "pointer" : "default" }}
                onClick={() => onSelectStage?.(st.step)}
              >
                <rect
                  x={x}
                  y={stageY}
                  width={stageW}
                  height={stageH}
                  rx="10"
                  fill={isSelected ? "#0F1B2B" : "#0A0E14"}
                  stroke={isSelected ? tone : isActive ? tone : "#1E293B"}
                  strokeOpacity={isSelected ? 1 : isActive ? 0.65 : 1}
                  strokeWidth={isSelected ? "1.8" : "1.2"}
                />
                {isActive && !reduced && (
                  <circle
                    cx={x + stageW - 12}
                    cy={stageY + 14}
                    r="3.2"
                    fill="none"
                    stroke={tone}
                    strokeWidth="1"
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
                <circle
                  cx={x + stageW - 12}
                  cy={stageY + 14}
                  r="2.6"
                  fill={isActive ? tone : "#334155"}
                />
                <text
                  x={x + 10}
                  y={stageY + 17}
                  fill={tone}
                  fontSize="10"
                  fontWeight="700"
                  letterSpacing="0.5"
                >
                  {`0${st.step}`}
                </text>
                <text
                  x={x + 10}
                  y={stageY + 38}
                  fill="#F8FAFC"
                  fontSize="10.5"
                  fontWeight="600"
                >
                  {st.label.length > 11
                    ? `${st.label.slice(0, 10)}…`
                    : st.label}
                </text>
                <text
                  x={x + 10}
                  y={stageY + 62}
                  fill="#CBD5E1"
                  fontSize="17"
                  fontWeight="700"
                  style={{ fontVariantNumeric: "tabular-nums" }}
                >
                  {st.count.toLocaleString("en-US")}
                </text>
              </g>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

export { SEV_TEXT_COLOR };
