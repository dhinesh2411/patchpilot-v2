import { AlertOctagon, AlertTriangle, ArrowDownRight, ArrowUpRight, Minus, ShieldCheck } from "lucide-react";
import type { RiskLevel } from "../api";
import { changeText } from "./logic";

export const RISK_META: Record<RiskLevel, { label: string; short: string; Icon: typeof AlertOctagon }> = {
  high: { label: "High Risks", short: "High", Icon: AlertOctagon },
  mid: { label: "Mid Risks", short: "Mid", Icon: AlertTriangle },
  low: { label: "Low Risks", short: "Low", Icon: ShieldCheck },
};

/** Risk level pill: icon + text so the level never depends on colour alone. */
export function RiskPill({ level }: { level: RiskLevel }) {
  const { short, Icon } = RISK_META[level] ?? RISK_META.low;
  return (
    <span className="risk-pill" data-level={level}>
      <Icon size={13} aria-hidden="true" />
      {short}
    </span>
  );
}

/** Coloured risk count tile with change versus the previous period. */
export function RiskTile({
  level,
  count,
  changePct,
  href,
}: {
  level: RiskLevel;
  count: number | null;
  changePct: number | null;
  href?: string;
}) {
  const { label, Icon } = RISK_META[level];
  // Fewer risks is an improvement, so a fall reads as good news.
  const Arrow = changePct == null || changePct === 0 ? Minus : changePct < 0 ? ArrowDownRight : ArrowUpRight;
  const body = (
    <>
      <span className="risk-tile-head">
        <Icon size={16} aria-hidden="true" />
        {label}
      </span>
      <b className="risk-tile-count" data-count="">
        {count == null ? "—" : count}
      </b>
      <span className="risk-tile-change" data-trend={changePct == null ? "none" : changePct <= 0 ? "good" : "bad"}>
        <Arrow size={14} aria-hidden="true" />
        {changeText(changePct)}
      </span>
    </>
  );
  return href ? (
    <a className="risk-tile" data-level={level} href={href}>
      {body}
    </a>
  ) : (
    <div className="risk-tile" data-level={level}>
      {body}
    </div>
  );
}
