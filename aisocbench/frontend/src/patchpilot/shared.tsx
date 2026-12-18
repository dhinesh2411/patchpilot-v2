import { Fragment, type ReactNode } from "react";

/* ---------------------------------------------------------------- formatting helpers */
export function fmtWhen(ts?: string | null) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleString();
}
export function fmtClock(ts?: string | null) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString();
}
export function fmtDur(ms?: number | null) {
  if (ms == null) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  const m = Math.floor(ms / 60000);
  const s = Math.round((ms % 60000) / 1000);
  if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
  return `${m}m ${s}s`;
}
export function durationMs(a?: string | null, b?: string | null) {
  if (!a || !b) return null;
  const d = new Date(b).getTime() - new Date(a).getTime();
  return Number.isNaN(d) || d < 0 ? null : d;
}
export function fmtNum(n?: number | null) {
  if (n == null) return "0";
  return Number(n).toLocaleString();
}
export function fmtMoney(v?: number | null, opts: { precise?: boolean } = {}) {
  if (v == null) return null;
  const n = Number(v);
  if (!Number.isFinite(n)) return null;
  if (n === 0) return "$0.00";
  const max = opts.precise ? 4 : 2;
  if (Math.abs(n) < 0.01) return `$${n.toFixed(4)}`;
  return `$${n.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: max })}`;
}
/** USD cost pieces for any usage-shaped object (summary total, by-model row, run/agent usage, trace totals). */
export function usageCost(u: any): { vendor: number | null; billed: number | null; computed: number | null; recorded: number | null; billingSources: string[] } {
  if (!u || typeof u !== "object") return { vendor: null, billed: null, computed: null, recorded: null, billingSources: [] };
  const num = (v: any): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
  const vendor = num(u.vendorCostUsd) ?? num(u.listCostUsd) ?? num(u.costUsd);
  const billed = num(u.providerBilledUsd);
  const computed = num(u.computedCostUsd);
  const recorded = num(u.costUsd);
  const billingSources: string[] = Array.isArray(u.billingSources) ? u.billingSources.filter(Boolean) : (u.billingSource ? [String(u.billingSource)] : []);
  return { vendor, billed, computed, recorded, billingSources };
}

/** Human breakdown under the headline USD vendor value (collapses gracefully on legacy rows without source split). */
export function costBreakdown(u: any): string[] {
  const c = usageCost(u);
  const out: string[] = [];
  if (c.billed != null) {
    out.push(`${fmtMoney(c.billed, { precise: true }) || "$0.00"} billed${c.billingSources.length ? ` · ${c.billingSources.join(", ")}` : ""}`);
  }
  if (c.computed != null) {
    out.push(`${fmtMoney(c.computed, { precise: true }) || "$0.00"} computed from vendor rates`);
  }
  if (!out.length && c.recorded != null) {
    // never repeat the headline vendor amount underneath: only show a recorded figure when it actually differs
    if (c.vendor != null && Math.abs(c.vendor - c.recorded) <= 1e-9) {
      return out;
    }
    out.push(`${fmtMoney(c.recorded, { precise: true }) || "$0.00"} recorded cost`);
  }
  return out;
}

export function shortText(v: unknown, n = 140) {
  let t: string;
  if (typeof v === "string") t = v;
  else {
    try {
      t = JSON.stringify(v ?? "");
    } catch {
      t = String(v ?? "");
    }
  }
  t = t.replace(/\s+/g, " ").trim();
  return t.length > n ? t.slice(0, n - 1) + "…" : t;
}
export function normRunStatus(status?: string | null) {
  const s = String(status || "");
  if (s === "finished") return "completed";
  return s || "queued";
}

/* ---------------------------------------------------------------- minimal safe markdown */
function inline(text: string, keyPrefix: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(<Fragment key={`${keyPrefix}-t${i++}`}>{text.slice(last, m.index)}</Fragment>);
    const tok = m[0];
    if (tok.startsWith("**")) {
      out.push(<strong key={`${keyPrefix}-b${i++}`}>{tok.slice(2, -2)}</strong>);
    } else {
      out.push(<code key={`${keyPrefix}-c${i++}`}>{tok.slice(1, -1)}</code>);
    }
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(<Fragment key={`${keyPrefix}-t${i++}`}>{text.slice(last)}</Fragment>);
  return out;
}

export function MarkdownBody({ text }: { text: string }) {
  const lines = String(text || "").replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let list: string[] = [];
  let para: string[] = [];
  const codeState: { active: boolean; lines: string[] } = { active: false, lines: [] };
  const flushList = (key: string) => {
    if (!list.length) return;
    blocks.push(
      <ul key={key} className="ppx-md-list">
        {list.map((li, idx) => (
          <li key={idx}>{inline(li, `${key}-${idx}`)}</li>
        ))}
      </ul>,
    );
    list = [];
  };
  const flushPara = (key: string) => {
    if (!para.length) return;
    blocks.push(
      <p key={key} className="ppx-md-p">
        {inline(para.join(" "), key)}
      </p>,
    );
    para = [];
  };
  lines.forEach((raw, idx) => {
    const line = raw.trim();
    if (line.startsWith("```")) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      if (!codeState.active) {
        codeState.active = true;
        codeState.lines = [];
      } else {
        const finished = codeState.lines.join("\n");
        blocks.push(
          <pre key={`code${idx}`} className="ppx-code">
            {finished}
          </pre>,
        );
        codeState.active = false;
        codeState.lines = [];
      }
      return;
    }
    if (codeState.active) {
      codeState.lines.push(raw);
      return;
    }
    const h = /^#{3,6}\s+(.*)$/.exec(line);
    if (h) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      blocks.push(
        <h4 key={`h${idx}`} className="ppx-md-h">
          {inline(h[1], `h${idx}`)}
        </h4>,
      );
      return;
    }
    const li = /^[-*•]\s+(.*)$/.exec(line);
    if (li) {
      flushPara(`p${idx}`);
      list.push(li[1]);
      return;
    }
    if (!line) {
      flushPara(`p${idx}`);
      flushList(`l${idx}`);
      return;
    }
    flushList(`l${idx}`);
    para.push(line);
  });
  flushPara("pend");
  flushList("lend");
  if (codeState.active) {
    const unfinished = codeState.lines.join("\n");
    blocks.push(
      <pre key="codeend" className="ppx-code">
        {unfinished}
      </pre>,
    );
  }
  return <div className="ppx-md">{blocks}</div>;
}

/* ---------------------------------------------------------------- small visual helpers */
export function JsonBlock({ value, maxHeight = 320 }: { value: unknown; maxHeight?: number }) {
  let text: string;
  try {
    text = JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  if (text === undefined) text = "null";
  if (text.length > 60000) text = text.slice(0, 60000) + "\n…[truncated for display]";
  return (
    <pre className="ppx-json" style={{ maxHeight }}>
      {text}
    </pre>
  );
}

const STATUS_CLASS: Record<string, string> = {
  open: "ppx-st-open",
  remediating: "ppx-st-work",
  fixed: "ppx-st-ok",
  verified: "ppx-st-ok",
  mitigated: "ppx-st-mit",
  rolled_back: "ppx-st-warn",
  failed: "ppx-st-bad",
  completed: "ppx-st-ok",
  finished: "ppx-st-ok",
  running: "ppx-st-work",
  queued: "ppx-st-muted",
  stopped_max_steps: "ppx-st-warn",
  stopped: "ppx-st-warn",
  spawned: "ppx-st-work",
  deferred: "ppx-st-muted",
};
export function StatusPill({ status, label }: { status?: string | null; label?: string }) {
  const s = String(status || "unknown").toLowerCase();
  return <span className={`ppx-pill ${STATUS_CLASS[s] || "ppx-st-muted"}`}>{label || s.replace(/_/g, " ")}</span>;
}
export function SevPill({ severity }: { severity?: string | null }) {
  const s = String(severity || "unknown").toLowerCase();
  return <span className={`ppx-pill ppx-sev-${["critical", "high", "medium", "low"].includes(s) ? s : "unknown"}`}>{s}</span>;
}
