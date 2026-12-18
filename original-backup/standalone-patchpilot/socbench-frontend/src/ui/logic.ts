/* Pure helpers for the dashboard views (unit-tested in tests/ui.test.ts). */

export const isoDay = (d: Date) => d.toISOString().slice(0, 10);

/** Inclusive [from, to] window ending today (UTC), `days` long. */
export function lastDays(days: number, now: Date = new Date()) {
  const to = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const from = new Date(to.getTime() - (days - 1) * 86400000);
  return { from: isoDay(from), to: isoDay(to) };
}

const DAY = /^\d{4}-\d{2}-\d{2}$/;
/** Validate a From/To pair. Returns an error message or "". */
export function rangeError(from: string, to: string, maxDays = 366) {
  if (!DAY.test(from) || !DAY.test(to)) return "Choose both dates.";
  const a = Date.parse(from + "T00:00:00Z");
  const b = Date.parse(to + "T00:00:00Z");
  if (Number.isNaN(a) || Number.isNaN(b)) return "Choose valid dates.";
  if (a > b) return "From must be on or before To.";
  if ((b - a) / 86400000 + 1 > maxDays) return `Choose at most ${maxDays} days.`;
  return "";
}

export const PRESETS = [
  { key: "1", label: "24h", days: 1 },
  { key: "7", label: "7d", days: 7 },
  { key: "30", label: "30d", days: 30 },
  { key: "90", label: "90d", days: 90 },
] as const;

/** Which preset (if any) a range matches, else "custom". */
export function presetOf(from: string, to: string, now: Date = new Date()) {
  for (const p of PRESETS) {
    const r = lastDays(p.days, now);
    if (r.from === from && r.to === to) return p.key;
  }
  return "custom";
}

/** Move one item in a list (drag-and-drop and keyboard reorder share this). */
export function move<T>(list: readonly T[], from: number, to: number): T[] {
  if (from === to || from < 0 || from >= list.length) return [...list];
  const next = [...list];
  const [item] = next.splice(from, 1);
  next.splice(Math.max(0, Math.min(next.length, to)), 0, item);
  return next;
}

/** KPI thresholds must be numbers ordered low < mid < high. */
export function thresholdError(low: number, mid: number, high: number) {
  if (![low, mid, high].every((n) => Number.isFinite(n))) return "Enter a number for each threshold.";
  if (!(low < mid && mid < high)) return "Thresholds must increase: low < mid < high.";
  return "";
}

/** Where a value falls against KPI thresholds. */
export function band(value: number | null, low: number, mid: number, high: number) {
  if (value == null) return null;
  return value >= high ? "high" : value >= mid ? "mid" : value >= low ? "low" : "below";
}

export function changeText(pct: number | null) {
  if (pct == null) return "No comparison yet";
  if (pct === 0) return "No change from yesterday";
  const n = Math.abs(pct).toFixed(pct % 1 ? 1 : 0);
  return pct < 0 ? `${n}% improvement from yesterday` : `${n}% more than yesterday`;
}

/** Human duration for second-based metrics: 202 -> "3 min 22 s". */
export function duration(seconds: number) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ""}`;
  const h = Math.floor(s / 3600);
  const m = Math.round((s % 3600) / 60);
  return `${h} h${m ? ` ${m} min` : ""}`;
}

/* ---- Overview panel preferences (localStorage, per user) ---- */
export const PANELS = [
  { key: "rating", label: "Security Rating" },
  { key: "indicators", label: "Risk Indicators" },
  { key: "sources", label: "Risk Sources" },
  { key: "departments", label: "Department-wise Risks" },
  { key: "peers", label: "Peer Comparison" },
  { key: "locations", label: "Risk Locations" },
  { key: "compliance", label: "Compliance Status" },
] as const;
export type PanelKey = (typeof PANELS)[number]["key"];
export type PanelPref = { key: PanelKey; on: boolean };
const DEFAULT_OFF: PanelKey[] = ["locations", "compliance"];
export const defaultPanels = (): PanelPref[] =>
  PANELS.map((p) => ({ key: p.key, on: !DEFAULT_OFF.includes(p.key) }));

/** Merge stored prefs with the known panel list (drops unknown, appends new). */
export function normalizePanels(stored: unknown): PanelPref[] {
  const known = new Set<string>(PANELS.map((p) => p.key));
  const out: PanelPref[] = [];
  if (Array.isArray(stored))
    for (const s of stored)
      if (s && typeof s === "object" && known.has((s as PanelPref).key) && !out.some((o) => o.key === (s as PanelPref).key))
        out.push({ key: (s as PanelPref).key, on: Boolean((s as PanelPref).on) });
  for (const d of defaultPanels()) if (!out.some((o) => o.key === d.key)) out.push(d);
  return out;
}
const panelKey = (email: string) => "soc-dashboard-panels:" + email.toLowerCase();
export function loadPanels(email: string): PanelPref[] {
  try {
    return normalizePanels(JSON.parse(localStorage.getItem(panelKey(email)) ?? "null"));
  } catch {
    return defaultPanels();
  }
}
export function savePanels(email: string, prefs: PanelPref[]) {
  try {
    localStorage.setItem(panelKey(email), JSON.stringify(prefs));
  } catch {
    /* preference not persisted */
  }
}
