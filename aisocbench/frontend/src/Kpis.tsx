import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, GripVertical, Minus, Plus, Save, Trash2 } from "lucide-react";
import {
  createKpiDefinition,
  deleteKpiDefinition,
  fetchKpiDefinitions,
  fetchKpiMetrics,
  saveKpiDefinitions,
  type KpiDefinition,
  type KpiMetric,
} from "./api";
import { num } from "./charts";
import { Notice } from "./Queue";
import { band, duration, move, thresholdError } from "./ui/logic";
import "./ui/ui.css";

const SHOWN_KEY = "soc-kpi-shown";
const fmtValue = (m: KpiMetric | undefined) =>
  !m || m.value == null || m.status !== "measured"
    ? null
    : m.unit === "seconds"
      ? duration(m.value)
      : `${num(Math.round(m.value * 10) / 10)}${m.unit && m.unit !== "count" ? " " + m.unit : ""}`;

function Thresholds({ d, onChange }: { d: Pick<KpiDefinition, "low" | "mid" | "high">; onChange: (p: Partial<KpiDefinition>) => void }) {
  const err = thresholdError(d.low, d.mid, d.high);
  return (
    <div className="thresholds">
      {(["low", "mid", "high"] as const).map((k) => (
        <label key={k} data-level={k}>
          <span>{k === "mid" ? "Mid" : k[0].toUpperCase() + k.slice(1)}</span>
          <input
            type="number"
            inputMode="decimal"
            value={Number.isFinite(d[k]) ? d[k] : ""}
            onChange={(e) => onChange({ [k]: e.target.value === "" ? NaN : Number(e.target.value) })}
            aria-invalid={Boolean(err) || undefined}
          />
        </label>
      ))}
      {err && (
        <span className="field-error" role="alert">
          {err}
        </span>
      )}
    </div>
  );
}

function CreateForm({ metrics, csrf, onDone }: { metrics: KpiMetric[]; csrf: string; onDone: () => void }) {
  const qc = useQueryClient();
  const [draft, setDraft] = useState({ metric: metrics[0]?.key ?? "", label: metrics[0]?.label ?? "", low: 1, mid: 5, high: 10 });
  const err = !draft.metric ? "Choose a metric." : !draft.label.trim() ? "Enter a name." : thresholdError(draft.low, draft.mid, draft.high);
  const create = useMutation({
    mutationFn: () => createKpiDefinition(csrf, { ...draft, label: draft.label.trim(), enabled: true }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["kpi-definitions"] });
      onDone();
    },
  });
  return (
    <form
      className="ui-card kpi-create"
      aria-label="Create KPI"
      onSubmit={(e) => {
        e.preventDefault();
        if (!err) create.mutate();
      }}
    >
      <header className="ui-card-head">
        <h2>Create KPI</h2>
      </header>
      <label className="field">
        <span>Metric</span>
        <select
          value={draft.metric}
          onChange={(e) => {
            const m = metrics.find((x) => x.key === e.target.value);
            setDraft({ ...draft, metric: e.target.value, label: m?.label ?? draft.label });
          }}
        >
          {metrics.map((m) => (
            <option key={m.key} value={m.key}>
              {m.label}
            </option>
          ))}
        </select>
      </label>
      <label className="field">
        <span>Display name</span>
        <input value={draft.label} maxLength={80} onChange={(e) => setDraft({ ...draft, label: e.target.value })} />
      </label>
      <Thresholds d={draft} onChange={(p) => setDraft({ ...draft, ...(p as typeof draft) })} />
      {create.error && <p className="field-error" role="alert">The KPI could not be created. Check your role and try again.</p>}
      <div className="form-actions">
        <button type="button" className="btn-ghost" onClick={onDone}>
          Cancel
        </button>
        <button type="submit" className="btn-primary" disabled={Boolean(err) || create.isPending}>
          <Plus size={16} aria-hidden="true" /> {create.isPending ? "Creating…" : "Create KPI"}
        </button>
      </div>
    </form>
  );
}

export function Kpis({ csrf, params }: { csrf: string; params: URLSearchParams }) {
  const qc = useQueryClient();
  const metrics = useQuery({ queryKey: ["kpi-metrics"], queryFn: fetchKpiMetrics });
  const defs = useQuery({ queryKey: ["kpi-definitions"], queryFn: fetchKpiDefinitions });
  const [items, setItems] = useState<KpiDefinition[] | null>(null);
  const [drag, setDrag] = useState<number | null>(null);
  const [creating, setCreating] = useState(params.get("create") === "1");
  const [shown, setShown] = useState(() => Number(localStorage.getItem(SHOWN_KEY)) || 4);
  useEffect(() => {
    try {
      localStorage.setItem(SHOWN_KEY, String(shown));
    } catch {
      /* not persisted */
    }
  }, [shown]);
  const list = items ?? defs.data?.items ?? [];
  const dirty = items != null;
  const invalid = list.some((d) => thresholdError(d.low, d.mid, d.high));
  const save = useMutation({
    mutationFn: () => saveKpiDefinitions(csrf, list.map((d, i) => ({ ...d, position: i }))),
    onSuccess: (data) => {
      qc.setQueryData(["kpi-definitions"], data);
      setItems(null);
    },
  });
  const remove = useMutation({
    mutationFn: (id: string) => deleteKpiDefinition(csrf, id),
    onSuccess: () => {
      setItems(null);
      void qc.invalidateQueries({ queryKey: ["kpi-definitions"] });
    },
  });
  const byKey = new Map((metrics.data ?? []).map((m) => [m.key, m]));
  const edit = (i: number, patch: Partial<KpiDefinition>) => setItems(list.map((d, j) => (j === i ? { ...d, ...patch } : d)));
  const board = list.filter((d) => d.enabled).slice(0, shown);
  const maxShown = Math.max(1, list.filter((d) => d.enabled).length);

  if (defs.error || metrics.error)
    return <Notice error={(defs.error ?? metrics.error) as Error} retry={() => void Promise.all([defs.refetch(), metrics.refetch()])} />;
  return (
    <div className="kpis">
      <div className="dash-head">
        <div>
          <h1>KPIs</h1>
          <p className="muted-note">Choose, order and set thresholds for the security metrics leadership tracks.</p>
        </div>
        <div className="head-actions">
          <div className="stepper" role="group" aria-label="Number of metrics shown">
            <span>Metrics shown</span>
            <button className="icon-btn" onClick={() => setShown(Math.max(1, shown - 1))} disabled={shown <= 1} aria-label="Show fewer metrics">
              <Minus size={14} />
            </button>
            <output aria-live="polite">{Math.min(shown, maxShown)}</output>
            <button className="icon-btn" onClick={() => setShown(Math.min(maxShown, shown + 1))} disabled={shown >= maxShown} aria-label="Show more metrics">
              <Plus size={14} />
            </button>
          </div>
          <button className="btn-primary" onClick={() => setCreating(true)} disabled={!metrics.data?.length}>
            <Plus size={16} aria-hidden="true" /> Create KPI
          </button>
        </div>
      </div>

      <div className="grid12 kpi-board" aria-label="KPI board">
        {defs.isPending
          ? Array.from({ length: 4 }, (_, i) => <div key={i} className="ui-card span-3 skeleton" style={{ height: 120 }} aria-hidden="true" />)
          : board.map((d) => {
              const m = byKey.get(d.metric);
              const v = fmtValue(m);
              const b = band(m?.status === "measured" ? m.value : null, d.low, d.mid, d.high);
              return (
                <section key={d.id} className="ui-card span-3 kpi-tile" data-band={b ?? "none"} aria-label={d.label}>
                  <h2>{d.label}</h2>
                  <p className="stat-value">
                    <b data-count="">{v ?? "Not measured"}</b>
                  </p>
                  <p className="muted-note">{v ? (b === "below" ? "Below low threshold" : b ? `In ${b} range` : "") : m?.status === "insufficient_data" ? "Insufficient data" : "No data source"}</p>
                </section>
              );
            })}
        {!defs.isPending && !board.length && <p className="empty-note span-12">No KPIs enabled. Create one or enable a metric below.</p>}
      </div>

      {creating && metrics.data && <CreateForm metrics={metrics.data} csrf={csrf} onDone={() => setCreating(false)} />}

      <section className="ui-card" aria-label="Metric definitions">
        <header className="ui-card-head">
          <div>
            <h2>Metrics</h2>
            <p className="ui-card-sub">Drag to reorder, or use the arrow buttons. Thresholds must increase low → mid → high.</p>
          </div>
          <div className="ui-card-actions">
            {dirty && (
              <button className="btn-ghost" onClick={() => setItems(null)}>
                Discard
              </button>
            )}
            <button className="btn-primary" disabled={!dirty || invalid || save.isPending} onClick={() => save.mutate()}>
              <Save size={16} aria-hidden="true" /> {save.isPending ? "Saving…" : "Save changes"}
            </button>
          </div>
        </header>
        {save.error && <p className="field-error" role="alert">Changes could not be saved. Your role may not allow editing KPIs.</p>}
        <ol className="kpi-list">
          {list.map((d, i) => {
            const m = byKey.get(d.metric);
            return (
              <li
                key={d.id}
                draggable
                data-dragging={drag === i || undefined}
                onDragStart={(e) => {
                  setDrag(i);
                  e.dataTransfer.effectAllowed = "move";
                }}
                onDragOver={(e) => e.preventDefault()}
                onDrop={() => {
                  if (drag != null) setItems(move(list, drag, i));
                  setDrag(null);
                }}
                onDragEnd={() => setDrag(null)}
              >
                <GripVertical size={18} className="grip" aria-hidden="true" />
                <label className="switch">
                  <input type="checkbox" checked={d.enabled} onChange={() => edit(i, { enabled: !d.enabled })} />
                  <span className="sr-only">Show {d.label}</span>
                </label>
                <div className="kpi-meta">
                  <b>{d.label}</b>
                  <small>
                    {fmtValue(m) ?? (m?.status === "insufficient_data" ? "Insufficient data" : "Not measured")}
                    {m?.method ? " · " + m.method : ""}
                  </small>
                </div>
                <Thresholds d={d} onChange={(p) => edit(i, p)} />
                <span className="reorder">
                  <button className="icon-btn" disabled={i === 0} onClick={() => setItems(move(list, i, i - 1))} aria-label={`Move ${d.label} up`}>
                    <ArrowUp size={14} />
                  </button>
                  <button className="icon-btn" disabled={i === list.length - 1} onClick={() => setItems(move(list, i, i + 1))} aria-label={`Move ${d.label} down`}>
                    <ArrowDown size={14} />
                  </button>
                  <button
                    className="icon-btn danger"
                    onClick={() => {
                      if (confirm(`Delete the KPI "${d.label}"?`)) remove.mutate(d.id);
                    }}
                    aria-label={`Delete ${d.label}`}
                  >
                    <Trash2 size={14} />
                  </button>
                </span>
              </li>
            );
          })}
        </ol>
        {defs.isPending && <div className="skeleton" style={{ height: 180 }} aria-hidden="true" />}
      </section>
    </div>
  );
}
