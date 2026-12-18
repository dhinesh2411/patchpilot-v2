import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Search } from "lucide-react";
import { casePath, date, fetchRisks, human, type RiskItem } from "./api";
import { Notice } from "./Queue";
import { DataTable, type Column, type Sort } from "./ui/DataTable";
import { DateRangePicker } from "./ui/DateRangePicker";
import { FilterChipGroup } from "./ui/FilterChipGroup";
import { RISK_META, RiskPill } from "./ui/RiskTile";
import { PRESETS, lastDays, presetOf } from "./ui/logic";
import "./ui/ui.css";

const LIMIT = 25;
const RANK = { high: 3, mid: 2, low: 1 } as const;

/** Write filters back to the URL so the view is shareable and survives reloads. */
function go(params: URLSearchParams) {
  for (const [k, v] of [...params]) if (!v) params.delete(k);
  const s = params.toString();
  location.hash = "/risks" + (s ? "?" + s : "");
}

export function sortRisks(rows: RiskItem[], sort: Sort) {
  const dir = sort.dir === "asc" ? 1 : -1;
  const val = (r: RiskItem): string | number =>
    sort.key === "indicator" ? RANK[r.indicator] ?? 0 : sort.key === "createdAt" ? Date.parse(r.createdAt) || 0 : String(r[sort.key as keyof RiskItem] ?? "").toLowerCase();
  return [...rows].sort((a, b) => (val(a) > val(b) ? dir : val(a) < val(b) ? -dir : 0));
}

export function Risks({ params }: { params: URLSearchParams }) {
  const fallback = lastDays(7);
  const from = params.get("from") || fallback.from;
  const to = params.get("to") || fallback.to;
  const source = params.get("source") ?? "";
  const department = params.get("department") ?? "";
  const indicator = params.get("indicator") ?? "";
  const offset = Math.max(0, Number(params.get("offset")) || 0);
  const [sortKey, sortDir] = (params.get("sort") ?? "createdAt:desc").split(":");
  const sort: Sort = { key: sortKey, dir: sortDir === "asc" ? "asc" : "desc" };
  const [q, setQ] = useState(params.get("q") ?? "");
  const [custom, setCustom] = useState(presetOf(from, to) === "custom");

  const set = (patch: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) next.set(k, v);
    if (!("offset" in patch)) next.delete("offset");
    go(next);
  };
  // Debounced free-text search.
  useEffect(() => {
    if ((params.get("q") ?? "") === q) return;
    const t = window.setTimeout(() => set({ q }), 350);
    return () => window.clearTimeout(t);
  }, [q]);

  const result = useQuery({
    queryKey: ["risks", from, to, source, department, indicator, params.get("q") ?? "", offset],
    queryFn: () => fetchRisks({ q: params.get("q"), source, department, indicator, from, to, limit: LIMIT, offset }),
  });
  const data = result.data;
  const preset = custom ? "custom" : presetOf(from, to);
  const columns: Column<RiskItem>[] = [
    { key: "title", header: "Finding", sortable: true, render: (r) => <span className="cell-title">{r.title}</span>, width: "34%" },
    { key: "indicator", header: "Risk indicator", sortable: true, render: (r) => <RiskPill level={r.indicator} /> },
    { key: "riskType", header: "Risk type", sortable: true, render: (r) => human(r.riskType) },
    { key: "department", header: "Department", sortable: true, render: (r) => r.department || "Unassigned" },
    { key: "createdAt", header: "Timestamp", sortable: true, render: (r) => <time dateTime={r.createdAt}>{date(r.createdAt)}</time> },
    {
      key: "details",
      header: "Details",
      align: "end",
      render: (r) => (
        <a className="link-strong" href={"#" + casePath(r.id)} aria-label={`See details for ${r.title}`}>
          See Details
        </a>
      ),
    },
  ];
  return (
    <div className="risks">
      <div className="dash-head">
        <div>
          <h1>Risks</h1>
          <p className="muted-note">
            {data ? `${data.total} finding${data.total === 1 ? "" : "s"} match these filters` : "Loading findings…"}
          </p>
        </div>
        <label className="search-field">
          <Search size={16} aria-hidden="true" />
          <span className="sr-only">Search findings</span>
          <input type="search" placeholder="Search title, host, technique…" value={q} onChange={(e) => setQ(e.target.value)} />
        </label>
      </div>
      <section className="ui-card filters" aria-label="Filters">
        <FilterChipGroup
          label="Sources of Risk"
          value={source}
          onChange={(v) => set({ source: v })}
          options={(data?.facets.sources ?? []).map((f) => ({ key: f.key, label: f.key, count: f.count }))}
        />
        <FilterChipGroup
          label="Department-wise Risk"
          value={department}
          onChange={(v) => set({ department: v })}
          options={(data?.facets.departments ?? []).map((f) => ({ key: f.key, label: f.key, count: f.count }))}
        />
        <FilterChipGroup
          label="Risk Indicators"
          value={indicator}
          onChange={(v) => set({ indicator: v })}
          options={(["high", "mid", "low"] as const).map((k) => ({
            key: k,
            label: RISK_META[k].short,
            count: data?.facets.indicators.find((f) => f.key === k)?.count,
          }))}
        />
        <div className="chipgroup-row">
          <FilterChipGroup
            label="Date Range"
            allLabel="Custom"
            value={preset === "custom" ? "" : preset}
            onChange={(v) => {
              if (!v) return setCustom(true);
              setCustom(false);
              const p = PRESETS.find((x) => x.key === v)!;
              const r = lastDays(p.days);
              set({ from: r.from, to: r.to });
            }}
            options={PRESETS.map((p) => ({ key: p.key, label: p.label }))}
          />
          {preset === "custom" && <DateRangePicker compact from={from} to={to} onChange={(f, t) => set({ from: f, to: t })} />}
        </div>
      </section>
      {result.error ? (
        <Notice error={result.error as Error} retry={() => void result.refetch()} />
      ) : (
        <section className="ui-card table-card" aria-label="Findings">
          <DataTable
            caption="Risk findings"
            columns={columns}
            rows={data ? sortRisks(data.items, sort) : []}
            rowKey={(r) => r.id}
            sort={sort}
            onSort={(s) => set({ sort: `${s.key}:${s.dir}`, offset: String(offset) })}
            loading={result.isPending}
            empty="No findings match these filters. Clear a filter or widen the date range."
            page={data ? { offset, limit: LIMIT, total: data.total, onPage: (o) => set({ offset: String(o) }) } : undefined}
          />
          <p className="muted-note table-foot">Sorting applies to the findings on this page.</p>
        </section>
      )}
    </div>
  );
}
