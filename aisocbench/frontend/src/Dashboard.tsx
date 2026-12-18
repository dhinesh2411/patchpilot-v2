import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ArrowDown,
  ArrowUp,
  GripVertical,
  Info,
  MapPin,
  ShieldCheck,
  SlidersHorizontal,
  Users,
  X,
} from "lucide-react";
import { fetchDashboard, type DashboardData } from "./api";
import { dayLabel, num } from "./charts";
import { Notice } from "./Queue";
import { SemiArcGauge } from "./console/AnimatedCharts";
import { SparklineSvg } from "./console/shared";
import { ChartCard } from "./ui/ChartCard";
import { DateRangePicker } from "./ui/DateRangePicker";
import { RiskTile } from "./ui/RiskTile";
import { StatCard } from "./ui/StatCard";
import { VBarChart } from "./ui/Charts";
import {
  PANELS,
  lastDays,
  loadPanels,
  move,
  savePanels,
  type PanelKey,
  type PanelPref,
} from "./ui/logic";
import { CommandCenterHero } from "./console/CommandCenterHero";
import { ConsoleShell } from "./console/ConsoleShell";
import "./ui/ui.css";

function useDashboard(from: string, to: string) {
  return useQuery({
    queryKey: ["dashboard", from, to],
    queryFn: () => fetchDashboard(from, to),
    refetchInterval: (q) =>
      ((q.state.data?.refreshSeconds ?? 300) * 1000) as number,
  });
}

const refreshLabel = (d?: DashboardData) =>
  `updates every ${Math.round((d?.refreshSeconds ?? 300) / 60)} min`;

function CardState({
  q,
  height = 220,
}: {
  q: ReturnType<typeof useDashboard>;
  height?: number;
}) {
  if (q.error)
    return <Notice error={q.error as Error} retry={() => void q.refetch()} />;
  return <div className="skeleton" style={{ height }} aria-hidden="true" />;
}

function RatingCard({
  range,
  setRange,
}: {
  range: { from: string; to: string };
  setRange: (f: string, t: string) => void;
}) {
  const q = useDashboard(range.from, range.to);
  const r = q.data?.rating;
  return (
    <StatCard
      title="Security Rating"
      className="span-5"
      actions={
        <DateRangePicker
          compact
          from={range.from}
          to={range.to}
          onChange={setRange}
          label="Security rating period"
        />
      }
    >
      {!q.data ? (
        <CardState q={q} height={150} />
      ) : (
        <div className="rating">
          <SemiArcGauge
            value={r?.score ?? null}
            max={r?.max ?? 900}
            band={r?.band ?? null}
            color="#14D9C4"
            label="Security Rating"
            rows={[
              {
                label: "Enterprise risk score",
                value:
                  r?.riskScore == null ? "Not measured" : `${r.riskScore}/100`,
                tone: "#38BDF8",
              },
              {
                label: "Risk factors measured",
                value:
                  r?.coverage == null
                    ? "Not measured"
                    : `${Math.round(r.coverage * 100)}%`,
                tone: "#14D9C4",
              },
            ]}
          />
          {r && r.history.length > 1 ? (
            <div className="rating-spark">
              <SparklineSvg
                values={r.history.map((h) => h.score)}
                label={`Security rating trend, ${r.history.length} days`}
                color="#38BDF8"
                width={320}
                height={52}
                animated
                showLiveDot
              />
              <span className="muted-note">
                {dayLabel(r.history[0].day)} – {dayLabel(r.history.at(-1)!.day)}
              </span>
            </div>
          ) : (
            <p className="muted-note">
              The trend appears once two days have a rating.
            </p>
          )}
          <details className="how">
            <summary>
              <Info size={13} aria-hidden="true" /> How it's calculated
            </summary>
            <p>{r?.method ?? "Not available."}</p>
          </details>
        </div>
      )}
    </StatCard>
  );
}

function IndicatorsCard({ range }: { range: { from: string; to: string } }) {
  const q = useDashboard(range.from, range.to);
  const i = q.data?.indicators;
  return (
    <StatCard
      title="Risk Indicators"
      className="span-7"
      actions={
        i && (
          <p className="total-risks">
            Total Risks <b data-count="">{num(i.total)}</b>
          </p>
        )
      }
    >
      {!i ? (
        <CardState q={q} height={150} />
      ) : (
        <>
          <div className="risk-tiles">
            {(["high", "mid", "low"] as const).map((k) => (
              <RiskTile
                key={k}
                level={k}
                count={i[k].count}
                changePct={i[k].changePct}
                href={`#/risks?indicator=${k}`}
              />
            ))}
          </div>
          <p className="muted-note">{i.comparison}</p>
        </>
      )}
    </StatCard>
  );
}

function SourcesCard({ initial }: { initial: { from: string; to: string } }) {
  const [range, setRange] = useState(initial);
  const q = useDashboard(range.from, range.to);
  const qs = `from=${range.from}&to=${range.to}`;
  return (
    <ChartCard
      title="Sources of Risk"
      refresh={refreshLabel(q.data)}
      className="span-6"
      href={`#/risks?${qs}`}
      hrefLabel="Open risks by source"
      actions={
        <DateRangePicker
          compact
          from={range.from}
          to={range.to}
          onChange={(f, t) => setRange({ from: f, to: t })}
          label="Sources of risk period"
        />
      }
    >
      {!q.data ? (
        <CardState q={q} />
      ) : q.data.sources.length ? (
        <VBarChart
          label="Risks by source"
          unit="risks"
          bars={q.data.sources.map((s) => ({
            key: s.key,
            label: s.key,
            value: s.count,
            href: `#/risks?source=${encodeURIComponent(s.key)}&${qs}`,
          }))}
        />
      ) : (
        <p className="empty-note">No risks in this period.</p>
      )}
    </ChartCard>
  );
}

function DepartmentsCard({
  initial,
}: {
  initial: { from: string; to: string };
}) {
  const [range, setRange] = useState(initial);
  const q = useDashboard(range.from, range.to);
  const qs = `from=${range.from}&to=${range.to}`;
  return (
    <ChartCard
      title="Department-wise Risk"
      refresh={refreshLabel(q.data)}
      className="span-6"
      href={`#/risks?${qs}`}
      hrefLabel="Open risks by department"
      actions={
        <DateRangePicker
          compact
          from={range.from}
          to={range.to}
          onChange={(f, t) => setRange({ from: f, to: t })}
          label="Department risk period"
        />
      }
    >
      {!q.data ? (
        <CardState q={q} />
      ) : q.data.departments.length ? (
        <VBarChart
          label="Risks by department"
          unit="risks"
          bars={q.data.departments.map((d) => ({
            key: d.key,
            label: d.key,
            value: d.count,
            href: `#/risks?department=${encodeURIComponent(d.key)}&${qs}`,
          }))}
        />
      ) : (
        <p className="empty-note">
          No risks in this period. Map hosts to departments in Settings.
        </p>
      )}
    </ChartCard>
  );
}

function NotConnected({
  title,
  icon: Icon,
  text,
}: {
  title: string;
  icon: typeof MapPin;
  text: string;
}) {
  // TODO(data-source): no location/compliance feed exists yet; never render placeholder numbers here.
  return (
    <section className="ui-card span-6 not-connected" aria-label={title}>
      <header className="ui-card-head">
        <h2>{title}</h2>
        <span className="status-chip">Not connected</span>
      </header>
      <div className="empty-note">
        <Icon size={22} aria-hidden="true" />
        <p>{text}</p>
      </div>
    </section>
  );
}

function PanelsDrawer({
  prefs,
  setPrefs,
  onClose,
}: {
  prefs: PanelPref[];
  setPrefs: (p: PanelPref[]) => void;
  onClose: () => void;
}) {
  const [drag, setDrag] = useState<number | null>(null);
  const label = (k: PanelKey) => PANELS.find((p) => p.key === k)?.label ?? k;
  return (
    <aside className="panels-drawer ui-card" aria-label="Overview panels">
      <header className="ui-card-head">
        <h2>Overview Panels</h2>
        <button
          className="icon-btn"
          onClick={onClose}
          aria-label="Close panel settings"
        >
          <X size={16} />
        </button>
      </header>
      <p className="muted-note">
        Show, hide and reorder dashboard panels. Saved for your account on this
        browser.
      </p>
      <ol className="panel-list">
        {prefs.map((p, i) => (
          <li
            key={p.key}
            draggable
            data-dragging={drag === i || undefined}
            onDragStart={(e) => {
              setDrag(i);
              e.dataTransfer.effectAllowed = "move";
            }}
            onDragOver={(e) => e.preventDefault()}
            onDrop={() => {
              if (drag != null) setPrefs(move(prefs, drag, i));
              setDrag(null);
            }}
            onDragEnd={() => setDrag(null)}
          >
            <GripVertical size={16} className="grip" aria-hidden="true" />
            <label className="switch">
              <input
                type="checkbox"
                checked={p.on}
                onChange={() =>
                  setPrefs(
                    prefs.map((x) =>
                      x.key === p.key ? { ...x, on: !x.on } : x,
                    ),
                  )
                }
              />
              <span>{label(p.key)}</span>
            </label>
            <span className="reorder">
              <button
                className="icon-btn"
                disabled={i === 0}
                onClick={() => setPrefs(move(prefs, i, i - 1))}
                aria-label={`Move ${label(p.key)} up`}
              >
                <ArrowUp size={14} />
              </button>
              <button
                className="icon-btn"
                disabled={i === prefs.length - 1}
                onClick={() => setPrefs(move(prefs, i, i + 1))}
                aria-label={`Move ${label(p.key)} down`}
              >
                <ArrowDown size={14} />
              </button>
            </span>
          </li>
        ))}
      </ol>
    </aside>
  );
}

export function Dashboard({ email }: { email: string }) {
  const [range, setRange] = useState(() => lastDays(7));
  const [prefs, setPrefsState] = useState(() => loadPanels(email));
  const [customize, setCustomize] = useState(false);
  const setPrefs = (p: PanelPref[]) => {
    setPrefsState(p);
    savePanels(email, p);
  };
  const head = useDashboard(range.from, range.to);
  const render = (k: PanelKey) => {
    switch (k) {
      case "rating":
        return (
          <RatingCard
            key={k}
            range={range}
            setRange={(f, t) => setRange({ from: f, to: t })}
          />
        );
      case "indicators":
        return <IndicatorsCard key={k} range={range} />;
      case "sources":
        return <SourcesCard key={k + range.from + range.to} initial={range} />;
      case "departments":
        return (
          <DepartmentsCard key={k + range.from + range.to} initial={range} />
        );
      case "peers":
        return (
          <NotConnected
            key={k}
            title="Peer Comparison"
            icon={Users}
            text="Connect a peer benchmark source to compare your security rating with industry peers."
          />
        );
      case "locations":
        return (
          <NotConnected
            key={k}
            title="Risk Locations"
            icon={MapPin}
            text="Connect an asset inventory with site or region data to see where risks are located."
          />
        );
      case "compliance":
        return (
          <NotConnected
            key={k}
            title="Compliance Status"
            icon={ShieldCheck}
            text="Connect a compliance or GRC source to track control status here."
          />
        );
    }
  };
  return (
    <ConsoleShell activeModule="command-center">
      <CommandCenterHero />
      <div className="dash" data-customizing={customize || undefined}>
        <div className="dash-head">
          <div>
            <h1>Executive Dashboard</h1>
            <p className="muted-note">
              {head.data
                ? `Data as of ${new Date(head.data.generatedAt).toLocaleString()}`
                : "Loading risk posture…"}{" "}
              · {refreshLabel(head.data)}
            </p>
          </div>
          <button
            className="btn-ghost"
            aria-expanded={customize}
            onClick={() => setCustomize(!customize)}
          >
            <SlidersHorizontal size={16} aria-hidden="true" /> Customize panels
          </button>
        </div>
        <div className="dash-body">
          <div className="grid12">
            {prefs.filter((p) => p.on).map((p) => render(p.key))}
          </div>
          {customize && (
            <PanelsDrawer
              prefs={prefs}
              setPrefs={setPrefs}
              onClose={() => setCustomize(false)}
            />
          )}
        </div>
      </div>
    </ConsoleShell>
  );
}
