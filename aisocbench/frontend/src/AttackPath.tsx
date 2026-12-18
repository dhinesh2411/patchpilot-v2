import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { gsap } from "gsap";
import {
  Pause,
  Play,
  RotateCcw,
  Search,
  SkipBack,
  SkipForward,
  Rotate3d,
  AlertTriangle,
} from "lucide-react";
import { Notice } from "./Queue";
import { Graph2D, ICON, type Playhead } from "./attack/Graph2D";
import { Story } from "./attack/Story";
import {
  INFERRED,
  NODE_TYPES,
  OBSERVED,
  RELATION_LABEL,
  TACTIC_LABEL,
  TYPE_LABEL,
  TYPE_NAME,
  currentMode,
  fetchGraph,
  filterGraph,
  nodeColor,
  severityColor,
  stepNodes,
  traversal,
  when,
  type AttackGraph,
  type AttackPathRecord,
  type GraphEdge,
  type GraphNode,
  type Mode,
  type NodeType,
  type PathStep,
  type Severity,
} from "./attack/types";
import "./attackpath.css";

const Graph3D = lazy(() =>
  import("./attack/Graph3D").then((m) => ({ default: m.Graph3D })),
);

const PERIODS = [1, 7, 30, 90] as const;
const STEP_SECONDS = 1.6;
const SEV_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};
type View = "story" | "2d" | "3d" | "table";
const VIEW_LABEL: Record<View, string> = {
  story: "Story",
  "2d": "Network 2D",
  "3d": "3D",
  table: "Table",
};
const SPEEDS = [0.5, 1, 2] as const;

function useMode(): Mode {
  const [mode, setMode] = useState<Mode>(currentMode);
  useEffect(() => {
    const o = new MutationObserver(() => setMode(currentMode()));
    o.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => o.disconnect();
  }, []);
  return mode;
}

function useReducedMotion() {
  const [reduced, setReduced] = useState(
    () =>
      typeof document !== "undefined" &&
      document.documentElement.dataset.reduceMotion === "true",
  );
  useEffect(() => {
    if (typeof document === "undefined") return;
    setReduced(document.documentElement.dataset.reduceMotion === "true");
  }, []);
  return reduced;
}

export function defaultPath(paths: AttackPathRecord[]) {
  return [...paths].sort(
    (a, b) =>
      SEV_RANK[a.severity] - SEV_RANK[b.severity] ||
      b.steps.length - a.steps.length,
  )[0];
}

export const typeName = (t: NodeType) => TYPE_NAME[t];

export function AttackPath() {
  const [days, setDays] = useState<number>(7);
  const [caseId, setCaseId] = useState<string | null>(null);
  const [view, setView] = useState<View>("story");
  const [collapse, setCollapse] = useState(true);
  const [speed, setSpeed] = useState<number>(1);
  const [types, setTypes] = useState<Set<NodeType>>(() => new Set(NODE_TYPES));
  const [showInferred, setShowInferred] = useState(true);
  const [sharedOnly, setSharedOnly] = useState(false);
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [autoRotate, setAutoRotate] = useState(true);
  const mode = useMode();
  const reducedMotion = useReducedMotion();

  const period = useQuery({
    queryKey: ["attack-graph", days, null],
    queryFn: () => fetchGraph(days, null),
  });
  const scoped = useQuery({
    queryKey: ["attack-graph", days, caseId],
    queryFn: () => fetchGraph(days, caseId),
    enabled: Boolean(caseId),
  });
  const active = caseId ? scoped : period;
  const graph = active.data;

  const filtered = useMemo(
    () =>
      graph ? filterGraph(graph, { types, showInferred, sharedOnly }) : null,
    [graph, types, showInferred, sharedOnly],
  );
  const highlightId = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q || !filtered) return null;
    return (
      filtered.nodes.find((n) => n.label.toLowerCase() === q)?.id ??
      filtered.nodes.find(
        (n) =>
          n.label.toLowerCase().includes(q) || n.id.toLowerCase().includes(q),
      )?.id ??
      null
    );
  }, [query, filtered]);

  /* ---- traversal playback ---- */
  const paths = useMemo(() => graph?.paths ?? [], [graph]);
  const [pathId, setPathId] = useState<string | null>(null);
  const path = paths.find((p) => p.caseId === pathId) ?? defaultPath(paths);
  const steps = useMemo(() => traversal(path), [path]);
  const [index, setIndex] = useState(-1);
  const [playing, setPlaying] = useState(false);
  const timeline = useRef<gsap.core.Timeline | null>(null);
  const stop = () => {
    timeline.current?.kill();
    timeline.current = null;
    setPlaying(false);
  };
  useEffect(() => {
    stop();
    setIndex(-1);
  }, [path?.caseId, graph]);
  useEffect(() => () => void timeline.current?.kill(), []);

  function play() {
    if (!steps.length) return;
    timeline.current?.kill();
    const start = index + 1 >= steps.length ? 0 : index + 1;
    const gap = STEP_SECONDS / speed;
    const tl = gsap.timeline({ onComplete: () => setPlaying(false) });
    for (let i = start; i < steps.length; i++)
      tl.call(setIndex, [i], (i - start) * gap);
    tl.to({}, { duration: gap * 0.6 });
    timeline.current = tl;
    setPlaying(true);
  }
  const step = (delta: number) => {
    stop();
    setIndex((i) => Math.max(0, Math.min(steps.length - 1, i + delta)));
  };

  const visibleIds = useMemo(
    () => new Set(filtered?.nodes.map((n) => n.id) ?? []),
    [filtered],
  );
  const playhead = useMemo<Playhead | null>(() => {
    if (index < 0 || !path) return null;
    const seq = [
      `case:${path.caseId}`,
      ...steps.slice(0, index + 1).map((s) => s.nodeId),
    ].filter(
      (id, i, all) => visibleIds.has(id) && (i === 0 || id !== all[i - 1]),
    );
    const nodeId = visibleIds.has(steps[index].nodeId)
      ? steps[index].nodeId
      : null;
    return {
      nodeId,
      prevNodeId: seq.length > 1 ? seq[seq.length - 2] : null,
      trail: seq,
      index,
      stepNodeIds: stepNodes(steps[index]).filter((id) => visibleIds.has(id)),
    };
  }, [index, path, steps, visibleIds]);

  const toggleType = (t: NodeType) =>
    setTypes((s) => {
      const next = new Set(s);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });

  const selected = graph?.nodes.find((n) => n.id === selectedId) ?? null;

  return (
    <section className="ap-page" aria-labelledby="ap-title">
      <header className="ap-head">
        <div className="ap-title-row">
          <div>
            <h1 id="ap-title">Attack paths</h1>
            <p className="ap-sub">
              Follow each case through the ATT&amp;CK kill chain, then zoom out
              to see how hosts, users and indicators connect across cases. Solid
              lines come from evidence; dashed violet lines are AI-inferred and
              not yet confirmed.
            </p>
          </div>
          <div className="ap-seg" role="group" aria-label="View">
            {(["story", "2d", "3d", "table"] as View[]).map((v) => (
              <button
                key={v}
                type="button"
                aria-pressed={view === v}
                onClick={() => setView(v)}
              >
                {VIEW_LABEL[v]}
              </button>
            ))}
          </div>
        </div>
        <div className="ap-controls">
          <label className="ap-field">
            <span>Period</span>
            <select
              value={days}
              onChange={(e) => (
                setDays(Number(e.target.value)),
                setCaseId(null)
              )}
            >
              {PERIODS.map((d) => (
                <option key={d} value={d}>
                  {d === 1 ? "Last 24 hours" : `Last ${d} days`}
                </option>
              ))}
            </select>
          </label>
          <label className="ap-field ap-field-wide">
            <span>Case</span>
            <select
              value={caseId ?? ""}
              onChange={(e) => (
                setCaseId(e.target.value || null),
                setPathId(e.target.value || null),
                setSelectedId(null)
              )}
            >
              <option value="">
                All cases ({period.data?.paths.length ?? 0})
              </option>
              {(period.data?.paths ?? []).map((p) => (
                <option key={p.caseId} value={p.caseId}>
                  {p.severity.toUpperCase()} ·{" "}
                  {p.title.length > 60 ? p.title.slice(0, 59) + "…" : p.title}
                </option>
              ))}
            </select>
          </label>
          <label className="ap-field ap-search">
            <span>Find entity</span>
            <span className="ap-search-box">
              <Search size={15} aria-hidden="true" />
              <input
                type="search"
                value={query}
                placeholder="Host, user, IP, technique…"
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) =>
                  e.key === "Enter" && highlightId && setSelectedId(highlightId)
                }
              />
            </span>
            <span className="ap-search-status" aria-live="polite">
              {query.trim() && filtered
                ? highlightId
                  ? `Found ${filtered.nodes.find((n) => n.id === highlightId)?.label}. Press Enter for details.`
                  : "No matching entity"
                : ""}
            </span>
          </label>
        </div>
        {(view === "2d" || view === "3d") && (
          <fieldset className="ap-filters">
            <legend className="ap-visually-hidden">Filters</legend>
            {NODE_TYPES.map((t) => {
              const Icon = ICON[t];
              return (
                <label key={t} className="ap-chip">
                  <input
                    type="checkbox"
                    checked={types.has(t)}
                    onChange={() => toggleType(t)}
                  />
                  <Icon size={14} aria-hidden="true" />
                  {TYPE_LABEL[t]}
                </label>
              );
            })}
            <span className="ap-filter-sep" aria-hidden="true" />
            <label className="ap-chip ap-chip-toggle">
              <input
                type="checkbox"
                role="switch"
                checked={showInferred}
                onChange={(e) => setShowInferred(e.target.checked)}
              />
              Show AI-inferred links
            </label>
            <label className="ap-chip ap-chip-toggle">
              <input
                type="checkbox"
                role="switch"
                checked={sharedOnly}
                onChange={(e) => setSharedOnly(e.target.checked)}
              />
              Shared entities only
            </label>
            {view === "2d" && (
              <label className="ap-chip ap-chip-toggle">
                <input
                  type="checkbox"
                  role="switch"
                  checked={collapse}
                  onChange={(e) => setCollapse(e.target.checked)}
                />
                Fold single-link entities
              </label>
            )}
          </fieldset>
        )}
      </header>

      {active.isPending && !(caseId === null && period.data) ? (
        <LoadingState />
      ) : active.error ? (
        <Notice
          error={active.error as Error}
          retry={() => void active.refetch()}
        />
      ) : !graph || !filtered ? null : graph.nodes.length === 0 ? (
        <EmptyState />
      ) : (
        <>
          <Stats
            graph={graph}
            shownNodes={filtered.nodes.length}
            shownEdges={filtered.edges.length}
          />
          {graph.truncated && (
            <p className="notice ap-truncated" role="status">
              <AlertTriangle size={16} aria-hidden="true" /> This period has
              more activity than one graph can show. Pick a shorter period or a
              single case to see everything.
            </p>
          )}
          <div
            className={
              "ap-layout" + (view === "story" && !selected ? " is-wide" : "")
            }
          >
            <div className="ap-main">
              <Playback
                paths={paths}
                path={path}
                steps={steps}
                index={index}
                playing={playing}
                reducedMotion={reducedMotion}
                speed={speed}
                onSpeed={(v) => (stop(), setSpeed(v))}
                onPath={(id) => setPathId(id)}
                onPlay={play}
                onPause={stop}
                onStep={step}
                onReset={() => (stop(), setIndex(-1))}
              />
              {view === "story" ? (
                path ? (
                  <Story
                    path={path}
                    steps={steps}
                    nodes={graph.nodes}
                    index={index}
                    mode={mode}
                    reducedMotion={reducedMotion}
                    selectedId={selectedId}
                    onPick={(i) => (stop(), setIndex(i))}
                    onSelect={setSelectedId}
                  />
                ) : (
                  <p className="ap-muted">No case paths in this period.</p>
                )
              ) : view === "table" ? (
                <TableView
                  graph={graph}
                  nodes={filtered.nodes}
                  edges={filtered.edges}
                  onSelect={setSelectedId}
                />
              ) : filtered.nodes.length === 0 ? (
                <div className="ap-canvas ap-empty-filter">
                  <p>
                    No entities match these filters. Turn a node type back on or
                    clear "Shared entities only".
                  </p>
                </div>
              ) : view === "2d" ? (
                <div className="ap-stage">
                  <Graph2D
                    collapse={collapse}
                    nodes={filtered.nodes}
                    edges={filtered.edges}
                    shared={filtered.shared}
                    selectedId={selectedId}
                    highlightId={highlightId}
                    playhead={playhead}
                    mode={mode}
                    reducedMotion={reducedMotion}
                    onSelect={setSelectedId}
                  />
                  <MiniLegend mode={mode} />
                </div>
              ) : (
                <div className="ap-stage">
                  <Suspense
                    fallback={
                      <div className="ap-canvas">
                        <div className="ap-overlay">Loading 3D view…</div>
                      </div>
                    }
                  >
                    <Graph3D
                      nodes={filtered.nodes}
                      edges={filtered.edges}
                      shared={filtered.shared}
                      selectedId={selectedId}
                      highlightId={highlightId}
                      playhead={playhead}
                      mode={mode}
                      reducedMotion={reducedMotion}
                      autoRotate={autoRotate}
                      onSelect={setSelectedId}
                    />
                  </Suspense>
                  <MiniLegend mode={mode} />
                </div>
              )}
              <div className="ap-under">
                {view !== "story" && <Legend graph={graph} mode={mode} />}
                {view === "3d" && !reducedMotion && (
                  <label className="ap-chip ap-chip-toggle">
                    <input
                      type="checkbox"
                      role="switch"
                      checked={autoRotate}
                      onChange={(e) => setAutoRotate(e.target.checked)}
                    />
                    <Rotate3d size={14} aria-hidden="true" /> Auto-rotate
                  </label>
                )}
              </div>
            </div>
            {!(view === "story" && !selected) && (
              <aside className="ap-side" aria-label="Details">
                {selected ? (
                  <DetailPanel
                    node={selected}
                    graph={graph}
                    mode={mode}
                    onSelect={setSelectedId}
                  />
                ) : (
                  <StepList
                    path={path}
                    steps={steps}
                    index={index}
                    onPick={(i) => (stop(), setIndex(i))}
                  />
                )}
              </aside>
            )}
          </div>
        </>
      )}
    </section>
  );
}

export function LoadingState() {
  return (
    <div className="ap-loading" role="status" aria-label="Loading attack graph">
      <div className="ap-skel ap-skel-stats" />
      <div className="ap-layout">
        <div className="ap-skel ap-skel-canvas" />
        <div className="ap-skel ap-skel-side" />
      </div>
    </div>
  );
}

export function EmptyState() {
  return (
    <div className="ap-empty" role="status">
      <h2>No attack activity in this period</h2>
      <p>
        No cases were opened in this time range. Pick a longer period to see
        older attack paths.
      </p>
    </div>
  );
}

function Stats({
  graph,
  shownNodes,
  shownEdges,
}: {
  graph: AttackGraph;
  shownNodes: number;
  shownEdges: number;
}) {
  const items = [
    ["Cases", graph.stats.cases],
    [
      "Entities",
      shownNodes === graph.stats.nodes
        ? shownNodes
        : `${shownNodes} / ${graph.stats.nodes}`,
    ],
    [
      "Links",
      shownEdges === graph.stats.edges
        ? shownEdges
        : `${shownEdges} / ${graph.stats.edges}`,
    ],
    ["Observed links", graph.stats.observedEdges],
    ["AI-inferred links", graph.stats.inferredEdges],
    ["Shared entities", graph.sharedNodeIds.length],
  ] as const;
  return (
    <dl className="ap-stats">
      {items.map(([k, v]) => (
        <div key={k}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Legend({
  graph,
  mode,
}: {
  graph: Pick<AttackGraph, "legend">;
  mode: Mode;
}) {
  return (
    <ul className="ap-legend" aria-label="Legend">
      <li title={graph.legend.observed}>
        <svg width="28" height="10" aria-hidden="true">
          <line
            x1="1"
            y1="5"
            x2="27"
            y2="5"
            stroke={OBSERVED[mode]}
            strokeWidth="2"
          />
        </svg>
        <span>
          <b>Observed</b> {graph.legend.observed}
        </span>
      </li>
      <li title={graph.legend.inferred}>
        <svg width="28" height="10" aria-hidden="true">
          <line
            x1="1"
            y1="5"
            x2="27"
            y2="5"
            stroke={INFERRED[mode]}
            strokeWidth="2"
            strokeDasharray="5 4"
          />
        </svg>
        <span>
          <b>AI-inferred</b> {graph.legend.inferred}
        </span>
      </li>
      <li>
        <svg width="18" height="18" aria-hidden="true">
          <circle
            cx="9"
            cy="9"
            r="7.5"
            className="ap-ring"
            fill="none"
            strokeWidth="1.6"
          />
          <circle cx="9" cy="9" r="4" fill="currentColor" opacity="0.5" />
        </svg>
        <span>
          <b>Shared</b> seen in more than one case
        </span>
      </li>
    </ul>
  );
}

/** Compact always-visible key for node shapes/colours and link styles, overlaid on the canvas. */
export function MiniLegend({ mode }: { mode: Mode }) {
  const shapes: [string, NodeType][] = [
    ["Case", "case"],
    ["Host", "host"],
    ["Technique", "technique"],
  ];
  return (
    <div className="ap-mini-legend" aria-label="Graph key">
      <span className="ap-ml-group">
        {shapes.map(([label, t]) => (
          <span key={t} className="ap-ml-item">
            <svg
              width="14"
              height="14"
              viewBox="-7 -7 14 14"
              aria-hidden="true"
            >
              {t === "case" ? (
                <rect
                  x="-5.5"
                  y="-5.5"
                  width="11"
                  height="11"
                  rx="2.5"
                  fill="currentColor"
                />
              ) : t === "technique" ? (
                <rect
                  x="-4.3"
                  y="-4.3"
                  width="8.6"
                  height="8.6"
                  rx="1"
                  transform="rotate(45)"
                  fill={nodeColor({ type: t, severity: null }, mode)}
                />
              ) : (
                <polygon
                  points="5.6,3.2 0,6.5 -5.6,3.2 -5.6,-3.2 0,-6.5 5.6,-3.2"
                  fill="currentColor"
                />
              )}
            </svg>
            {label}
          </span>
        ))}
      </span>
      <span className="ap-ml-group">
        {(["user", "ip", "domain", "process", "file"] as NodeType[]).map(
          (t) => (
            <span key={t} className="ap-ml-item">
              <i
                style={{
                  background: nodeColor({ type: t, severity: null }, mode),
                }}
                aria-hidden="true"
              />
              {typeName(t)}
            </span>
          ),
        )}
      </span>
      <span className="ap-ml-group">
        {(["critical", "high", "medium", "low"] as Severity[]).map((sv) => (
          <span key={sv} className="ap-ml-item">
            <i
              className="ap-sq"
              style={{ background: severityColor(sv, mode) }}
              aria-hidden="true"
            />
            {sv[0].toUpperCase() + sv.slice(1)}
          </span>
        ))}
      </span>
      <span className="ap-ml-group">
        <span className="ap-ml-item">
          <svg width="22" height="8" aria-hidden="true">
            <line
              x1="1"
              y1="4"
              x2="21"
              y2="4"
              stroke={OBSERVED[mode]}
              strokeWidth="2"
            />
          </svg>
          Observed
        </span>
        <span className="ap-ml-item">
          <svg width="22" height="8" aria-hidden="true">
            <line
              x1="1"
              y1="4"
              x2="21"
              y2="4"
              stroke={INFERRED[mode]}
              strokeWidth="2"
              strokeDasharray="4 3"
            />
          </svg>
          AI-inferred
        </span>
      </span>
    </div>
  );
}

type PlaybackProps = {
  paths: AttackPathRecord[];
  path: AttackPathRecord | undefined;
  steps: PathStep[];
  index: number;
  playing: boolean;
  reducedMotion: boolean;
  speed?: number;
  onSpeed?: (speed: number) => void;
  onPath: (id: string) => void;
  onPlay: () => void;
  onPause: () => void;
  onStep: (delta: number) => void;
  onReset: () => void;
};

export function Playback({
  paths,
  path,
  steps,
  index,
  playing,
  reducedMotion,
  speed = 1,
  onSpeed,
  onPath,
  onPlay,
  onPause,
  onStep,
  onReset,
}: PlaybackProps) {
  if (!path) return null;
  return (
    <div className="ap-playback" role="group" aria-label="Attack path playback">
      <label className="ap-field ap-field-wide">
        <span>Replay case path</span>
        <select value={path.caseId} onChange={(e) => onPath(e.target.value)}>
          {paths.map((p) => (
            <option key={p.caseId} value={p.caseId}>
              {p.severity.toUpperCase()} ·{" "}
              {p.title.length > 54 ? p.title.slice(0, 53) + "…" : p.title} (
              {traversal(p).length} steps)
            </option>
          ))}
        </select>
      </label>
      <div className="ap-transport">
        <button
          type="button"
          onClick={() => onStep(-1)}
          disabled={index <= 0}
          aria-label="Previous step"
        >
          <SkipBack size={16} />
        </button>
        {!reducedMotion &&
          (playing ? (
            <button type="button" className="ap-primary" onClick={onPause}>
              <Pause size={16} aria-hidden="true" /> Pause
            </button>
          ) : (
            <button type="button" className="ap-primary" onClick={onPlay}>
              <Play size={16} aria-hidden="true" />{" "}
              {index >= 0 && index < steps.length - 1 ? "Resume" : "Play"}
            </button>
          ))}
        <button
          type="button"
          onClick={() => onStep(1)}
          disabled={index >= steps.length - 1}
          aria-label="Next step"
        >
          <SkipForward size={16} />
        </button>
        <button
          type="button"
          onClick={onReset}
          disabled={index < 0}
          aria-label="Reset playback"
        >
          <RotateCcw size={16} />
        </button>
        {onSpeed && !reducedMotion && (
          <span className="ap-speed" role="group" aria-label="Replay speed">
            {SPEEDS.map((v) => (
              <button
                key={v}
                type="button"
                aria-pressed={speed === v}
                onClick={() => onSpeed(v)}
              >
                {v}×
              </button>
            ))}
          </span>
        )}
        <span className="ap-progress" aria-live="polite">
          {index < 0
            ? `${steps.length} steps`
            : `Step ${index + 1} of ${steps.length}`}
        </span>
      </div>
      <div className="ap-progress-bar" aria-hidden="true">
        <span
          style={{
            width: `${steps.length ? ((index + 1) / steps.length) * 100 : 0}%`,
          }}
        />
      </div>
    </div>
  );
}

export function StepList({
  path,
  steps,
  index,
  onPick,
}: {
  path: AttackPathRecord | undefined;
  steps: PathStep[];
  index: number;
  onPick: (i: number) => void;
}) {
  const list = useRef<HTMLOListElement>(null);
  useEffect(() => {
    const el = list.current?.querySelector<HTMLElement>(".is-current");
    const box = list.current;
    if (el && box)
      box.scrollTop = Math.max(
        0,
        el.offsetTop - box.offsetTop - box.clientHeight / 3,
      );
  }, [index]);
  if (!path) return <p className="ap-muted">No case paths in this period.</p>;
  return (
    <div className="ap-steps">
      <h2>
        <span className={`ap-sev ap-sev-${path.severity}`}>
          {path.severity}
        </span>
        <a href={`#/cases/${encodeURIComponent(path.caseId)}`}>{path.title}</a>
      </h2>
      <p className="ap-muted">
        Steps in time order. Select a step or an entity in the graph for
        details.
      </p>
      <ol ref={list}>
        {steps.map((s, i) => (
          <li
            key={i}
            className={
              (i === index ? "is-current" : "") + (i < index ? " is-done" : "")
            }
            aria-current={i === index ? "step" : undefined}
          >
            <button type="button" onClick={() => onPick(i)}>
              <span className="ap-step-n">{i + 1}</span>
              <span className="ap-step-body">
                <time dateTime={s.at ?? undefined}>{when(s.at)}</time>
                <span className="ap-step-label">{s.label}</span>
                <span className="ap-step-meta">
                  {s.tactic && (
                    <span className="ap-tactic">
                      {TACTIC_LABEL[s.tactic] ?? s.tactic}
                    </span>
                  )}
                  {s.kind.replace(/_/g, " ")}
                  {s.techniques.map((t) => (
                    <code key={t}>{t}</code>
                  ))}
                  {s.evidenceId && <span>evidence {s.evidenceId}</span>}
                </span>
              </span>
            </button>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function DetailPanel({
  node,
  graph,
  mode,
  onSelect,
}: {
  node: GraphNode;
  graph: AttackGraph;
  mode: Mode;
  onSelect: (id: string | null) => void;
}) {
  const Icon = ICON[node.type];
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const links = graph.edges.filter(
    (e) => e.source === node.id || e.target === node.id,
  );
  const shared = graph.sharedNodeIds.includes(node.id);
  return (
    <div className="ap-detail">
      <div className="ap-detail-head">
        <i
          className="ap-detail-icon"
          style={{ background: nodeColor(node, mode) }}
          aria-hidden="true"
        >
          <Icon size={18} />
        </i>
        <div>
          <span className="ap-eyebrow">
            {typeName(node.type)}
            {node.severity ? ` · ${node.severity}` : ""}
            {shared ? " · shared" : ""}
          </span>
          <h2>{node.label}</h2>
        </div>
        <button
          type="button"
          className="ap-close"
          onClick={() => onSelect(null)}
          aria-label="Close details"
        >
          ×
        </button>
      </div>
      <dl className="ap-kv">
        <dt>First seen</dt>
        <dd>{when(node.firstSeen)}</dd>
        <dt>Last seen</dt>
        <dd>{when(node.lastSeen)}</dd>
        <dt>Cases</dt>
        <dd className="ap-case-links">
          {node.caseIds.map((c) => (
            <a key={c} href={`#/cases/${encodeURIComponent(c)}`}>
              {c}
            </a>
          ))}
        </dd>
      </dl>
      <h3>Connected entities ({links.length})</h3>
      <ul className="ap-links">
        {links.slice(0, 60).map((e) => {
          const other = byId.get(e.source === node.id ? e.target : e.source);
          if (!other) return null;
          return (
            <li key={e.id}>
              <button type="button" onClick={() => onSelect(other.id)}>
                <span className={`ap-kind ap-kind-${e.kind}`}>
                  {e.kind === "inferred" ? "AI-inferred" : "Observed"}
                </span>
                <span className="ap-link-label">{other.label}</span>
                <span className="ap-muted">
                  {typeName(other.type)} ·{" "}
                  {RELATION_LABEL[e.relation] ?? e.relation}
                </span>
                {e.evidenceIds.length > 0 && (
                  <span className="ap-evidence">
                    Evidence:{" "}
                    {e.evidenceIds.slice(0, 4).map((id) => (
                      <code key={id}>{id}</code>
                    ))}
                    {e.evidenceIds.length > 4 &&
                      ` +${e.evidenceIds.length - 4}`}
                  </span>
                )}
              </button>
            </li>
          );
        })}
      </ul>
      {links.length > 60 && (
        <p className="ap-muted">
          Showing 60 of {links.length} links. Use the table view for the full
          list.
        </p>
      )}
    </div>
  );
}

const EDGE_LIMIT = 200;
export function TableView({
  graph,
  nodes,
  edges,
  onSelect,
}: {
  graph: AttackGraph;
  nodes: GraphNode[];
  edges: GraphEdge[];
  onSelect: (id: string) => void;
}) {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  return (
    <div className="ap-table-view">
      <h2>Case paths</h2>
      {graph.paths.map((p) => (
        <details key={p.caseId} className="ap-path-table">
          <summary>
            <span className={`ap-sev ap-sev-${p.severity}`}>{p.severity}</span>{" "}
            {p.title}{" "}
            <span className="ap-muted">
              ({traversal(p).length} steps, {p.status})
            </span>
          </summary>
          <div className="ap-table-scroll">
            <table>
              <thead>
                <tr>
                  <th scope="col">#</th>
                  <th scope="col">Time</th>
                  <th scope="col">Entity</th>
                  <th scope="col">What happened</th>
                  <th scope="col">Techniques</th>
                  <th scope="col">Evidence</th>
                </tr>
              </thead>
              <tbody>
                {traversal(p).map((s, i) => (
                  <tr key={i}>
                    <td>{i + 1}</td>
                    <td>{when(s.at)}</td>
                    <td>{byId.get(s.nodeId)?.label ?? s.nodeId}</td>
                    <td>{s.label}</td>
                    <td>{s.techniques.join(", ") || "None"}</td>
                    <td>{s.evidenceId ?? "Source alert"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      ))}
      <h2>
        Links ({Math.min(edges.length, EDGE_LIMIT)} of {edges.length})
      </h2>
      <p className="ap-muted">
        {nodes.length} entities match the current filters.
        {edges.length > EDGE_LIMIT
          ? ` Showing the first ${EDGE_LIMIT} links; narrow the filters or pick one case to see the rest.`
          : ""}
      </p>
      <div className="ap-table-scroll">
        <table>
          <thead>
            <tr>
              <th scope="col">From</th>
              <th scope="col">To</th>
              <th scope="col">Type</th>
              <th scope="col">Relationship</th>
              <th scope="col">Cases</th>
              <th scope="col">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {edges.slice(0, EDGE_LIMIT).map((e) => (
              <tr key={e.id}>
                <td>
                  <button
                    type="button"
                    className="ap-linkish"
                    onClick={() => onSelect(e.source)}
                  >
                    {byId.get(e.source)?.label ?? e.source}
                  </button>
                </td>
                <td>
                  <button
                    type="button"
                    className="ap-linkish"
                    onClick={() => onSelect(e.target)}
                  >
                    {byId.get(e.target)?.label ?? e.target}
                  </button>
                </td>
                <td>
                  <span className={`ap-kind ap-kind-${e.kind}`}>
                    {e.kind === "inferred" ? "AI-inferred" : "Observed"}
                  </span>
                </td>
                <td>{RELATION_LABEL[e.relation] ?? e.relation}</td>
                <td>{e.caseIds.length}</td>
                <td>{e.evidenceIds.slice(0, 3).join(", ") || "None"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
