import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as RPointerEvent,
  type WheelEvent as RWheelEvent,
} from "react";
import { Network, RefreshCw, Search } from "lucide-react";
import { pp } from "../patchpilot";
import "./patchpilot-pages.css";

/* ------------------------------------------------------------------ constants */
const KIND_COLORS: Record<string, string> = {
  target: "#2ce5b5", repository: "#38bdf8", host: "#60a5fa", service: "#93c5fd",
  container: "#fbbf24", image: "#f59e0b", k8s_workload: "#a78bfa", package: "#64748b",
  component: "#94a3b8", finding: "#f87171", cve: "#fb7185", manifest: "#2dd4bf",
  ci_workflow: "#34d399", dockerfile: "#fbbf24", ci_file: "#34d399",
  technology: "#e879f9", endpoint: "#22d3ee", code_file: "#84cc16", config_file: "#fb923c",
  remediation: "#34d399", residual_risk: "#f59e0b", rebaseline: "#a78bfa", note: "#cbd5e1",
};
const SEV_COLORS: Record<string, string> = {
  critical: "#ef4444", high: "#fb923c", medium: "#facc15", low: "#38bdf8", unknown: "#94a3b8",
};
const LANES: { id: string; title: string; kinds: string[] }[] = [
  { id: "assets", title: "Assets & services", kinds: ["target", "repository", "host", "service", "k8s_workload", "container"] },
  { id: "surface", title: "Stack & surface", kinds: ["technology", "endpoint", "code_file", "config_file", "image", "dockerfile", "manifest", "ci_workflow", "ci_file"] },
  { id: "deps", title: "Dependencies", kinds: ["component", "package"] },
  { id: "weak", title: "Weaknesses", kinds: ["finding", "cve"] },
  { id: "actions", title: "Actions & outcomes", kinds: ["remediation", "rebaseline", "residual_risk", "note"] },
];
const KIND_ORDER = LANES.flatMap((l) => l.kinds);
const KIND_TITLES: Record<string, string> = {
  target: "Target", repository: "Repository", host: "Host", service: "Services", k8s_workload: "Workloads",
  container: "Containers", image: "Images", technology: "Technologies", endpoint: "Endpoints",
  code_file: "Code files", config_file: "Config files", dockerfile: "Dockerfiles", manifest: "Manifests",
  ci_workflow: "CI workflows", ci_file: "CI files", component: "Components", package: "Packages",
  finding: "Findings", cve: "CVEs", remediation: "Remediations", rebaseline: "Rebaseline",
  residual_risk: "Residual risks", note: "Notes",
};
const LANE_UNKNOWN = "other";

const CARD_W = 164;
const CARD_H = 24;
const GAP_X = 6;
const GAP_Y = 4;
const MAX_PER_COL = 10;
const GROUP_PAD_X = 8;
const GROUP_PAD_TOP = 20;
const GROUP_PAD_BOTTOM = 8;
const GROUP_GAP_X = 12;
const GROUP_GAP_Y = 10;
const LANE_PAD = 12;
const LANE_HEADER = 22;
const LANE_GAP_Y = 16;
const LANE_MAX_W = 1460;
const PAD = 24;

const colorOf = (k: string) => KIND_COLORS[k] || "#94a3b8";

function kindTitle(k: string) {
  return KIND_TITLES[k] || k.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function laneOfKind(kind: string): string {
  for (const l of LANES) if (l.kinds.includes(kind)) return l.id;
  return LANE_UNKNOWN;
}

function fitText(s: string, maxChars: number) {
  const t = String(s || "");
  return t.length > maxChars ? t.slice(0, maxChars - 1) + "…" : t;
}

/* ------------------------------------------------------------------ layout engine */
type RawNode = any;
type LayoutNode = { raw: RawNode; x: number; y: number; w: number; h: number };
type LayoutGroup = { kind: string; x: number; y: number; w: number; h: number; nodes: LayoutNode[] };
type LayoutLane = { id: string; title: string; x: number; y: number; w: number; h: number; groups: LayoutGroup[] };
type Layout = { nodes: Map<string, LayoutNode>; lanes: LayoutLane[]; width: number; height: number };

function computeLayout(allNodes: RawNode[], hiddenKinds: Set<string>): Layout {
  const visible = allNodes.filter((n) => !hiddenKinds.has(String(n.kind)));
  const laneKinds: Record<string, string[]> = {};
  for (const l of LANES) laneKinds[l.id] = [...l.kinds];
  const extras: string[] = [];
  for (const n of visible) {
    const k = String(n.kind || "unknown");
    if (!KIND_ORDER.includes(k) && !extras.includes(k)) extras.push(k);
  }
  laneKinds[LANE_UNKNOWN] = extras.sort();

  const sevRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
  const byLane: Record<string, Record<string, RawNode[]>> = {};
  for (const n of visible) {
    const lid = laneOfKind(String(n.kind || "unknown"));
    const k = String(n.kind || "unknown");
    (byLane[lid] = byLane[lid] || {});
    (byLane[lid][k] = byLane[lid][k] || []).push(n);
  }

  const lanes: LayoutLane[] = [];
  let cy = PAD;
  const laneDefs = [...LANES, { id: LANE_UNKNOWN, title: "Other knowledge", kinds: [] as string[] }];
  for (const def of laneDefs) {
    const kindMap = byLane[def.id];
    if (!kindMap || !Object.keys(kindMap).length) continue;
    const orderedKinds = [...laneKinds[def.id], ...Object.keys(kindMap).filter((k) => !laneKinds[def.id].includes(k))];
    const groups: LayoutGroup[] = [];
    let gx = LANE_PAD;
    let gy = LANE_HEADER;
    let rowH = 0;
    let contentW = 0;
    for (const kind of orderedKinds) {
      const list = kindMap[kind];
      if (!list || !list.length) continue;
      const sorted = [...list].sort((a, b) => {
        if (kind === "finding") {
          const sa = sevRank[String(a.properties?.severity || "unknown").toLowerCase()] ?? 4;
          const sb = sevRank[String(b.properties?.severity || "unknown").toLowerCase()] ?? 4;
          if (sa !== sb) return sa - sb;
        }
        return String(a.name || a.key || "").localeCompare(String(b.name || b.key || ""));
      });
      const cols = Math.max(1, Math.ceil(sorted.length / MAX_PER_COL));
      const rows = Math.min(Math.max(1, sorted.length), MAX_PER_COL);
      const gw = GROUP_PAD_X * 2 + cols * CARD_W + (cols - 1) * GAP_X;
      const gh = GROUP_PAD_TOP + rows * CARD_H + (rows - 1) * GAP_Y + GROUP_PAD_BOTTOM;
      // wrap groups within the lane max width
      if (gx > LANE_PAD && gx + gw + LANE_PAD > LANE_MAX_W) {
        gx = LANE_PAD;
        gy += rowH + GROUP_GAP_Y;
        rowH = 0;
      }
      const group: LayoutGroup = { kind, x: gx, y: gy, w: gw, h: gh, nodes: [] };
      sorted.forEach((raw, idx) => {
        const col = Math.floor(idx / MAX_PER_COL);
        const row = idx % MAX_PER_COL;
        group.nodes.push({
          raw,
          x: gx + GROUP_PAD_X + col * (CARD_W + GAP_X),
          y: gy + GROUP_PAD_TOP + row * (CARD_H + GAP_Y),
          w: CARD_W,
          h: CARD_H,
        });
      });
      groups.push(group);
      gx += gw + GROUP_GAP_X;
      rowH = Math.max(rowH, gh);
      contentW = Math.max(contentW, gx);
    }
    const contentH = gy + rowH + LANE_PAD - LANE_HEADER + 10;
    const lane: LayoutLane = { id: def.id, title: def.title, x: PAD, y: cy, w: Math.max(320, contentW - GROUP_GAP_X + LANE_PAD), h: contentH + LANE_HEADER - 10, groups: [] };
    // shift group/node coordinates to absolute canvas positions
    for (const g of groups) {
      const ag: LayoutGroup = { ...g, x: g.x + lane.x, y: g.y + lane.y, nodes: [] };
      for (const ln of g.nodes) {
        ag.nodes.push({ ...ln, x: ln.x + lane.x, y: ln.y + lane.y });
      }
      lane.groups.push(ag);
    }
    lanes.push(lane);
    cy += lane.h + LANE_GAP_Y;
  }
  const nodes = new Map<string, LayoutNode>();
  let maxX = 0;
  let maxY = 0;
  for (const lane of lanes) {
    maxX = Math.max(maxX, lane.x + lane.w);
    maxY = Math.max(maxY, lane.y + lane.h);
    for (const g of lane.groups) {
      for (const ln of g.nodes) {
        nodes.set(String(ln.raw.id), ln);
        maxX = Math.max(maxX, ln.x + ln.w);
        maxY = Math.max(maxY, ln.y + ln.h);
      }
    }
  }
  return { nodes, lanes, width: Math.max(420, maxX + PAD), height: Math.max(260, maxY + PAD) };
}

/* ------------------------------------------------------------------ component */
export function TargetGraph({ targetId: externalTarget, onTargetChange }: { targetId?: string | null; onTargetChange?: (id: string) => void } = {}) {
  const [targets, setTargets] = useState<any[]>([]);
  const [localTarget, setLocalTarget] = useState<string | null>(externalTarget ?? null);
  const [boardKey, setBoardKey] = useState<string | null>(null);
  const [graph, setGraph] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(new Set());
  const [descOpen, setDescOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [tf, setTf] = useState({ k: 1, tx: 0, ty: 0 });
  const [viewport, setViewport] = useState({ w: 900, h: 620 });
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const dirtyFitRef = useRef(true);
  const dragRef = useRef<{ x: number; y: number; tx: number; ty: number; moved: boolean } | null>(null);

  const activeId = externalTarget ?? localTarget;

  useEffect(() => {
    if (externalTarget && externalTarget !== localTarget) setLocalTarget(externalTarget);
  }, [externalTarget, localTarget]);

  const loadTargets = useCallback(async () => {
    try {
      const res = await pp<any>("/api/graph/targets");
      const list: any[] = res.targets || [];
      setTargets(list);
      setError("");
      if (!activeId && list.length) {
        const first = list[0].id;
        setLocalTarget(first);
        onTargetChange?.(first);
      }
    } catch (e: any) {
      setError(String(e?.message || e));
    }
  }, [activeId, onTargetChange]);

  useEffect(() => {
    void loadTargets();
    const id = window.setInterval(() => void loadTargets(), 15000);
    return () => window.clearInterval(id);
  }, [loadTargets]);

  const activeTarget = useMemo(() => targets.find((t) => t.id === activeId) || null, [targets, activeId]);
  const views: any[] = useMemo(() => activeTarget?.views || [], [activeTarget]);

  useEffect(() => {
    if (!views.length) {
      setBoardKey(null);
      setGraph(null);
      return;
    }
    if (!boardKey || !views.some((v) => v.key === boardKey)) {
      setBoardKey(views[0].key);
    }
  }, [views, boardKey]);

  useEffect(() => {
    if (!activeId || !boardKey) return;
    let alive = true;
    setLoading(true);
    pp<any>(`/api/graph/target/${encodeURIComponent(activeId)}?board=${encodeURIComponent(boardKey)}`)
      .then((g) => {
        if (!alive) return;
        setGraph(g);
        setError("");
        setHiddenKinds(new Set());
        setSelectedId(null);
        setDescOpen(false);
        setQuery("");
        dirtyFitRef.current = true;
      })
      .catch((e: any) => {
        if (!alive) return;
        setGraph(null);
        setError(String(e?.message || e));
      })
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [activeId, boardKey]);

  const nodes: RawNode[] = useMemo(() => graph?.nodes || [], [graph]);
  const edges: any[] = useMemo(() => graph?.edges || [], [graph]);
  const kinds = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const n of nodes) counts[String(n.kind)] = (counts[String(n.kind)] || 0) + 1;
    return counts;
  }, [nodes]);

  const layout: Layout = useMemo(() => computeLayout(nodes, hiddenKinds), [nodes, hiddenKinds]);
  const contentW = layout.width;
  const contentH = layout.height;

  const fitView = useCallback(() => {
    const el = wrapRef.current;
    const vw = el?.clientWidth || viewport.w;
    const vh = el?.clientHeight || viewport.h;
    const k = Math.max(0.3, Math.min(1.05, Math.min((vw - 24) / Math.max(1, contentW), (vh - 24) / Math.max(1, contentH))));
    setTf({ k, tx: (vw - contentW * k) / 2, ty: Math.max(8, (vh - contentH * k) / 2) });
  }, [contentW, contentH, viewport.w, viewport.h]);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => {
      const w = el.clientWidth || 900;
      const h = el.clientHeight || 620;
      setViewport((prev) => (Math.abs(prev.w - w) > 2 || Math.abs(prev.h - h) > 2 ? { w, h } : prev));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (dirtyFitRef.current && graph && contentW > 0) {
      dirtyFitRef.current = false;
      fitView();
    }
  }, [graph, contentW, contentH, fitView]);

  // search matches
  const needle = query.trim().toLowerCase();
  const matchIds = useMemo(() => {
    if (!needle) return new Set<string>();
    const out = new Set<string>();
    for (const n of nodes) {
      const hay = `${n.name || ""} ${n.kind || ""} ${n.key || ""} ${(n.properties && n.properties.severity) || ""} ${(n.properties && n.properties.status) || ""} ${(n.properties && (n.properties.title || n.properties.description || n.properties.path || n.properties.cveIds)) || ""}`.toLowerCase();
      if (hay.includes(needle)) out.add(String(n.id));
    }
    return out;
  }, [nodes, needle]);

  const selectedNode = useMemo(() => nodes.find((n) => String(n.id) === selectedId) || null, [nodes, selectedId]);
  const focusId = selectedId || hoverId;

  const incident = useMemo(() => {
    const map = new Map<string, any[]>();
    if (!focusId) return map;
    const add = (other: string, e: any) => {
      const arr = map.get(other);
      if (arr) arr.push(e);
      else map.set(other, [e]);
    };
    for (const e of edges) {
      const s = String(e.source);
      const t = String(e.target);
      if (s === focusId) add(t, e);
      if (t === focusId) add(s, e);
    }
    return map;
  }, [edges, focusId]);

  const renderedEdges = useMemo(() => {
    const visibleIds = new Set(layout.nodes.keys());
    const out: any[] = [];
    for (const e of edges) {
      const s = String(e.source);
      const t = String(e.target);
      if (!visibleIds.has(s) || !visibleIds.has(t) || s === t) continue;
      const a = layout.nodes.get(s)!;
      const b = layout.nodes.get(t)!;
      const x1 = a.x + a.w / 2;
      const y1 = a.y + a.h / 2;
      const x2 = b.x + b.w / 2;
      const y2 = b.y + b.h / 2;
      const sameGroup = Math.abs(a.x - b.x) < CARD_W && Math.abs(a.y - b.y) < CARD_H * (MAX_PER_COL + 1);
      const dy = Math.abs(y2 - y1);
      const dx = Math.abs(x2 - x1);
      // choose bezier control offsets for tidy curves
      let d: string;
      if (dy > 80) {
        const midY = (y1 + y2) / 2;
        d = `M ${x1} ${y1} C ${x1} ${midY}, ${x2} ${midY}, ${x2} ${y2}`;
      } else {
        const c = Math.max(26, dx * 0.35);
        d = `M ${x1} ${y1} C ${x1 + (x2 >= x1 ? c : -c)} ${y1}, ${x2 - (x2 >= x1 ? c : -c)} ${y2}, ${x2} ${y2}`;
      }
      const hot = !!focusId && (s === focusId || t === focusId);
      out.push({ e, s, t, x1, y1, x2, y2, d, hot, sameGroup });
    }
    // draw highlighted edges last
    out.sort((a, b) => Number(a.hot) - Number(b.hot));
    return out;
  }, [edges, layout, focusId]);

  const focusNode = useCallback((nid: string, zoom?: number) => {
    const ln = layout.nodes.get(nid);
    const el = wrapRef.current;
    if (!ln || !el) return;
    const vw = el.clientWidth || viewport.w;
    const vh = el.clientHeight || viewport.h;
    setTf((prev) => {
      const k = zoom ?? Math.max(prev.k, 0.85);
      const cx = ln.x + ln.w / 2;
      const cy = ln.y + ln.h / 2;
      return { k, tx: vw / 2 - cx * k, ty: vh / 2 - cy * k };
    });
  }, [layout, viewport.w, viewport.h]);

  const onWheel = (ev: RWheelEvent<HTMLDivElement>) => {
    ev.preventDefault();
    const el = wrapRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    setTf((prev) => {
      const factor = ev.deltaY < 0 ? 1.12 : 0.892;
      const k = Math.max(0.2, Math.min(3.2, prev.k * factor));
      const ratio = k / prev.k;
      return { k, tx: mx - (mx - prev.tx) * ratio, ty: my - (my - prev.ty) * ratio };
    });
  };

  const onPointerDown = (ev: RPointerEvent<HTMLDivElement>) => {
    if ((ev.target as Element).closest("[data-node-id]")) return;
    (ev.currentTarget as HTMLDivElement).setPointerCapture(ev.pointerId);
    dragRef.current = { x: ev.clientX, y: ev.clientY, tx: tf.tx, ty: tf.ty, moved: false };
  };
  const onPointerMove = (ev: RPointerEvent<HTMLDivElement>) => {
    const d = dragRef.current;
    if (!d) return;
    const dx = ev.clientX - d.x;
    const dy = ev.clientY - d.y;
    if (Math.abs(dx) + Math.abs(dy) > 2) d.moved = true;
    setTf((prev) => ({ ...prev, tx: d.tx + dx, ty: d.ty + dy }));
  };
  const onPointerUp = (ev: RPointerEvent<HTMLDivElement>) => {
    const d = dragRef.current;
    dragRef.current = null;
    try {
      (ev.currentTarget as HTMLDivElement).releasePointerCapture(ev.pointerId);
    } catch {
      /* ignore */
    }
    if (d && !d.moved && selectedId) setSelectedId(null);
  };

  const zoomBy = (factor: number) => {
    const el = wrapRef.current;
    const cx = (el?.clientWidth || viewport.w) / 2;
    const cy = (el?.clientHeight || viewport.h) / 2;
    setTf((prev) => {
      const k = Math.max(0.2, Math.min(3.2, prev.k * factor));
      const r = k / prev.k;
      return { k, tx: cx - (cx - prev.tx) * r, ty: cy - (cy - prev.ty) * r };
    });
  };

  const toggleKind = (k: string) => {
    setHiddenKinds((prev) => {
      const next = new Set(prev);
      if (next.has(k)) next.delete(k);
      else next.add(k);
      return next;
    });
    dirtyFitRef.current = true;
  };

  const activeView = graph?.view || views.find((v) => v.key === boardKey) || null;

  return (
    <div className="ppx-graph">
      {/* selected target header (always at the top) */}
      <div className="ppx-panel ppx-target-head">
        <div className="ppx-target-main">
          <span className="ppx-kicker">Knowledge graph</span>
          <h2>{activeTarget ? activeTarget.id : "No target selected"}</h2>
          {activeTarget && (
            <div className="ppx-muted">
              {activeTarget.kind}{activeTarget.host ? ` · ${activeTarget.host}` : ""}
              {activeTarget.description ? ` · ${activeTarget.description}` : ""}
            </div>
          )}
        </div>
        {activeTarget && (
          <div className="ppx-target-stats">
            <span><b>{activeTarget.nodeCount}</b> graph nodes</span>
            <span><b>{activeTarget.findings || 0}</b> findings</span>
            <span><b>{activeTarget.viewCount ?? views.length}</b> / 4 knowledge boards</span>
          </div>
        )}
        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => void loadTargets()} title="Refresh graph data">
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {error && <div className="ppx-panel ppx-error">{error}</div>}

      {activeTarget && views.length === 0 && !loading && (
        <div className="ppx-empty">
          <Network size={26} aria-hidden="true" />
          <h3>No agent knowledge boards yet</h3>
          <p>
            The graph canvas only shows real knowledge boards defined by the agents (max 4 per target). Start an autonomous
            run — agents analyse the target and call <code>define_graph_view</code> to build their boards.
          </p>
        </div>
      )}

      {views.length > 0 && (
        <>
          <div className="ppx-board-tabs" role="tablist" aria-label="Agent knowledge boards">
            {views.map((v) => (
              <button
                key={v.key}
                type="button"
                role="tab"
                aria-selected={boardKey === v.key}
                className={`ppx-board-tab${boardKey === v.key ? " active" : ""}`}
                onClick={() => setBoardKey(v.key)}
                title={v.description || v.title || v.name}
              >
                <span>{v.title || v.name}</span>
                <span className="ppx-board-tab-meta">{v.nodeCount} nodes · {v.edgeCount} links</span>
              </button>
            ))}
          </div>

          {activeView && (
            <div className="ppx-board-desc">
              <div>
                <b>{activeView.title || activeView.name}</b>
                {activeView.service ? <span className="ppx-chip">service: {activeView.service}</span> : null}
                {activeView.description ? (
                  <span className="ppx-muted ppx-board-desc-inline">
                    {activeView.description.length > 200 && !descOpen ? ` — ${activeView.description.slice(0, 200)}…` : ` — ${activeView.description}`}
                  </span>
                ) : null}
                {activeView.description && activeView.description.length > 200 && (
                  <button type="button" className="ppx-link" style={{ marginLeft: 6 }} onClick={() => setDescOpen((v) => !v)}>
                    {descOpen ? "Show less" : "Show full note"}
                  </button>
                )}
              </div>
            </div>
          )}

          {graph && (
            <>
              <div className="ppx-graph-toolbar">
                <div className="ppx-search">
                  <Search size={14} aria-hidden="true" />
                  <input
                    className="pp-input"
                    placeholder="Search nodes (name, CVE, tech, path…)"
                    aria-label="Search graph nodes"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key !== "Enter") return;
                      const first = [...matchIds][0];
                      if (first) {
                        setSelectedId(first);
                        const hidden = [...hiddenKinds];
                        const node = nodes.find((n) => String(n.id) === first);
                        if (node && hidden.includes(String(node.kind))) toggleKind(String(node.kind));
                        window.setTimeout(() => focusNode(first), 30);
                      }
                    }}
                  />
                  {needle && <span className="ppx-muted">{matchIds.size} match(es)</span>}
                </div>
                <div className="ppx-legend">
                  {Object.keys(kinds)
                    .sort((a, b) => {
                      const ia = KIND_ORDER.indexOf(a);
                      const ib = KIND_ORDER.indexOf(b);
                      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
                    })
                    .map((k) => (
                      <button
                        key={k}
                        type="button"
                        className={`ppx-legend-chip${hiddenKinds.has(k) ? " off" : ""}`}
                        onClick={() => toggleKind(k)}
                        title={`Show or hide ${kindTitle(k)} nodes`}
                      >
                        <span className="ppx-dot" style={{ background: colorOf(k) }} />
                        {kindTitle(k).toLowerCase()} <span className="ppx-legend-count">{kinds[k]}</span>
                      </button>
                    ))}
                </div>
                <div className="ppx-zoom-btns">
                  <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => zoomBy(1.2)} title="Zoom in">+</button>
                  <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => zoomBy(0.83)} title="Zoom out">−</button>
                  <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => fitView()}>Fit</button>
                </div>
              </div>

              <div className="ppx-graph-body">
                <div
                  ref={wrapRef}
                  className="ppx-graph-viewport"
                  onWheel={onWheel}
                  onPointerDown={onPointerDown}
                  onPointerMove={onPointerMove}
                  onPointerUp={onPointerUp}
                  onPointerCancel={() => (dragRef.current = null)}
                >
                  {loading && <div className="ppx-graph-overlay">Loading graph…</div>}
                  {!nodes.length && !loading && (
                    <div className="ppx-graph-overlay">This board has no real nodes yet. Ask the agent to update it with <code>define_graph_view</code>.</div>
                  )}
                  {!!nodes.length && (
                    <svg className="ppx-svg" width="100%" height="100%" role="img" aria-label={`Knowledge board ${activeView?.title || ""}`}>
                      <defs>
                        <marker id="ppx-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                          <path d="M 0 0 L 8 4 L 0 8 z" fill="rgba(148,163,184,0.55)" />
                        </marker>
                        <marker id="ppx-arrow-hot" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                          <path d="M 0 0 L 8 4 L 0 8 z" fill="var(--color-accent)" />
                        </marker>
                      </defs>
                      <g transform={`translate(${tf.tx}, ${tf.ty}) scale(${tf.k})`}>
                        {/* lane backgrounds & headers */}
                        {layout.lanes.map((lane) => (
                          <g key={lane.id}>
                            <rect x={lane.x} y={lane.y} width={lane.w} height={lane.h} rx={12} fill="rgba(15,23,42,0.45)" stroke="rgba(148,163,184,0.12)" />
                            <text x={lane.x + 12} y={lane.y + 15} fontSize={10.5} fontWeight={700} fill="#94a3b8" letterSpacing="0.06em" style={{ textTransform: "uppercase" }}>
                              {lane.title}
                            </text>
                            {lane.groups.map((g) => (
                              <g key={`${lane.id}-${g.kind}`}>
                                <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={10} fill="rgba(2,6,23,0.42)" stroke="rgba(148,163,184,0.14)" />
                                <rect x={g.x} y={g.y} width={4} height={g.h} rx={2} fill={colorOf(g.kind)} opacity={0.8} />
                                <text x={g.x + 10} y={g.y + 13} fontSize={9.8} fontWeight={700} fill={colorOf(g.kind)}>
                                  {kindTitle(g.kind)} <tspan fill="#64748b" fontWeight={500}>· {g.nodes.length}</tspan>
                                </text>
                              </g>
                            ))}
                          </g>
                        ))}
                        {/* edges */}
                        {renderedEdges.map((re) => (
                          <path
                            key={`e-${re.e.id}`}
                            d={re.d}
                            fill="none"
                            stroke={re.hot ? "var(--color-accent)" : "rgba(148,163,184,0.20)"}
                            strokeWidth={re.hot ? 1.7 : 1}
                            strokeOpacity={focusId && !re.hot ? 0.25 : 1}
                            markerEnd={re.hot ? "url(#ppx-arrow-hot)" : undefined}
                          />
                        ))}
                        {/* nodes */}
                        {[...layout.nodes.values()].map((ln) => {
                          const n = ln.raw;
                          const nid = String(n.id);
                          const kind = String(n.kind || "unknown");
                          const isSel = selectedId === nid;
                          const isHov = hoverId === nid;
                          const isMatch = matchIds.has(nid);
                          const dimmed = (!!focusId && focusId !== nid && !incident.has(nid)) || (!!needle && !isMatch);
                          const sev = String(n.properties?.severity || "").toLowerCase();
                          const status = String(n.properties?.status || "").toLowerCase();
                          const dotColor = kind === "finding" && SEV_COLORS[sev] ? SEV_COLORS[sev] : colorOf(kind);
                          const label = fitText(String(n.name || n.key || nid), kind === "finding" ? 24 : 23);
                          return (
                            <g
                              key={nid}
                              data-node-id={nid}
                              transform={`translate(${ln.x}, ${ln.y})`}
                              opacity={dimmed ? 0.28 : 1}
                              style={{ cursor: "pointer" }}
                              onClick={(ev) => {
                                ev.stopPropagation();
                                setSelectedId(nid);
                                if (tf.k < 0.78) focusNode(nid, 0.88);
                              }}
                              onDoubleClick={(ev) => {
                                ev.stopPropagation();
                                setSelectedId(nid);
                                focusNode(nid);
                              }}
                              onMouseEnter={() => setHoverId(nid)}
                              onMouseLeave={() => setHoverId((prev) => (prev === nid ? null : prev))}
                            >
                              <title>{`${kind}: ${n.name || n.key}${sev ? ` · ${sev}` : ""}${status ? ` · ${status}` : ""}`}</title>
                              <rect
                                x={0}
                                y={0}
                                width={ln.w}
                                height={ln.h}
                                rx={7}
                                fill={isSel ? "rgba(44,229,181,0.16)" : isHov ? "rgba(30,41,59,0.98)" : "rgba(15,26,46,0.96)"}
                                stroke={isSel ? "var(--color-accent)" : isMatch ? "#facc15" : isHov ? colorOf(kind) : "rgba(148,163,184,0.24)"}
                                strokeWidth={isSel || isMatch ? 1.8 : 1}
                              />
                              <circle cx={10} cy={ln.h / 2} r={3.5} fill={dotColor} />
                              <text
                                x={19}
                                y={ln.h / 2 + 3.3}
                                fontSize={10.2}
                                fill="#e2e8f0"
                                fontWeight={isSel ? 700 : 500}
                                fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
                              >
                                {label}
                              </text>
                              {kind === "finding" && status && (
                                <circle cx={ln.w - 8} cy={ln.h / 2} r={2.8} fill={["verified", "fixed"].includes(status) ? "#34d399" : status === "mitigated" ? "#facc15" : "#f87171"} />
                              )}
                            </g>
                          );
                        })}
                      </g>
                    </svg>
                  )}
                  <div className="ppx-graph-foot">
                    {graph
                      ? `${graph.nodeCount} real nodes · ${graph.edgeCount} real relationships${graph.truncated ? ` · showing ${nodes.length} of ${graph.totalNodeCount}` : ""} · zoom ${Math.round(tf.k * 100)}%`
                      : loading
                        ? "Loading…"
                        : ""}
                  </div>
                </div>

                <aside className="ppx-detail">
                  <h3>Node details</h3>
                  {!selectedNode && (
                    <p className="ppx-muted">
                      Click any node card to inspect the agent's stored knowledge and its real relationships. Drag empty space to pan,
                      scroll to zoom, double-click a node to centre it. Every card is a real node from the knowledge graph — nothing synthetic.
                    </p>
                  )}
                  {selectedNode && (
                    <>
                      <div className="ppx-detail-head">
                        <span className="ppx-kind" style={{ borderColor: colorOf(String(selectedNode.kind)), color: colorOf(String(selectedNode.kind)) }}>
                          {String(selectedNode.kind)}
                        </span>
                        {selectedNode.properties?.severity && <span className={`ppx-pill ppx-sev-${String(selectedNode.properties.severity).toLowerCase()}`}>{String(selectedNode.properties.severity)}</span>}
                        {selectedNode.properties?.status && <span className="ppx-pill ppx-st-muted">{String(selectedNode.properties.status)}</span>}
                      </div>
                      <div className="ppx-detail-name">{String(selectedNode.name || selectedNode.key)}</div>
                      {selectedNode.key && selectedNode.key !== selectedNode.name && <div className="ppx-detail-key">{String(selectedNode.key)}</div>}
                      {selectedNode.properties?.description && <p className="ppx-detail-desc">{String(selectedNode.properties.description)}</p>}
                      {selectedNode.properties?.evidence && <p className="ppx-detail-desc">{String(selectedNode.properties.evidence)}</p>}
                      {selectedNode.properties?.statusNote && (
                        <div className="ppx-detail-block">
                          <b>Agent note</b>
                          <p className="ppx-detail-desc">{String(selectedNode.properties.statusNote)}</p>
                        </div>
                      )}
                      <div className="ppx-detail-block">
                        <b>Properties</b>
                        <table className="ppx-props">
                          <tbody>
                            {Object.entries(selectedNode.properties || {})
                              .filter(([k, v]) => v != null && v !== "" && !["description", "evidence", "statusNote"].includes(k) && !(Array.isArray(v) && v.length === 0))
                              .map(([k, v]) => (
                                <tr key={k}>
                                  <th>{k}</th>
                                  <td>{typeof v === "object" ? fitText(JSON.stringify(v), 180) : fitText(String(v), 180)}</td>
                                </tr>
                              ))}
                          </tbody>
                        </table>
                      </div>
                      <div className="ppx-detail-block">
                        <b>Relationships ({incident.size})</b>
                        {incident.size === 0 && <div className="ppx-muted">No relationships to other visible nodes in this board.</div>}
                        {[...incident.entries()].map(([otherId, rels]) => {
                          const other = nodes.find((n) => String(n.id) === otherId);
                          return (
                            <div key={otherId} className="ppx-rel">
                              <span className="ppx-rel-type">{rels.map((r) => r.relation).join(", ")}</span>
                              <button
                                type="button"
                                className="ppx-link"
                                onClick={() => {
                                  setSelectedId(otherId);
                                  focusNode(otherId);
                                }}
                              >
                                {other?.name || otherId}
                              </button>
                            </div>
                          );
                        })}
                      </div>
                      <details className="ppx-raw">
                        <summary>Raw node JSON</summary>
                        <pre className="ppx-json">{JSON.stringify(selectedNode, null, 2)}</pre>
                      </details>
                    </>
                  )}
                </aside>
              </div>
            </>
          )}
        </>
      )}
      {activeView && !graph && loading && <div className="ppx-panel ppx-muted">Loading board…</div>}
      {activeTarget && views.length > 0 && graph && graph.nodeCount === 0 && (
        <div className="ppx-panel ppx-muted">This board currently has no nodes — the agent can update it with define_graph_view.</div>
      )}
      <div className="ppx-muted ppx-foot-note">
        Boards are the agents&apos; own knowledge — up to 4 per target — showing only real nodes and real relationships from the knowledge graph.
        Raw inventory and findings remain available in the findings view and to agents.
      </div>
    </div>
  );
}
